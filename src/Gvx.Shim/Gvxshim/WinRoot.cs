// Ports the os.Root operations that internal/gvxshim/platform_common.go
// and state.go make on Windows (Go: os/root_windows.go and
// internal/syscall/windows/at_windows.go): opening a root by path and a
// child root relative to a handle, Lstat of one component, and Rename. It
// also ports filepath.Abs, Base, and EvalSymlinks for Windows paths
// (path/filepath/path_windows.go, symlink.go, symlink_windows.go), which
// canonicalBundle and openPaths use. Handles travel as int, as in
// WinPlatform.cs.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>Windows os.Root operations and Windows filepath rules of the shim.</summary>
public static class WinRoot
{
    private const uint FileListDirectory = 0x1;
    private const uint FileReadEa = 0x8;
    private const uint StandardRightsRead = 0x20000;
    private const uint FileReadAttributes = 0x80;
    private const uint Synchronize = 0x100000;
    private const uint ObjCaseInsensitive = 0x40;
    private const uint ObjDontReparse = 0x1000;
    private const uint FileDirectoryFile = 0x1;
    private const uint FileSynchronousIoNonalert = 0x20;
    private const uint FileOpenForBackupIntent = 0x4000;
    private const uint FileOpenReparsePoint = 0x00200000;

    /// <summary>FILE_ATTRIBUTE_DIRECTORY.</summary>
    public const uint AttributeDirectory = 0x10;

    /// <summary>FILE_ATTRIBUTE_REPARSE_POINT.</summary>
    public const uint AttributeReparsePoint = 0x400;

    [SupportedOSPlatform("windows")]
    private static WinPathError StatusError(string op, string name, uint status) =>
        new(op, name, status switch
        {
            0xC0000275 /* STATUS_NOT_A_REPARSE_POINT */ => 4390,
            _ => (uint)Win32Lockdown.NtStatusToDosError(status),
        });

    /// <summary>os.OpenRoot: syscall.Open(path, O_RDONLY) and a directory check (Go: openRootNolog, newRoot).</summary>
    [SupportedOSPlatform("windows")]
    public static int OpenPath(string path)
    {
        if (path.Length == 0)
        {
            throw new WinPathError("open", path, 2);
        }
        if (path.Contains('\0'))
        {
            throw new RunscException("invalid argument");
        }
        int err = Win32.CreateFile(path, 0x80000000 /* GENERIC_READ */, 0x1 | 0x2 /* FILE_SHARE_READ | WRITE */, 3 /* OPEN_EXISTING */,
            0x80 /* FILE_ATTRIBUTE_NORMAL */ | 0x02000000 /* BACKUP_SEMANTICS */, out nint h);
        if (err != 0)
        {
            throw new WinPathError("open", path, (uint)err);
        }
        return NewRoot(h, path);
    }

    [SupportedOSPlatform("windows")]
    private static int NewRoot(nint h, string name)
    {
        // Go ignores the query error here: a root that is not a directory fails later.
        if (Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation info) == 0 && (info.FileAttributes & AttributeDirectory) == 0)
        {
            Win32.Close(h);
            throw new RunscException($"open {name}: not a directory");
        }
        return (int)h;
    }

    /// <summary>Root.OpenRoot of one component (Go: openRootInRoot, rootOpenDir, openat with O_NOFOLLOW_ANY).</summary>
    [SupportedOSPlatform("windows")]
    public static int OpenChild(int parent, string name)
    {
        uint access = WinShimPlatform.FileGenericRead | FileListDirectory | StandardRightsRead | FileReadAttributes | FileReadEa | Synchronize;
        uint st = Win32Shim.NtCreateFile(parent, name, ObjCaseInsensitive | ObjDontReparse, null, access, 0x1 /* READONLY */, 7, 1 /* FILE_OPEN */,
            FileOpenForBackupIntent | FileSynchronousIoNonalert | FileDirectoryFile, out nint h, out _);
        if (st != 0)
        {
            uint code = (uint)Win32Lockdown.NtStatusToDosError(st);
            // rootOpenDir reports a missing non-leaf component.
            throw new WinPathError("openat", name, code == 2 ? 3 : code);
        }
        return NewRoot(h, name);
    }

    /// <summary>
    /// Root.Lstat of one component (Go: rootStat with lstat, openat with
    /// FILE_FLAG_OPEN_REPARSE_POINT). Returns the file attributes.
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static uint Lstat(int root, string name)
    {
        uint access = WinShimPlatform.FileGenericRead | StandardRightsRead | FileReadAttributes | FileReadEa | Synchronize;
        uint st = Win32Shim.NtCreateFile(root, name, ObjCaseInsensitive | ObjDontReparse, null, access, 0x1 /* READONLY */, 7, 1 /* FILE_OPEN */,
            FileOpenForBackupIntent | FileSynchronousIoNonalert | FileOpenReparsePoint, out nint h, out _);
        if (st != 0)
        {
            throw StatusError("statat", name, st);
        }
        try
        {
            int err = Win32Lockdown.GetFileInformationByHandle(h, out Win32Lockdown.ByHandleFileInformation info);
            if (err != 0)
            {
                throw new WinPathError("statat", name, (uint)err);
            }
            return info.FileAttributes;
        }
        finally
        {
            Win32.Close(h);
        }
    }

    /// <summary>Root.Lstat that reports a missing entry as false.</summary>
    [SupportedOSPlatform("windows")]
    public static bool Exists(int root, string name)
    {
        try
        {
            Lstat(root, name);
            return true;
        }
        catch (WinPathError e) when (e.IsNotExist)
        {
            return false;
        }
    }

    /// <summary>
    /// Go: platformValidateInfo on Windows over the attributes of Lstat.
    /// Reparse points are links or irregular files to os.FileInfo; both are unsafe.
    /// </summary>
    public static void ValidateInfo(uint attributes, byte kind)
    {
        if ((attributes & AttributeReparsePoint) != 0)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        bool dir = (attributes & AttributeDirectory) != 0;
        if ((kind == EntryKind.Regular && !dir) || (kind == EntryKind.Directory && dir))
        {
            return;
        }
        throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
    }

    /// <summary>Root.Rename of one component to another in the same root (Go: windows.Renameat).</summary>
    [SupportedOSPlatform("windows")]
    public static void Rename(int root, string oldName, string newName)
    {
        uint st = Win32Shim.Renameat(root, oldName, root, newName);
        if (st != 0)
        {
            throw new RunscException($"rename {oldName} {newName}: {Win32.ErrorText((uint)Win32Lockdown.NtStatusToDosError(st))}");
        }
    }

    /// <summary>File.Truncate(0) on a handle (SetFileInformationByHandle FileEndOfFileInfo).</summary>
    [SupportedOSPlatform("windows")]
    public static void Truncate(int h, string name)
    {
        int err = Win32Lockdown.SetFileInformationByHandle(h, 6 /* FileEndOfFileInfo */, new byte[8]);
        if (err != 0)
        {
            throw new WinPathError("truncate", name, (uint)err);
        }
    }

    // ---------------------------------------------------------------- paths

    /// <summary>filepath.IsAbs on Windows.</summary>
    public static bool IsAbs(string path) => Gvxshim.WindowsIsAbs(path);

    /// <summary>filepath.Base on Windows.</summary>
    public static string Base(string path)
    {
        if (path.Length == 0)
        {
            return ".";
        }
        while (path.Length > 0 && GoPathWindows.IsPathSeparator(path[^1]))
        {
            path = path[..^1];
        }
        path = path[GoPathWindows.VolumeNameLen(path)..];
        int i = path.Length - 1;
        while (i >= 0 && !GoPathWindows.IsPathSeparator(path[i]))
        {
            i--;
        }
        if (i >= 0)
        {
            path = path[(i + 1)..];
        }
        return path.Length == 0 ? "\\" : path;
    }

    /// <summary>filepath.Abs on Windows: GetFullPathName, then Clean.</summary>
    public static string Abs(string path) => GoPathWindows.Clean(Path.GetFullPath(path.Length == 0 ? "." : path));

    /// <summary>Go: canonicalBundle with Windows filepath rules.</summary>
    [SupportedOSPlatform("windows")]
    public static string CanonicalBundle(string path)
    {
        string absolute = Abs(path);
        // Resolve only the parent. The bundle itself must not be a link.
        string parent = EvalSymlinks(GoPathWindows.Dir(absolute));
        return GoPathWindows.Join(parent, Base(absolute));
    }

    /// <summary>filepath.EvalSymlinks on Windows: walkSymlinks, then toNorm.</summary>
    [SupportedOSPlatform("windows")]
    public static string EvalSymlinks(string path) => ToNorm(WalkSymlinks(path));

    // os.Lstat through the .NET file APIs: whether the entry exists, is a
    // directory, and is a name-surrogate link.
    private static (bool IsDir, string? Link) LstatLink(string path)
    {
        FileSystemInfo fi = new FileInfo(path);
        if (!fi.Exists)
        {
            fi = new DirectoryInfo(path);
            if (!fi.Exists && fi.LinkTarget is null && new FileInfo(path).LinkTarget is null)
            {
                throw new WinPathError("Lstat", path, 2);
            }
        }
        string? link = fi.LinkTarget;
        return ((fi.Attributes & FileAttributes.Directory) != 0, link);
    }

    // path/filepath.walkSymlinks with Windows separators.
    private static string WalkSymlinks(string path)
    {
        int volLen = GoPathWindows.VolumeNameLen(path);
        if (volLen < path.Length && GoPathWindows.IsPathSeparator(path[volLen]))
        {
            volLen++;
        }
        string vol = path[..volLen];
        string dest = vol;
        int linksWalked = 0;
        for (int start = volLen, end = volLen; start < path.Length; start = end)
        {
            while (start < path.Length && GoPathWindows.IsPathSeparator(path[start]))
            {
                start++;
            }
            end = start;
            while (end < path.Length && !GoPathWindows.IsPathSeparator(path[end]))
            {
                end++;
            }
            bool isWindowsDot = path[GoPathWindows.VolumeNameLen(path)..] == ".";
            string part = path[start..end];
            if (end == start)
            {
                break;
            }
            if (part == "." && !isWindowsDot)
            {
                continue;
            }
            if (part == "..")
            {
                int r = dest.Length - 1;
                while (r >= volLen && !GoPathWindows.IsPathSeparator(dest[r]))
                {
                    r--;
                }
                if (r < volLen || dest[(r + 1)..] == "..")
                {
                    if (dest.Length > volLen)
                    {
                        dest += "\\";
                    }
                    dest += "..";
                }
                else
                {
                    dest = dest[..r];
                }
                continue;
            }
            if (dest.Length > GoPathWindows.VolumeNameLen(dest) && !GoPathWindows.IsPathSeparator(dest[^1]))
            {
                dest += "\\";
            }
            dest += part;
            (bool isDir, string? link) = LstatLink(dest);
            if (link is null)
            {
                if (!isDir && end < path.Length)
                {
                    throw new WinPathError("EvalSymlinks", dest, 267 /* ERROR_DIRECTORY */);
                }
                continue;
            }
            if (++linksWalked > 255)
            {
                throw new RunscException("EvalSymlinks: too many links");
            }
            if (isWindowsDot && !IsAbs(link))
            {
                break;
            }
            path = link + path[end..];
            int v = GoPathWindows.VolumeNameLen(link);
            if (v > 0)
            {
                if (v < link.Length && GoPathWindows.IsPathSeparator(link[v]))
                {
                    v++;
                }
                vol = link[..v];
                dest = vol;
                end = vol.Length;
            }
            else if (link.Length > 0 && GoPathWindows.IsPathSeparator(link[0]))
            {
                dest = link[..1];
                end = 1;
                vol = link[..1];
                volLen = 1;
            }
            else
            {
                int r = dest.Length - 1;
                while (r >= volLen && !GoPathWindows.IsPathSeparator(dest[r]))
                {
                    r--;
                }
                dest = r < volLen ? vol : dest[..r];
                end = 0;
            }
        }
        return GoPathWindows.Clean(dest);
    }

    // path/filepath.toNorm with normBase through FindFirstFileW.
    [SupportedOSPlatform("windows")]
    private static string ToNorm(string path)
    {
        if (path.Length == 0)
        {
            return path;
        }
        string volume = GoPathWindows.VolumeName(path);
        if (volume.Length <= 2)
        {
            volume = volume.ToUpperInvariant();
        }
        path = path[GoPathWindows.VolumeNameLen(path)..];
        if (path is "" or "." or "\\")
        {
            return volume + path;
        }
        string normPath = "";
        while (true)
        {
            int last = path.LastIndexOf('\\');
            if (path[(last + 1)..] == "..")
            {
                normPath = path + "\\" + normPath;
                break;
            }
            List<(string Name, ulong LastWriteTime)> found = Nt.FindFiles(volume + path);
            if (found.Count == 0)
            {
                throw new WinPathError("FindFirstFile", volume + path, 2);
            }
            normPath = found[0].Name + "\\" + normPath;
            int i = path.LastIndexOf('\\');
            if (i == -1)
            {
                break;
            }
            if (i == 0)
            {
                normPath = "\\" + normPath;
                break;
            }
            path = path[..i];
        }
        return volume + normPath[..^1];
    }
}
