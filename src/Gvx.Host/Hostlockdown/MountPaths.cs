// Port of pkg/hostlockdown/mountpaths.go, with the host path/filepath
// functions it needs: Abs, Dir, Rel, and EvalSymlinks with the host's
// separator and case rules, and os.Stat for the file type of a mount.

using System.Text;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Hostlockdown;

/// <summary>Go's path/filepath and os.Stat as they behave on the running host.</summary>
internal static class HostFilepath
{
    private const uint SIfmt = 0xF000;
    private const uint SIfreg = 0x8000;
    private const uint SIfdir = 0x4000;
    private const uint SIflnk = 0xA000;

    /// <summary>filepath.Dir.</summary>
    public static string Dir(string path) => OperatingSystem.IsWindows() ? GoPathWindows.Dir(path) : GoPath.Dir(path);

    /// <summary>filepath.Clean.</summary>
    public static string Clean(string path) => OperatingSystem.IsWindows() ? GoPathWindows.Clean(path) : GoPath.Clean(path);

    /// <summary>filepath.Join.</summary>
    public static string Join(params ReadOnlySpan<string> elems) =>
        OperatingSystem.IsWindows() ? GoPathWindows.Join(elems) : GoPath.Join(elems);

    /// <summary>filepath.Rel; null and Go's error text when there is no relative path.</summary>
    public static string? Rel(string basePath, string targPath, out string? err) =>
        OperatingSystem.IsWindows() ? GoPathWindows.Rel(basePath, targPath, out err) : GoPath.Rel(basePath, targPath, out err);

    /// <summary>filepath.Separator.</summary>
    public static char Separator => OperatingSystem.IsWindows() ? '\\' : '/';

    /// <summary>filepath.Abs.</summary>
    public static bool TryAbs(string path, out string abs, out string? err)
    {
        err = null;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                abs = GoPathWindows.Clean(Path.GetFullPath(path.Length == 0 ? "." : path));
                return true;
            }
            catch (Exception e) when (e is ArgumentException or IOException or NotSupportedException)
            {
                abs = "";
                err = e.Message;
                return false;
            }
        }
        if (path.StartsWith('/'))
        {
            abs = GoPath.Clean(path);
            return true;
        }
        abs = GoPath.Join(Environment.CurrentDirectory, path);
        return true;
    }

    /// <summary>
    /// os.Stat(path).Mode().IsRegular(). On failure returns false and the
    /// text of Go's *PathError ("stat /x: no such file or directory").
    /// </summary>
    public static bool TryStatIsRegular(string path, out bool regular, out string? err)
    {
        regular = false;
        err = null;
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var info = new FileInfo(path);
                FileSystemInfo? target = info.LinkTarget is not null ? info.ResolveLinkTarget(true) : info;
                if (target is null || (!target.Exists && !Directory.Exists(target.FullName)))
                {
                    err = "CreateFile " + path + ": The system cannot find the file specified.";
                    return false;
                }
                regular = (target.Attributes & FileAttributes.Directory) == 0;
                return true;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                err = "CreateFile " + path + ": " + e.Message;
                return false;
            }
        }
        int r = Posix.StatMode(CString(path), false, out uint mode);
        if (r != 0)
        {
            err = "stat " + path + ": " + HostErrno.FromHost(-r).HostMessage();
            return false;
        }
        regular = (mode & SIfmt) == SIfreg;
        return true;
    }

    /// <summary>
    /// filepath.EvalSymlinks. On failure returns false and Go's error text.
    /// Unix hosts follow Go's walkSymlinks step by step. Windows asks the
    /// file system for the final path of the target instead.
    /// </summary>
    public static bool TryEvalSymlinks(string path, out string real, out string? err)
    {
        if (OperatingSystem.IsWindows())
        {
            return TryEvalSymlinksWindows(path, out real, out err);
        }
        return TryWalkSymlinks(path, out real, out err);
    }

    private static bool TryEvalSymlinksWindows(string path, out string real, out string? err)
    {
        real = "";
        if (!TryWalkWindows(path, out err))
        {
            return false;
        }
        try
        {
            using var handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, FileOptions.None);
            real = FinalPath(handle.DangerousGetHandle());
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            // Directories open only with backup semantics; .NET opens them through DirectoryInfo.
            if (Directory.Exists(path))
            {
                var di = new DirectoryInfo(path);
                FileSystemInfo? t = di.LinkTarget is not null ? di.ResolveLinkTarget(true) : di;
                real = GoPathWindows.Clean(t?.FullName ?? di.FullName);
                return true;
            }
            err = "CreateFile " + path + ": Access is denied.";
            return false;
        }
        catch (Exception e) when (e is IOException or ArgumentException)
        {
            err = "CreateFile " + path + ": " + e.Message;
            return false;
        }
    }

    // The errors of Go's walkSymlinks on Windows: os.Lstat of each prefix
    // fails with GetFileAttributesEx for a missing name, and a name below a
    // file fails with ENOTDIR.
    private static bool TryWalkWindows(string path, out string? err)
    {
        err = null;
        int volLen = GoPathWindows.VolumeNameLen(path);
        string dest = path[..volLen];
        int start = volLen;
        while (start < path.Length)
        {
            while (start < path.Length && GoPathWindows.IsPathSeparator(path[start]))
            {
                start++;
            }
            int end = start;
            while (end < path.Length && !GoPathWindows.IsPathSeparator(path[end]))
            {
                end++;
            }
            if (end == start)
            {
                break;
            }
            string comp = path[start..end];
            start = end;
            if (comp is "." or "..")
            {
                // The caller passes absolute clean paths; leave the rest to the final-path query.
                return true;
            }
            // Go: dest = vol + `\` + comp for the first name of an absolute path.
            dest = dest.Length > volLen || volLen < path.Length && GoPathWindows.IsPathSeparator(path[volLen]) ? dest + "\\" + comp : dest + comp;
            FileAttributes attrs;
            try
            {
                attrs = File.GetAttributes(dest);
            }
            catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
            {
                err = "GetFileAttributesEx " + dest + ": " + Win32.ErrorText(e is FileNotFoundException ? 2u : 3u);
                return false;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                // Other failures surface from the final-path query.
                return true;
            }
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                // A link: the final-path query resolves it.
                return true;
            }
            if ((attrs & FileAttributes.Directory) == 0 && end < path.Length)
            {
                err = "not a directory";
                return false;
            }
        }
        return true;
    }

    private static string FinalPath(nint handle)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException();
        }
        int e = Win32Lockdown.GetFinalPathName(handle, 0, out string p);
        if (e != 0)
        {
            throw new IOException(new System.ComponentModel.Win32Exception(e).Message);
        }
        if (p.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
        {
            p = @"\\" + p[8..];
        }
        else if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            p = p[4..];
        }
        return GoPathWindows.Clean(p);
    }

    // Go: path/filepath/symlink.go walkSymlinks for Unix hosts.
    private static bool TryWalkSymlinks(string path, out string real, out string? err)
    {
        real = "";
        err = null;
        int volLen = 0;
        if (volLen < path.Length && path[volLen] == '/')
        {
            volLen++;
        }
        string vol = path[..volLen];
        string dest = vol;
        int linksWalked = 0;
        for (int start = volLen, end = volLen; start < path.Length; start = end)
        {
            while (start < path.Length && path[start] == '/')
            {
                start++;
            }
            end = start;
            while (end < path.Length && path[end] != '/')
            {
                end++;
            }
            if (end == start)
            {
                break;
            }
            string elem = path[start..end];
            if (elem == ".")
            {
                continue;
            }
            if (elem == "..")
            {
                int r;
                for (r = dest.Length - 1; r >= volLen; r--)
                {
                    if (dest[r] == '/')
                    {
                        break;
                    }
                }
                if (r < volLen || dest[(r + 1)..] == "..")
                {
                    if (dest.Length > volLen)
                    {
                        dest += "/";
                    }
                    dest += "..";
                }
                else
                {
                    dest = dest[..r];
                }
                continue;
            }
            if (dest.Length > 0 && dest[^1] != '/')
            {
                dest += "/";
            }
            dest += elem;

            int rc = Posix.StatMode(CString(dest), true, out uint mode);
            if (rc != 0)
            {
                err = "lstat " + dest + ": " + HostErrno.FromHost(-rc).HostMessage();
                return false;
            }
            if ((mode & SIfmt) != SIflnk)
            {
                if ((mode & SIfmt) != SIfdir && end < path.Length)
                {
                    err = Errno.ENOTDIR.HostMessage();
                    return false;
                }
                continue;
            }
            if (++linksWalked > 255)
            {
                err = "EvalSymlinks: too many links";
                return false;
            }
            if (!TryReadlink(dest, out string link, out err))
            {
                return false;
            }
            path = link + path[end..];
            if (link.Length > 0 && link[0] == '/')
            {
                dest = "/";
                end = 1;
                vol = "/";
                volLen = 1;
            }
            else
            {
                int r;
                for (r = dest.Length - 1; r >= volLen; r--)
                {
                    if (dest[r] == '/')
                    {
                        break;
                    }
                }
                dest = r < volLen ? vol : dest[..r];
                end = 0;
            }
        }
        real = GoPath.Clean(dest);
        return true;
    }

    private static bool TryReadlink(string path, out string link, out string? err)
    {
        link = "";
        err = null;
        byte[] name = CString(path);
        for (int len = 128; ; len *= 2)
        {
            byte[] buf = new byte[len];
            long n = Posix.Readlink(name, buf);
            if (n < 0)
            {
                err = "readlink " + path + ": " + HostErrno.FromHost((int)-n).HostMessage();
                return false;
            }
            if (n < len)
            {
                link = Encoding.UTF8.GetString(buf, 0, (int)n);
                return true;
            }
        }
    }

    /// <summary>A NUL-terminated UTF-8 copy of s.</summary>
    public static byte[] CString(string s)
    {
        byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }
}

public static partial class Hostlockdown
{
    /// <summary>
    /// Returns the absolute path of path and its symlink-resolved target,
    /// rejecting a path that resolves to a file system or volume root.
    /// </summary>
    internal static (string Abs, string Real) ResolveMountPath(string path)
    {
        if (!HostFilepath.TryAbs(path, out string abs, out string? err))
        {
            throw new LockdownException($"hostlockdown: resolve mount {GoText.Quote(path)}: {err}");
        }
        if (!HostFilepath.TryEvalSymlinks(abs, out string real, out err))
        {
            throw new LockdownException($"hostlockdown: resolve mount symlinks {GoText.Quote(abs)}: {err}");
        }
        if (HostFilepath.Dir(real) == real)
        {
            throw new LockdownException(
                $"hostlockdown: mount {GoText.Quote(path)} resolves to the volume root {GoText.Quote(real)} and would allow every host file");
        }
        return (abs, real);
    }

    /// <summary>
    /// Reports whether path is root or lies below root. Both paths must be
    /// absolute and clean. Case rules follow filepath.Rel on the host OS.
    /// </summary>
    internal static bool Within(string root, string path)
    {
        string? rel = HostFilepath.Rel(root, path, out _);
        if (rel is null)
        {
            return false;
        }
        return rel != ".." && !rel.StartsWith(".." + HostFilepath.Separator, StringComparison.Ordinal);
    }

    /// <summary>Reports whether path lies outside every mount root in roots.</summary>
    internal static bool OutsideAll(string path, IEnumerable<string>? roots)
    {
        foreach (string root in roots ?? [])
        {
            if (Within(root, path))
            {
                return false;
            }
        }
        return true;
    }
}
