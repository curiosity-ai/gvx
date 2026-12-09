// Port of pkg/oci/fileops_other.go, fileops_windows.go, fileid_unix.go,
// fileid_windows.go, and fileid_other.go, plus the os helpers that the layer
// cache uses (os.CreateTemp, os.MkdirAll, os.Link) with Go's error text.

using System.Text;
using Gvx.Interop;
using Gvx.Time;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Oci;

/// <summary>
/// fileID: platform metadata that identifies an open regular file and detects
/// in-place modification, replacement, or metadata changes.
/// </summary>
internal readonly record struct FileId(string Token, string HandleKey, string WriteStamp, bool Coarse, GoTime ChangeTime)
{
    private static readonly long RacyCleanWindowNs = 2_000_000_000;

    /// <summary>trustableAt: whether a coarse timestamp is old enough to trust.</summary>
    public bool TrustableAt(GoTime now)
    {
        if (Token == "")
        {
            return false;
        }
        if (!Coarse)
        {
            return true;
        }
        long diff = now.UnixNano() - ChangeTime.UnixNano();
        if (diff < 0)
        {
            diff = -diff;
        }
        return diff >= RacyCleanWindowNs;
    }

    /// <summary>The Unix token formats of fileid_unix.go.</summary>
    public static FileId Unix(ulong dev, ulong ino, long mSec, long mNsec, long cSec, long cNsec) => new(
        $"u1:{dev:x}:{ino:x}:{mSec}:{mNsec}:{cSec}:{cNsec}",
        $"u1:{dev:x}:{ino:x}",
        $"{mSec}:{mNsec}",
        mNsec == 0 && cNsec == 0,
        GoTime.FromUnix(cSec, cNsec));

    /// <summary>The Windows token formats of fileid_windows.go.</summary>
    public static FileId Windows(ulong volume, ulong idLo, ulong idHi, long lastWrite, long change)
    {
        const long ticksPerSec = 10_000_000;
        const long toUnix = 11644473600;
        ulong changeTicks = (ulong)change;
        return new FileId(
            $"w1:{volume:x}:{idLo:x}:{idHi:x}:{lastWrite}:{change}",
            $"w1:{volume:x}:{idLo:x}:{idHi:x}",
            lastWrite.ToString(System.Globalization.CultureInfo.InvariantCulture),
            lastWrite % ticksPerSec == 0 && change % ticksPerSec == 0,
            GoTime.FromUnix((long)(changeTicks / ticksPerSec) - toUnix, (long)(changeTicks % ticksPerSec) * 100));
    }
}

/// <summary>The stat fields the cache reads: size, modification time, and whether the file is regular.</summary>
internal readonly record struct FileStat(long Size, DateTime ModTime, bool IsRegular);

/// <summary>Host file operations of the layer cache.</summary>
internal static class FileOps
{
    /// <summary>publishViaOpenTempHandle: Unix keeps the temporary file open across the publish.</summary>
    public static bool PublishViaOpenTempHandle => !OperatingSystem.IsWindows();

    private const int LinuxAtFdcwd = -100;
    private const int DarwinAtFdcwd = -2;

    /// <summary>openShared: opens path read-only, sharing read, write, and delete.</summary>
    public static FileStream OpenShared(string path)
    {
        try
        {
            return new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                BufferSize = 0,
            });
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.PathError("open", path, e);
        }
    }

    /// <summary>readFileShared.</summary>
    public static byte[] ReadFileShared(string path)
    {
        using FileStream f = OpenShared(path);
        try
        {
            var ms = new MemoryStream();
            f.CopyTo(ms);
            return ms.ToArray();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.PathError("read", path, e);
        }
    }

    /// <summary>File.Stat.</summary>
    public static FileStat Stat(FileStream f)
    {
        SafeFileHandle h = f.SafeFileHandle;
        long size = RandomAccess.GetLength(h);
        DateTime mtime = File.GetLastWriteTimeUtc(h);
        return new FileStat(size, mtime, true);
    }

    /// <summary>os.Stat for a regular file or directory.</summary>
    public static FileStat? StatPath(string path)
    {
        var fi = new FileInfo(path);
        if (fi.Exists)
        {
            return new FileStat(fi.Length, fi.LastWriteTimeUtc, (fi.Attributes & FileAttributes.ReparsePoint) == 0 || fi.LinkTarget is null);
        }
        if (Directory.Exists(path))
        {
            return new FileStat(0, Directory.GetLastWriteTimeUtc(path), false);
        }
        return null;
    }

    /// <summary>replaceFile: renames oldPath over newPath.</summary>
    public static void ReplaceFile(string oldPath, string newPath)
    {
        if (OperatingSystem.IsWindows())
        {
            ReplaceFileWindows(oldPath, newPath);
            return;
        }
        try
        {
            File.Move(oldPath, newPath, overwrite: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.LinkError("rename", oldPath, newPath, e);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static void ReplaceFileWindows(string oldPath, string newPath)
    {
        string absNew = Path.GetFullPath(newPath);
        string ntName = absNew.StartsWith(@"\\", StringComparison.Ordinal) ? @"\??\UNC\" + absNew[2..] : @"\??\" + absNew;
        SafeFileHandle src;
        try
        {
            src = File.OpenHandle(oldPath, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete, FileOptions.None);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.LinkError("rename", oldPath, newPath, e);
        }
        int err;
        using (src)
        {
            err = Win32Oci.RenameEx(src, ntName, Win32Oci.RenameReplaceIfExists | Win32Oci.RenamePosixSemantics);
        }
        if (err == 0)
        {
            return;
        }
        // ERROR_NOT_SUPPORTED, ERROR_INVALID_PARAMETER, ERROR_INVALID_LEVEL.
        if (err is 50 or 87 or 124)
        {
            try
            {
                File.Move(oldPath, newPath, overwrite: true);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw OciErrors.LinkError("rename", oldPath, newPath, e);
            }
        }
        throw OciErrors.LinkError("rename", oldPath, newPath, new IOException(Win32.ErrorText((uint)err)));
    }

    /// <summary>os.Link. Returns false on any failure.</summary>
    public static bool Link(string oldPath, string newPath)
    {
        if (OperatingSystem.IsWindows())
        {
            return Win32Oci.Link(oldPath, newPath) == 0;
        }
        byte[] o = CString(oldPath), n = CString(newPath);
        int r = OperatingSystem.IsMacOS()
            ? DarwinFs.Linkat(DarwinAtFdcwd, o, DarwinAtFdcwd, n, 0)
            : Posix.Linkat(LinuxAtFdcwd, o, LinuxAtFdcwd, n, 0);
        return r == 0;
    }

    private static byte[] CString(string s)
    {
        byte[] b = new byte[Encoding.UTF8.GetByteCount(s) + 1];
        Encoding.UTF8.GetBytes(s, b);
        return b;
    }

    /// <summary>os.MkdirAll with perm (subject to the umask).</summary>
    public static void MkdirAll(string dir, int perm)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir, (UnixFileMode)perm);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.PathError("mkdir", dir, e);
        }
    }

    /// <summary>os.CreateTemp(dir, "*.tmp"): a new file with mode 0600 and a random name.</summary>
    public static (FileStream f, string path) CreateTemp(string dir)
    {
        for (int i = 0; ; i++)
        {
            string name = Path.Join(dir, ((uint)Random.Shared.Next()).ToString(System.Globalization.CultureInfo.InvariantCulture) + ".tmp");
            try
            {
                var opts = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.ReadWrite,
                    Share = FileShare.ReadWrite | FileShare.Delete,
                    BufferSize = 0,
                };
                if (!OperatingSystem.IsWindows())
                {
                    opts.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }
                return (new FileStream(name, opts), name);
            }
            catch (IOException e) when (File.Exists(name) && i < 10000)
            {
                _ = e;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw OciErrors.PathError("open", name, e);
            }
        }
    }

    /// <summary>os.Remove that ignores every error.</summary>
    public static void RemoveQuiet(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>os.Remove: throws an OciPathException; a missing file reports NotExist.</summary>
    public static void Remove(string path)
    {
        if (!File.Exists(path))
        {
            if (Directory.Exists(path))
            {
                try
                {
                    Directory.Delete(path);
                    return;
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    throw OciErrors.PathError("remove", path, e);
                }
            }
            throw new OciPathException($"remove {path}: no such file or directory", notExist: true);
        }
        try
        {
            File.Delete(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw OciErrors.PathError("remove", path, e);
        }
    }

    /// <summary>File.Sync.</summary>
    public static void Sync(FileStream f) => f.Flush(flushToDisk: true);

    /// <summary>writeFileAtomic: writes data to dir/name through a synced temporary file.</summary>
    public static void WriteFileAtomic(string dir, string name, ReadOnlySpan<byte> data)
    {
        FileStream tmp;
        string tmpPath;
        try
        {
            (tmp, tmpPath) = CreateTemp(dir);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: create temp file for {GoText.Quote(name)}: {e.Message}", e);
        }
        try
        {
            tmp.Write(data);
        }
        catch (IOException e)
        {
            tmp.Dispose();
            RemoveQuiet(tmpPath);
            throw new OciException($"oci: write {GoText.Quote(name)}: {e.Message}", e);
        }
        try
        {
            Sync(tmp);
        }
        catch (IOException e)
        {
            tmp.Dispose();
            RemoveQuiet(tmpPath);
            throw new OciException($"oci: sync {GoText.Quote(name)}: {e.Message}", e);
        }
        tmp.Dispose();
        try
        {
            ReplaceFile(tmpPath, Path.Join(dir, name));
        }
        catch (IOException e)
        {
            RemoveQuiet(tmpPath);
            throw new OciException($"oci: publish {GoText.Quote(name)}: {e.Message}", e);
        }
    }

    /// <summary>fileIdentity: the identity of an open regular file, or false when the host gives none.</summary>
    public static bool FileIdentity(FileStream f, out FileId id)
    {
        id = default;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                return FileIdentityWindows(f, out id);
            }
            if (OperatingSystem.IsMacOS())
            {
                return FileIdentityDarwin(f, out id);
            }
            if (OperatingSystem.IsLinux())
            {
                return FileIdentityLinux(f, out id);
            }
        }
        catch (ObjectDisposedException)
        {
        }
        return false;
    }

    private static int Fd(FileStream f) => (int)f.SafeFileHandle.DangerousGetHandle();

    private static bool FileIdentityLinux(FileStream f, out FileId id)
    {
        id = default;
        Span<byte> st = stackalloc byte[256];
        const int atEmptyPath = 0x1000;
        const uint statxBasicStats = 0x7ff;
        int r;
        do
        {
            r = Posix.Statx(Fd(f), "\0"u8, atEmptyPath, statxBasicStats, st);
        }
        while (r == -4);
        if (r != 0)
        {
            return false;
        }
        ulong ino = BitConverter.ToUInt64(st[32..]);
        long cSec = BitConverter.ToInt64(st[96..]);
        long cNsec = BitConverter.ToUInt32(st[104..]);
        long mSec = BitConverter.ToInt64(st[112..]);
        long mNsec = BitConverter.ToUInt32(st[120..]);
        ulong major = BitConverter.ToUInt32(st[136..]);
        ulong minor = BitConverter.ToUInt32(st[140..]);
        ulong dev = ((major & 0xfff) << 8) | ((major & 0xfffff000) << 32) | (minor & 0xff) | ((minor & 0xffffff00) << 12);
        if (ino == 0 || (mSec == 0 && mNsec == 0) || (cSec == 0 && cNsec == 0))
        {
            return false;
        }
        id = FileId.Unix(dev, ino, mSec, mNsec, cSec, cNsec);
        return true;
    }

    private static bool FileIdentityDarwin(FileStream f, out FileId id)
    {
        id = default;
        Span<byte> st = stackalloc byte[DarwinFs.StatSize];
        if (DarwinFs.Fstat(Fd(f), st) != 0)
        {
            return false;
        }
        ulong dev = (ulong)(long)BitConverter.ToInt32(st);
        ulong ino = BitConverter.ToUInt64(st[8..]);
        long mSec = BitConverter.ToInt64(st[48..]), mNsec = BitConverter.ToInt64(st[56..]);
        long cSec = BitConverter.ToInt64(st[64..]), cNsec = BitConverter.ToInt64(st[72..]);
        if (ino == 0 || (mSec == 0 && mNsec == 0) || (cSec == 0 && cNsec == 0))
        {
            return false;
        }
        id = FileId.Unix(dev, ino, mSec, mNsec, cSec, cNsec);
        return true;
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private static bool FileIdentityWindows(FileStream f, out FileId id)
    {
        id = default;
        Span<byte> fid = stackalloc byte[16];
        if (Win32Oci.FileIdentity(f.SafeFileHandle, out ulong volume, fid, out long lastWrite, out long change) != 0)
        {
            return false;
        }
        if (fid.IndexOfAnyExcept((byte)0) < 0 || lastWrite <= 0 || change <= 0)
        {
            return false;
        }
        id = FileId.Windows(volume, BitConverter.ToUInt64(fid), BitConverter.ToUInt64(fid[8..]), lastWrite, change);
        return true;
    }
}
