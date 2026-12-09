// Port of pkg/gvx/ephemeral_volume.go, ephemeral_volume_unix.go,
// ephemeral_volume_linux.go, ephemeral_volume_darwin.go, and
// ephemeral_volume_windows.go: the private scratch images of ephemeral
// ext4lite volumes. Linux opens an unnamed O_TMPFILE image; when the file
// system cannot, and always on macOS, it creates a staging file and unlinks
// it under a directory lock (with the flags and stat layout of UnixHostAbi).
// Windows creates a file that it deletes when the last handle closes.

using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Microsoft.Win32.SafeHandles;
using Ext4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using HostErrno = Gvx.Host.HostErrno;
using LinuxAbi = Gvx.Abi.Linux;

namespace Gvx.Sdk;

public static partial class GvxSdk
{
    internal const string EphemeralVolumesDirName = "ephemeral-volumes";
    internal const string EphemeralStagingPrefix = "ephemeral-";
    internal const string EphemeralStagingSuffix = ".ext4.staging";
    internal const string EphemeralLockFileName = ".lock";

    private const int LockEx = 2;
    private const int LockNb = 4;
    private const int LockUn = 8;
    private const int OTmpfile = 0x410000; // O_TMPFILE: __O_TMPFILE | O_DIRECTORY

    /// <summary>Forces the create-and-unlink staging path (Go: forceEphemeralStagingFallback; tests).</summary>
    internal static bool ForceEphemeralStagingFallback;

    // Go: randomEphemeralToken.
    internal static string RandomEphemeralToken()
    {
        Span<byte> buf = stackalloc byte[16];
        RandomNumberGenerator.Fill(buf);
        return Convert.ToHexStringLower(buf);
    }

    // Go: isEphemeralStagingName.
    internal static bool IsEphemeralStagingName(string name) =>
        name.Length > EphemeralStagingPrefix.Length + EphemeralStagingSuffix.Length &&
        name.StartsWith(EphemeralStagingPrefix, StringComparison.Ordinal) &&
        name.EndsWith(EphemeralStagingSuffix, StringComparison.Ordinal);

    /// <summary>
    /// Opens a private unnamed image file in dir (Go: openEphemeralVolumeFile).
    /// Throws a GoPathError or GvxException with Go's text.
    /// </summary>
    internal static SafeFileHandle OpenEphemeralVolumeFile(string dir)
    {
        if (OperatingSystem.IsWindows())
        {
            return OpenWindowsEphemeralVolumeFile(dir);
        }
        GoOs.MkdirAll(dir, 0x1C0 /* 0o700 */);
        if (OperatingSystem.IsMacOS())
        {
            // Go: ephemeral_volume_darwin.go.
            return OpenEphemeralStagingFile(dir);
        }
        if (!ForceEphemeralStagingFallback)
        {
            int fd = TryOpenLinuxUnnamedVolume(dir);
            if (fd >= 0)
            {
                return new SafeFileHandle(fd, ownsHandle: true);
            }
            Errno e = (Errno)(-fd);
            if (!EphemeralTmpfileUnsupported(e))
            {
                throw new GoPathError("open", dir, e);
            }
        }
        return OpenEphemeralStagingFile(dir);
    }

    /// <summary>
    /// Creates a unique image that Windows deletes when its last handle closes
    /// (Go: ephemeral_volume_windows.go): CREATE_NEW with
    /// FILE_FLAG_DELETE_ON_CLOSE, no sharing, and DELETE access.
    /// </summary>
    private static SafeFileHandle OpenWindowsEphemeralVolumeFile(string dir)
    {
        Directory.CreateDirectory(dir);
        for (int i = 0; i < 8; i++)
        {
            string path = Path.Join(dir, EphemeralStagingPrefix + RandomEphemeralToken() + ".ext4");
            if (File.Exists(path))
            {
                continue;
            }
            try
            {
                return File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None, FileOptions.DeleteOnClose);
            }
            catch (IOException) when (File.Exists(path))
            {
                // ERROR_FILE_EXISTS: try another name.
            }
        }
        throw new GvxException("exhausted retries allocating unique ephemeral volume file");
    }

    // Go: tryOpenLinuxUnnamedVolume. Returns the descriptor or the negated errno.
    private static int TryOpenLinuxUnnamedVolume(string dir)
    {
        byte[] p = GoOs.CString(dir);
        while (true)
        {
            int fd = Posix.Open(p, OTmpfile | LinuxAbi.O_RDWR | LinuxAbi.O_CLOEXEC, 0x180 /* 0o600 */);
            if (fd == -(int)Errno.EINTR)
            {
                continue;
            }
            return fd;
        }
    }

    // Go: ephemeralTmpfileUnsupported.
    private static bool EphemeralTmpfileUnsupported(Errno e) =>
        e is Errno.EOPNOTSUPP or Errno.EISDIR or Errno.EINVAL or Errno.ENOSYS;

    /// <summary>
    /// Creates a staging image and unlinks it while it holds the directory
    /// lock, after it removes stale staging files of this user (Go:
    /// openEphemeralStagingFile).
    /// </summary>
    internal static SafeFileHandle OpenEphemeralStagingFile(string dir)
    {
        UnixHostAbi abi = UnixHostAbi.Host;
        GoOs.MkdirAll(dir, 0x1C0 /* 0o700 */);
        int dirFd = Posix.Open(GoOs.CString(dir), abi.ORdonly | abi.ODirectory | abi.OCloexec, 0);
        if (dirFd < 0)
        {
            throw new GoPathError("open", dir, HostErrno.FromResult(dirFd));
        }
        try
        {
            int lockFd = OpenAt(abi, dirFd, EphemeralLockFileName, abi.OCreat | abi.ORdwr, 0x180);
            try
            {
                Errno le = FlockRetry(abi, lockFd, LockEx);
                if (le != Errno.NOERRNO)
                {
                    throw new GvxException(le.HostMessage());
                }
                try
                {
                    SweepOwnedEphemeralStagingLocked(abi, dir, dirFd);
                    for (int i = 0; i < 8; i++)
                    {
                        string name = EphemeralStagingPrefix + RandomEphemeralToken() + EphemeralStagingSuffix;
                        int fd;
                        try
                        {
                            fd = OpenAt(abi, dirFd, name, abi.ORdwr | abi.OCreat | abi.OExcl, 0x180);
                        }
                        catch (GoPathError e) when (e.Err == Errno.EEXIST)
                        {
                            continue;
                        }
                        int r = abi.Unlinkat(dirFd, GoOs.CString(name), 0);
                        if (r < 0)
                        {
                            Posix.Close(fd);
                            throw new GoPathError("unlinkat", name, HostErrno.FromResult(r));
                        }
                        return new SafeFileHandle(fd, ownsHandle: true);
                    }
                    throw new GvxException("exhausted retries allocating unique ephemeral staging file");
                }
                finally
                {
                    _ = abi.Flock(lockFd, LockUn);
                }
            }
            finally
            {
                Posix.Close(lockFd);
            }
        }
        finally
        {
            Posix.Close(dirFd);
        }
    }

    // os.Root.OpenFile: a name below the root, never through a symbolic link.
    private static int OpenAt(UnixHostAbi abi, int dirFd, string name, int flags, uint mode)
    {
        byte[] p = GoOs.CString(name);
        while (true)
        {
            int fd = Posix.Openat(dirFd, p, flags | abi.OCloexec | abi.ONofollow, mode);
            if (fd >= 0)
            {
                return fd;
            }
            Errno e = HostErrno.FromResult(fd);
            if (e == Errno.EINTR)
            {
                continue;
            }
            throw new GoPathError("openat", name, e);
        }
    }

    // Go: sweepOwnedEphemeralStagingLocked.
    private static void SweepOwnedEphemeralStagingLocked(UnixHostAbi abi, string dir, int dirFd)
    {
        List<(string Name, bool IsDir)> entries;
        try
        {
            entries = ReadDirSorted(dir);
        }
        catch (GoPathError)
        {
            return;
        }
        uint euid = (uint)Posix.Geteuid();
        Span<byte> st = stackalloc byte[UnixHostAbi.StatBufferSize];
        foreach ((string name, _) in entries)
        {
            if (!IsEphemeralStagingName(name))
            {
                continue;
            }
            byte[] cname = GoOs.CString(name);
            if (abi.Fstatat(dirFd, cname, st, abi.AtSymlinkNofollow) < 0)
            {
                continue;
            }
            if ((abi.Mode(st) & 0xF000) != 0x8000 || abi.Uid(st) != euid)
            {
                continue;
            }
            int probe = Posix.Openat(dirFd, cname, abi.ORdonly | abi.OCloexec | abi.ONofollow, 0);
            if (probe < 0)
            {
                continue;
            }
            if (FlockRetry(abi, probe, LockEx | LockNb) == Errno.NOERRNO)
            {
                _ = abi.Unlinkat(dirFd, cname, 0);
                _ = abi.Flock(probe, LockUn);
            }
            Posix.Close(probe);
        }
    }

    private static Errno FlockRetry(UnixHostAbi abi, int fd, int op)
    {
        while (true)
        {
            Errno e = HostErrno.FromResult(abi.Flock(fd, op));
            if (e != Errno.EINTR)
            {
                return e;
            }
        }
    }
}

public sealed partial class Config
{
    /// <summary>
    /// The directory of the private ephemeral images (Go:
    /// ephemeralVolumeRoot): VolumeDir/.ephemeral-volumes,
    /// OCICacheDir/ephemeral-volumes, GVX_VOLUME_DIR/.ephemeral-volumes, or
    /// the ephemeral-volumes directory next to the default layer cache.
    /// </summary>
    internal string EphemeralVolumeRoot() => EphemeralVolumeRoot(HostEnv.Current);

    internal string EphemeralVolumeRoot(HostEnv host)
    {
        string dir = GoText.TrimSpace(VolumeDir);
        if (dir.Length != 0)
        {
            return HostFiles.Join(HostFiles.Abs(dir), "." + GvxSdk.EphemeralVolumesDirName);
        }
        dir = GoText.TrimSpace(OCICacheDir);
        if (dir.Length != 0)
        {
            return HostFiles.Join(HostFiles.Abs(dir), GvxSdk.EphemeralVolumesDirName);
        }
        dir = GoText.TrimSpace(host.Getenv(GvxSdk.VolumeDirEnv));
        if (dir.Length != 0)
        {
            return HostFiles.Join(HostFiles.Abs(dir), "." + GvxSdk.EphemeralVolumesDirName);
        }
        string layers;
        try
        {
            layers = Gvx.Oci.LayerCache.DefaultCacheDir();
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            throw GvxErrors.Errorf(e.Message, e);
        }
        return HostFiles.Join(HostFiles.Dir(layers), GvxSdk.EphemeralVolumesDirName);
    }
}

public sealed partial class Sandbox
{
    // Go: openEphemeralVolume.
    private Ext4Volume OpenEphemeralVolume(Mount m)
    {
        string dir;
        try
        {
            dir = _cfg.EphemeralVolumeRoot();
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: locate ephemeral volume directory: {e.Message}", e);
        }
        SafeFileHandle f;
        try
        {
            f = GvxSdk.OpenEphemeralVolumeFile(dir);
        }
        catch (Exception e) when (e is GoPathError or GvxException)
        {
            throw GvxErrors.Errorf($"gvx: create ephemeral volume for {m.GuestPath}: {e.Message}", e);
        }
        Ext4Error? err = Ext4Volume.Open(f, new VolumeOptions { MaxBytes = m.SizeBytes }, out Ext4Volume? vol);
        if (err is not null && (err.Is(Ext4.ErrInvalidVolumeSize) || err.Is(Ext4.ErrVolumeExceedsMaxBytes)))
        {
            throw GvxErrors.Errorf($"gvx: format ephemeral volume for {m.GuestPath}: {GvxErrors.ErrInvalidConfig.Message}: {err.Message}", GvxErrors.ErrInvalidConfig, new Ext4ErrorException(err));
        }
        if (err is not null)
        {
            throw GvxErrors.Errorf($"gvx: format ephemeral volume for {m.GuestPath}: {err.Message}", new Ext4ErrorException(err));
        }
        return vol!;
    }
}
