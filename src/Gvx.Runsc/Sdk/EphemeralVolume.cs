// Port of pkg/gvx/ephemeral_volume.go, ephemeral_volume_unix.go, and
// ephemeral_volume_linux.go: the private scratch images of ephemeral ext4lite
// volumes. Linux opens an unnamed O_TMPFILE image; when the file system
// cannot, it creates a staging file and unlinks it under a directory lock.

using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Microsoft.Win32.SafeHandles;
using Ext4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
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
        GoOs.MkdirAll(dir, 0x1C0 /* 0o700 */);
        int dirFd = GoOs.Open(dir, LinuxAbi.O_RDONLY | LinuxAbi.O_DIRECTORY, 0);
        try
        {
            int lockFd = OpenAt(dirFd, dir, EphemeralLockFileName, LinuxAbi.O_CREAT | LinuxAbi.O_RDWR, 0x180);
            try
            {
                Errno le = FlockRetry(lockFd, LockEx);
                if (le != Errno.NOERRNO)
                {
                    throw new GvxException(le.HostMessage());
                }
                try
                {
                    SweepOwnedEphemeralStagingLocked(dir, dirFd);
                    for (int i = 0; i < 8; i++)
                    {
                        string name = EphemeralStagingPrefix + RandomEphemeralToken() + EphemeralStagingSuffix;
                        int fd;
                        try
                        {
                            fd = OpenAt(dirFd, dir, name, LinuxAbi.O_RDWR | LinuxAbi.O_CREAT | LinuxAbi.O_EXCL, 0x180);
                        }
                        catch (GoPathError e) when (e.Err == Errno.EEXIST)
                        {
                            continue;
                        }
                        int r = Posix.Unlinkat(dirFd, GoOs.CString(name), 0);
                        if (r < 0)
                        {
                            Posix.Close(fd);
                            throw new GoPathError("unlinkat", name, (Errno)(-r));
                        }
                        return new SafeFileHandle(fd, ownsHandle: true);
                    }
                    throw new GvxException("exhausted retries allocating unique ephemeral staging file");
                }
                finally
                {
                    _ = Posix.Flock(lockFd, LockUn);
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
    private static int OpenAt(int dirFd, string dir, string name, int flags, uint mode)
    {
        byte[] p = GoOs.CString(name);
        while (true)
        {
            int fd = Posix.Openat(dirFd, p, flags | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW, mode);
            if (fd >= 0)
            {
                return fd;
            }
            if (fd == -(int)Errno.EINTR)
            {
                continue;
            }
            throw new GoPathError("openat", name, (Errno)(-fd));
        }
    }

    // Go: sweepOwnedEphemeralStagingLocked.
    private static void SweepOwnedEphemeralStagingLocked(string dir, int dirFd)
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
        Span<byte> st = stackalloc byte[256];
        int uidOff = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 28 : 24;
        int modeOff = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 24 : 16;
        foreach ((string name, _) in entries)
        {
            if (!IsEphemeralStagingName(name))
            {
                continue;
            }
            byte[] cname = GoOs.CString(name);
            if (Posix.Fstatat(dirFd, cname, st, LinuxAbi.AT_SYMLINK_NOFOLLOW) < 0)
            {
                continue;
            }
            uint mode = System.Runtime.InteropServices.MemoryMarshal.Read<uint>(st[modeOff..]);
            uint uid = System.Runtime.InteropServices.MemoryMarshal.Read<uint>(st[uidOff..]);
            if ((mode & 0xF000) != 0x8000 || uid != euid)
            {
                continue;
            }
            int probe = Posix.Openat(dirFd, cname, LinuxAbi.O_RDONLY | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW, 0);
            if (probe < 0)
            {
                continue;
            }
            if (FlockRetry(probe, LockEx | LockNb) == Errno.NOERRNO)
            {
                _ = Posix.Unlinkat(dirFd, cname, 0);
                _ = Posix.Flock(probe, LockUn);
            }
            Posix.Close(probe);
        }
    }

    private static Errno FlockRetry(int fd, int op)
    {
        while (true)
        {
            int r = Posix.Flock(fd, op);
            if (r != -(int)Errno.EINTR)
            {
                return r < 0 ? (Errno)(-r) : Errno.NOERRNO;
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
