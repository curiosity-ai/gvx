// Ports pkg/gvx/control/errno_unix.go and errno_windows.go: host filesystem
// errors to the canonical Linux errno numbers of rpcfs payloads.
//
// Go matches syscall.Errno values in an error chain. The port reads the
// error number from the exception chain: Errno-carrying Go errors (GoPathError,
// GoSyscallError), Win32Exception, and .NET I/O exceptions, whose HResult
// holds a Win32 code (0x8007xxxx) or, on Unix, the raw errno.

using System.ComponentModel;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Runsc;

namespace Gvx.GvxControl;

/// <summary>HostErrorToLinuxErrno.</summary>
public static class HostErrors
{
    /// <summary>
    /// HostErrorToLinuxErrno translates a host filesystem error into a Linux
    /// errno for RPCFSResponse.Errno. Null maps to 0.
    /// </summary>
    public static int HostErrorToLinuxErrno(Exception? err) =>
        err is null ? 0 : OperatingSystem.IsWindows() ? FromWindows(WindowsCode(err)) : FromUnix(UnixErrno(err));

    /// <summary>The Unix mapping of errno_unix.go for a Linux-numbered errno.</summary>
    internal static int FromUnix(Errno e) => e switch
    {
        // Specific errnos come before Go's broad os.Err* sentinels.
        Errno.EPERM => LinuxWire.EPERM,
        Errno.EACCES => LinuxWire.EACCES,
        Errno.ENOENT => LinuxWire.ENOENT,
        Errno.EEXIST => LinuxWire.EEXIST,
        Errno.EBUSY => LinuxWire.EBUSY,
        Errno.EXDEV => LinuxWire.EXDEV,
        Errno.ENOTDIR => LinuxWire.ENOTDIR,
        Errno.EISDIR => LinuxWire.EISDIR,
        Errno.ENAMETOOLONG => LinuxWire.ENAMETOOLONG,
        Errno.ENOTEMPTY => LinuxWire.ENOTEMPTY,
        Errno.ELOOP => LinuxWire.ELOOP,
        Errno.EINVAL => LinuxWire.EINVAL,
        Errno.EROFS => LinuxWire.EROFS,
        Errno.ENOSPC => LinuxWire.ENOSPC,
        Errno.EOPNOTSUPP => LinuxWire.EOPNOTSUPP,
        _ => LinuxWire.EIO,
    };

    /// <summary>The Windows mapping of errno_windows.go for a Win32 error code (-1 for none).</summary>
    internal static int FromWindows(long code) => code switch
    {
        145 => LinuxWire.ENOTEMPTY, // ERROR_DIR_NOT_EMPTY
        2 => LinuxWire.ENOENT, // ENOENT is ERROR_FILE_NOT_FOUND
        170 or 32 or 33 => LinuxWire.EBUSY, // ERROR_BUSY, sharing and lock violations
        17 => LinuxWire.EXDEV, // ERROR_NOT_SAME_DEVICE
        267 or 3 => LinuxWire.ENOTDIR, // ERROR_DIRECTORY; ENOTDIR is ERROR_PATH_NOT_FOUND
        206 => LinuxWire.ENAMETOOLONG,
        1921 => LinuxWire.ELOOP, // ERROR_CANT_RESOLVE_FILENAME
        87 => LinuxWire.EINVAL,
        19 => LinuxWire.EROFS, // ERROR_WRITE_PROTECT
        112 => LinuxWire.ENOSPC,
        50 => LinuxWire.EOPNOTSUPP,
        53 => LinuxWire.ENOENT, // os.ErrNotExist: ERROR_BAD_NETPATH
        183 or 80 => LinuxWire.EEXIST, // os.ErrExist
        5 => LinuxWire.EACCES, // os.ErrPermission
        _ => LinuxWire.EIO,
    };

    private static Errno UnixErrno(Exception err)
    {
        Errno e = RunscException.ErrnoOf(err);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        for (Exception? x = err; x is not null; x = x.InnerException)
        {
            switch (x)
            {
                case FileNotFoundException or DirectoryNotFoundException:
                    return Errno.ENOENT;
                case UnauthorizedAccessException:
                    return Errno.EACCES;
                case IOException io when io.HResult is > 0 and < 4096:
                    return HostErrno.FromHost(io.HResult);
            }
        }
        return Errno.NOERRNO;
    }

    private static long WindowsCode(Exception err)
    {
        for (Exception? x = err; x is not null; x = x.InnerException)
        {
            if (x is Win32Exception w)
            {
                return (uint)w.NativeErrorCode;
            }
            if (((uint)x.HResult & 0xFFFF0000) == 0x80070000)
            {
                return x.HResult & 0xFFFF;
            }
        }
        return -1;
    }
}
