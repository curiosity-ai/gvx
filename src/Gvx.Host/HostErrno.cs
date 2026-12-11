// Host errno translation for the host I/O layer.
//
// Go returns host errno values unchanged: unix.Errno on Linux is the Linux
// number, and on macOS it is the Darwin number. The port keeps one Errno type
// with Linux numbering, so macOS numbers are translated here. Windows errors
// follow the table of pkg/rawfile/rawfile_windows.go (translateError).

using System.Runtime.CompilerServices;
using Gvx.Errors;

namespace Gvx.Host;

/// <summary>Converts host error codes to Linux <see cref="Errno"/> values.</summary>
public static class HostErrno
{
    private static readonly bool s_darwin = OperatingSystem.IsMacOS() || OperatingSystem.IsIOS();

    /// <summary>Converts a raw call result (negated host errno when negative) to an Errno.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno FromResult(long r) => r >= 0 ? Errno.NOERRNO : FromHost((int)-r);

    /// <summary>Converts a positive host errno to a Linux Errno.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno FromHost(int errno) => s_darwin ? FromDarwin(errno) : (Errno)errno;

    /// <summary>Translates a Darwin errno. Values 1 to 34 agree with Linux except 11.</summary>
    public static Errno FromDarwin(int e)
    {
        if (e is >= 0 and <= 34 && e != 11)
        {
            return (Errno)e;
        }
        return e switch
        {
            11 => Errno.EDEADLK,
            35 => Errno.EAGAIN,
            36 => Errno.EINPROGRESS,
            37 => Errno.EALREADY,
            38 => Errno.ENOTSOCK,
            39 => Errno.EDESTADDRREQ,
            40 => Errno.EMSGSIZE,
            41 => Errno.EPROTOTYPE,
            42 => Errno.ENOPROTOOPT,
            43 => Errno.EPROTONOSUPPORT,
            44 => Errno.ESOCKTNOSUPPORT,
            45 => Errno.EOPNOTSUPP,
            46 => Errno.EPFNOSUPPORT,
            47 => Errno.EAFNOSUPPORT,
            48 => Errno.EADDRINUSE,
            49 => Errno.EADDRNOTAVAIL,
            50 => Errno.ENETDOWN,
            51 => Errno.ENETUNREACH,
            52 => Errno.ENETRESET,
            53 => Errno.ECONNABORTED,
            54 => Errno.ECONNRESET,
            55 => Errno.ENOBUFS,
            56 => Errno.EISCONN,
            57 => Errno.ENOTCONN,
            58 => Errno.ESHUTDOWN,
            59 => Errno.ETOOMANYREFS,
            60 => Errno.ETIMEDOUT,
            61 => Errno.ECONNREFUSED,
            62 => Errno.ELOOP,
            63 => Errno.ENAMETOOLONG,
            64 => Errno.EHOSTDOWN,
            65 => Errno.EHOSTUNREACH,
            66 => Errno.ENOTEMPTY,
            68 => Errno.EUSERS,
            69 => Errno.EDQUOT,
            70 => Errno.ESTALE,
            71 => Errno.EREMOTE,
            77 => Errno.ENOLCK,
            78 => Errno.ENOSYS,
            84 => Errno.EOVERFLOW,
            89 => Errno.ECANCELED,
            90 => Errno.EIDRM,
            91 => Errno.ENOMSG,
            92 => Errno.EILSEQ,
            93 => Errno.ENODATA,
            94 => Errno.EBADMSG,
            95 => Errno.EMULTIHOP,
            96 => Errno.ENODATA,
            97 => Errno.ENOLINK,
            98 => Errno.ENOSR,
            99 => Errno.ENOSTR,
            100 => Errno.EPROTO,
            101 => Errno.ETIME,
            102 => Errno.EOPNOTSUPP,
            104 => Errno.ENOTRECOVERABLE,
            105 => Errno.EOWNERDEAD,
            _ => Errno.EIO,
        };
    }

    /// <summary>Translates a Win32 or WinSock error (Go: rawfile translateError).</summary>
    public static Errno FromWindows(int e) => e switch
    {
        0 => Errno.NOERRNO,
        109 or 232 or 233 or 10058 => Errno.EPIPE, // BROKEN_PIPE, NO_DATA, PIPE_NOT_CONNECTED, WSAESHUTDOWN
        6 or 10009 => Errno.EBADF, // INVALID_HANDLE, WSAEBADF
        10035 or 997 or 996 or 231 => Errno.EAGAIN, // WSAEWOULDBLOCK, IO_PENDING, IO_INCOMPLETE, PIPE_BUSY
        10004 or 995 => Errno.EINTR, // WSAEINTR, OPERATION_ABORTED
        5 or 10013 or 32 or 33 => Errno.EACCES, // ACCESS_DENIED, WSAEACCES, SHARING_VIOLATION, LOCK_VIOLATION
        19 => Errno.EROFS, // WRITE_PROTECT
        2 or 3 => Errno.ENOENT, // FILE_NOT_FOUND, PATH_NOT_FOUND
        80 or 183 => Errno.EEXIST, // FILE_EXISTS, ALREADY_EXISTS
        87 or 10022 => Errno.EINVAL, // INVALID_PARAMETER, WSAEINVAL
        487 or 10014 => Errno.EFAULT, // INVALID_ADDRESS, WSAEFAULT
        8 or 14 or 10055 => Errno.ENOMEM, // NOT_ENOUGH_MEMORY, OUTOFMEMORY, WSAENOBUFS
        112 => Errno.ENOSPC, // DISK_FULL
        4 or 10024 => Errno.EMFILE, // TOO_MANY_OPEN_FILES, WSAEMFILE
        50 or 10045 => Errno.EOPNOTSUPP, // NOT_SUPPORTED, WSAEOPNOTSUPP
        120 or 1 => Errno.ENOSYS, // CALL_NOT_IMPLEMENTED, INVALID_FUNCTION
        10054 or 64 or 10052 => Errno.ECONNRESET, // WSAECONNRESET, NETNAME_DELETED, WSAENETRESET
        10053 => Errno.ECONNABORTED,
        10061 => Errno.ECONNREFUSED,
        10057 => Errno.ENOTCONN,
        10038 => Errno.ENOTSOCK,
        10040 or 234 => Errno.EMSGSIZE, // WSAEMSGSIZE, MORE_DATA
        10060 => Errno.ETIMEDOUT,
        10036 => Errno.EINPROGRESS,
        10037 => Errno.EALREADY,
        10050 => Errno.ENETDOWN,
        10051 => Errno.ENETUNREACH,
        _ => Errno.EIO,
    };
}
