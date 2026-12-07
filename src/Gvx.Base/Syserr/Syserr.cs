// Port of pkg/syserr/syserr.go, host_linux.go, and linux_errno_xplat.go.
//
// Sandbox-internal errors that translate to Linux errnos. The port keeps the
// error variables, their messages, and the lookup rules. It differs in two
// ways that follow from Gvx.Errors.Errno replacing Go's error values:
//
// * ToError returns an Errno (NOERRNO for Go's nil). Go returns unix.Errno,
//   linuxerr, or errors.Error values; every one carries the same errno.
// * FromError takes an Errno, as linuxerr errors are Errno values here.
//   FromHost takes a host errno in Linux numbering (Linux and Android hosts).
//
// netstack.go (pkg/tcpip translations) waits for the pkg/tcpip port.
//
// Field initializers run in textual order, so the tables come first and the
// Go init function (InitLinuxErrnos) runs after every error is declared.

using System.Runtime.CompilerServices;
using Gvx.Errors;

namespace Gvx;

/// <summary>Sandbox-internal errors (Go <c>pkg/syserr</c>).</summary>
public static class Syserr
{
    /// <summary>One past the largest Linux errno in the translation tables (Go <c>maxLinuxABI</c>).</summary>
    private const int MaxLinuxABI = 134;

    /// <summary>Size of the Linux host translation table (Go <c>maxErrno</c> in host_linux.go).</summary>
    private const int MaxHostErrno = 134;

    private static readonly Error?[] s_hostTranslations = new Error?[MaxHostErrno];

    private static readonly Error?[] s_linuxErrnoErrors = new Error?[MaxLinuxABI];

    /// <summary>An internal error with an optional Linux errno translation (Go <c>*syserr.Error</c>).</summary>
    public sealed class Error
    {
        private readonly string _message;
        private readonly bool _noTranslation;
        private readonly Errno _errno;

        internal Error(string message, Errno errno, bool noTranslation = false)
        {
            _message = message;
            _errno = errno;
            _noTranslation = noTranslation;
        }

        /// <summary>The human-readable message.</summary>
        public string Message => _message;

        /// <summary>Returns the message (Go <c>String</c>).</summary>
        public override string ToString() => _message;

        /// <summary>
        /// Returns the Linux errno to give the application. Throws if the
        /// error has no translation.
        /// </summary>
        public Errno ToLinux()
        {
            if (_noTranslation)
            {
                Throw($"No Linux ABI translation available for \"{_message}\"");
            }
            return _errno;
        }

        internal Errno ToErrorCore()
        {
            if (_noTranslation)
            {
                Throw($"error \"{_message}\" does not support translation");
            }
            if (_errno == Errno.NOERRNO)
            {
                return Errno.NOERRNO;
            }
            if ((uint)_errno >= MaxLinuxABI)
            {
                Throw($"unknown error \"{_message}\" ({(uint)_errno})");
            }
            return _errno;
        }
    }

    /// <summary>An error with an additional message (Go <c>*syserr.AnnotatedError</c>).</summary>
    public sealed class AnnotatedError(Error error, string message)
    {
        /// <summary>Returns "&lt;error&gt;: &lt;message&gt;" (Go <c>Error</c>).</summary>
        public override string ToString() => $"{error}: {message}";

        /// <summary>Returns the underlying error.</summary>
        public Error GetError() => error;
    }

    /// <summary>Returns e's message, or "&lt;nil&gt;" for null (Go <c>String</c> on a nil pointer).</summary>
    public static string String(this Error? e) => e is null ? "<nil>" : e.Message;

    /// <summary>
    /// Returns the error value for e (Go <c>ToError</c>): NOERRNO for null or
    /// errno 0, else the errno. Throws for errnos outside the Linux ABI range
    /// and for errors without a translation.
    /// </summary>
    public static Errno ToError(this Error? e) => e is null ? Errno.NOERRNO : e.ToErrorCore();

    /// <summary>
    /// Creates an Error with a translation. Throws for errnos outside the
    /// Linux ABI range. Go requires calling it only at init.
    /// </summary>
    public static Error New(string message, Errno linuxTranslation)
    {
        if ((uint)linuxTranslation >= MaxLinuxABI)
        {
            Throw($"invalid errno: {(uint)linuxTranslation}");
        }
        return new Error(message, linuxTranslation);
    }

    /// <summary>Creates an Error with a dynamic message. Use sparingly; prefer static errors.</summary>
    public static Error NewDynamic(string message, Errno linuxTranslation) => new(message, linuxTranslation);

    /// <summary>Creates an annotated error.</summary>
    public static AnnotatedError NewAnnotatedError(Error error, string message) => new(error, message);

    private static Error NewWithHost(string message, Errno linuxTranslation)
    {
        Error e = New(message, linuxTranslation);
        // On a Linux host, the host errno equals the Linux errno.
        int host = (int)linuxTranslation;
        if (s_hostTranslations[host] is not null)
        {
            Throw($"duplicate translation for host errno {host}");
        }
        s_hostTranslations[host] = e;
        RegisterLinuxErrno(linuxTranslation, e);
        return e;
    }

    // The first registration of an errno wins, as for host translations.
    private static void RegisterLinuxErrno(Errno linuxTranslation, Error e)
    {
        if ((uint)linuxTranslation < MaxLinuxABI && s_linuxErrnoErrors[(int)linuxTranslation] is null)
        {
            s_linuxErrnoErrors[(int)linuxTranslation] = e;
        }
    }

    /// <summary>
    /// Translates a host errno (Linux numbering) to its Error. Throws for
    /// errnos without a translation.
    /// </summary>
    public static Error FromHost(int err)
    {
        Error? got = GetHostTranslation(err);
        if (got is null)
        {
            Throw($"unknown host errno \"errno {err}\" ({err})");
        }
        return got;
    }

    /// <summary>Reports whether the host errno has a translation.</summary>
    public static bool IsValid(int err) => GetHostTranslation(err) is not null;

    private static Error? GetHostTranslation(int err) =>
        (ulong)(long)err < MaxHostErrno ? s_hostTranslations[err] : null;

    /// <summary>
    /// Converts a linuxerr error to an Error (Go <c>FromError</c>). NOERRNO
    /// gives null. Restart errnos give ErrInterrupted.
    /// </summary>
    public static Error? FromError(Errno err)
    {
        if (err == Errno.NOERRNO)
        {
            return null;
        }
        if (err is Errno.ERESTARTSYS or Errno.ERESTARTNOINTR or Errno.ERESTARTNOHAND or Errno.ERESTART_RESTARTBLOCK)
        {
            return ErrInterrupted;
        }
        return FromLinuxErrno(err);
    }

    private static Error FromLinuxErrno(Errno n)
    {
        if ((uint)n < MaxLinuxABI && s_linuxErrnoErrors[(int)n] is { } e)
        {
            return e;
        }
        return NewDynamic($"linux errno {(uint)n}", n);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void Throw(string message) => throw new InvalidOperationException(message);

    // Errors from syserr.go, then host_linux.go, in Go declaration order.
    public static readonly Error ErrNotPermitted = NewWithHost("operation not permitted", Errno.EPERM);
    public static readonly Error ErrNoFileOrDir = NewWithHost("no such file or directory", Errno.ENOENT);
    public static readonly Error ErrNoProcess = NewWithHost("no such process", Errno.ESRCH);
    public static readonly Error ErrInterrupted = NewWithHost("interrupted system call", Errno.EINTR);
    public static readonly Error ErrIO = NewWithHost("I/O error", Errno.EIO);
    public static readonly Error ErrDeviceOrAddress = NewWithHost("no such device or address", Errno.ENXIO);
    public static readonly Error ErrTooManyArgs = NewWithHost("argument list too long", Errno.E2BIG);
    public static readonly Error ErrEcec = NewWithHost("exec format error", Errno.ENOEXEC);
    public static readonly Error ErrBadFD = NewWithHost("bad file number", Errno.EBADF);
    public static readonly Error ErrNoChild = NewWithHost("no child processes", Errno.ECHILD);
    public static readonly Error ErrTryAgain = NewWithHost("try again", Errno.EAGAIN);
    public static readonly Error ErrNoMemory = NewWithHost("out of memory", Errno.ENOMEM);
    public static readonly Error ErrPermissionDenied = NewWithHost("permission denied", Errno.EACCES);
    public static readonly Error ErrBadAddress = NewWithHost("bad address", Errno.EFAULT);
    public static readonly Error ErrNotBlockDevice = NewWithHost("block device required", Errno.ENOTBLK);
    public static readonly Error ErrBusy = NewWithHost("device or resource busy", Errno.EBUSY);
    public static readonly Error ErrExists = NewWithHost("file exists", Errno.EEXIST);
    public static readonly Error ErrCrossDeviceLink = NewWithHost("cross-device link", Errno.EXDEV);
    public static readonly Error ErrNoDevice = NewWithHost("no such device", Errno.ENODEV);
    public static readonly Error ErrNotDir = NewWithHost("not a directory", Errno.ENOTDIR);
    public static readonly Error ErrIsDir = NewWithHost("is a directory", Errno.EISDIR);
    public static readonly Error ErrInvalidArgument = NewWithHost("invalid argument", Errno.EINVAL);
    public static readonly Error ErrFileTableOverflow = NewWithHost("file table overflow", Errno.ENFILE);
    public static readonly Error ErrTooManyOpenFiles = NewWithHost("too many open files", Errno.EMFILE);
    public static readonly Error ErrNotTTY = NewWithHost("not a typewriter", Errno.ENOTTY);
    public static readonly Error ErrTestFileBusy = NewWithHost("text file busy", Errno.ETXTBSY);
    public static readonly Error ErrFileTooBig = NewWithHost("file too large", Errno.EFBIG);
    public static readonly Error ErrNoSpace = NewWithHost("no space left on device", Errno.ENOSPC);
    public static readonly Error ErrIllegalSeek = NewWithHost("illegal seek", Errno.ESPIPE);
    public static readonly Error ErrReadOnlyFS = NewWithHost("read-only file system", Errno.EROFS);
    public static readonly Error ErrTooManyLinks = NewWithHost("too many links", Errno.EMLINK);
    public static readonly Error ErrBrokenPipe = NewWithHost("broken pipe", Errno.EPIPE);
    public static readonly Error ErrDomain = NewWithHost("math argument out of domain of func", Errno.EDOM);
    public static readonly Error ErrRange = NewWithHost("math result not representable", Errno.ERANGE);
    public static readonly Error ErrNameTooLong = NewWithHost("file name too long", Errno.ENAMETOOLONG);
    public static readonly Error ErrNoLocksAvailable = NewWithHost("no record locks available", Errno.ENOLCK);
    public static readonly Error ErrInvalidSyscall = NewWithHost("invalid system call number", Errno.ENOSYS);
    public static readonly Error ErrDirNotEmpty = NewWithHost("directory not empty", Errno.ENOTEMPTY);
    public static readonly Error ErrLinkLoop = NewWithHost("too many symbolic links encountered", Errno.ELOOP);
    public static readonly Error ErrNoMessage = NewWithHost("no message of desired type", Errno.ENOMSG);
    public static readonly Error ErrIdentifierRemoved = NewWithHost("identifier removed", Errno.EIDRM);
    public static readonly Error ErrNotStream = NewWithHost("device not a stream", Errno.ENOSTR);
    public static readonly Error ErrNoDataAvailable = NewWithHost("no data available", Errno.ENODATA);
    public static readonly Error ErrTimerExpired = NewWithHost("timer expired", Errno.ETIME);
    public static readonly Error ErrStreamsResourceDepleted = NewWithHost("out of streams resources", Errno.ENOSR);
    public static readonly Error ErrIsRemote = NewWithHost("object is remote", Errno.EREMOTE);
    public static readonly Error ErrNoLink = NewWithHost("link has been severed", Errno.ENOLINK);
    public static readonly Error ErrProtocol = NewWithHost("protocol error", Errno.EPROTO);
    public static readonly Error ErrMultihopAttempted = NewWithHost("multihop attempted", Errno.EMULTIHOP);
    public static readonly Error ErrInvalidDataMessage = NewWithHost("not a data message", Errno.EBADMSG);
    public static readonly Error ErrOverflow = NewWithHost("value too large for defined data type", Errno.EOVERFLOW);
    public static readonly Error ErrIllegalByteSequence = NewWithHost("illegal byte sequence", Errno.EILSEQ);
    public static readonly Error ErrTooManyUsers = NewWithHost("too many users", Errno.EUSERS);
    public static readonly Error ErrNotASocket = NewWithHost("socket operation on non-socket", Errno.ENOTSOCK);
    public static readonly Error ErrDestinationAddressRequired = NewWithHost("destination address required", Errno.EDESTADDRREQ);
    public static readonly Error ErrMessageTooLong = NewWithHost("message too long", Errno.EMSGSIZE);
    public static readonly Error ErrWrongProtocolForSocket = NewWithHost("protocol wrong type for socket", Errno.EPROTOTYPE);
    public static readonly Error ErrProtocolNotAvailable = NewWithHost("protocol not available", Errno.ENOPROTOOPT);
    public static readonly Error ErrProtocolNotSupported = NewWithHost("protocol not supported", Errno.EPROTONOSUPPORT);
    public static readonly Error ErrSocketNotSupported = NewWithHost("socket type not supported", Errno.ESOCKTNOSUPPORT);
    public static readonly Error ErrEndpointOperation = NewWithHost("operation not supported on transport endpoint", Errno.EOPNOTSUPP);
    public static readonly Error ErrProtocolFamilyNotSupported = NewWithHost("protocol family not supported", Errno.EPFNOSUPPORT);
    public static readonly Error ErrAddressFamilyNotSupported = NewWithHost("address family not supported by protocol", Errno.EAFNOSUPPORT);
    public static readonly Error ErrAddressInUse = NewWithHost("address already in use", Errno.EADDRINUSE);
    public static readonly Error ErrAddressNotAvailable = NewWithHost("cannot assign requested address", Errno.EADDRNOTAVAIL);
    public static readonly Error ErrNetworkDown = NewWithHost("network is down", Errno.ENETDOWN);
    public static readonly Error ErrNetworkUnreachable = NewWithHost("network is unreachable", Errno.ENETUNREACH);
    public static readonly Error ErrNetworkReset = NewWithHost("network dropped connection because of reset", Errno.ENETRESET);
    public static readonly Error ErrConnectionAborted = NewWithHost("software caused connection abort", Errno.ECONNABORTED);
    public static readonly Error ErrConnectionReset = NewWithHost("connection reset by peer", Errno.ECONNRESET);
    public static readonly Error ErrNoBufferSpace = NewWithHost("no buffer space available", Errno.ENOBUFS);
    public static readonly Error ErrAlreadyConnected = NewWithHost("transport endpoint is already connected", Errno.EISCONN);
    public static readonly Error ErrNotConnected = NewWithHost("transport endpoint is not connected", Errno.ENOTCONN);
    public static readonly Error ErrShutdown = NewWithHost("cannot send after transport endpoint shutdown", Errno.ESHUTDOWN);
    public static readonly Error ErrTooManyRefs = NewWithHost("too many references: cannot splice", Errno.ETOOMANYREFS);
    public static readonly Error ErrTimedOut = NewWithHost("connection timed out", Errno.ETIMEDOUT);
    public static readonly Error ErrConnectionRefused = NewWithHost("connection refused", Errno.ECONNREFUSED);
    public static readonly Error ErrHostDown = NewWithHost("host is down", Errno.EHOSTDOWN);
    public static readonly Error ErrHostUnreachable = NewWithHost("no route to host", Errno.EHOSTUNREACH);
    public static readonly Error ErrAlreadyInProgress = NewWithHost("operation already in progress", Errno.EALREADY);
    public static readonly Error ErrInProgress = NewWithHost("operation now in progress", Errno.EINPROGRESS);
    public static readonly Error ErrStaleFileHandle = NewWithHost("stale file handle", Errno.ESTALE);
    public static readonly Error ErrQuotaExceeded = NewWithHost("quota exceeded", Errno.EDQUOT);
    public static readonly Error ErrCanceled = NewWithHost("operation canceled", Errno.ECANCELED);
    public static readonly Error ErrOwnerDied = NewWithHost("owner died", Errno.EOWNERDEAD);
    public static readonly Error ErrNotRecoverable = NewWithHost("state not recoverable", Errno.ENOTRECOVERABLE);
    public static readonly Error ErrWouldBlock = New("operation would block", Errno.EWOULDBLOCK);
    public static readonly Error ErrDeadlock = NewWithHost("resource deadlock would occur", Errno.EDEADLOCK);
    public static readonly Error ErrChannelOutOfRange = NewWithHost("channel number out of range", Errno.ECHRNG);
    public static readonly Error ErrLevelTwoNotSynced = NewWithHost("level 2 not synchronized", Errno.EL2NSYNC);
    public static readonly Error ErrLevelThreeHalted = NewWithHost("level 3 halted", Errno.EL3HLT);
    public static readonly Error ErrLevelThreeReset = NewWithHost("level 3 reset", Errno.EL3RST);
    public static readonly Error ErrLinkNumberOutOfRange = NewWithHost("link number out of range", Errno.ELNRNG);
    public static readonly Error ErrProtocolDriverNotAttached = NewWithHost("protocol driver not attached", Errno.EUNATCH);
    public static readonly Error ErrNoCSIAvailable = NewWithHost("no CSI structure available", Errno.ENOCSI);
    public static readonly Error ErrLevelTwoHalted = NewWithHost("level 2 halted", Errno.EL2HLT);
    public static readonly Error ErrInvalidExchange = NewWithHost("invalid exchange", Errno.EBADE);
    public static readonly Error ErrInvalidRequestDescriptor = NewWithHost("invalid request descriptor", Errno.EBADR);
    public static readonly Error ErrExchangeFull = NewWithHost("exchange full", Errno.EXFULL);
    public static readonly Error ErrNoAnode = NewWithHost("no anode", Errno.ENOANO);
    public static readonly Error ErrInvalidRequestCode = NewWithHost("invalid request code", Errno.EBADRQC);
    public static readonly Error ErrInvalidSlot = NewWithHost("invalid slot", Errno.EBADSLT);
    public static readonly Error ErrBadFontFile = NewWithHost("bad font file format", Errno.EBFONT);
    public static readonly Error ErrMachineNotOnNetwork = NewWithHost("machine is not on the network", Errno.ENONET);
    public static readonly Error ErrPackageNotInstalled = NewWithHost("package not installed", Errno.ENOPKG);
    public static readonly Error ErrAdvertise = NewWithHost("advertise error", Errno.EADV);
    public static readonly Error ErrSRMount = NewWithHost("srmount error", Errno.ESRMNT);
    public static readonly Error ErrSendCommunication = NewWithHost("communication error on send", Errno.ECOMM);
    public static readonly Error ErrRFS = NewWithHost("RFS specific error", Errno.EDOTDOT);
    public static readonly Error ErrNetworkNameNotUnique = NewWithHost("name not unique on network", Errno.ENOTUNIQ);
    public static readonly Error ErrFDInBadState = NewWithHost("file descriptor in bad state", Errno.EBADFD);
    public static readonly Error ErrRemoteAddressChanged = NewWithHost("remote address changed", Errno.EREMCHG);
    public static readonly Error ErrSharedLibraryInaccessible = NewWithHost("can not access a needed shared library", Errno.ELIBACC);
    public static readonly Error ErrCorruptedSharedLibrary = NewWithHost("accessing a corrupted shared library", Errno.ELIBBAD);
    public static readonly Error ErrLibSectionCorrupted = NewWithHost(".lib section in a.out corrupted", Errno.ELIBSCN);
    public static readonly Error ErrTooManySharedLibraries = NewWithHost("attempting to link in too many shared libraries", Errno.ELIBMAX);
    public static readonly Error ErrSharedLibraryExeced = NewWithHost("cannot exec a shared library directly", Errno.ELIBEXEC);
    public static readonly Error ErrShouldRestart = NewWithHost("interrupted system call should be restarted", Errno.ERESTART);
    public static readonly Error ErrStreamPipe = NewWithHost("streams pipe error", Errno.ESTRPIPE);
    public static readonly Error ErrStructureNeedsCleaning = NewWithHost("structure needs cleaning", Errno.EUCLEAN);
    public static readonly Error ErrIsNotNamedFile = NewWithHost("not a XENIX named type file", Errno.ENOTNAM);
    public static readonly Error ErrNotAvailable = NewWithHost("no XENIX semaphores available", Errno.ENAVAIL);
    public static readonly Error ErrIsNamedFile = NewWithHost("is a named type file", Errno.EISNAM);
    public static readonly Error ErrRemoteIO = NewWithHost("remote I/O error", Errno.EREMOTEIO);
    public static readonly Error ErrNoMedium = NewWithHost("no medium found", Errno.ENOMEDIUM);
    public static readonly Error ErrWrongMediumType = NewWithHost("wrong medium type", Errno.EMEDIUMTYPE);
    public static readonly Error ErrNoKey = NewWithHost("required key not available", Errno.ENOKEY);
    public static readonly Error ErrKeyExpired = NewWithHost("key has expired", Errno.EKEYEXPIRED);
    public static readonly Error ErrKeyRevoked = NewWithHost("key has been revoked", Errno.EKEYREVOKED);
    public static readonly Error ErrKeyRejected = NewWithHost("key was rejected by service", Errno.EKEYREJECTED);
    public static readonly Error ErrRFKill = NewWithHost("operation not possible due to RF-kill", Errno.ERFKILL);
    public static readonly Error ErrHwPoison = NewWithHost("memory page has hardware error", Errno.EHWPOISON);

    // Go init(): register every Linux errno absent from the host table, with
    // the linuxerr message when linuxerr defines the errno.
    private static readonly bool s_initialized = InitLinuxErrnos();

    private static bool InitLinuxErrnos()
    {
        for (uint code = 1; code < MaxLinuxABI; code++)
        {
            var errno = (Errno)code;
            string msg = errno.IsValid() ? errno.Message() : $"linux errno {code}";
            RegisterLinuxErrno(errno, new Error(msg, errno));
        }
        return true;
    }
}
