// Port of pkg/sentry/strace/syscalls.go: format specifiers, syscall info,
// and the per-architecture syscall maps.

using OS = Gvx.Abi.OS;

namespace Gvx.Sentry.Strace;

/// <summary>How a syscall argument is formatted (Go: FormatSpecifier).</summary>
/// <remarks>
/// Unless noted, values are formatted before the syscall runs and kept
/// afterwards.
/// </remarks>
public enum FormatSpecifier
{
    /// <summary>A hexadecimal number.</summary>
    Hex,
    /// <summary>An octal number.</summary>
    Oct,
    /// <summary>A file descriptor.</summary>
    FD,
    /// <summary>A read buffer; the return value is its length. Formatted after the syscall.</summary>
    ReadBuffer,
    /// <summary>A write buffer; the next argument is its length. Contents omitted after the syscall.</summary>
    WriteBuffer,
    /// <summary>An iovec array of a readv-style call; the next argument is its length.</summary>
    ReadIOVec,
    /// <summary>An iovec array of a writev-style call; the next argument is its length.</summary>
    WriteIOVec,
    /// <summary>A generic iovec array. Contents are not dumped.</summary>
    IOVec,
    /// <summary>A msghdr of a sendmsg-style call.</summary>
    SendMsgHdr,
    /// <summary>A msghdr of a recvmsg-style call.</summary>
    RecvMsgHdr,
    /// <summary>A path.</summary>
    Path,
    /// <summary>A path, formatted after the syscall.</summary>
    PostPath,
    /// <summary>A NULL-terminated string array (execve).</summary>
    ExecveStringVector,
    /// <summary>Two descriptors, formatted after the syscall.</summary>
    PipeFDs,
    /// <summary>A struct utsname, formatted after the syscall.</summary>
    Uname,
    /// <summary>A struct stat, formatted after the syscall.</summary>
    Stat,
    /// <summary>A struct sockaddr; the next argument is its length.</summary>
    SockAddr,
    /// <summary>A struct sockaddr formatted after the syscall; the next argument points to its length.</summary>
    PostSockAddr,
    /// <summary>A socklen_t pointer, formatted before and after the syscall.</summary>
    SockLen,
    /// <summary>A socket family.</summary>
    SockFamily,
    /// <summary>A socket type and flags.</summary>
    SockType,
    /// <summary>A socket protocol; argument n-2 is the family.</summary>
    SockProtocol,
    /// <summary>Socket flags.</summary>
    SockFlags,
    /// <summary>A struct timespec.</summary>
    Timespec,
    /// <summary>A struct timespec, formatted after the syscall.</summary>
    PostTimespec,
    /// <summary>A struct timespec with UTIME_NOW and UTIME_OMIT.</summary>
    UTimeTimespec,
    /// <summary>A struct itimerval.</summary>
    ItimerVal,
    /// <summary>A struct itimerval, formatted after the syscall.</summary>
    PostItimerVal,
    /// <summary>A struct itimerspec.</summary>
    ItimerSpec,
    /// <summary>A struct itimerspec, formatted after the syscall.</summary>
    PostItimerSpec,
    /// <summary>A struct timeval, formatted before and after the syscall.</summary>
    Timeval,
    /// <summary>A struct utimbuf.</summary>
    Utimbuf,
    /// <summary>A struct rusage, formatted after the syscall.</summary>
    Rusage,
    /// <summary>clone(2) flags.</summary>
    CloneFlags,
    /// <summary>open(2) flags.</summary>
    OpenFlags,
    /// <summary>The how argument of openat2(2).</summary>
    OpenHow,
    /// <summary>A mode_t.</summary>
    Mode,
    /// <summary>The futex(2) operation.</summary>
    FutexOp,
    /// <summary>The ptrace(2) request.</summary>
    PtraceRequest,
    /// <summary>An itimer type.</summary>
    ItimerType,
    /// <summary>A signal number.</summary>
    Signal,
    /// <summary>A rt_sigprocmask(2) action.</summary>
    SignalMaskAction,
    /// <summary>A signal set.</summary>
    SigSet,
    /// <summary>A signal set, formatted after the syscall.</summary>
    PostSigSet,
    /// <summary>A struct sigaction.</summary>
    SigAction,
    /// <summary>A struct sigaction, formatted after the syscall.</summary>
    PostSigAction,
    /// <summary>A cap_user_header_t.</summary>
    CapHeader,
    /// <summary>The data of capget(2) and capset(2); the previous argument is CapHeader.</summary>
    CapData,
    /// <summary>CapData formatted after the syscall.</summary>
    PostCapData,
    /// <summary>A struct pollfd array; the next argument is its length.</summary>
    PollFDs,
    /// <summary>An fd_set of select(2); the first argument is the number of descriptors.</summary>
    SelectFDSet,
    /// <summary>The optval of getsockopt(2), formatted after the syscall.</summary>
    GetSockOptVal,
    /// <summary>The optval of setsockopt(2); contents omitted after the syscall.</summary>
    SetSockOptVal,
    /// <summary>The level of getsockopt(2) and setsockopt(2).</summary>
    SockOptLevel,
    /// <summary>The optname of getsockopt(2) and setsockopt(2).</summary>
    SockOptName,
    /// <summary>The op of epoll_ctl(2).</summary>
    EpollCtlOp,
    /// <summary>The event of epoll_ctl(2).</summary>
    EpollEvent,
    /// <summary>A struct epoll_event array.</summary>
    EpollEvents,
    /// <summary>The protection of mmap(2).</summary>
    MmapProt,
    /// <summary>The flags of mmap(2).</summary>
    MmapFlags,
    /// <summary>close_range(2) flags.</summary>
    CloseRangeFlags,
}

/// <summary>The name and argument formats of a syscall (Go: SyscallInfo).</summary>
public sealed class SyscallInfo
{
    /// <summary>The syscall name.</summary>
    internal readonly string Name;

    /// <summary>The format of each argument; arguments without one are not printed.</summary>
    internal readonly FormatSpecifier[] Format;

    /// <summary>Go: makeSyscallInfo.</summary>
    public SyscallInfo(string name, params FormatSpecifier[] format)
    {
        Name = name;
        Format = format;
    }
}

/// <summary>Maps syscall numbers to names and formats (Go: SyscallMap).</summary>
public sealed partial class SyscallMap
{
    private readonly Dictionary<ulong, SyscallInfo> _m = [];

    // Go formats with the build architecture's struct layouts. The port
    // uses the layouts of the map's architecture.
    internal bool Arm64;

    /// <summary>The entry of sysno; set adds one (for collection initializers).</summary>
    public SyscallInfo this[ulong sysno]
    {
        get => _m[sysno];
        set => _m[sysno] = value;
    }

    /// <summary>Looks up sysno.</summary>
    public bool TryGetValue(ulong sysno, out SyscallInfo info) => _m.TryGetValue(sysno, out info!);

    /// <summary>The entries, in insertion order.</summary>
    public IEnumerable<KeyValuePair<ulong, SyscallInfo>> Entries => _m;
}

public static partial class Strace
{
    // Go: syscallTables, filled by the init functions of linux64_*.go. Go has
    // only the build architecture's table.
    // Static initializers of partial class files run in an unspecified
    // order, so the list is built on first use.
    private static (OS Os, Arch.Arch Arch, SyscallMap Syscalls)[]? s_syscallTables;

    private static (OS Os, Arch.Arch Arch, SyscallMap Syscalls)[] SyscallTables() =>
        LazyInitializer.EnsureInitialized(ref s_syscallTables, () =>
        {
            LinuxARM64.Arm64 = true;
            return
            [
                (OS.Linux, Arch.Arch.AMD64, LinuxAMD64),
                (OS.Linux, Arch.Arch.ARM64, LinuxARM64),
            ];
        });

    /// <summary>
    /// The syscall map of an OS and architecture (Go: Lookup). The map must
    /// not be changed.
    /// </summary>
    public static bool Lookup(OS os, Arch.Arch a, out SyscallMap? map)
    {
        foreach (var (o, ar, s) in SyscallTables())
        {
            if (o == os && ar == a)
            {
                map = s;
                return true;
            }
        }
        map = null;
        return false;
    }
}
