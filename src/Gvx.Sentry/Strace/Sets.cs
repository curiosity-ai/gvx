// Port of the flag and value sets of pkg/sentry/strace: capability.go,
// clone.go, close_range.go, epoll.go, futex.go, mmap.go, open.go, poll.go,
// ptrace.go, signal.go, socket.go, and strace.go, transcribed in Go order.

using Gvx.Abi;

namespace Gvx.Sentry.Strace;

public static partial class Strace
{
    // Go: CapabilityBitset.
    internal static readonly FlagSet CapabilityBitset = new()
    {
        { unchecked((ulong)(1UL << (int)(Linux.CAP_CHOWN))), "CAP_CHOWN" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_DAC_OVERRIDE))), "CAP_DAC_OVERRIDE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_DAC_READ_SEARCH))), "CAP_DAC_READ_SEARCH" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_FOWNER))), "CAP_FOWNER" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_FSETID))), "CAP_FSETID" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_KILL))), "CAP_KILL" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SETGID))), "CAP_SETGID" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SETUID))), "CAP_SETUID" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SETPCAP))), "CAP_SETPCAP" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_LINUX_IMMUTABLE))), "CAP_LINUX_IMMUTABLE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_NET_BIND_SERVICE))), "CAP_NET_BIND_SERVICE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_NET_BROADCAST))), "CAP_NET_BROADCAST" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_NET_ADMIN))), "CAP_NET_ADMIN" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_NET_RAW))), "CAP_NET_RAW" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_IPC_LOCK))), "CAP_IPC_LOCK" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_IPC_OWNER))), "CAP_IPC_OWNER" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_MODULE))), "CAP_SYS_MODULE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_RAWIO))), "CAP_SYS_RAWIO" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_CHROOT))), "CAP_SYS_CHROOT" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_PTRACE))), "CAP_SYS_PTRACE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_PACCT))), "CAP_SYS_PACCT" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_ADMIN))), "CAP_SYS_ADMIN" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_BOOT))), "CAP_SYS_BOOT" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_NICE))), "CAP_SYS_NICE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_RESOURCE))), "CAP_SYS_RESOURCE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_TIME))), "CAP_SYS_TIME" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYS_TTY_CONFIG))), "CAP_SYS_TTY_CONFIG" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_MKNOD))), "CAP_MKNOD" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_LEASE))), "CAP_LEASE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_AUDIT_WRITE))), "CAP_AUDIT_WRITE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_AUDIT_CONTROL))), "CAP_AUDIT_CONTROL" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SETFCAP))), "CAP_SETFCAP" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_MAC_OVERRIDE))), "CAP_MAC_OVERRIDE" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_MAC_ADMIN))), "CAP_MAC_ADMIN" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_SYSLOG))), "CAP_SYSLOG" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_WAKE_ALARM))), "CAP_WAKE_ALARM" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_BLOCK_SUSPEND))), "CAP_BLOCK_SUSPEND" },
        { unchecked((ulong)(1UL << (int)(Linux.CAP_AUDIT_READ))), "CAP_AUDIT_READ" },
    };

    // Go: CloneFlagSet.
    internal static readonly FlagSet CloneFlagSet = new()
    {
        { unchecked((ulong)(Linux.CLONE_VM)), "CLONE_VM" },
        { unchecked((ulong)(Linux.CLONE_FS)), "CLONE_FS" },
        { unchecked((ulong)(Linux.CLONE_FILES)), "CLONE_FILES" },
        { unchecked((ulong)(Linux.CLONE_SIGHAND)), "CLONE_SIGHAND" },
        { unchecked((ulong)(Linux.CLONE_PTRACE)), "CLONE_PTRACE" },
        { unchecked((ulong)(Linux.CLONE_VFORK)), "CLONE_VFORK" },
        { unchecked((ulong)(Linux.CLONE_PARENT)), "CLONE_PARENT" },
        { unchecked((ulong)(Linux.CLONE_THREAD)), "CLONE_THREAD" },
        { unchecked((ulong)(Linux.CLONE_NEWNS)), "CLONE_NEWNS" },
        { unchecked((ulong)(Linux.CLONE_SYSVSEM)), "CLONE_SYSVSEM" },
        { unchecked((ulong)(Linux.CLONE_SETTLS)), "CLONE_SETTLS" },
        { unchecked((ulong)(Linux.CLONE_PARENT_SETTID)), "CLONE_PARENT_SETTID" },
        { unchecked((ulong)(Linux.CLONE_CHILD_CLEARTID)), "CLONE_CHILD_CLEARTID" },
        { unchecked((ulong)(Linux.CLONE_DETACHED)), "CLONE_DETACHED" },
        { unchecked((ulong)(Linux.CLONE_UNTRACED)), "CLONE_UNTRACED" },
        { unchecked((ulong)(Linux.CLONE_CHILD_SETTID)), "CLONE_CHILD_SETTID" },
        { unchecked((ulong)(Linux.CLONE_NEWUTS)), "CLONE_NEWUTS" },
        { unchecked((ulong)(Linux.CLONE_NEWIPC)), "CLONE_NEWIPC" },
        { unchecked((ulong)(Linux.CLONE_NEWUSER)), "CLONE_NEWUSER" },
        { unchecked((ulong)(Linux.CLONE_NEWPID)), "CLONE_NEWPID" },
        { unchecked((ulong)(Linux.CLONE_NEWNET)), "CLONE_NEWNET" },
        { unchecked((ulong)(Linux.CLONE_IO)), "CLONE_IO" },
    };

    // Go: CloseRangeFlagSet.
    internal static readonly FlagSet CloseRangeFlagSet = new()
    {
        { unchecked((ulong)((ulong)(Linux.CLOSE_RANGE_CLOEXEC))), "CLOSE_RANGE_CLOEXEC" },
        { unchecked((ulong)((ulong)(Linux.CLOSE_RANGE_UNSHARE))), "CLOSE_RANGE_UNSHARE" },
    };

    // Go: epollCtlOps.
    internal static readonly ValueSet EpollCtlOps = new()
    {
        { unchecked((ulong)(Linux.EPOLL_CTL_ADD)), "EPOLL_CTL_ADD" },
        { unchecked((ulong)(Linux.EPOLL_CTL_DEL)), "EPOLL_CTL_DEL" },
        { unchecked((ulong)(Linux.EPOLL_CTL_MOD)), "EPOLL_CTL_MOD" },
    };

    // Go: epollEventEvents.
    internal static readonly FlagSet EpollEventEvents = new()
    {
        { unchecked((ulong)(Linux.EPOLLIN)), "EPOLLIN" },
        { unchecked((ulong)(Linux.EPOLLPRI)), "EPOLLPRI" },
        { unchecked((ulong)(Linux.EPOLLOUT)), "EPOLLOUT" },
        { unchecked((ulong)(Linux.EPOLLERR)), "EPOLLERR" },
        { unchecked((ulong)(Linux.EPOLLHUP)), "EPOLLHUP" },
        { unchecked((ulong)(Linux.EPOLLRDNORM)), "EPOLLRDNORM" },
        { unchecked((ulong)(Linux.EPOLLRDBAND)), "EPOLLRDBAND" },
        { unchecked((ulong)(Linux.EPOLLWRNORM)), "EPOLLWRNORM" },
        { unchecked((ulong)(Linux.EPOLLWRBAND)), "EPOLLWRBAND" },
        { unchecked((ulong)(Linux.EPOLLMSG)), "EPOLLMSG" },
        { unchecked((ulong)(Linux.EPOLLRDHUP)), "EPOLLRDHUP" },
        { unchecked((ulong)(Linux.EPOLLEXCLUSIVE)), "EPOLLEXCLUSIVE" },
        { unchecked((ulong)(Linux.EPOLLWAKEUP)), "EPOLLWAKEUP" },
        { unchecked((ulong)(Linux.EPOLLONESHOT)), "EPOLLONESHOT" },
        { unchecked((ulong)(Linux.EPOLLET)), "EPOLLET" },
    };

    // Go: FutexCmd.
    internal static readonly ValueSet FutexCmd = new()
    {
        { unchecked((ulong)(Linux.FUTEX_WAIT)), "FUTEX_WAIT" },
        { unchecked((ulong)(Linux.FUTEX_WAKE)), "FUTEX_WAKE" },
        { unchecked((ulong)(Linux.FUTEX_FD)), "FUTEX_FD" },
        { unchecked((ulong)(Linux.FUTEX_REQUEUE)), "FUTEX_REQUEUE" },
        { unchecked((ulong)(Linux.FUTEX_CMP_REQUEUE)), "FUTEX_CMP_REQUEUE" },
        { unchecked((ulong)(Linux.FUTEX_WAKE_OP)), "FUTEX_WAKE_OP" },
        { unchecked((ulong)(Linux.FUTEX_LOCK_PI)), "FUTEX_LOCK_PI" },
        { unchecked((ulong)(Linux.FUTEX_UNLOCK_PI)), "FUTEX_UNLOCK_PI" },
        { unchecked((ulong)(Linux.FUTEX_TRYLOCK_PI)), "FUTEX_TRYLOCK_PI" },
        { unchecked((ulong)(Linux.FUTEX_WAIT_BITSET)), "FUTEX_WAIT_BITSET" },
        { unchecked((ulong)(Linux.FUTEX_WAKE_BITSET)), "FUTEX_WAKE_BITSET" },
        { unchecked((ulong)(Linux.FUTEX_WAIT_REQUEUE_PI)), "FUTEX_WAIT_REQUEUE_PI" },
        { unchecked((ulong)(Linux.FUTEX_CMP_REQUEUE_PI)), "FUTEX_CMP_REQUEUE_PI" },
    };

    // Go: ProtectionFlagSet.
    internal static readonly FlagSet ProtectionFlagSet = new()
    {
        { unchecked((ulong)(Linux.PROT_READ)), "PROT_READ" },
        { unchecked((ulong)(Linux.PROT_WRITE)), "PROT_WRITE" },
        { unchecked((ulong)(Linux.PROT_EXEC)), "PROT_EXEC" },
    };

    // Go: MmapFlagSet.
    internal static readonly FlagSet MmapFlagSet = new()
    {
        { unchecked((ulong)(Linux.MAP_SHARED)), "MAP_SHARED" },
        { unchecked((ulong)(Linux.MAP_PRIVATE)), "MAP_PRIVATE" },
        { unchecked((ulong)(Linux.MAP_FIXED)), "MAP_FIXED" },
        { unchecked((ulong)(Linux.MAP_ANONYMOUS)), "MAP_ANONYMOUS" },
        { unchecked((ulong)(Linux.MAP_GROWSDOWN)), "MAP_GROWSDOWN" },
        { unchecked((ulong)(Linux.MAP_DENYWRITE)), "MAP_DENYWRITE" },
        { unchecked((ulong)(Linux.MAP_EXECUTABLE)), "MAP_EXECUTABLE" },
        { unchecked((ulong)(Linux.MAP_LOCKED)), "MAP_LOCKED" },
        { unchecked((ulong)(Linux.MAP_NORESERVE)), "MAP_NORESERVE" },
        { unchecked((ulong)(Linux.MAP_POPULATE)), "MAP_POPULATE" },
        { unchecked((ulong)(Linux.MAP_NONBLOCK)), "MAP_NONBLOCK" },
        { unchecked((ulong)(Linux.MAP_STACK)), "MAP_STACK" },
        { unchecked((ulong)(Linux.MAP_HUGETLB)), "MAP_HUGETLB" },
        { unchecked((ulong)(Linux.MAP_FIXED_NOREPLACE)), "MAP_FIXED_NOREPLACE" },
    };

    // Go: OpenMode.
    internal static readonly ValueSet OpenMode = new()
    {
        { unchecked((ulong)(Linux.O_RDWR)), "O_RDWR" },
        { unchecked((ulong)(Linux.O_WRONLY)), "O_WRONLY" },
        { unchecked((ulong)(Linux.O_RDONLY)), "O_RDONLY" },
    };

    // Go: OpenFlagSet.
    internal static readonly FlagSet OpenFlagSet = new()
    {
        { unchecked((ulong)(Linux.O_APPEND)), "O_APPEND" },
        { unchecked((ulong)(Linux.O_ASYNC)), "O_ASYNC" },
        { unchecked((ulong)(Linux.O_CLOEXEC)), "O_CLOEXEC" },
        { unchecked((ulong)(Linux.O_CREAT)), "O_CREAT" },
        { unchecked((ulong)(Linux.O_DIRECT)), "O_DIRECT" },
        { unchecked((ulong)(Linux.O_DIRECTORY)), "O_DIRECTORY" },
        { unchecked((ulong)(Linux.O_EXCL)), "O_EXCL" },
        { unchecked((ulong)(Linux.O_NOATIME)), "O_NOATIME" },
        { unchecked((ulong)(Linux.O_NOCTTY)), "O_NOCTTY" },
        { unchecked((ulong)(Linux.O_NOFOLLOW)), "O_NOFOLLOW" },
        { unchecked((ulong)(Linux.O_NONBLOCK)), "O_NONBLOCK" },
        { unchecked((ulong)(0x200000)), "O_PATH" },
        { unchecked((ulong)(Linux.O_SYNC)), "O_SYNC" },
        { unchecked((ulong)(Linux.O_TMPFILE)), "O_TMPFILE" },
        { unchecked((ulong)(Linux.O_TRUNC)), "O_TRUNC" },
    };

    // Go: ResolveFlagSet.
    internal static readonly FlagSet ResolveFlagSet = new()
    {
        { unchecked((ulong)(Linux.RESOLVE_NO_XDEV)), "RESOLVE_NO_XDEV" },
        { unchecked((ulong)(Linux.RESOLVE_NO_MAGICLINKS)), "RESOLVE_NO_MAGICLINKS" },
        { unchecked((ulong)(Linux.RESOLVE_NO_SYMLINKS)), "RESOLVE_NO_SYMLINKS" },
        { unchecked((ulong)(Linux.RESOLVE_BENEATH)), "RESOLVE_BENEATH" },
        { unchecked((ulong)(Linux.RESOLVE_IN_ROOT)), "RESOLVE_IN_ROOT" },
        { unchecked((ulong)(Linux.RESOLVE_CACHED)), "RESOLVE_CACHED" },
    };

    // Go: PollEventSet.
    internal static readonly FlagSet PollEventSet = new()
    {
        { unchecked((ulong)(Linux.POLLIN)), "POLLIN" },
        { unchecked((ulong)(Linux.POLLPRI)), "POLLPRI" },
        { unchecked((ulong)(Linux.POLLOUT)), "POLLOUT" },
        { unchecked((ulong)(Linux.POLLERR)), "POLLERR" },
        { unchecked((ulong)(Linux.POLLHUP)), "POLLHUP" },
        { unchecked((ulong)(Linux.POLLNVAL)), "POLLNVAL" },
        { unchecked((ulong)(Linux.POLLRDNORM)), "POLLRDNORM" },
        { unchecked((ulong)(Linux.POLLRDBAND)), "POLLRDBAND" },
        { unchecked((ulong)(Linux.POLLWRNORM)), "POLLWRNORM" },
        { unchecked((ulong)(Linux.POLLWRBAND)), "POLLWRBAND" },
        { unchecked((ulong)(Linux.POLLMSG)), "POLLMSG" },
        { unchecked((ulong)(Linux.POLLREMOVE)), "POLLREMOVE" },
        { unchecked((ulong)(Linux.POLLRDHUP)), "POLLRDHUP" },
        { unchecked((ulong)(Linux.POLLFREE)), "POLLFREE" },
        { unchecked((ulong)(Linux.POLL_BUSY_LOOP)), "POLL_BUSY_LOOP" },
    };

    // Go: PtraceRequestSet.
    internal static readonly ValueSet PtraceRequestSet = new()
    {
        { unchecked((ulong)(Linux.PTRACE_TRACEME)), "PTRACE_TRACEME" },
        { unchecked((ulong)(Linux.PTRACE_PEEKTEXT)), "PTRACE_PEEKTEXT" },
        { unchecked((ulong)(Linux.PTRACE_PEEKDATA)), "PTRACE_PEEKDATA" },
        { unchecked((ulong)(Linux.PTRACE_PEEKUSR)), "PTRACE_PEEKUSR" },
        { unchecked((ulong)(Linux.PTRACE_POKETEXT)), "PTRACE_POKETEXT" },
        { unchecked((ulong)(Linux.PTRACE_POKEDATA)), "PTRACE_POKEDATA" },
        { unchecked((ulong)(Linux.PTRACE_POKEUSR)), "PTRACE_POKEUSR" },
        { unchecked((ulong)(Linux.PTRACE_CONT)), "PTRACE_CONT" },
        { unchecked((ulong)(Linux.PTRACE_KILL)), "PTRACE_KILL" },
        { unchecked((ulong)(Linux.PTRACE_SINGLESTEP)), "PTRACE_SINGLESTEP" },
        { unchecked((ulong)(Linux.PTRACE_ATTACH)), "PTRACE_ATTACH" },
        { unchecked((ulong)(Linux.PTRACE_DETACH)), "PTRACE_DETACH" },
        { unchecked((ulong)(Linux.PTRACE_SYSCALL)), "PTRACE_SYSCALL" },
        { unchecked((ulong)(Linux.PTRACE_SETOPTIONS)), "PTRACE_SETOPTIONS" },
        { unchecked((ulong)(Linux.PTRACE_GETEVENTMSG)), "PTRACE_GETEVENTMSG" },
        { unchecked((ulong)(Linux.PTRACE_GETSIGINFO)), "PTRACE_GETSIGINFO" },
        { unchecked((ulong)(Linux.PTRACE_SETSIGINFO)), "PTRACE_SETSIGINFO" },
        { unchecked((ulong)(Linux.PTRACE_GETREGSET)), "PTRACE_GETREGSET" },
        { unchecked((ulong)(Linux.PTRACE_SETREGSET)), "PTRACE_SETREGSET" },
        { unchecked((ulong)(Linux.PTRACE_SEIZE)), "PTRACE_SEIZE" },
        { unchecked((ulong)(Linux.PTRACE_INTERRUPT)), "PTRACE_INTERRUPT" },
        { unchecked((ulong)(Linux.PTRACE_LISTEN)), "PTRACE_LISTEN" },
        { unchecked((ulong)(Linux.PTRACE_PEEKSIGINFO)), "PTRACE_PEEKSIGINFO" },
        { unchecked((ulong)(Linux.PTRACE_GETSIGMASK)), "PTRACE_GETSIGMASK" },
        { unchecked((ulong)(Linux.PTRACE_SETSIGMASK)), "PTRACE_SETSIGMASK" },
        { unchecked((ulong)(Linux.PTRACE_GETREGS)), "PTRACE_GETREGS" },
        { unchecked((ulong)(Linux.PTRACE_SETREGS)), "PTRACE_SETREGS" },
        { unchecked((ulong)(Linux.PTRACE_GETFPREGS)), "PTRACE_GETFPREGS" },
        { unchecked((ulong)(Linux.PTRACE_SETFPREGS)), "PTRACE_SETFPREGS" },
        { unchecked((ulong)(Linux.PTRACE_GETFPXREGS)), "PTRACE_GETFPXREGS" },
        { unchecked((ulong)(Linux.PTRACE_SETFPXREGS)), "PTRACE_SETFPXREGS" },
        { unchecked((ulong)(Linux.PTRACE_OLDSETOPTIONS)), "PTRACE_OLDSETOPTIONS" },
        { unchecked((ulong)(Linux.PTRACE_GET_THREAD_AREA)), "PTRACE_GET_THREAD_AREA" },
        { unchecked((ulong)(Linux.PTRACE_SET_THREAD_AREA)), "PTRACE_SET_THREAD_AREA" },
        { unchecked((ulong)(Linux.PTRACE_ARCH_PRCTL)), "PTRACE_ARCH_PRCTL" },
        { unchecked((ulong)(Linux.PTRACE_SYSEMU)), "PTRACE_SYSEMU" },
        { unchecked((ulong)(Linux.PTRACE_SYSEMU_SINGLESTEP)), "PTRACE_SYSEMU_SINGLESTEP" },
        { unchecked((ulong)(Linux.PTRACE_SINGLEBLOCK)), "PTRACE_SINGLEBLOCK" },
    };

    // Go: signalNames.
    internal static readonly ValueSet SignalNames = new()
    {
        { unchecked((ulong)((ulong)(Linux.SIGABRT))), "SIGABRT" },
        { unchecked((ulong)((ulong)(Linux.SIGALRM))), "SIGALRM" },
        { unchecked((ulong)((ulong)(Linux.SIGBUS))), "SIGBUS" },
        { unchecked((ulong)((ulong)(Linux.SIGCHLD))), "SIGCHLD" },
        { unchecked((ulong)((ulong)(Linux.SIGCONT))), "SIGCONT" },
        { unchecked((ulong)((ulong)(Linux.SIGFPE))), "SIGFPE" },
        { unchecked((ulong)((ulong)(Linux.SIGHUP))), "SIGHUP" },
        { unchecked((ulong)((ulong)(Linux.SIGILL))), "SIGILL" },
        { unchecked((ulong)((ulong)(Linux.SIGINT))), "SIGINT" },
        { unchecked((ulong)((ulong)(Linux.SIGIO))), "SIGIO" },
        { unchecked((ulong)((ulong)(Linux.SIGKILL))), "SIGKILL" },
        { unchecked((ulong)((ulong)(Linux.SIGPIPE))), "SIGPIPE" },
        { unchecked((ulong)((ulong)(Linux.SIGPROF))), "SIGPROF" },
        { unchecked((ulong)((ulong)(Linux.SIGPWR))), "SIGPWR" },
        { unchecked((ulong)((ulong)(Linux.SIGQUIT))), "SIGQUIT" },
        { unchecked((ulong)((ulong)(Linux.SIGSEGV))), "SIGSEGV" },
        { unchecked((ulong)((ulong)(Linux.SIGSTKFLT))), "SIGSTKFLT" },
        { unchecked((ulong)((ulong)(Linux.SIGSTOP))), "SIGSTOP" },
        { unchecked((ulong)((ulong)(Linux.SIGSYS))), "SIGSYS" },
        { unchecked((ulong)((ulong)(Linux.SIGTERM))), "SIGTERM" },
        { unchecked((ulong)((ulong)(Linux.SIGTRAP))), "SIGTRAP" },
        { unchecked((ulong)((ulong)(Linux.SIGTSTP))), "SIGTSTP" },
        { unchecked((ulong)((ulong)(Linux.SIGTTIN))), "SIGTTIN" },
        { unchecked((ulong)((ulong)(Linux.SIGTTOU))), "SIGTTOU" },
        { unchecked((ulong)((ulong)(Linux.SIGURG))), "SIGURG" },
        { unchecked((ulong)((ulong)(Linux.SIGUSR1))), "SIGUSR1" },
        { unchecked((ulong)((ulong)(Linux.SIGUSR2))), "SIGUSR2" },
        { unchecked((ulong)((ulong)(Linux.SIGVTALRM))), "SIGVTALRM" },
        { unchecked((ulong)((ulong)(Linux.SIGWINCH))), "SIGWINCH" },
        { unchecked((ulong)((ulong)(Linux.SIGXCPU))), "SIGXCPU" },
        { unchecked((ulong)((ulong)(Linux.SIGXFSZ))), "SIGXFSZ" },
    };

    // Go: signalMaskActions.
    internal static readonly ValueSet SignalMaskActions = new()
    {
        { unchecked((ulong)(Linux.SIG_BLOCK)), "SIG_BLOCK" },
        { unchecked((ulong)(Linux.SIG_UNBLOCK)), "SIG_UNBLOCK" },
        { unchecked((ulong)(Linux.SIG_SETMASK)), "SIG_SETMASK" },
    };

    // Go: sigActionFlags.
    internal static readonly FlagSet SigActionFlags = new()
    {
        { unchecked((ulong)(Linux.SA_NOCLDSTOP)), "SA_NOCLDSTOP" },
        { unchecked((ulong)(Linux.SA_NOCLDWAIT)), "SA_NOCLDWAIT" },
        { unchecked((ulong)(Linux.SA_SIGINFO)), "SA_SIGINFO" },
        { unchecked((ulong)(Linux.SA_RESTORER)), "SA_RESTORER" },
        { unchecked((ulong)(Linux.SA_ONSTACK)), "SA_ONSTACK" },
        { unchecked((ulong)(Linux.SA_RESTART)), "SA_RESTART" },
        { unchecked((ulong)(Linux.SA_NODEFER)), "SA_NODEFER" },
        { unchecked((ulong)(Linux.SA_RESETHAND)), "SA_RESETHAND" },
    };

    // Go: SocketFamily.
    internal static readonly ValueSet SocketFamily = new()
    {
        { unchecked((ulong)(Linux.AF_UNSPEC)), "AF_UNSPEC" },
        { unchecked((ulong)(Linux.AF_UNIX)), "AF_UNIX" },
        { unchecked((ulong)(Linux.AF_INET)), "AF_INET" },
        { unchecked((ulong)(Linux.AF_AX25)), "AF_AX25" },
        { unchecked((ulong)(Linux.AF_IPX)), "AF_IPX" },
        { unchecked((ulong)(Linux.AF_APPLETALK)), "AF_APPLETALK" },
        { unchecked((ulong)(Linux.AF_NETROM)), "AF_NETROM" },
        { unchecked((ulong)(Linux.AF_BRIDGE)), "AF_BRIDGE" },
        { unchecked((ulong)(Linux.AF_ATMPVC)), "AF_ATMPVC" },
        { unchecked((ulong)(Linux.AF_X25)), "AF_X25" },
        { unchecked((ulong)(Linux.AF_INET6)), "AF_INET6" },
        { unchecked((ulong)(Linux.AF_ROSE)), "AF_ROSE" },
        { unchecked((ulong)(Linux.AF_DECnet)), "AF_DECnet" },
        { unchecked((ulong)(Linux.AF_NETBEUI)), "AF_NETBEUI" },
        { unchecked((ulong)(Linux.AF_SECURITY)), "AF_SECURITY" },
        { unchecked((ulong)(Linux.AF_KEY)), "AF_KEY" },
        { unchecked((ulong)(Linux.AF_NETLINK)), "AF_NETLINK" },
        { unchecked((ulong)(Linux.AF_PACKET)), "AF_PACKET" },
        { unchecked((ulong)(Linux.AF_ASH)), "AF_ASH" },
        { unchecked((ulong)(Linux.AF_ECONET)), "AF_ECONET" },
        { unchecked((ulong)(Linux.AF_ATMSVC)), "AF_ATMSVC" },
        { unchecked((ulong)(Linux.AF_RDS)), "AF_RDS" },
        { unchecked((ulong)(Linux.AF_SNA)), "AF_SNA" },
        { unchecked((ulong)(Linux.AF_IRDA)), "AF_IRDA" },
        { unchecked((ulong)(Linux.AF_PPPOX)), "AF_PPPOX" },
        { unchecked((ulong)(Linux.AF_WANPIPE)), "AF_WANPIPE" },
        { unchecked((ulong)(Linux.AF_LLC)), "AF_LLC" },
        { unchecked((ulong)(Linux.AF_IB)), "AF_IB" },
        { unchecked((ulong)(Linux.AF_MPLS)), "AF_MPLS" },
        { unchecked((ulong)(Linux.AF_CAN)), "AF_CAN" },
        { unchecked((ulong)(Linux.AF_TIPC)), "AF_TIPC" },
        { unchecked((ulong)(Linux.AF_BLUETOOTH)), "AF_BLUETOOTH" },
        { unchecked((ulong)(Linux.AF_IUCV)), "AF_IUCV" },
        { unchecked((ulong)(Linux.AF_RXRPC)), "AF_RXRPC" },
        { unchecked((ulong)(Linux.AF_ISDN)), "AF_ISDN" },
        { unchecked((ulong)(Linux.AF_PHONET)), "AF_PHONET" },
        { unchecked((ulong)(Linux.AF_IEEE802154)), "AF_IEEE802154" },
        { unchecked((ulong)(Linux.AF_CAIF)), "AF_CAIF" },
        { unchecked((ulong)(Linux.AF_ALG)), "AF_ALG" },
        { unchecked((ulong)(Linux.AF_NFC)), "AF_NFC" },
        { unchecked((ulong)(Linux.AF_VSOCK)), "AF_VSOCK" },
    };

    // Go: SocketType.
    internal static readonly ValueSet SocketType = new()
    {
        { unchecked((ulong)((ulong)(Linux.SOCK_STREAM))), "SOCK_STREAM" },
        { unchecked((ulong)((ulong)(Linux.SOCK_DGRAM))), "SOCK_DGRAM" },
        { unchecked((ulong)((ulong)(Linux.SOCK_RAW))), "SOCK_RAW" },
        { unchecked((ulong)((ulong)(Linux.SOCK_RDM))), "SOCK_RDM" },
        { unchecked((ulong)((ulong)(Linux.SOCK_SEQPACKET))), "SOCK_SEQPACKET" },
        { unchecked((ulong)((ulong)(Linux.SOCK_DCCP))), "SOCK_DCCP" },
        { unchecked((ulong)((ulong)(Linux.SOCK_PACKET))), "SOCK_PACKET" },
    };

    // Go: SocketFlagSet.
    internal static readonly FlagSet SocketFlagSet = new()
    {
        { unchecked((ulong)(Linux.SOCK_CLOEXEC)), "SOCK_CLOEXEC" },
        { unchecked((ulong)(Linux.SOCK_NONBLOCK)), "SOCK_NONBLOCK" },
    };

    // Go: ipProtocol.
    internal static readonly ValueSet IPProtocol = new()
    {
        { unchecked((ulong)(Linux.IPPROTO_IP)), "IPPROTO_IP" },
        { unchecked((ulong)(Linux.IPPROTO_ICMP)), "IPPROTO_ICMP" },
        { unchecked((ulong)(Linux.IPPROTO_ICMPV6)), "IPPROTO_ICMPV6" },
        { unchecked((ulong)(Linux.IPPROTO_IGMP)), "IPPROTO_IGMP" },
        { unchecked((ulong)(Linux.IPPROTO_IPIP)), "IPPROTO_IPIP" },
        { unchecked((ulong)(Linux.IPPROTO_TCP)), "IPPROTO_TCP" },
        { unchecked((ulong)(Linux.IPPROTO_EGP)), "IPPROTO_EGP" },
        { unchecked((ulong)(Linux.IPPROTO_PUP)), "IPPROTO_PUP" },
        { unchecked((ulong)(Linux.IPPROTO_UDP)), "IPPROTO_UDP" },
        { unchecked((ulong)(Linux.IPPROTO_IDP)), "IPPROTO_IDP" },
        { unchecked((ulong)(Linux.IPPROTO_TP)), "IPPROTO_TP" },
        { unchecked((ulong)(Linux.IPPROTO_DCCP)), "IPPROTO_DCCP" },
        { unchecked((ulong)(Linux.IPPROTO_IPV6)), "IPPROTO_IPV6" },
        { unchecked((ulong)(Linux.IPPROTO_RSVP)), "IPPROTO_RSVP" },
        { unchecked((ulong)(Linux.IPPROTO_GRE)), "IPPROTO_GRE" },
        { unchecked((ulong)(Linux.IPPROTO_ESP)), "IPPROTO_ESP" },
        { unchecked((ulong)(Linux.IPPROTO_AH)), "IPPROTO_AH" },
        { unchecked((ulong)(Linux.IPPROTO_MTP)), "IPPROTO_MTP" },
        { unchecked((ulong)(Linux.IPPROTO_BEETPH)), "IPPROTO_BEETPH" },
        { unchecked((ulong)(Linux.IPPROTO_ENCAP)), "IPPROTO_ENCAP" },
        { unchecked((ulong)(Linux.IPPROTO_PIM)), "IPPROTO_PIM" },
        { unchecked((ulong)(Linux.IPPROTO_COMP)), "IPPROTO_COMP" },
        { unchecked((ulong)(Linux.IPPROTO_SCTP)), "IPPROTO_SCTP" },
        { unchecked((ulong)(Linux.IPPROTO_UDPLITE)), "IPPROTO_UDPLITE" },
        { unchecked((ulong)(Linux.IPPROTO_MPLS)), "IPPROTO_MPLS" },
        { unchecked((ulong)(Linux.IPPROTO_RAW)), "IPPROTO_RAW" },
    };

    // Go: sockOptLevels.
    internal static readonly ValueSet SockOptLevels = new()
    {
        { unchecked((ulong)(Linux.SOL_IP)), "SOL_IP" },
        { unchecked((ulong)(Linux.SOL_SOCKET)), "SOL_SOCKET" },
        { unchecked((ulong)(Linux.SOL_TCP)), "SOL_TCP" },
        { unchecked((ulong)(Linux.SOL_UDP)), "SOL_UDP" },
        { unchecked((ulong)(Linux.SOL_IPV6)), "SOL_IPV6" },
        { unchecked((ulong)(Linux.SOL_ICMPV6)), "SOL_ICMPV6" },
        { unchecked((ulong)(Linux.SOL_RAW)), "SOL_RAW" },
        { unchecked((ulong)(Linux.SOL_PACKET)), "SOL_PACKET" },
        { unchecked((ulong)(Linux.SOL_NETLINK)), "SOL_NETLINK" },
        { unchecked((ulong)(Linux.SOL_TLS)), "SOL_TLS" },
    };

    // Go: SocketProtocol[linux.AF_NETLINK].
    internal static readonly ValueSet SocketProtocolNetlink = new()
    {
        { unchecked((ulong)(Linux.NETLINK_ROUTE)), "NETLINK_ROUTE" },
        { unchecked((ulong)(Linux.NETLINK_UNUSED)), "NETLINK_UNUSED" },
        { unchecked((ulong)(Linux.NETLINK_USERSOCK)), "NETLINK_USERSOCK" },
        { unchecked((ulong)(Linux.NETLINK_FIREWALL)), "NETLINK_FIREWALL" },
        { unchecked((ulong)(Linux.NETLINK_SOCK_DIAG)), "NETLINK_SOCK_DIAG" },
        { unchecked((ulong)(Linux.NETLINK_NFLOG)), "NETLINK_NFLOG" },
        { unchecked((ulong)(Linux.NETLINK_XFRM)), "NETLINK_XFRM" },
        { unchecked((ulong)(Linux.NETLINK_SELINUX)), "NETLINK_SELINUX" },
        { unchecked((ulong)(Linux.NETLINK_ISCSI)), "NETLINK_ISCSI" },
        { unchecked((ulong)(Linux.NETLINK_AUDIT)), "NETLINK_AUDIT" },
        { unchecked((ulong)(Linux.NETLINK_FIB_LOOKUP)), "NETLINK_FIB_LOOKUP" },
        { unchecked((ulong)(Linux.NETLINK_CONNECTOR)), "NETLINK_CONNECTOR" },
        { unchecked((ulong)(Linux.NETLINK_NETFILTER)), "NETLINK_NETFILTER" },
        { unchecked((ulong)(Linux.NETLINK_IP6_FW)), "NETLINK_IP6_FW" },
        { unchecked((ulong)(Linux.NETLINK_DNRTMSG)), "NETLINK_DNRTMSG" },
        { unchecked((ulong)(Linux.NETLINK_KOBJECT_UEVENT)), "NETLINK_KOBJECT_UEVENT" },
        { unchecked((ulong)(Linux.NETLINK_GENERIC)), "NETLINK_GENERIC" },
        { unchecked((ulong)(Linux.NETLINK_SCSITRANSPORT)), "NETLINK_SCSITRANSPORT" },
        { unchecked((ulong)(Linux.NETLINK_ECRYPTFS)), "NETLINK_ECRYPTFS" },
        { unchecked((ulong)(Linux.NETLINK_RDMA)), "NETLINK_RDMA" },
        { unchecked((ulong)(Linux.NETLINK_CRYPTO)), "NETLINK_CRYPTO" },
    };

    // Go: sockOptNames[linux.SOL_IP].
    internal static readonly ValueSet SockOptNames_SOL_IP = new()
    {
        { unchecked((ulong)(Linux.IP_TTL)), "IP_TTL" },
        { unchecked((ulong)(Linux.IP_MULTICAST_TTL)), "IP_MULTICAST_TTL" },
        { unchecked((ulong)(Linux.IP_MULTICAST_IF)), "IP_MULTICAST_IF" },
        { unchecked((ulong)(Linux.IP_MULTICAST_LOOP)), "IP_MULTICAST_LOOP" },
        { unchecked((ulong)(Linux.IP_TOS)), "IP_TOS" },
        { unchecked((ulong)(Linux.IP_RECVTOS)), "IP_RECVTOS" },
        { unchecked((ulong)(Linux.IPT_SO_GET_INFO)), "IPT_SO_GET_INFO" },
        { unchecked((ulong)(Linux.IPT_SO_GET_ENTRIES)), "IPT_SO_GET_ENTRIES" },
        { unchecked((ulong)(Linux.IP_ADD_MEMBERSHIP)), "IP_ADD_MEMBERSHIP" },
        { unchecked((ulong)(Linux.IP_DROP_MEMBERSHIP)), "IP_DROP_MEMBERSHIP" },
        { unchecked((ulong)(Linux.MCAST_JOIN_GROUP)), "MCAST_JOIN_GROUP" },
        { unchecked((ulong)(Linux.IP_ADD_SOURCE_MEMBERSHIP)), "IP_ADD_SOURCE_MEMBERSHIP" },
        { unchecked((ulong)(Linux.IP_BIND_ADDRESS_NO_PORT)), "IP_BIND_ADDRESS_NO_PORT" },
        { unchecked((ulong)(Linux.IP_BLOCK_SOURCE)), "IP_BLOCK_SOURCE" },
        { unchecked((ulong)(Linux.IP_CHECKSUM)), "IP_CHECKSUM" },
        { unchecked((ulong)(Linux.IP_DROP_SOURCE_MEMBERSHIP)), "IP_DROP_SOURCE_MEMBERSHIP" },
        { unchecked((ulong)(Linux.IP_FREEBIND)), "IP_FREEBIND" },
        { unchecked((ulong)(Linux.IP_HDRINCL)), "IP_HDRINCL" },
        { unchecked((ulong)(Linux.IP_IPSEC_POLICY)), "IP_IPSEC_POLICY" },
        { unchecked((ulong)(Linux.IP_MINTTL)), "IP_MINTTL" },
        { unchecked((ulong)(Linux.IP_MSFILTER)), "IP_MSFILTER" },
        { unchecked((ulong)(Linux.IP_MTU_DISCOVER)), "IP_MTU_DISCOVER" },
        { unchecked((ulong)(Linux.IP_MULTICAST_ALL)), "IP_MULTICAST_ALL" },
        { unchecked((ulong)(Linux.IP_NODEFRAG)), "IP_NODEFRAG" },
        { unchecked((ulong)(Linux.IP_OPTIONS)), "IP_OPTIONS" },
        { unchecked((ulong)(Linux.IP_PASSSEC)), "IP_PASSSEC" },
        { unchecked((ulong)(Linux.IP_PKTINFO)), "IP_PKTINFO" },
        { unchecked((ulong)(Linux.IP_RECVERR)), "IP_RECVERR" },
        { unchecked((ulong)(Linux.IP_RECVFRAGSIZE)), "IP_RECVFRAGSIZE" },
        { unchecked((ulong)(Linux.IP_RECVOPTS)), "IP_RECVOPTS" },
        { unchecked((ulong)(Linux.IP_RECVORIGDSTADDR)), "IP_RECVORIGDSTADDR" },
        { unchecked((ulong)(Linux.IP_RECVTTL)), "IP_RECVTTL" },
        { unchecked((ulong)(Linux.IP_RETOPTS)), "IP_RETOPTS" },
        { unchecked((ulong)(Linux.IP_TRANSPARENT)), "IP_TRANSPARENT" },
        { unchecked((ulong)(Linux.IP_UNBLOCK_SOURCE)), "IP_UNBLOCK_SOURCE" },
        { unchecked((ulong)(Linux.IP_UNICAST_IF)), "IP_UNICAST_IF" },
        { unchecked((ulong)(Linux.IP_XFRM_POLICY)), "IP_XFRM_POLICY" },
        { unchecked((ulong)(Linux.MCAST_BLOCK_SOURCE)), "MCAST_BLOCK_SOURCE" },
        { unchecked((ulong)(Linux.MCAST_JOIN_SOURCE_GROUP)), "MCAST_JOIN_SOURCE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_LEAVE_GROUP)), "MCAST_LEAVE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_LEAVE_SOURCE_GROUP)), "MCAST_LEAVE_SOURCE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_MSFILTER)), "MCAST_MSFILTER" },
        { unchecked((ulong)(Linux.MCAST_UNBLOCK_SOURCE)), "MCAST_UNBLOCK_SOURCE" },
        { unchecked((ulong)(Linux.IP_ROUTER_ALERT)), "IP_ROUTER_ALERT" },
        { unchecked((ulong)(Linux.IP_PKTOPTIONS)), "IP_PKTOPTIONS" },
        { unchecked((ulong)(Linux.IP_MTU)), "IP_MTU" },
        { unchecked((ulong)(Linux.SO_ORIGINAL_DST)), "SO_ORIGINAL_DST" },
    };

    // Go: sockOptNames[linux.SOL_SOCKET].
    internal static readonly ValueSet SockOptNames_SOL_SOCKET = new()
    {
        { unchecked((ulong)(Linux.SO_ERROR)), "SO_ERROR" },
        { unchecked((ulong)(Linux.SO_PEERCRED)), "SO_PEERCRED" },
        { unchecked((ulong)(Linux.SO_PASSCRED)), "SO_PASSCRED" },
        { unchecked((ulong)(Linux.SO_SNDBUF)), "SO_SNDBUF" },
        { unchecked((ulong)(Linux.SO_RCVBUF)), "SO_RCVBUF" },
        { unchecked((ulong)(Linux.SO_REUSEADDR)), "SO_REUSEADDR" },
        { unchecked((ulong)(Linux.SO_REUSEPORT)), "SO_REUSEPORT" },
        { unchecked((ulong)(Linux.SO_BINDTODEVICE)), "SO_BINDTODEVICE" },
        { unchecked((ulong)(Linux.SO_BROADCAST)), "SO_BROADCAST" },
        { unchecked((ulong)(Linux.SO_KEEPALIVE)), "SO_KEEPALIVE" },
        { unchecked((ulong)(Linux.SO_LINGER)), "SO_LINGER" },
        { unchecked((ulong)(Linux.SO_SNDTIMEO)), "SO_SNDTIMEO" },
        { unchecked((ulong)(Linux.SO_RCVTIMEO)), "SO_RCVTIMEO" },
        { unchecked((ulong)(Linux.SO_OOBINLINE)), "SO_OOBINLINE" },
        { unchecked((ulong)(Linux.SO_TIMESTAMP)), "SO_TIMESTAMP" },
        { unchecked((ulong)(Linux.SO_ACCEPTCONN)), "SO_ACCEPTCONN" },
    };

    // Go: sockOptNames[linux.SOL_TCP].
    internal static readonly ValueSet SockOptNames_SOL_TCP = new()
    {
        { unchecked((ulong)(Linux.TCP_NODELAY)), "TCP_NODELAY" },
        { unchecked((ulong)(Linux.TCP_CORK)), "TCP_CORK" },
        { unchecked((ulong)(Linux.TCP_QUICKACK)), "TCP_QUICKACK" },
        { unchecked((ulong)(Linux.TCP_MAXSEG)), "TCP_MAXSEG" },
        { unchecked((ulong)(Linux.TCP_KEEPIDLE)), "TCP_KEEPIDLE" },
        { unchecked((ulong)(Linux.TCP_KEEPINTVL)), "TCP_KEEPINTVL" },
        { unchecked((ulong)(Linux.TCP_USER_TIMEOUT)), "TCP_USER_TIMEOUT" },
        { unchecked((ulong)(Linux.TCP_INFO)), "TCP_INFO" },
        { unchecked((ulong)(Linux.TCP_CC_INFO)), "TCP_CC_INFO" },
        { unchecked((ulong)(Linux.TCP_NOTSENT_LOWAT)), "TCP_NOTSENT_LOWAT" },
        { unchecked((ulong)(Linux.TCP_ZEROCOPY_RECEIVE)), "TCP_ZEROCOPY_RECEIVE" },
        { unchecked((ulong)(Linux.TCP_CONGESTION)), "TCP_CONGESTION" },
        { unchecked((ulong)(Linux.TCP_LINGER2)), "TCP_LINGER2" },
        { unchecked((ulong)(Linux.TCP_DEFER_ACCEPT)), "TCP_DEFER_ACCEPT" },
        { unchecked((ulong)(Linux.TCP_REPAIR_OPTIONS)), "TCP_REPAIR_OPTIONS" },
        { unchecked((ulong)(Linux.TCP_INQ)), "TCP_INQ" },
        { unchecked((ulong)(Linux.TCP_FASTOPEN)), "TCP_FASTOPEN" },
        { unchecked((ulong)(Linux.TCP_FASTOPEN_CONNECT)), "TCP_FASTOPEN_CONNECT" },
        { unchecked((ulong)(Linux.TCP_FASTOPEN_KEY)), "TCP_FASTOPEN_KEY" },
        { unchecked((ulong)(Linux.TCP_FASTOPEN_NO_COOKIE)), "TCP_FASTOPEN_NO_COOKIE" },
        { unchecked((ulong)(Linux.TCP_KEEPCNT)), "TCP_KEEPCNT" },
        { unchecked((ulong)(Linux.TCP_QUEUE_SEQ)), "TCP_QUEUE_SEQ" },
        { unchecked((ulong)(Linux.TCP_REPAIR)), "TCP_REPAIR" },
        { unchecked((ulong)(Linux.TCP_REPAIR_QUEUE)), "TCP_REPAIR_QUEUE" },
        { unchecked((ulong)(Linux.TCP_REPAIR_WINDOW)), "TCP_REPAIR_WINDOW" },
        { unchecked((ulong)(Linux.TCP_SAVED_SYN)), "TCP_SAVED_SYN" },
        { unchecked((ulong)(Linux.TCP_SAVE_SYN)), "TCP_SAVE_SYN" },
        { unchecked((ulong)(Linux.TCP_SYNCNT)), "TCP_SYNCNT" },
        { unchecked((ulong)(Linux.TCP_THIN_DUPACK)), "TCP_THIN_DUPACK" },
        { unchecked((ulong)(Linux.TCP_THIN_LINEAR_TIMEOUTS)), "TCP_THIN_LINEAR_TIMEOUTS" },
        { unchecked((ulong)(Linux.TCP_TIMESTAMP)), "TCP_TIMESTAMP" },
        { unchecked((ulong)(Linux.TCP_ULP)), "TCP_ULP" },
        { unchecked((ulong)(Linux.TCP_WINDOW_CLAMP)), "TCP_WINDOW_CLAMP" },
    };

    // Go: sockOptNames[linux.SOL_IPV6].
    internal static readonly ValueSet SockOptNames_SOL_IPV6 = new()
    {
        { unchecked((ulong)(Linux.IPV6_V6ONLY)), "IPV6_V6ONLY" },
        { unchecked((ulong)(Linux.IPV6_PATHMTU)), "IPV6_PATHMTU" },
        { unchecked((ulong)(Linux.IPV6_TCLASS)), "IPV6_TCLASS" },
        { unchecked((ulong)(Linux.IPV6_ADD_MEMBERSHIP)), "IPV6_ADD_MEMBERSHIP" },
        { unchecked((ulong)(Linux.IPV6_DROP_MEMBERSHIP)), "IPV6_DROP_MEMBERSHIP" },
        { unchecked((ulong)(Linux.IPV6_IPSEC_POLICY)), "IPV6_IPSEC_POLICY" },
        { unchecked((ulong)(Linux.IPV6_JOIN_ANYCAST)), "IPV6_JOIN_ANYCAST" },
        { unchecked((ulong)(Linux.IPV6_LEAVE_ANYCAST)), "IPV6_LEAVE_ANYCAST" },
        { unchecked((ulong)(Linux.IPV6_PKTINFO)), "IPV6_PKTINFO" },
        { unchecked((ulong)(Linux.IPV6_ROUTER_ALERT)), "IPV6_ROUTER_ALERT" },
        { unchecked((ulong)(Linux.IPV6_XFRM_POLICY)), "IPV6_XFRM_POLICY" },
        { unchecked((ulong)(Linux.MCAST_BLOCK_SOURCE)), "MCAST_BLOCK_SOURCE" },
        { unchecked((ulong)(Linux.MCAST_JOIN_GROUP)), "MCAST_JOIN_GROUP" },
        { unchecked((ulong)(Linux.MCAST_JOIN_SOURCE_GROUP)), "MCAST_JOIN_SOURCE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_LEAVE_GROUP)), "MCAST_LEAVE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_LEAVE_SOURCE_GROUP)), "MCAST_LEAVE_SOURCE_GROUP" },
        { unchecked((ulong)(Linux.MCAST_UNBLOCK_SOURCE)), "MCAST_UNBLOCK_SOURCE" },
        { unchecked((ulong)(Linux.IPV6_2292DSTOPTS)), "IPV6_2292DSTOPTS" },
        { unchecked((ulong)(Linux.IPV6_2292HOPLIMIT)), "IPV6_2292HOPLIMIT" },
        { unchecked((ulong)(Linux.IPV6_2292HOPOPTS)), "IPV6_2292HOPOPTS" },
        { unchecked((ulong)(Linux.IPV6_2292PKTINFO)), "IPV6_2292PKTINFO" },
        { unchecked((ulong)(Linux.IPV6_2292PKTOPTIONS)), "IPV6_2292PKTOPTIONS" },
        { unchecked((ulong)(Linux.IPV6_2292RTHDR)), "IPV6_2292RTHDR" },
        { unchecked((ulong)(Linux.IPV6_ADDR_PREFERENCES)), "IPV6_ADDR_PREFERENCES" },
        { unchecked((ulong)(Linux.IPV6_AUTOFLOWLABEL)), "IPV6_AUTOFLOWLABEL" },
        { unchecked((ulong)(Linux.IPV6_DONTFRAG)), "IPV6_DONTFRAG" },
        { unchecked((ulong)(Linux.IPV6_DSTOPTS)), "IPV6_DSTOPTS" },
        { unchecked((ulong)(Linux.IPV6_FLOWINFO)), "IPV6_FLOWINFO" },
        { unchecked((ulong)(Linux.IPV6_FLOWINFO_SEND)), "IPV6_FLOWINFO_SEND" },
        { unchecked((ulong)(Linux.IPV6_FLOWLABEL_MGR)), "IPV6_FLOWLABEL_MGR" },
        { unchecked((ulong)(Linux.IPV6_FREEBIND)), "IPV6_FREEBIND" },
        { unchecked((ulong)(Linux.IPV6_HOPOPTS)), "IPV6_HOPOPTS" },
        { unchecked((ulong)(Linux.IPV6_MINHOPCOUNT)), "IPV6_MINHOPCOUNT" },
        { unchecked((ulong)(Linux.IPV6_MTU)), "IPV6_MTU" },
        { unchecked((ulong)(Linux.IPV6_MTU_DISCOVER)), "IPV6_MTU_DISCOVER" },
        { unchecked((ulong)(Linux.IPV6_MULTICAST_ALL)), "IPV6_MULTICAST_ALL" },
        { unchecked((ulong)(Linux.IPV6_MULTICAST_HOPS)), "IPV6_MULTICAST_HOPS" },
        { unchecked((ulong)(Linux.IPV6_MULTICAST_IF)), "IPV6_MULTICAST_IF" },
        { unchecked((ulong)(Linux.IPV6_MULTICAST_LOOP)), "IPV6_MULTICAST_LOOP" },
        { unchecked((ulong)(Linux.IPV6_RECVDSTOPTS)), "IPV6_RECVDSTOPTS" },
        { unchecked((ulong)(Linux.IPV6_RECVERR)), "IPV6_RECVERR" },
        { unchecked((ulong)(Linux.IPV6_RECVFRAGSIZE)), "IPV6_RECVFRAGSIZE" },
        { unchecked((ulong)(Linux.IPV6_RECVHOPLIMIT)), "IPV6_RECVHOPLIMIT" },
        { unchecked((ulong)(Linux.IPV6_RECVHOPOPTS)), "IPV6_RECVHOPOPTS" },
        { unchecked((ulong)(Linux.IPV6_RECVORIGDSTADDR)), "IPV6_RECVORIGDSTADDR" },
        { unchecked((ulong)(Linux.IPV6_RECVPATHMTU)), "IPV6_RECVPATHMTU" },
        { unchecked((ulong)(Linux.IPV6_RECVPKTINFO)), "IPV6_RECVPKTINFO" },
        { unchecked((ulong)(Linux.IPV6_RECVRTHDR)), "IPV6_RECVRTHDR" },
        { unchecked((ulong)(Linux.IPV6_RECVTCLASS)), "IPV6_RECVTCLASS" },
        { unchecked((ulong)(Linux.IPV6_RTHDR)), "IPV6_RTHDR" },
        { unchecked((ulong)(Linux.IPV6_RTHDRDSTOPTS)), "IPV6_RTHDRDSTOPTS" },
        { unchecked((ulong)(Linux.IPV6_TRANSPARENT)), "IPV6_TRANSPARENT" },
        { unchecked((ulong)(Linux.IPV6_UNICAST_HOPS)), "IPV6_UNICAST_HOPS" },
        { unchecked((ulong)(Linux.IPV6_UNICAST_IF)), "IPV6_UNICAST_IF" },
        { unchecked((ulong)(Linux.MCAST_MSFILTER)), "MCAST_MSFILTER" },
        { unchecked((ulong)(Linux.IPV6_ADDRFORM)), "IPV6_ADDRFORM" },
        { unchecked((ulong)(Linux.IP6T_SO_GET_INFO)), "IP6T_SO_GET_INFO" },
        { unchecked((ulong)(Linux.IP6T_SO_GET_ENTRIES)), "IP6T_SO_GET_ENTRIES" },
    };

    // Go: sockOptNames[linux.SOL_NETLINK].
    internal static readonly ValueSet SockOptNames_SOL_NETLINK = new()
    {
        { unchecked((ulong)(Linux.NETLINK_BROADCAST_ERROR)), "NETLINK_BROADCAST_ERROR" },
        { unchecked((ulong)(Linux.NETLINK_CAP_ACK)), "NETLINK_CAP_ACK" },
        { unchecked((ulong)(Linux.NETLINK_DUMP_STRICT_CHK)), "NETLINK_DUMP_STRICT_CHK" },
        { unchecked((ulong)(Linux.NETLINK_EXT_ACK)), "NETLINK_EXT_ACK" },
        { unchecked((ulong)(Linux.NETLINK_LIST_MEMBERSHIPS)), "NETLINK_LIST_MEMBERSHIPS" },
        { unchecked((ulong)(Linux.NETLINK_NO_ENOBUFS)), "NETLINK_NO_ENOBUFS" },
        { unchecked((ulong)(Linux.NETLINK_PKTINFO)), "NETLINK_PKTINFO" },
    };

    // Go: ItimerTypes.
    internal static readonly ValueSet ItimerTypes = new()
    {
        { unchecked((ulong)(Linux.ITIMER_REAL)), "ITIMER_REAL" },
        { unchecked((ulong)(Linux.ITIMER_VIRTUAL)), "ITIMER_VIRTUAL" },
        { unchecked((ulong)(Linux.ITIMER_PROF)), "ITIMER_PROF" },
    };
}
