// Port of runsc/boot/filter/config: config.go, config_main.go,
// config_amd64.go, config_arm64.go, config_cgo.go, config_profile.go,
// extra_filters.go, extra_filters_hostinet.go, nvproxy_stub_xplat.go, and
// config_precompiled.go. This is the default build: no instrumentation and
// no nvproxy tag, so the NVProxy filters throw as Go's stub panics. Go picks
// the architecture rules at build time; the port picks them from the host
// architecture, as the seccomp package does for its syscall numbers.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Gvx.Sentry.Platform;
using HostinetPkg = Gvx.Sentry.Socket.Hostinet.Hostinet;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using PcsValues = Gvx.Seccomp.PrecompiledSeccomp.Values;
using PlatformPkg = Gvx.Sentry.Platform.Platform;
using PluginPkg = Gvx.Sentry.Socket.Plugin.Plugin;
using RdmaproxyPkg = Gvx.Sentry.Devices.Rdmaproxy.Rdmaproxy;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;
using TpuproxyPkg = Gvx.Sentry.Devices.Tpuproxy.Tpuproxy;

namespace Gvx.Runsc.Boot.Filter.Config;

/// <summary>
/// The access to the host filesystem that the Sentry needs beyond I/O on
/// the host FDs it holds (Go: config.HostFSAccess). Each level allows all
/// that the level before it allows.
/// </summary>
public enum HostFSAccess : long
{
    /// <summary>The Sentry only does I/O on the host FDs that it holds.</summary>
    None,

    /// <summary>
    /// The Sentry can look up host files and read their metadata. It cannot
    /// create, rename, or remove a host file, or change its mode or owner.
    /// It can reopen a host file for writing and change extended attributes;
    /// a read-only host mount denies those.
    /// </summary>
    ReadOnly,

    /// <summary>The Sentry can also change the mode and the owner of a host file.</summary>
    ReadWriteExistingFiles,

    /// <summary>The Sentry can also create, rename, and remove host files and directories.</summary>
    ReadWrite,
}

/// <summary>Methods of <see cref="HostFSAccess"/>.</summary>
public static class HostFSAccessExtensions
{
    /// <summary>The name of the access level (Go: HostFSAccess.String).</summary>
    public static string String(this HostFSAccess a) => a switch
    {
        HostFSAccess.None => "none",
        HostFSAccess.ReadOnly => "readonly",
        HostFSAccess.ReadWriteExistingFiles => "readwriteexistingfiles",
        HostFSAccess.ReadWrite => "readwrite",
        _ => $"HostFSAccess({(long)a})",
    };
}

/// <summary>Seccomp filter related options (Go: config.Options). Copies share the reference fields, as Go's do.</summary>
public struct Options
{
    public ISeccompInfo Platform;
    public bool HostNetwork;
    public bool HostNetworkRawSockets;
    public HostFSAccess HostFS;
    public uint ProcSelfFD;
    public bool ProfileEnable;
    public bool NVProxy;
    public DriverCaps NVProxyCaps;
    public bool TPUProxy;
    public bool RDMAProxy;
    public uint ControllerFD;
    public bool CgoEnabled;
    public bool PluginNetwork;

    /// <summary>Go: precompiledseccomp.VarSyscallNumbers; null is Go's nil map.</summary>
    public Dictionary<string, ulong>? VendorSyscalls;

    /// <summary>
    /// A unique string for this set of options (Go: ConfigKey). It matches
    /// options at precompile time with the same options at runtime, so it
    /// covers every field that changes the rule structure but none known
    /// only at runtime, such as ControllerFD.
    /// </summary>
    public readonly string ConfigKey()
    {
        var sb = new StringBuilder();
        string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        sb.Append($"GOARCH={GoText.Quote(arch)} ");
        sb.Append($"Platform={GoText.Quote(Platform.ConfigKey())} ");
        sb.Append($"HostNetwork={B(HostNetwork)} ");
        sb.Append($"HostNetworkRawSockets={B(HostNetworkRawSockets)} ");
        sb.Append($"HostFS={HostFS.String()} ");
        sb.Append($"ProfileEnable={B(ProfileEnable)} ");
        sb.Append($"Instrumentation={B(Config.IsInstrumentationEnabled())} ");
        sb.Append($"NVProxy={B(NVProxy)} ");
        sb.Append($"NVProxyCaps={NVProxyCaps} ");
        sb.Append($"TPUProxy={B(TPUProxy)} ");
        sb.Append($"RDMAProxy={B(RDMAProxy)} ");
        sb.Append($"CgoEnabled={B(CgoEnabled)} ");
        sb.Append($"PluginNetwork={B(PluginNetwork)} ");
        sb.Append($"VendorSyscalls={GoText.Quote(PrecompiledSeccomp.Key(VendorSyscalls ?? []))} ");
        return sb.ToString().Trim();
    }

    private static string B(bool b) => b ? "true" : "false";

    /// <summary>The values that render the precompiled program (Go: Options.Vars).</summary>
    public readonly PcsValues Vars()
    {
        var vars = new PcsValues { [Config.ControllerFDVarName] = ControllerFD };
        if (HostFS != HostFSAccess.None)
        {
            vars[Config.ProcSelfFDVarName] = ProcSelfFD;
        }
        vars.SetUint64(Config.SelfPIDVarName, (ulong)Environment.ProcessId);
        if (Platform.Variables() is { } pv)
        {
            foreach (var (name, value) in pv)
            {
                vars[name] = value;
            }
        }
        PrecompiledSeccomp.SetVars(VendorSyscalls ?? [], vars);
        return vars;
    }
}

/// <summary>Package-level declarations of runsc/boot/filter/config.</summary>
public static class Config
{
    /// <summary>The variable name of <see cref="Options.ControllerFD"/> (Go: controllerFDVarName).</summary>
    public const string ControllerFDVarName = "controller_fd";

    /// <summary>The variable name of the current process ID (Go: selfPIDVarName).</summary>
    public const string SelfPIDVarName = "self_pid";

    /// <summary>The variable name of <see cref="Options.ProcSelfFD"/> (Go: procSelfFDVarName).</summary>
    public const string ProcSelfFDVarName = "proc_self_fd";

    private static readonly bool s_arm64 = RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

    // x/sys/unix values that pkg/abi/linux does not name the same way.
    private const ulong O_RDONLY = 0, O_ACCMODE = 3, O_CREAT = 0x40, O_TRUNC = 0x200, O_CLOEXEC = 0x80000;
    private const ulong O_LARGEFILE = 0; // x/sys/unix defines it as 0 on amd64 and arm64.
    private static readonly ulong s_oDirectory = s_arm64 ? 0x4000UL : 0x10000UL;
    private static readonly ulong s_oNofollow = s_arm64 ? 0x8000UL : 0x20000UL;
    private static readonly ulong s_oTmpfile = s_arm64 ? 0x404000UL : 0x410000UL;
    private const ulong F_GETFD = 1, F_GETFL = 3, F_SETFL = 4;
    private const ulong FALLOC_FL_KEEP_SIZE = 0x1, FALLOC_FL_PUNCH_HOLE = 0x2;
    private const ulong EFD_NONBLOCK = 0x800, EFD_CLOEXEC = 0x80000;
    private const ulong MAP_SHARED = 0x1, MAP_PRIVATE = 0x2, MAP_FIXED = 0x10, MAP_ANONYMOUS = 0x20;
    private const ulong MAP_NORESERVE = 0x4000, MAP_STACK = 0x20000;
    private const ulong PROT_NONE = 0, PROT_READ = 0x1, PROT_WRITE = 0x2;
    private const ulong PR_SET_VMA = 0x53564d41, PR_SET_VMA_ANON_NAME = 0;
    private const ulong MSG_PEEK = 0x2, MSG_TRUNC = 0x20, MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000;
    private const ulong SHUT_RD = 0, SHUT_WR = 1, SHUT_RDWR = 2;
    private const ulong SOL_SOCKET = 1, SO_TYPE = 3, SO_ERROR = 4, SO_SNDBUF = 7, SO_PASSCRED = 16, SO_PEERCRED = 17, SO_DOMAIN = 39;
    private const ulong AT_SYMLINK_NOFOLLOW = 0x100, AT_SYMLINK_FOLLOW = 0x400, AT_NO_AUTOMOUNT = 0x800, AT_EMPTY_PATH = 0x1000;
    private const ulong S_IFMT = 0xf000, S_IFREG = 0x8000, S_IFCHR = 0x2000;
    private const ulong SPLICE_F_NONBLOCK = 0x2;
    private const ulong CLOCK_THREAD_CPUTIME_ID = 3;
    private const ulong CLONE_VM = 0x100, CLONE_FS = 0x200, CLONE_FILES = 0x400, CLONE_SIGHAND = 0x800;
    private const ulong CLONE_THREAD = 0x10000, CLONE_SYSVSEM = 0x40000, CLONE_SETTLS = 0x80000;
    private const ulong CLONE_PARENT_SETTID = 0x100000, CLONE_CHILD_CLEARTID = 0x200000, CLONE_DETACHED = 0x400000;
    private const ulong AF_INET = 2, AF_INET6 = 10, AF_NETLINK = 16, SOCK_STREAM = 1, SOCK_RAW = 3, NETLINK_ROUTE = 0;
    private const ulong SIOCGIFCONF = 0x8912, SIOCETHTOOL = 0x8946, SIOCGIFFLAGS = 0x8913, SIOCGIFHWADDR = 0x8927;
    private const ulong SIOCGIFINDEX = 0x8933, SIOCGIFMTU = 0x8921, SIOCGIFNAME = 0x8910, SIOCGIFNETMASK = 0x891b;
    private const ulong SIOCGIFTXQLEN = 0x8942, TIOCOUTQ = 0x5411, TIOCINQ = 0x541b;

    // Go: fdbased.MaxMsgsPerRecv.
    private const ulong FdbasedMaxMsgsPerRecv = 8;

    // Go: vendorSyscalls and vendorSyscallSetsToPrecompile, both empty.
    private static readonly VarSyscall[] s_vendorSyscalls = [];
    private static readonly string[][] s_vendorSyscallSetsToPrecompile = [];

    // Go: allowedSyscalls. Rules is copied before every use.
    private static readonly SyscallRules s_allowedSyscalls = MakeAllowedSyscalls();

    /// <summary>The syscalls the Sentry makes on every configuration (Go: allowedSyscalls).</summary>
    internal static SyscallRules AllowedSyscalls => s_allowedSyscalls;

    private static PerArg Ioctl(ulong cmd) => new(new NonNegativeFD(), new EqualTo(cmd), new AnyValue());

    private static PerArg MmapFlags(ulong flags) => new(new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(flags));

    private static PerArg SockOpt(ulong name) => new(new AnyValue(), new EqualTo(SOL_SOCKET), new EqualTo(name));

    private static SyscallRules MakeAllowedSyscalls()
    {
        var s = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.ClockGettime] = new MatchAll(),
            [(ulong)Sysno.Close] = new MatchAll(),
            [(ulong)Sysno.Dup] = new MatchAll(),
            [(ulong)Sysno.Dup3] = new PerArg(new AnyValue(), new AnyValue(), new EqualTo(O_CLOEXEC)),
            [(ulong)Sysno.EpollCreate1] = new MatchAll(),
            [(ulong)Sysno.EpollCtl] = new MatchAll(),
            [(ulong)Sysno.EpollPwait] = new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(0)),
            // eventfd2(2) must create an empty counter, with one of these flag
            // values: 0 or EFD_NONBLOCK from gVisor code, or
            // EFD_CLOEXEC|EFD_NONBLOCK from the Go runtime network poller.
            [(ulong)Sysno.Eventfd2] = new Or(
                new PerArg(new EqualTo(0) /* initval */, new EqualTo(0) /* flags */),
                new PerArg(new EqualTo(0), new EqualTo(EFD_NONBLOCK)),
                new PerArg(new EqualTo(0), new EqualTo(EFD_CLOEXEC | EFD_NONBLOCK))),
            [(ulong)Sysno.Exit] = new MatchAll(),
            [(ulong)Sysno.ExitGroup] = new MatchAll(),
            [(ulong)Sysno.Fallocate] = new Or(
                new PerArg(new AnyValue() /* fd */, new EqualTo(0) /* mode */),
                new PerArg(new AnyValue(), new EqualTo(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE))),
            [(ulong)Sysno.Fcntl] = new Or(
                new PerArg(new AnyValue(), new EqualTo(F_GETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_SETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_GETFD))),
            [(ulong)Sysno.Fstat] = new MatchAll(),
            [(ulong)Sysno.Fstatfs] = new PerArg(new NonNegativeFD(), new AnyValue()),
            [(ulong)Sysno.Fsync] = new MatchAll(),
            [(ulong)Sysno.Fdatasync] = new MatchAll(),
            [(ulong)Sysno.Ftruncate] = new MatchAll(),
            [(ulong)Sysno.Futex] = new PerArg(
                new AnyValue(),
                // Allow any combination of FUTEX_{WAIT,WAKE,PRIVATE_FLAG}, but
                // no other. Non-private variants are included for flipcall.
                SeccompPkg.BitsAllowlist((ulong)(Linux.FUTEX_WAIT | Linux.FUTEX_WAKE | Linux.FUTEX_PRIVATE_FLAG))),
            // getcpu is used by some versions of the Go runtime and by the
            // hostcpu package on arm64.
            [(ulong)Sysno.Getcpu] = new PerArg(new AnyValue(), new EqualTo(0), new EqualTo(0)),
            [(ulong)Sysno.Getpid] = new MatchAll(),
            [(ulong)Sysno.Getrandom] = new MatchAll(),
            [(ulong)Sysno.Getsockopt] = new Or(
                SockOpt(SO_DOMAIN),
                SockOpt(SO_TYPE),
                SockOpt(SO_ERROR),
                SockOpt(SO_SNDBUF),
                SockOpt(SO_PASSCRED)),
            [(ulong)Sysno.Gettid] = new MatchAll(),
            [(ulong)Sysno.Gettimeofday] = new MatchAll(),
            [(ulong)Sysno.Ioctl] = new Or(
                // Needed for host FDs.
                Ioctl((ulong)Linux.FIONREAD),
                // Needed for terminal support: only termios and winsize.
                Ioctl((ulong)Linux.TCGETS),
                Ioctl((ulong)Linux.TCSETS),
                Ioctl((ulong)Linux.TCSETSF),
                Ioctl((ulong)Linux.TCSETSW),
                Ioctl((ulong)Linux.TCGETS2),
                Ioctl((ulong)Linux.TCSETS2),
                Ioctl((ulong)Linux.TCSETSF2),
                Ioctl((ulong)Linux.TCSETSW2),
                Ioctl((ulong)Linux.TIOCSWINSZ),
                Ioctl((ulong)Linux.TIOCGWINSZ)),
            [(ulong)Sysno.IoSetup] = new MatchAll(),
            [(ulong)Sysno.IoDestroy] = new MatchAll(),
            [(ulong)Sysno.IoGetevents] = new MatchAll(),
            [(ulong)Sysno.IoSubmit] = new MatchAll(),
            [(ulong)Sysno.Lseek] = new MatchAll(),
            [(ulong)Sysno.Madvise] = new MatchAll(),
            [(ulong)Sysno.Membarrier] = new PerArg(new EqualTo((ulong)Linux.MEMBARRIER_CMD_GLOBAL), new EqualTo(0)),
            [(ulong)Sysno.MemfdCreate] = new PerArg(new AnyValue() /* name */, new EqualTo(0) /* flags */),
            [(ulong)Sysno.Mincore] = new MatchAll(),
            [(ulong)Sysno.Mlock] = new MatchAll(),
            [(ulong)Sysno.Mmap] = new Or(
                MmapFlags(MAP_SHARED),
                MmapFlags(MAP_SHARED | MAP_FIXED),
                MmapFlags(MAP_PRIVATE),
                MmapFlags(MAP_PRIVATE | MAP_ANONYMOUS),
                MmapFlags(MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK),
                MmapFlags(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE),
                new PerArg(new AnyValue(), new AnyValue(), new EqualTo(PROT_WRITE | PROT_READ), new EqualTo(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED)),
                // Used by vdso getrandom().
                new PerArg(new AnyValue(), new AnyValue(), new EqualTo(PROT_WRITE | PROT_READ), new EqualTo((ulong)Linux.MAP_DROPPABLE | MAP_ANONYMOUS))),
            [(ulong)Sysno.Mprotect] = new MatchAll(),
            [(ulong)Sysno.Munlock] = new MatchAll(),
            [(ulong)Sysno.Munmap] = new MatchAll(),
            [(ulong)Sysno.Nanosleep] = new MatchAll(),
            [(ulong)Sysno.Ppoll] = new MatchAll(),
            [(ulong)Sysno.Prctl] = new PerArg(
                new EqualTo(PR_SET_VMA),
                new EqualTo(PR_SET_VMA_ANON_NAME),
                new AnyValue(),
                new AnyValue(),
                new AnyValue()),
            [(ulong)Sysno.Pread64] = new MatchAll(),
            [(ulong)Sysno.Preadv2] = new MatchAll(),
            [(ulong)Sysno.Pwrite64] = new MatchAll(),
            [(ulong)Sysno.Pwritev2] = new MatchAll(),
            [(ulong)Sysno.Read] = new MatchAll(),
            [(ulong)Sysno.Readv] = new MatchAll(), // Used by TAP/TUN fdbased links.
            [(ulong)Sysno.Recvmsg] = new Or(
                new PerArg(new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT | MSG_TRUNC)),
                new PerArg(new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT | MSG_TRUNC | MSG_PEEK))),
            [(ulong)Sysno.Recvmmsg] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new EqualTo(FdbasedMaxMsgsPerRecv),
                new EqualTo(MSG_DONTWAIT),
                new EqualTo(0)),
            [(ulong)Sysno.Sendmmsg] = new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT)),
            [(ulong)Sysno.RestartSyscall] = new MatchAll(),
            [(ulong)Sysno.RtSigaction] = new MatchAll(),
            [(ulong)Sysno.RtSigprocmask] = new MatchAll(),
            [(ulong)Sysno.RtSigreturn] = new MatchAll(),
            [(ulong)Sysno.SchedYield] = new MatchAll(),
            [(ulong)Sysno.Sendmsg] = new PerArg(new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT | MSG_NOSIGNAL)),
            [(ulong)Sysno.Shutdown] = new Or(
                // Used by fs/host to shutdown host sockets.
                new PerArg(new AnyValue(), new EqualTo(SHUT_RD)),
                new PerArg(new AnyValue(), new EqualTo(SHUT_WR)),
                // Used by unet to shutdown connections.
                new PerArg(new AnyValue(), new EqualTo(SHUT_RDWR))),
            [(ulong)Sysno.Sigaltstack] = new MatchAll(),
            [(ulong)Sysno.Statx] = new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                SeccompPkg.MaskedEqual(AT_EMPTY_PATH, AT_EMPTY_PATH)),
            [(ulong)Sysno.Tee] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new EqualTo(1), /* len */
                new EqualTo(SPLICE_F_NONBLOCK)), /* flags */
            [(ulong)Sysno.Utimensat] = new PerArg(
                new AnyValue(),
                new EqualTo(0), /* null pathname */
                new AnyValue(),
                new EqualTo(0)), /* flags */
            [(ulong)Sysno.Write] = new MatchAll(),
            // For rawfile.NonBlockingWriteIovec.
            [(ulong)Sysno.Writev] = new PerArg(new AnyValue(), new AnyValue(), new GreaterThan(0)),
        });
        if (s_arm64)
        {
            // config_arm64.go.
            s.Set((ulong)Sysno.Clone, new PerArg(
                new EqualTo(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM | CLONE_THREAD),
                new AnyValue(), // newsp
                // These arguments are left uninitialized by the Go runtime,
                // so they may be anything (and are unused by the host).
                new AnyValue(), // parent_tidptr
                new AnyValue(), // tls
                new AnyValue())); // child_tidptr
        }
        else
        {
            // config_amd64.go.
            s.Set((ulong)Sysno.Clone, new PerArg(
                // parent_tidptr and child_tidptr are always 0 because neither
                // CLONE_PARENT_SETTID nor CLONE_CHILD_SETTID are used.
                new EqualTo(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SETTLS | CLONE_SIGHAND | CLONE_SYSVSEM | CLONE_THREAD),
                new AnyValue(), // newsp
                new EqualTo(0), // parent_tidptr
                new EqualTo(0), // child_tidptr
                new AnyValue())); // tls
        }
        return s;
    }

    /// <summary>The control server's accept, listen, and peer credential syscalls (Go: controlServerFilters).</summary>
    internal static SyscallRules ControlServerFilters(uint fd) => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Accept4] = new PerArg(new EqualTo(fd)),
        [(ulong)Sysno.Listen] = new PerArg(new EqualTo(fd), new EqualTo(16 /* unet.backlog */)),
        [(ulong)Sysno.Getsockopt] = new PerArg(new AnyValue(), new EqualTo(SOL_SOCKET), new EqualTo(SO_PEERCRED)),
    });

    /// <summary>The syscall filters that depend on the process's PID (Go: selfPIDFilters).</summary>
    internal static SyscallRules SelfPIDFilters(ulong pid) => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Tgkill] = new PerArg(new EqualTo(pid)),
    });

    /// <summary>The timer syscalls of the Go runtime's CPU profiler (Go: cpuProfilerFilters).</summary>
    internal static SyscallRules CpuProfilerFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Setitimer] = new MatchAll(),
        [(ulong)Sysno.TimerCreate] = new PerArg(
            new EqualTo(CLOCK_THREAD_CPUTIME_ID), /* which */
            new AnyValue(), /* sevp */
            new AnyValue()), /* timerid */
        [(ulong)Sysno.TimerDelete] = new MatchAll(),
        [(ulong)Sysno.TimerSettime] = new PerArg(
            new AnyValue(), /* timerid */
            new EqualTo(0), /* flags */
            new AnyValue(), /* new_value */
            new EqualTo(0)), /* old_value */
    });

    /// <summary>The extra syscalls of runtime/pprof (Go: profileFilters).</summary>
    internal static SyscallRules ProfileFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Openat] = new PerArg(
            new AnyValue(),
            new AnyValue(),
            new EqualTo(O_RDONLY | O_LARGEFILE | O_CLOEXEC)),
    });

    /// <summary>The rules instrumented builds need; none in this build (Go: instrumentationFilters).</summary>
    internal static SyscallRules InstrumentationFilters() => new();

    // Go: isInstrumentationEnabled.
    internal static bool IsInstrumentationEnabled() => InstrumentationFilters().Size() > 0;

    /// <summary>The extra rules a cgo build needs (Go: cgoFilters).</summary>
    internal static SyscallRules CgoFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        // musl pthread_create uses legacy clone with TID pointers, unlike the
        // Go runtime's clone call. Keep this exact thread-only flag set in the
        // cgo policy; it cannot create a process or a new namespace.
        [(ulong)Sysno.Clone] = new PerArg(
            new EqualTo(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM |
                CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID | CLONE_DETACHED),
            new AnyValue(), // stack
            new AnyValue(), // parent_tid
            new AnyValue(), // child_tid (amd64), tls (arm64)
            new AnyValue()), // tls (amd64), child_tid (arm64)
        [(ulong)Sysno.Mmap] = new Or(
            new PerArg(new AnyValue(), new AnyValue(), new EqualTo(PROT_NONE), new EqualTo(MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE)),
            new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK))),
        // clone3 is invoked by _cgo_sys_thread_start when cgo is imported.
        // The filter cannot return ENOSYS, so these three stay open.
        [(ulong)Sysno.SetRobustList] = new MatchAll(),
        [(ulong)Sysno.Clone3] = new MatchAll(),
        [(ulong)Sysno.Rseq] = new MatchAll(),
    });

    /// <summary>The NVProxy filters; this build has no nvproxy tag, so it throws as Go's stub panics.</summary>
    internal static SyscallRules NvproxyFilters(DriverCaps caps) =>
        throw new InvalidOperationException("runsc/boot/filter/config: NVProxy filters require building with -tags nvproxy");

    /// <summary>The syscalls of sentry/socket/hostinet (Go: hostInetFilters).</summary>
    internal static SyscallRules HostInetFilters(bool allowRawSockets)
    {
        var rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Accept4] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo((ulong)(Linux.SOCK_NONBLOCK | Linux.SOCK_CLOEXEC))),
            [(ulong)Sysno.Bind] = new MatchAll(),
            [(ulong)Sysno.Connect] = new MatchAll(),
            [(ulong)Sysno.Getpeername] = new MatchAll(),
            [(ulong)Sysno.Getsockname] = new MatchAll(),
            [(ulong)Sysno.Ioctl] = new Or(
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFCONF)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCETHTOOL)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFFLAGS)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFHWADDR)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFINDEX)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFMTU)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFNAME)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFNETMASK)),
                new PerArg(new NonNegativeFD(), new EqualTo(SIOCGIFTXQLEN)),
                new PerArg(new NonNegativeFD(), new EqualTo(TIOCOUTQ)),
                new PerArg(new NonNegativeFD(), new EqualTo(TIOCINQ))),
            [(ulong)Sysno.Listen] = new MatchAll(),
            [(ulong)Sysno.Readv] = new MatchAll(),
            [(ulong)Sysno.Recvfrom] = new MatchAll(),
            [(ulong)Sysno.Recvmsg] = new MatchAll(),
            [(ulong)Sysno.Sendmsg] = new MatchAll(),
            [(ulong)Sysno.Sendto] = new MatchAll(),
            [(ulong)Sysno.Shutdown] = new Or(
                new PerArg(new AnyValue(), new EqualTo(SHUT_RD)),
                new PerArg(new AnyValue(), new EqualTo(SHUT_WR)),
                new PerArg(new AnyValue(), new EqualTo(SHUT_RDWR))),
            [(ulong)Sysno.Writev] = new MatchAll(),
        });

        // Need NETLINK_ROUTE and stream sockets to query host interfaces and
        // routes.
        var socketRules = new List<ISyscallRule>
        {
            new PerArg(new EqualTo(AF_NETLINK), new EqualTo(SOCK_RAW | O_CLOEXEC), new EqualTo(NETLINK_ROUTE)),
            new PerArg(new EqualTo(AF_INET), new EqualTo(SOCK_STREAM), new EqualTo(0)),
            new PerArg(new EqualTo(AF_INET6), new EqualTo(SOCK_STREAM), new EqualTo(0)),
        };

        // Rules for socket creation from hostinet's supported socket types.
        var stypes = allowRawSockets
            ? HostinetPkg.AllowedSocketTypes.Concat(HostinetPkg.AllowedRawSocketTypes)
            : HostinetPkg.AllowedSocketTypes;
        foreach (var sock in stypes)
        {
            var rule = new PerArg(
                new EqualTo((ulong)sock.Family),
                // We always set SOCK_NONBLOCK and SOCK_CLOEXEC.
                new EqualTo((ulong)(sock.Type | Linux.SOCK_NONBLOCK | Linux.SOCK_CLOEXEC)),
                // Match specific protocol by default.
                new EqualTo((ulong)sock.Protocol));
            if (sock.Protocol == HostinetPkg.AllowAllProtocols)
            {
                rule[2] = new AnyValue();
            }
            socketRules.Add(rule);
        }
        rules.Set((ulong)Sysno.Socket, new Or([.. socketRules]));

        // Rules for socket options from hostinet's supported options.
        foreach (var opt in HostinetPkg.SockOpts)
        {
            if (opt.AllowGet)
            {
                rules.Add((ulong)Sysno.Getsockopt, new PerArg(
                    new AnyValue(),
                    new EqualTo(opt.Level),
                    new EqualTo(opt.Name)));
            }
            if (opt.AllowSet)
            {
                if (opt.Size > 0)
                {
                    rules.Add((ulong)Sysno.Setsockopt, new PerArg(
                        new AnyValue(),
                        new EqualTo(opt.Level),
                        new EqualTo(opt.Name),
                        new AnyValue(),
                        new EqualTo(opt.Size)));
                }
                else
                {
                    rules.Add((ulong)Sysno.Setsockopt, new PerArg(
                        new AnyValue(),
                        new EqualTo(opt.Level),
                        new EqualTo(opt.Name)));
                }
            }
        }
        return rules;
    }

    /// <summary>
    /// The syscalls directfs needs for the given access to the host
    /// filesystem (Go: hostFilesystemFilters). Negative FDs (AT_FDCWD,
    /// invalid numbers) are denied wherever possible.
    /// </summary>
    internal static SyscallRules HostFilesystemFilters(HostFSAccess access, PcsValues vars)
    {
        // The directory FD through which directfs reopens host FDs by
        // following their magic links.
        ulong procSelfFD = vars.Get(ProcSelfFDVarName);
        // Below ReadWrite, openat(2) on a directory FD can only look up a
        // file that exists.
        IValueMatcher openChildFlags = SeccompPkg.MaskedEqual(
            O_ACCMODE | O_CREAT | O_TRUNC | (s_oTmpfile & ~s_oDirectory) | s_oNofollow,
            O_RDONLY | s_oNofollow);
        if (access >= HostFSAccess.ReadWrite)
        {
            openChildFlags = SeccompPkg.MaskedEqual(s_oNofollow, s_oNofollow);
        }
        var rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Getdents64] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Openat] = new Or(
                new PerArg(new NonNegativeFD(), new AnyValue(), openChildFlags, new AnyValue()),
                // Magic links must be followed to reopen host FDs; nothing is
                // created through them. The access mode is not restricted.
                new PerArg(
                    new EqualTo(procSelfFD),
                    new AnyValue(),
                    SeccompPkg.MaskedEqual(O_CREAT | (s_oTmpfile & ~s_oDirectory), 0),
                    new AnyValue())),
            [(ulong)Sysno.Readlinkat] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Statx] = new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                new EqualTo(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT)),
            [(ulong)Sysno.Newfstatat] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Fgetxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Flistxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Fremovexattr] = new PerArg(new NonNegativeFD(), new AnyValue()),
            [(ulong)Sysno.Fsetxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue()),
        });
        if (access < HostFSAccess.ReadWriteExistingFiles)
        {
            return rules;
        }
        rules.Merge(new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.Fchownat] = new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)),
            [(ulong)Sysno.Fchmod] = new PerArg(new NonNegativeFD(), new AnyValue()),
            [(ulong)Sysno.Fchmodat] = new PerArg(new EqualTo(procSelfFD), new AnyValue(), new AnyValue()),
        }));
        if (access < HostFSAccess.ReadWrite)
        {
            return rules;
        }
        return rules.Merge(new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            // Directfs gives a path to utimensat(2) only for a symlink.
            [(ulong)Sysno.Utimensat] = new PerArg(new EqualTo(procSelfFD), new AnyValue(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Unlinkat] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue()),
            [(ulong)Sysno.Linkat] = new PerArg(
                new EqualTo(procSelfFD),
                new AnyValue(),
                new NonNegativeFD(),
                new AnyValue(),
                new EqualTo(AT_SYMLINK_FOLLOW)),
            [(ulong)Sysno.Mkdirat] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue()),
            // Allow creating only regular files and (0, 0) character device
            // whiteouts.
            [(ulong)Sysno.Mknodat] = new Or(
                new PerArg(new NonNegativeFD(), new AnyValue(), SeccompPkg.MaskedEqual(S_IFMT, S_IFREG), new EqualTo(0)),
                new PerArg(new NonNegativeFD(), new AnyValue(), SeccompPkg.MaskedEqual(S_IFMT, S_IFCHR), new EqualTo(0))),
            [(ulong)Sysno.Symlinkat] = new PerArg(new AnyValue(), new NonNegativeFD(), new AnyValue()),
            [(ulong)Sysno.Renameat2] = new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                new NonNegativeFD(),
                new AnyValue(),
                new AnyValue()),
        }));
    }

    /// <summary>The syscalls that most workloads make often (Go: archSpecificHotSyscalls).</summary>
    internal static ulong[] ArchSpecificHotSyscalls() => s_arm64
        ? []
        :
        [
            (ulong)Sysno.Nanosleep, // Used a bunch
            (ulong)Sysno.Sendmmsg, // Used by network workloads
            (ulong)Sysno.Fstat, // Used for file I/O
            (ulong)Sysno.Ppoll, // Used in general for I/O
            (ulong)Sysno.EpollWait, // Same
        ];

    /// <summary>The vendor-specific syscalls the host may support (Go: HostVendorSyscalls).</summary>
    public static Dictionary<string, ulong> HostVendorSyscalls() => PrecompiledSeccomp.HostSupportedVariableSyscallNumbers(s_vendorSyscalls);

    /// <summary>Warnings to display to the user for the given options (Go: Warnings).</summary>
    public static string[] Warnings(Options opt)
    {
        var warnings = new List<string>();
        if (opt.HostNetwork)
        {
            warnings.Add(opt.HostNetworkRawSockets
                ? "host networking (with raw sockets) enabled: syscall filters less restrictive!"
                : "host networking enabled: syscall filters less restrictive!");
        }
        if (opt.ProfileEnable)
        {
            warnings.Add("profile enabled: syscall filters less restrictive!");
        }
        if (opt.HostFS != HostFSAccess.None)
        {
            warnings.Add("host filesystem enabled: syscall filters less restrictive!");
        }
        if (IsInstrumentationEnabled())
        {
            warnings.Add("instrumentation enabled: syscall filters less restrictive!");
        }
        if (opt.NVProxy)
        {
            warnings.Add("Nvidia GPU driver proxy enabled: syscall filters less restrictive!");
        }
        if (opt.TPUProxy)
        {
            warnings.Add("TPU device proxy enabled: syscall filters less restrictive!");
        }
        if (opt.RDMAProxy)
        {
            warnings.Add("RDMA device proxy enabled: syscall filters less restrictive!");
        }
        if (opt.CgoEnabled)
        {
            warnings.Add("CGO enabled: syscall filters less restrictive!");
        }
        if (opt.PluginNetwork)
        {
            warnings.Add("plugin network stack enabled: syscall filters less restrictive!");
        }
        return [.. warnings];
    }

    /// <summary>The seccomp rules and deny rules for the Sentry (Go: Rules).</summary>
    public static (SyscallRules Rules, SyscallRules DenyRules) Rules(Options opt) => RulesWith(opt, opt.Vars());

    /// <summary>
    /// The rules and deny rules for the Sentry, with vars overriding the
    /// variables defined during precompilation (Go: rules).
    /// </summary>
    public static (SyscallRules Rules, SyscallRules DenyRules) RulesWith(Options opt, PcsValues vars)
    {
        var s = s_allowedSyscalls.Copy();
        s.Merge(SelfPIDFilters(vars.GetUint64(SelfPIDVarName)));
        s.Merge(ControlServerFilters(vars.Get(ControllerFDVarName)));
        s.Merge(PrecompiledSeccomp.VarSyscallRules(s_vendorSyscalls, opt.VendorSyscalls ?? [], vars));

        // Filters for -race and -msan builds; empty here.
        s.Merge(InstrumentationFilters());

        if (opt.HostNetwork)
        {
            s.Merge(HostInetFilters(opt.HostNetworkRawSockets));
        }
        if (opt.ProfileEnable)
        {
            s.Merge(ProfileFilters());
            s.Merge(CpuProfilerFilters());
        }
        if (opt.HostFS != HostFSAccess.None)
        {
            s.Merge(HostFilesystemFilters(opt.HostFS, vars));
        }
        if (opt.NVProxy)
        {
            s.Merge(NvproxyFilters(opt.NVProxyCaps));
        }
        if (opt.TPUProxy)
        {
            s.Merge(TpuproxyPkg.Filters());
        }
        if (opt.RDMAProxy)
        {
            s.Merge(RdmaproxyPkg.Filters());
        }
        if (opt.CgoEnabled)
        {
            s.Merge(CgoFilters());
        }
        if (opt.PluginNetwork)
        {
            s.Merge(PluginPkg.SeccompFilters());
        }

        s.Merge(opt.Platform.SyscallFilters(vars));
        return (s, SeccompPkg.DenyNewExecMappings);
    }

    /// <summary>The seccomp program options for the filter (Go: SeccompOptions).</summary>
    public static ProgramOptions SeccompOptions(Options opt)
    {
        // futex(2) is the most frequent syscall of the Sentry on every
        // platform. Then come the platform's hot syscalls, then a few that
        // workloads in general make often.
        var hot = new List<ulong> { (ulong)Sysno.Futex };
        hot.AddRange(opt.Platform.HottestSyscalls() ?? []);
        hot.AddRange(ArchSpecificHotSyscalls());
        var seen = new HashSet<ulong>(hot.Count);
        var unique = new List<ulong>(hot.Count);
        foreach (ulong sysno in hot)
        {
            if (seen.Add(sysno))
            {
                unique.Add(sysno);
            }
        }
        return new ProgramOptions { HotSyscalls = [.. unique] };
    }

    /// <summary>The seccomp information of every registered platform (Go: allPrecompiledPlatforms).</summary>
    public static ISeccompInfo[] AllPrecompiledPlatforms()
    {
        var infos = new List<ISeccompInfo>();
        foreach (string name in PlatformPkg.List())
        {
            if (PlatformPkg.Lookup(name, out var constructor) is { } err)
            {
                throw new InvalidOperationException($"cannot lookup platform {GoText.Quote(name)}: {err.Message}", err);
            }
            infos.AddRange(constructor!.PrecompiledSeccompInfo());
        }
        return [.. infos];
    }

    /// <summary>The options to precompile seccomp filters for (Go: optionsToPrecompile).</summary>
    public static List<Options> OptionsToPrecompile() => OptionsToPrecompile(AllPrecompiledPlatforms());

    /// <summary>
    /// The options to precompile for the given platforms, in Go's order.
    /// Go reads the platforms from its registry, which holds engines the
    /// port lacks (kvm, slimvm), so callers can name them.
    /// </summary>
    public static List<Options> OptionsToPrecompile(IReadOnlyList<ISeccompInfo> platforms)
    {
        var opts = new List<Options> { default };
        Func<Options, IEnumerable<Options>>[] fns =
        [
            // Expand all platforms.
            opt => platforms.Select(p => opt with { Platform = p }),
            // Precompile various networking options.
            opt =>
            [
                opt with { HostNetwork = false, HostNetworkRawSockets = false },
                opt with { HostNetwork = true, HostNetworkRawSockets = false },
                opt with { HostNetwork = true, HostNetworkRawSockets = true },
            ],
            // Precompile options for each level of host filesystem access.
            opt =>
            [
                opt with { HostFS = HostFSAccess.ReadWrite },
                opt with { HostFS = HostFSAccess.ReadWriteExistingFiles },
                opt with { HostFS = HostFSAccess.ReadOnly },
                opt with { HostFS = HostFSAccess.None },
            ],
            // Expand NVProxy and its popular capability sets.
            opt => new[] { opt with { NVProxy = false } }
                .Concat(Nvconf.PopularCapabilitySets().Select(caps => opt with { NVProxy = true, NVProxyCaps = caps })),
            // Expand TPUProxy vs not.
            opt => [opt with { TPUProxy = true }, opt with { TPUProxy = false }],
            // Expand RDMAProxy vs not.
            opt => [opt with { RDMAProxy = true }, opt with { RDMAProxy = false }],
            // Expand the sets of vendor syscalls that may be available.
            opt => new[] { opt with { VendorSyscalls = null } }
                .Concat(s_vendorSyscallSetsToPrecompile.Select(names => opt with { VendorSyscalls = PrecompiledSeccomp.PrecompileSyscallNumbers(names) })),
            // A device proxy opens host device files for writing on a
            // directory FD. Of the directfs levels, only ReadWrite allows it.
            opt => opt.HostFS != HostFSAccess.None && opt.HostFS != HostFSAccess.ReadWrite && (opt.NVProxy || opt.TPUProxy || opt.RDMAProxy)
                ? []
                : [opt],
        ];
        foreach (var fn in fns)
        {
            var newOpts = new List<Options>();
            foreach (var opt in opts)
            {
                newOpts.AddRange(fn(opt));
            }
            opts = newOpts;
        }
        return opts;
    }

    /// <summary>The seccomp programs to precompile (Go: PrecompiledPrograms).</summary>
    public static PcsProgram[] PrecompiledPrograms() => PrecompiledPrograms(OptionsToPrecompile(), PrecompiledSeccomp.Parallelism());

    internal static PcsProgram[] PrecompiledPrograms(List<Options> opts, int parallelism)
    {
        var programs = new PcsProgram[opts.Count];
        Parallel.For(0, opts.Count, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, parallelism) }, i =>
        {
            var opt = opts[i];
            string[] varNames = [.. opt.Vars().Keys];
            try
            {
                programs[i] = PrecompiledSeccomp.Precompile(opt.ConfigKey(), varNames, vars =>
                {
                    var seccompOpts = SeccompOptions(opt);
                    var (rules, denyRules) = RulesWith(opt, vars);
                    return new SeccompProgram
                    {
                        RuleSets =
                        [
                            new RuleSet { Rules = denyRules.Copy() },
                            new RuleSet { Rules = rules.Copy(), Action = SeccompAction.Allow },
                        ],
                        Options = seccompOpts,
                    };
                });
            }
            catch (SeccompException e)
            {
                throw new SeccompException($"cannot precompile seccomp program for options {opt.ConfigKey()}: {e.Message}", e);
            }
        });
        return programs;
    }
}
