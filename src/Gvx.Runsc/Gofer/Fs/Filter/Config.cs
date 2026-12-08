// Port of runsc/gofer/fs/filter/config: config.go, config_main.go,
// config_amd64.go, config_arm64.go, and config_precompiled.go. Go picks the
// architecture rules at build time; the port picks them from the host
// architecture, as the seccomp package does for its syscall numbers.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using GoferFilter = Gvx.Runsc.Gofer.Filter.Filter;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using PcsValues = Gvx.Seccomp.PrecompiledSeccomp.Values;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Runsc.Gofer.Fs.Filter.Config;

/// <summary>
/// The host filesystem syscalls that the gofer can make in addition to the
/// ones every gofer can make (Go: config.HostFSAccess). Every gofer can
/// open, create, read and write host files, and can change their extended
/// attributes by path, so no level makes the host filesystem read-only for
/// the gofer. Each level allows all that the level before it allows.
/// </summary>
public enum HostFSAccess : long
{
    /// <summary>No more syscalls; enough when the Sentry uses directfs for every mount.</summary>
    None,

    /// <summary>
    /// Also list directories, read symlinks and metadata, and set the size
    /// of a file. Enough when every connection is read-only.
    /// </summary>
    ReadOnly,

    /// <summary>
    /// Also change metadata and allocate space. Enough when the root of
    /// every writable connection is neither a directory nor a symlink.
    /// </summary>
    ReadWriteExistingFiles,

    /// <summary>Also make directories, symlinks, hard links and whiteouts, and rename and remove files.</summary>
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
public struct Options : Gofer.Filter.IConfigOptions
{
    public bool UDSOpenEnabled;
    public bool UDSCreateEnabled;
    public bool ProfileEnabled;
    public HostFSAccess HostFS;
    public uint ProcSelfFD;
    public bool CgoEnabled;

    /// <summary>Go: precompiledseccomp.VarSyscallNumbers; null is Go's nil map.</summary>
    public Dictionary<string, ulong>? VendorSyscalls;

    /// <summary>Rules from registered extensions.</summary>
    public SyscallRules[]? ExtraRules;

    /// <summary>
    /// A unique string for this set of options (Go: ConfigKey). It matches
    /// options at precompile time with the same options at runtime, so it
    /// covers every field that changes the rule structure but none known
    /// only at runtime.
    /// </summary>
    public readonly string ConfigKey()
    {
        var sb = new StringBuilder();
        string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        sb.Append($"GOARCH={GoText.Quote(arch)} ");
        sb.Append($"UDSOpenEnabled={B(UDSOpenEnabled)} ");
        sb.Append($"UDSCreateEnabled={B(UDSCreateEnabled)} ");
        sb.Append($"ProfileEnabled={B(ProfileEnabled)} ");
        sb.Append($"HostFS={HostFS.String()} ");
        sb.Append($"Instrumentation={B(Config.IsInstrumentationEnabled())} ");
        sb.Append($"CgoEnabled={B(CgoEnabled)} ");
        sb.Append($"VendorSyscalls={GoText.Quote(PrecompiledSeccomp.Key(VendorSyscalls ?? []))} ");
        // Extra rules come from registered extensions, whose filters are not
        // known at precompile time. Cannot precompile.
        sb.Append($"ExtraRules={B((ExtraRules?.Length ?? 0) > 0)} ");
        return sb.ToString().Trim();
    }

    private static string B(bool b) => b ? "true" : "false";

    /// <summary>Warnings to display for these options (Go: Options.Warnings).</summary>
    public readonly string[] Warnings()
    {
        var warnings = new List<string>();
        if (ProfileEnabled)
        {
            warnings.Add("profile enabled: syscall filters less restrictive!");
        }
        if (UDSOpenEnabled || UDSCreateEnabled)
        {
            warnings.Add("host UDS enabled: syscall filters less restrictive!");
        }
        if (CgoEnabled)
        {
            warnings.Add("CGO enabled: syscall filters less restrictive!");
        }
        return [.. warnings];
    }

    /// <summary>The values that render the precompiled program (Go: Options.Vars).</summary>
    public readonly PcsValues Vars()
    {
        var vars = new PcsValues();
        vars.SetUint64(GoferFilter.SelfPIDVarName, (ulong)Environment.ProcessId);
        switch (HostFS)
        {
            case HostFSAccess.None:
            case HostFSAccess.ReadOnly:
                break;
            case HostFSAccess.ReadWriteExistingFiles:
            case HostFSAccess.ReadWrite:
                vars[Config.ProcSelfFDVarName] = ProcSelfFD;
                break;
            default:
                throw new InvalidOperationException($"unknown HostFSAccess: {HostFS.String()}");
        }
        PrecompiledSeccomp.SetVars(VendorSyscalls ?? [], vars);
        return vars;
    }

    /// <summary>The rules and deny rules for the gofer (Go: Options.Rules).</summary>
    public readonly (SyscallRules Rules, SyscallRules DenyRules) Rules() => Config.RulesWith(this, Vars());
}

/// <summary>Package-level declarations of runsc/gofer/fs/filter/config.</summary>
public static class Config
{
    internal const string ProcSelfFDVarName = "proc_self_fd";

    // x/sys/unix values that pkg/abi/linux does not name the same way.
    private const ulong F_GETFD = 1, F_GETFL = 3, F_SETFL = 4, F_ADD_SEALS = 0x409;
    private const ulong FUTEX_WAIT = 0, FUTEX_WAKE = 1, FUTEX_PRIVATE_FLAG = 128;
    private const ulong MAP_SHARED = 0x1, MAP_PRIVATE = 0x2, MAP_FIXED = 0x10, MAP_ANONYMOUS = 0x20, MAP_DROPPABLE = 0x8;
    private const ulong PROT_READ = 0x1, PROT_WRITE = 0x2;
    private const ulong PR_SET_VMA = 0x53564d41, PR_SET_VMA_ANON_NAME = 0;
    private const ulong MSG_PEEK = 0x2, MSG_TRUNC = 0x20, MSG_DONTWAIT = 0x40, MSG_NOSIGNAL = 0x4000;
    private const ulong SHUT_RDWR = 2, AF_UNIX = 1;
    private const ulong SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_SEQPACKET = 5, SOCK_CLOEXEC = 0x80000;
    private const ulong AT_EMPTY_PATH = 0x1000, AT_SYMLINK_NOFOLLOW = 0x100;
    private const ulong S_IFMT = 0xf000, S_IFREG = 0x8000, S_IFCHR = 0x2000;
    private const ulong CLONE_VM = 0x100, CLONE_FS = 0x200, CLONE_FILES = 0x400, CLONE_SIGHAND = 0x800;
    private const ulong CLONE_THREAD = 0x10000, CLONE_SYSVSEM = 0x40000, CLONE_SETTLS = 0x80000;
    private const ulong SizeofOpenHow = 0x18;

    // Go: atFDCWD, converted with uintptr.
    private static readonly ulong s_atFDCWD = unchecked((ulong)(long)-100);

    // Go: vendorSyscalls and vendorSyscallSetsToPrecompile, both empty.
    private static readonly VarSyscall[] s_vendorSyscalls = [];
    private static readonly string[][] s_vendorSyscallSetsToPrecompile = [];

    private static readonly SyscallRules s_allowedSyscalls = MakeAllowedSyscalls();

    private static SyscallRules MakeAllowedSyscalls()
    {
        var s = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.ClockGettime] = new MatchAll(),
            [(ulong)Sysno.Close] = new MatchAll(),
            [(ulong)Sysno.Dup] = new MatchAll(),
            [(ulong)Sysno.EpollCtl] = new MatchAll(),
            [(ulong)Sysno.EpollPwait] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo(0)),
            [(ulong)Sysno.Eventfd2] = new PerArg(
                new EqualTo(0),
                new EqualTo(0)),
            [(ulong)Sysno.Exit] = new MatchAll(),
            [(ulong)Sysno.ExitGroup] = new MatchAll(),
            [(ulong)Sysno.Fcntl] = new Or(
                new PerArg(new AnyValue(), new EqualTo(F_GETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_SETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_GETFD)),
                // Used by flipcall.PacketWindowAllocator.Init().
                new PerArg(new AnyValue(), new EqualTo(F_ADD_SEALS))),
            [(ulong)Sysno.Statx] = new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                SeccompPkg.MaskedEqual(AT_EMPTY_PATH, AT_EMPTY_PATH)),
            [(ulong)Sysno.Fsync] = new MatchAll(),
            [(ulong)Sysno.Futex] = new Or(
                new PerArg(
                    new AnyValue(),
                    new EqualTo(FUTEX_WAIT | FUTEX_PRIVATE_FLAG),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(0)),
                new PerArg(
                    new AnyValue(),
                    new EqualTo(FUTEX_WAKE | FUTEX_PRIVATE_FLAG),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(0)),
                // Non-private futex used for flipcall.
                new PerArg(
                    new AnyValue(),
                    new EqualTo(FUTEX_WAIT),
                    new AnyValue(),
                    new AnyValue()),
                new PerArg(
                    new AnyValue(),
                    new EqualTo(FUTEX_WAKE),
                    new AnyValue(),
                    new AnyValue())),
            // getcpu is used by some versions of the Go runtime and by the
            // hostcpu package on arm64.
            [(ulong)Sysno.Getcpu] = new PerArg(
                new AnyValue(),
                new EqualTo(0),
                new EqualTo(0)),
            [(ulong)Sysno.Getpid] = new MatchAll(),
            [(ulong)Sysno.Getrandom] = new MatchAll(),
            [(ulong)Sysno.Gettid] = new MatchAll(),
            [(ulong)Sysno.Gettimeofday] = new MatchAll(),
            [(ulong)Sysno.Lgetxattr] = new MatchAll(),
            [(ulong)Sysno.Llistxattr] = new MatchAll(),
            [(ulong)Sysno.Lremovexattr] = new MatchAll(),
            [(ulong)Sysno.Lsetxattr] = new MatchAll(),
            [(ulong)Sysno.Lseek] = new MatchAll(),
            [(ulong)Sysno.Madvise] = new MatchAll(),
            [(ulong)Sysno.MemfdCreate] = new MatchAll(), // Used by flipcall.PacketWindowAllocator.Init().
            [(ulong)Sysno.Mmap] = new Or(
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MAP_SHARED)),
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MAP_PRIVATE | MAP_ANONYMOUS)),
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED)),
                new PerArg( // Used by vdso getrandom().
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(PROT_WRITE | PROT_READ),
                    new EqualTo(MAP_DROPPABLE | MAP_ANONYMOUS))),
            [(ulong)Sysno.Mprotect] = new MatchAll(),
            [(ulong)Sysno.Munmap] = new MatchAll(),
            [(ulong)Sysno.Nanosleep] = new MatchAll(),
            [(ulong)Sysno.Openat] = new MatchAll(),
            [(ulong)Sysno.Ppoll] = new MatchAll(),
            [(ulong)Sysno.Prctl] = new PerArg(
                new EqualTo(PR_SET_VMA),
                new EqualTo(PR_SET_VMA_ANON_NAME),
                new AnyValue(),
                new AnyValue(),
                new AnyValue()),
            [(ulong)Sysno.Pread64] = new MatchAll(),
            [(ulong)Sysno.Pwrite64] = new MatchAll(),
            [(ulong)Sysno.Read] = new MatchAll(),
            [(ulong)Sysno.Recvmsg] = new Or(
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MSG_DONTWAIT | MSG_TRUNC)),
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MSG_DONTWAIT | MSG_TRUNC | MSG_PEEK))),
            [(ulong)Sysno.RestartSyscall] = new MatchAll(),
            // May be used by the runtime during panic().
            [(ulong)Sysno.RtSigaction] = new MatchAll(),
            [(ulong)Sysno.RtSigprocmask] = new MatchAll(),
            [(ulong)Sysno.RtSigreturn] = new MatchAll(),
            // Used by Go's automatic GOMAXPROCS updater.
            [(ulong)Sysno.SchedGetaffinity] = new PerArg(new EqualTo(0)),
            [(ulong)Sysno.SchedYield] = new MatchAll(),
            [(ulong)Sysno.Sendmsg] = new Or(
                // Used by fdchannel.Endpoint.SendFD().
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(0)),
                // Used by unet.SocketWriter.WriteVec().
                new PerArg(
                    new AnyValue(),
                    new AnyValue(),
                    new EqualTo(MSG_DONTWAIT | MSG_NOSIGNAL))),
            [(ulong)Sysno.Shutdown] = new PerArg(
                new AnyValue(),
                new EqualTo(SHUT_RDWR)),
            [(ulong)Sysno.Sigaltstack] = new MatchAll(),
            // Used by fdchannel.NewConnectedSockets().
            [(ulong)Sysno.Socketpair] = new PerArg(
                new EqualTo(AF_UNIX),
                new EqualTo(SOCK_SEQPACKET | SOCK_CLOEXEC),
                new EqualTo(0)),
            [(ulong)Sysno.Write] = new MatchAll(),
        });
        if (RuntimeInformation.ProcessArchitecture == Architecture.Arm64)
        {
            // config_arm64.go.
            s.Set((ulong)Sysno.Clone, new PerArg(
                // parent_tidptr and child_tidptr are always 0 because neither
                // CLONE_PARENT_SETTID nor CLONE_CHILD_SETTID are used.
                new EqualTo(CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_SYSVSEM | CLONE_THREAD),
                new AnyValue(), // newsp
                // These arguments are left uninitialized by the Go runtime,
                // so they may be anything (and are unused by the host).
                new AnyValue(), // parent_tidptr
                new AnyValue(), // tls
                new AnyValue())); // child_tidptr
            s.Set((ulong)Sysno.Newfstatat, new MatchAll()); // Go: SYS_FSTATAT.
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
            s.Set((ulong)Sysno.Newfstatat, new MatchAll());
        }
        return s;
    }

    private static readonly SyscallRules s_udsCommonSyscalls = new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Socket] = new Or(
            new PerArg(new EqualTo(AF_UNIX), new EqualTo(SOCK_STREAM), new EqualTo(0)),
            new PerArg(new EqualTo(AF_UNIX), new EqualTo(SOCK_DGRAM), new EqualTo(0)),
            new PerArg(new EqualTo(AF_UNIX), new EqualTo(SOCK_SEQPACKET), new EqualTo(0))),
    });

    private static readonly SyscallRules s_udsOpenSyscalls = new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Connect] = new MatchAll(),
        [(ulong)Sysno.Setreuid] = new MatchAll(),
        [(ulong)Sysno.Setregid] = new MatchAll(),
        [(ulong)Sysno.Setgroups] = new MatchAll(),
    });

    private static readonly SyscallRules s_udsCreateSyscalls = new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Accept4] = new MatchAll(),
        [(ulong)Sysno.Bind] = new MatchAll(),
        // The gofer sets the mode and the owner of a socket that it binds,
        // and removes the socket if a later step fails.
        [(ulong)Sysno.Fchmod] = new PerArg(new NonNegativeFD(), new AnyValue()),
        [(ulong)Sysno.Fchownat] = new PerArg(
            new NonNegativeFD(),
            new AnyValue(),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)),
        [(ulong)Sysno.Listen] = new MatchAll(),
        [(ulong)Sysno.Unlinkat] = new PerArg(
            new NonNegativeFD(),
            new AnyValue(),
            new EqualTo(0)),
    });

    // The syscalls with which the gofer reads directories, symlinks and the
    // metadata of host files, and sets the size of a file.
    private static readonly SyscallRules s_hostFSReadSyscalls = new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Fgetxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue()),
        [(ulong)Sysno.Flistxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue()),
        [(ulong)Sysno.Fstatfs] = new MatchAll(),
        // Used by flipcall.PacketWindowAllocator.Allocate() for the channels
        // of a lisafs connection, and to change the size of a host file.
        [(ulong)Sysno.Ftruncate] = new MatchAll(),
        [(ulong)Sysno.Getdents64] = new MatchAll(),
        [(ulong)Sysno.Readlinkat] = new MatchAll(),
    });

    // The syscalls with which the gofer changes the metadata of host files
    // and allocates space for them.
    private static SyscallRules HostFSReadWriteExistingFilesSyscalls(uint procSelfFD) => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Fallocate] = new PerArg(new AnyValue(), new EqualTo(0)),
        [(ulong)Sysno.Fchmod] = new PerArg(new NonNegativeFD(), new AnyValue()),
        [(ulong)Sysno.Fchmodat] = new PerArg(new EqualTo(procSelfFD), new AnyValue(), new AnyValue()),
        [(ulong)Sysno.Fchownat] = new PerArg(
            new NonNegativeFD(),
            new AnyValue(),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)),
        [(ulong)Sysno.Fremovexattr] = new PerArg(new NonNegativeFD(), new AnyValue()),
        [(ulong)Sysno.Fsetxattr] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new AnyValue(), new AnyValue()),
        [(ulong)Sysno.Utimensat] = new PerArg(new NonNegativeFD(), new EqualTo(0), new AnyValue(), new EqualTo(0)),
    });

    // The syscalls with which the gofer makes directories, symlinks, hard
    // links and whiteouts, and renames and removes host files. The gofer
    // makes them only for a writable connection whose root is a directory
    // or a symlink.
    private static readonly SyscallRules s_hostFSReadWriteSyscalls = new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Linkat] = new PerArg(
            new NonNegativeFD(),
            new AnyValue(),
            new NonNegativeFD(),
            new AnyValue(),
            new EqualTo(0)),
        [(ulong)Sysno.Mkdirat] = new MatchAll(),
        // Allow creating only regular files and (0, 0) character device
        // whiteouts.
        [(ulong)Sysno.Mknodat] = new Or(
            new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                SeccompPkg.MaskedEqual(S_IFMT, S_IFREG),
                new EqualTo(0)),
            new PerArg(
                new NonNegativeFD(),
                new AnyValue(),
                SeccompPkg.MaskedEqual(S_IFMT, S_IFCHR),
                new EqualTo(0))),
        // The gofer opens the parent directory of a symlink or of the target
        // of a hard link.
        [(ulong)Sysno.Openat2] = new PerArg(
            new EqualTo(s_atFDCWD),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(SizeofOpenHow)),
        [(ulong)Sysno.Renameat2] = new MatchAll(),
        [(ulong)Sysno.Symlinkat] = new MatchAll(),
        [(ulong)Sysno.Unlinkat] = new MatchAll(),
        [(ulong)Sysno.Utimensat] = new PerArg(
            new NonNegativeFD(),
            new AnyValue(),
            new AnyValue(),
            new EqualTo(AT_SYMLINK_NOFOLLOW)),
    });

    /// <summary>The vendor-specific syscalls the host may support (Go: HostVendorSyscalls).</summary>
    public static Dictionary<string, ulong> HostVendorSyscalls() => PrecompiledSeccomp.HostSupportedVariableSyscallNumbers(s_vendorSyscalls);

    // Go: isInstrumentationEnabled.
    internal static bool IsInstrumentationEnabled() => GoferFilter.InstrumentationFilters().Size() > 0;

    /// <summary>Go: Warnings.</summary>
    public static string[] Warnings(Options opt) => opt.Warnings();

    /// <summary>Go: Rules.</summary>
    public static (SyscallRules Rules, SyscallRules DenyRules) Rules(Options opt) => opt.Rules();

    /// <summary>
    /// The rules and deny rules for the gofer, with vars overriding the
    /// variables defined during precompilation (Go: rules).
    /// </summary>
    internal static (SyscallRules Rules, SyscallRules DenyRules) RulesWith(Options opt, PcsValues vars)
    {
        var s = s_allowedSyscalls.Copy();
        s.Merge(GoferFilter.SelfPIDFilters(vars.GetUint64(GoferFilter.SelfPIDVarName)));
        s.Merge(PrecompiledSeccomp.VarSyscallRules(s_vendorSyscalls, opt.VendorSyscalls ?? [], vars));
        if (opt.ProfileEnabled)
        {
            s.Merge(GoferFilter.ProfileFilters());
        }
        if (opt.UDSOpenEnabled || opt.UDSCreateEnabled)
        {
            s.Merge(s_udsCommonSyscalls);
            if (opt.UDSOpenEnabled)
            {
                s.Merge(s_udsOpenSyscalls);
            }
            if (opt.UDSCreateEnabled)
            {
                s.Merge(s_udsCreateSyscalls);
            }
        }
        if (opt.CgoEnabled)
        {
            s.Merge(GoferFilter.CgoFilters());
        }
        s.Merge(GoferFilter.InstrumentationFilters());
        if (opt.HostFS >= HostFSAccess.ReadOnly)
        {
            s.Merge(s_hostFSReadSyscalls);
        }
        if (opt.HostFS >= HostFSAccess.ReadWriteExistingFiles)
        {
            s.Merge(HostFSReadWriteExistingFilesSyscalls(vars.TryGetValue(ProcSelfFDVarName, out uint fd) ? fd : 0));
        }
        if (opt.HostFS >= HostFSAccess.ReadWrite)
        {
            s.Merge(s_hostFSReadWriteSyscalls);
        }
        foreach (var rules in opt.ExtraRules ?? [])
        {
            s.Merge(rules);
        }
        return (s, SeccompPkg.DenyNewExecMappings);
    }

    /// <summary>The options to precompile seccomp filters for (Go: optionsToPrecompile).</summary>
    internal static List<Options> OptionsToPrecompile()
    {
        var opts = new List<Options> { default };
        Func<Options, Options[]>[] fns =
        [
            // Expand host UDS support (open and create are independent).
            opt => [opt with { UDSOpenEnabled = true }, opt with { UDSOpenEnabled = false }],
            opt => [opt with { UDSCreateEnabled = true }, opt with { UDSCreateEnabled = false }],
            // cgo enabled and disabled.
            opt => [opt with { CgoEnabled = true }, opt with { CgoEnabled = false }],
            // Only consider profiling disabled.
            opt => [opt with { ProfileEnabled = false }],
            // Expand the levels of access to the host filesystem.
            opt =>
            [
                opt with { HostFS = HostFSAccess.ReadWrite },
                opt with { HostFS = HostFSAccess.ReadWriteExistingFiles },
                opt with { HostFS = HostFSAccess.ReadOnly },
                opt with { HostFS = HostFSAccess.None },
            ],
            // Expand the sets of vendor syscalls that may be available.
            opt =>
            {
                var list = new List<Options> { opt with { VendorSyscalls = null } };
                foreach (string[] names in s_vendorSyscallSetsToPrecompile)
                {
                    list.Add(opt with { VendorSyscalls = PrecompiledSeccomp.PrecompileSyscallNumbers(names) });
                }
                return [.. list];
            },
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
    public static PcsProgram[] PrecompiledPrograms() => PrecompiledPrograms(PrecompiledSeccomp.Parallelism());

    internal static PcsProgram[] PrecompiledPrograms(int parallelism)
    {
        var opts = OptionsToPrecompile();
        var programs = new PcsProgram[opts.Count];
        Parallel.For(0, opts.Count, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, parallelism) }, i =>
        {
            var opt = opts[i];
            string[] varNames = [.. opt.Vars().Keys];
            try
            {
                programs[i] = PrecompiledSeccomp.Precompile(opt.ConfigKey(), varNames, vars =>
                {
                    var (rules, denyRules) = RulesWith(opt, vars);
                    return new SeccompProgram
                    {
                        RuleSets =
                        [
                            new RuleSet { Rules = denyRules.Copy() },
                            new RuleSet { Rules = rules.Copy(), Action = SeccompAction.Allow },
                        ],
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
