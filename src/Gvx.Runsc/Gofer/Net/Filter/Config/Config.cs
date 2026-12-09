// Port of runsc/gofer/net/filter/config: config.go, config_main.go,
// config_amd64.go, config_arm64.go, and config_precompiled.go. Go picks the
// architecture rules at build time; the port picks them from the host
// architecture, as runsc/gofer/fs/filter/config does.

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

namespace Gvx.Runsc.Gofer.Net.Filter.Config;

/// <summary>The netgofer mode that a filter is built for (Go: config.Mode).</summary>
public enum Mode : long
{
    /// <summary>netgofer runs a netstack proxy and opens host sockets.</summary>
    Proxy = 1,

    /// <summary>netgofer only reads and writes two inherited sockets.</summary>
    Passt,
}

/// <summary>Methods of <see cref="Mode"/>.</summary>
public static class ModeExtensions
{
    /// <summary>The name of the mode (Go: Mode.String).</summary>
    public static string String(this Mode m) => m switch
    {
        Mode.Proxy => "proxy",
        Mode.Passt => "passt",
        _ => $"Mode({(long)m})",
    };
}

/// <summary>Seccomp filter options for the netgofer (Go: config.Options).</summary>
public struct Options : Gofer.Filter.IConfigOptions
{
    public bool ProfileEnabled;
    public bool CgoEnabled;
    public Mode Mode;

    /// <summary>Rules that callers add; they cannot be precompiled.</summary>
    public SyscallRules[]? ExtraRules;

    /// <summary>A unique string for these options (Go: ConfigKey).</summary>
    public readonly string ConfigKey()
    {
        var sb = new StringBuilder();
        string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        sb.Append($"GOARCH={GoText.Quote(arch)} ");
        sb.Append($"ProfileEnabled={B(ProfileEnabled)} ");
        sb.Append($"Instrumentation={B(Config.IsInstrumentationEnabled())} ");
        sb.Append($"CgoEnabled={B(CgoEnabled)} ");
        sb.Append($"Mode={Mode.String()} ");
        // Extra rules are not known at precompile time. Cannot precompile.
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
        return vars;
    }

    /// <summary>The rules and deny rules for the netgofer (Go: Options.Rules).</summary>
    public readonly (SyscallRules Rules, SyscallRules DenyRules) Rules() => Config.RulesWith(this, Vars());
}

/// <summary>Package-level declarations of runsc/gofer/net/filter/config.</summary>
public static class Config
{
    // x/sys/unix values.
    private const ulong F_GETFD = 1, F_GETFL = 3, F_SETFL = 4;
    private const ulong FUTEX_WAIT = 0, FUTEX_WAKE = 1, FUTEX_PRIVATE_FLAG = 128;
    private const ulong MAP_PRIVATE = 0x2, MAP_FIXED = 0x10, MAP_ANONYMOUS = 0x20, MAP_DROPPABLE = 0x8;
    private const ulong PROT_READ = 0x1, PROT_WRITE = 0x2;
    private const ulong PR_SET_VMA = 0x53564d41, PR_SET_VMA_ANON_NAME = 0;
    private const ulong MSG_DONTWAIT = 0x40;
    private const ulong AF_INET = 2, AF_INET6 = 10;
    private const ulong SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_NONBLOCK = 0x800, SOCK_CLOEXEC = 0x80000;
    private const ulong SOL_SOCKET = 1, SO_ERROR = 4, SO_BROADCAST = 6, SO_KEEPALIVE = 9;
    private const ulong IPPROTO_TCP = 6, IPPROTO_UDP = 17, IPPROTO_IPV6 = 41, IPV6_V6ONLY = 26;
    private const ulong TCP_NODELAY = 1, TCP_KEEPIDLE = 4, TCP_KEEPINTVL = 5, TCP_KEEPCNT = 6;
    private const ulong CLONE_VM = 0x100, CLONE_FS = 0x200, CLONE_FILES = 0x400, CLONE_SIGHAND = 0x800;
    private const ulong CLONE_THREAD = 0x10000, CLONE_SYSVSEM = 0x40000, CLONE_SETTLS = 0x80000;

    // Go: allowedSyscalls, the syscalls the filter allows in all modes.
    private static readonly SyscallRules s_allowedSyscalls = MakeAllowedSyscalls();

    private static SyscallRules MakeAllowedSyscalls()
    {
        var s = new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            [(ulong)Sysno.ClockGettime] = new MatchAll(),
            [(ulong)Sysno.Close] = new MatchAll(),
            [(ulong)Sysno.EpollCreate1] = new MatchAll(),
            [(ulong)Sysno.EpollCtl] = new MatchAll(),
            [(ulong)Sysno.EpollPwait] = new PerArg(
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo(0)),
            [(ulong)Sysno.Eventfd2] = new PerArg(new EqualTo(0)),
            [(ulong)Sysno.Exit] = new MatchAll(),
            [(ulong)Sysno.ExitGroup] = new MatchAll(),
            [(ulong)Sysno.Fcntl] = new Or(
                new PerArg(new AnyValue(), new EqualTo(F_GETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_SETFL)),
                new PerArg(new AnyValue(), new EqualTo(F_GETFD))),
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
                    new EqualTo(0))),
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
            [(ulong)Sysno.Madvise] = new MatchAll(),
            [(ulong)Sysno.Mmap] = new Or(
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
            [(ulong)Sysno.Prctl] = new PerArg(
                new EqualTo(PR_SET_VMA),
                new EqualTo(PR_SET_VMA_ANON_NAME),
                new AnyValue(),
                new AnyValue(),
                new AnyValue()),
            // Used by Go's automatic GOMAXPROCS updater to read cgroup CPU limits.
            [(ulong)Sysno.Pread64] = new MatchAll(),
            [(ulong)Sysno.Read] = new MatchAll(),
            [(ulong)Sysno.RestartSyscall] = new MatchAll(),
            // May be used by the runtime during panic().
            [(ulong)Sysno.RtSigaction] = new MatchAll(),
            [(ulong)Sysno.RtSigprocmask] = new MatchAll(),
            [(ulong)Sysno.RtSigreturn] = new MatchAll(),
            // Used by Go's automatic GOMAXPROCS updater.
            [(ulong)Sysno.SchedGetaffinity] = new PerArg(new EqualTo(0)),
            [(ulong)Sysno.SchedYield] = new MatchAll(),
            [(ulong)Sysno.Sigaltstack] = new MatchAll(),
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

    // Go: proxyModeFilters.
    private static SyscallRules ProxyModeFilters()
    {
        PerArg SockOpt(ulong level, ulong name) => new(new AnyValue(), new EqualTo(level), new EqualTo(name));
        PerArg Sock(ulong family, ulong type, ulong proto) => new(new EqualTo(family), new EqualTo(type | SOCK_NONBLOCK | SOCK_CLOEXEC), new EqualTo(proto));
        return new SyscallRules(new Dictionary<ulong, ISyscallRule>
        {
            // connect does not constrain the destination address since it is
            // dynamic. Address filtering is handled by the egress filter.
            [(ulong)Sysno.Connect] = new MatchAll(),
            [(ulong)Sysno.Getpeername] = new MatchAll(),
            [(ulong)Sysno.Getsockname] = new MatchAll(),
            [(ulong)Sysno.Getsockopt] = SockOpt(SOL_SOCKET, SO_ERROR),
            [(ulong)Sysno.Ppoll] = new MatchAll(),
            [(ulong)Sysno.Readv] = new MatchAll(),
            [(ulong)Sysno.Recvmmsg] = new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT)),
            [(ulong)Sysno.Sendmmsg] = new PerArg(new AnyValue(), new AnyValue(), new AnyValue(), new EqualTo(MSG_DONTWAIT)),
            [(ulong)Sysno.Setsockopt] = new Or(
                SockOpt(SOL_SOCKET, SO_BROADCAST),
                SockOpt(SOL_SOCKET, SO_KEEPALIVE),
                SockOpt(IPPROTO_IPV6, IPV6_V6ONLY),
                SockOpt(IPPROTO_TCP, TCP_KEEPINTVL),
                SockOpt(IPPROTO_TCP, TCP_KEEPIDLE),
                SockOpt(IPPROTO_TCP, TCP_KEEPCNT),
                SockOpt(IPPROTO_TCP, TCP_NODELAY)),
            [(ulong)Sysno.Shutdown] = new MatchAll(),
            [(ulong)Sysno.Socket] = new Or(
                Sock(AF_INET, SOCK_STREAM, 0),
                Sock(AF_INET, SOCK_STREAM, IPPROTO_TCP),
                Sock(AF_INET, SOCK_DGRAM, 0),
                Sock(AF_INET, SOCK_DGRAM, IPPROTO_UDP),
                Sock(AF_INET6, SOCK_STREAM, 0),
                Sock(AF_INET6, SOCK_STREAM, IPPROTO_TCP),
                Sock(AF_INET6, SOCK_DGRAM, 0),
                Sock(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)),
            [(ulong)Sysno.Writev] = new MatchAll(),
        });
    }

    // Go: isInstrumentationEnabled.
    internal static bool IsInstrumentationEnabled() => GoferFilter.InstrumentationFilters().Size() > 0;

    /// <summary>Go: Warnings.</summary>
    public static string[] Warnings(Options opt) => opt.Warnings();

    /// <summary>Go: Rules.</summary>
    public static (SyscallRules Rules, SyscallRules DenyRules) Rules(Options opt) => opt.Rules();

    /// <summary>The rules and deny rules for opt, with vars from precompilation (Go: rules).</summary>
    internal static (SyscallRules Rules, SyscallRules DenyRules) RulesWith(Options opt, PcsValues vars)
    {
        var s = s_allowedSyscalls.Copy();
        switch (opt.Mode)
        {
            case Mode.Proxy:
                s.Merge(ProxyModeFilters());
                break;
            case Mode.Passt:
                break;
            default:
                throw new InvalidOperationException($"invalid netgofer mode: {opt.Mode.String()}");
        }
        s.Merge(GoferFilter.SelfPIDFilters(vars.GetUint64(GoferFilter.SelfPIDVarName)));
        if (opt.ProfileEnabled)
        {
            s.Merge(GoferFilter.ProfileFilters());
        }
        if (opt.CgoEnabled)
        {
            s.Merge(GoferFilter.CgoFilters());
        }
        s.Merge(GoferFilter.InstrumentationFilters());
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
            // cgo enabled and disabled.
            opt => [opt with { CgoEnabled = true }, opt with { CgoEnabled = false }],
            // Only consider profiling disabled.
            opt => [opt with { ProfileEnabled = false }],
            // Each netgofer mode.
            opt => [opt with { Mode = Mode.Proxy }, opt with { Mode = Mode.Passt }],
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
