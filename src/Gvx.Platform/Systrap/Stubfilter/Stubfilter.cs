// Port of pkg/sentry/platform/systrap/stubfilter: stubfilter.go,
// stubfilter_amd64.go, and stubfilter_arm64.go. Go picks the arch rules at
// build time; the port picks them from the host architecture, as the
// seccomp package does for its syscall numbers.

using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using LinuxAbi = Gvx.Abi.Linux;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Systrap.Stubfilter;

/// <summary>The seccomp filters of the systrap stub processes and threads (Go: package stubfilter).</summary>
public static class Stubfilter
{
    /// <summary>The program installed in stub processes.</summary>
    public const string StubProcessName = "systrap_stub_process";

    /// <summary>The program installed in sysmsg threads.</summary>
    public const string SysmsgThreadName = "systrap_sysmsg_thread";

    /// <summary>The program installed in syscall threads.</summary>
    public const string SyscallThreadName = "systrap_syscall_thread";

    private const string StubStartVar = "stub_start";
    private const string StubROMapLenVar = "stub_ro_map_len";
    private const string StubSysmsgStartVar = "stub_sysmsg_start";

    // Values of golang.org/x/sys/unix that pkg/abi/linux does not export.
    private const ulong PR_SET_SYSCALL_USER_DISPATCH = 59;
    private const ulong PR_SYS_DISPATCH_ON = 1;

    private static bool IsAmd64 => Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.AMD64;

    /// <summary>Returns the variables of the <see cref="StubProcessName"/> program.</summary>
    public static Values StubProcessVars(ulong stubStart, ulong stubROMapLen)
    {
        var vars = new Values();
        vars.SetUint64(StubStartVar, stubStart);
        vars.SetUint64(StubROMapLenVar, stubROMapLen);
        return vars;
    }

    /// <summary>Returns the variables of the <see cref="SysmsgThreadName"/> program.</summary>
    public static Values SysmsgThreadVars(ulong stubStart, ulong stubSysmsgStart)
    {
        var vars = new Values();
        vars.SetUint64(StubSysmsgStartVar, stubSysmsgStart);
        if (IsAmd64)
        {
            vars.SetUint64(StubStartVar, stubStart);
        }
        return vars;
    }

    /// <summary>The program that allows only the system calls of the stub and all its children.</summary>
    public static SeccompProgram StubProcess(Values vars)
    {
        ulong stubStart = vars.GetUint64(StubStartVar);
        var ruleSets = new List<RuleSet>
        {
            new()
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.Clone] = new Or(
                        // Allow creation of new subprocesses (used by the master).
                        new PerArg(new EqualTo((ulong)(LinuxAbi.CLONE_FILES | LinuxAbi.CLONE_PARENT | LinuxAbi.SIGCHLD))),
                        // Allow creation of new sysmsg thread.
                        new PerArg(new EqualTo((ulong)(
                            LinuxAbi.CLONE_FILES |
                            LinuxAbi.CLONE_FS |
                            LinuxAbi.CLONE_VM |
                            LinuxAbi.CLONE_PTRACE |
                            LinuxAbi.SIGKILL)))),

                    // For the initial process creation.
                    [(ulong)Sysno.Exit] = new MatchAll(),

                    // For the stub prctl dance (all).
                    [(ulong)Sysno.Prctl] = new Or(
                        new PerArg(new EqualTo(LinuxAbi.PR_SET_PDEATHSIG), new EqualTo((ulong)LinuxAbi.SIGKILL)),
                        new PerArg(
                            new EqualTo(PR_SET_SYSCALL_USER_DISPATCH),
                            new EqualTo(PR_SYS_DISPATCH_ON),
                            new EqualTo(stubStart),
                            new EqualTo(vars.GetUint64(StubROMapLenVar)))),
                    [(ulong)Sysno.Getppid] = new MatchAll(),

                    // For the stub to stop itself (all).
                    [(ulong)Sysno.Getpid] = new MatchAll(),
                    [(ulong)Sysno.Kill] = new PerArg(new AnyValue(), new EqualTo((ulong)LinuxAbi.SIGSTOP)),

                    // Injected to support the address space operations.
                    [(ulong)Sysno.Mmap] = new MatchAll(),
                    [(ulong)Sysno.Munmap] = new MatchAll(),

                    // For sysmsg threads. Look at sysmsg/sighandler.c for more details.
                    [(ulong)Sysno.RtSigreturn] = new MatchAll(),
                    [(ulong)Sysno.Futex] = new Or(
                        new PerArg(new AnyValue(), new EqualTo(LinuxAbi.FUTEX_WAIT), new AnyValue(), new AnyValue()),
                        new PerArg(new AnyValue(), new EqualTo(LinuxAbi.FUTEX_WAKE), new AnyValue(), new AnyValue())),
                    [(ulong)Sysno.Sigaltstack] = new MatchAll(),
                    [(ulong)Sysno.ExitGroup] = new MatchAll(),
                    [SeccompPkg.SysSeccomp] = new Or(
                        new PerArg(new EqualTo(LinuxAbi.SECCOMP_SET_MODE_FILTER), new EqualTo(0), new AnyValue()),
                        new PerArg(new EqualTo(LinuxAbi.SECCOMP_SET_MODE_FILTER), new EqualTo(LinuxAbi.SECCOMP_FILTER_FLAG_NEW_LISTENER), new AnyValue())),
                }),
                Action = SeccompAction.Allow,
            },
        };
        ruleSets.AddRange(StubProcessArchRules());
        return new SeccompProgram
        {
            RuleSets = ruleSets,
            Options = new ProgramOptions
            {
                DefaultAction = SeccompAction.Trap,
                BadArchAction = SeccompAction.Trap,
            },
        };
    }

    /// <summary>The program that only allows system calls made from the sysmsg code stub.</summary>
    public static SeccompProgram SysmsgThread(Values vars)
    {
        ulong stubSysmsgStart = vars.GetUint64(StubSysmsgStartVar);
        var ruleSets = new List<RuleSet>(SysmsgThreadArchRules(vars))
        {
            new()
            {
                // Allow instructions from the sysmsg code stub, which is limited by one page.
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.Futex] = new Or(
                        new PerArg(
                            new GreaterThan(stubSysmsgStart),
                            new EqualTo(LinuxAbi.FUTEX_WAKE),
                            new EqualTo(1),
                            new EqualTo(0),
                            new EqualTo(0),
                            new AnyValue(), // val3: FUTEX_WAKE ignores it.
                            new GreaterThan(stubSysmsgStart)), // rip
                        new PerArg(
                            new GreaterThan(stubSysmsgStart),
                            new EqualTo(LinuxAbi.FUTEX_WAIT),
                            new AnyValue(),
                            new EqualTo(0),
                            new EqualTo(0),
                            new EqualTo(0),
                            new GreaterThan(stubSysmsgStart))), // rip
                    [(ulong)Sysno.RtSigreturn] = new PerArg(
                        new AnyValue(),
                        new AnyValue(),
                        new AnyValue(),
                        new AnyValue(),
                        new AnyValue(),
                        new AnyValue(),
                        new GreaterThan(stubSysmsgStart)), // rip
                }),
                Action = SeccompAction.Allow,
            },
        };
        return new SeccompProgram
        {
            RuleSets = ruleSets,
            Options = new ProgramOptions
            {
                DefaultAction = SeccompAction.Trap,
                BadArchAction = SeccompAction.Trap,
            },
        };
    }

    /// <summary>The program that hands exit_group calls from syscall threads to the Sentry.</summary>
    public static SeccompProgram SyscallThread(Values? vars)
    {
        _ = vars;
        return new SeccompProgram
        {
            RuleSets =
            [
                new RuleSet
                {
                    Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                    {
                        [(ulong)Sysno.ExitGroup] = new MatchAll(),
                    }),
                    Action = SeccompAction.UserNotify,
                },
            ],
            Options = new ProgramOptions
            {
                DefaultAction = SeccompAction.Allow,
                BadArchAction = SeccompAction.Allow,
            },
        };
    }

    private static List<RuleSet> StubProcessArchRules()
    {
        if (!IsAmd64)
        {
            return [];
        }
        return
        [
            new RuleSet
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.ArchPrctl] = new Or(
                        new PerArg(new EqualTo(LinuxAbi.ARCH_SET_FS)),
                        new PerArg(new EqualTo(LinuxAbi.ARCH_GET_FS)),
                        new PerArg(new EqualTo(LinuxAbi.ARCH_SET_GS)),
                        new PerArg(new EqualTo(LinuxAbi.ARCH_GET_GS))),
                }),
                Action = SeccompAction.Allow,
            },
        ];
    }

    private static PerArg ArchPrctlFromStub(ulong code, ulong stubStart) => new(
        new EqualTo(code),
        new AnyValue(),
        new AnyValue(),
        new AnyValue(),
        new AnyValue(),
        new AnyValue(),
        new GreaterThan(stubStart)); // rip

    private static List<RuleSet> SysmsgThreadArchRules(Values vars)
    {
        if (!IsAmd64)
        {
            return [];
        }
        ulong stubStart = vars.GetUint64(StubStartVar);
        return
        [
            new RuleSet
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.ArchPrctl] = new Or(
                        ArchPrctlFromStub(LinuxAbi.ARCH_SET_FS, stubStart),
                        ArchPrctlFromStub(LinuxAbi.ARCH_GET_FS, stubStart),
                        ArchPrctlFromStub(LinuxAbi.ARCH_SET_GS, stubStart),
                        ArchPrctlFromStub(LinuxAbi.ARCH_GET_GS, stubStart)),
                }),
                Action = SeccompAction.Allow,
            },
        ];
    }

    /// <summary>Precompiles the three programs. Throws on failure, as Go returns an error.</summary>
    public static List<PcsProgram> PrecompiledPrograms()
    {
        var programs = new List<PcsProgram>();
        (string Name, Values? Vars, Func<Values, SeccompProgram> Fn)[] specs =
        [
            (StubProcessName, StubProcessVars(0, 0), StubProcess),
            (SysmsgThreadName, SysmsgThreadVars(0, 0), SysmsgThread),
            (SyscallThreadName, null, SyscallThread),
        ];
        foreach (var (name, vars, fn) in specs)
        {
            try
            {
                programs.Add(PrecompiledSeccomp.Precompile(name, vars is null ? [] : [.. vars.Keys], fn));
            }
            catch (SeccompException e)
            {
                throw new SeccompException($"cannot precompile seccomp program {GoText.Quote(name)}: {e.Message}", e);
            }
        }
        return programs;
    }
}
