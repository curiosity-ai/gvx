// Port of pkg/sentry/platform/ptrace/stubfilter: stubfilter.go,
// stubfilter_amd64.go, and stubfilter_arm64.go. Go picks the arch rules at
// build time; the port picks them from the host architecture, as the
// seccomp package does for its syscall numbers.

using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using LinuxAbi = Gvx.Abi.Linux;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Ptrace.Stubfilter;

/// <summary>The seccomp filters of the ptrace stub processes (Go: package stubfilter).</summary>
public static class Stubfilter
{
    /// <summary>The default actions that stub programs are precompiled for.</summary>
    public static readonly SeccompAction[] DefaultActions =
    [
        // Kernels >= 4.8, where seccomp runs after ptrace emulation.
        SeccompAction.KillThread,
        // Kernels < 4.8, where seccomp runs before ptrace emulation.
        SeccompAction.Allow,
        // Probe for the above.
        SeccompAction.ReturnError,
    ];

    /// <summary>The name of the precompiled program for defaultAction.</summary>
    public static string ProgramName(SeccompAction defaultAction) => "ptrace_stub_" + defaultAction.Value;

    /// <summary>The stub program for defaultAction.</summary>
    public static SeccompProgram Program(SeccompAction defaultAction)
    {
        var ruleSets = new List<RuleSet>();
        if (defaultAction != SeccompAction.Allow)
        {
            ruleSets.Add(new RuleSet
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.Clone] = new Or(
                        // Allow creation of new subprocesses (used by the master).
                        new PerArg(new EqualTo((ulong)(LinuxAbi.CLONE_FILES | LinuxAbi.SIGKILL))),
                        // Allow creation of new threads within a single address space (used by address spaces).
                        new PerArg(new EqualTo(
                            LinuxAbi.CLONE_FILES |
                            LinuxAbi.CLONE_FS |
                            LinuxAbi.CLONE_SIGHAND |
                            LinuxAbi.CLONE_THREAD |
                            LinuxAbi.CLONE_PTRACE |
                            LinuxAbi.CLONE_VM))),

                    // For the initial process creation.
                    [(ulong)Sysno.Wait4] = new MatchAll(),
                    [(ulong)Sysno.Exit] = new MatchAll(),

                    // For the stub prctl dance (all).
                    [(ulong)Sysno.Prctl] = new PerArg(new EqualTo(LinuxAbi.PR_SET_PDEATHSIG), new EqualTo((ulong)LinuxAbi.SIGKILL)),
                    [(ulong)Sysno.Getppid] = new MatchAll(),

                    // For the stub to stop itself (all).
                    [(ulong)Sysno.Getpid] = new MatchAll(),
                    [(ulong)Sysno.Kill] = new PerArg(new AnyValue(), new EqualTo((ulong)LinuxAbi.SIGSTOP)),

                    // Injected to support the address space operations.
                    [(ulong)Sysno.Mmap] = new MatchAll(),
                    [(ulong)Sysno.Munmap] = new MatchAll(),
                }),
                Action = SeccompAction.Allow,
            });
        }
        ruleSets.AddRange(ArchRules(defaultAction));
        return new SeccompProgram
        {
            RuleSets = ruleSets,
            Options = new ProgramOptions
            {
                DefaultAction = defaultAction,
                BadArchAction = defaultAction,
            },
        };
    }

    /// <summary>The architecture rules: vsyscall traps and cpuid faulting on amd64, none on arm64.</summary>
    private static List<RuleSet> ArchRules(SeccompAction defaultAction)
    {
        if (Gvx.Sentry.Arch.Arch.Host != Gvx.Sentry.Arch.Arch.AMD64)
        {
            return [];
        }
        // Rules for trapping vsyscall access.
        var rules = new List<RuleSet>
        {
            new()
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.Gettimeofday] = new MatchAll(),
                    [(ulong)Sysno.Time] = new MatchAll(),
                    [(ulong)Sysno.Getcpu] = new MatchAll(),
                }),
                Action = SeccompAction.Trap,
                Vsyscall = true,
            },
        };
        if (defaultAction == SeccompAction.Allow)
        {
            return rules;
        }
        rules.Add(new RuleSet
        {
            Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
            {
                [(ulong)Sysno.ArchPrctl] = new PerArg(new EqualTo(LinuxAbi.ARCH_SET_CPUID), new EqualTo(0)),
            }),
            Action = SeccompAction.Allow,
        });
        return rules;
    }

    /// <summary>Precompiles the program of every default action. Throws on failure, as Go returns an error.</summary>
    public static List<PcsProgram> PrecompiledPrograms()
    {
        var programs = new List<PcsProgram>();
        foreach (SeccompAction defaultAction in DefaultActions)
        {
            string name = ProgramName(defaultAction);
            try
            {
                programs.Add(PrecompiledSeccomp.Precompile(name, [], _ => Program(defaultAction)));
            }
            catch (SeccompException e)
            {
                throw new SeccompException($"cannot precompile seccomp program {GoText.Quote(name)}: {e.Message}", e);
            }
        }
        return programs;
    }
}
