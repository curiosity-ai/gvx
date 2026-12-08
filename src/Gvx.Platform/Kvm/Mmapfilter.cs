// Port of pkg/sentry/platform/kvm/mmapfilter/mmapfilter.go: the seccomp
// program that traps executable and MAP_DENYWRITE mmap calls.

using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using LinuxAbi = Gvx.Abi.Linux;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Sentry.Platform.Kvm.Mmapfilter;

/// <summary>The KVM mmap trap filter (Go: package mmapfilter).</summary>
public static class Mmapfilter
{
    /// <summary>The name of the precompiled program.</summary>
    public const string ProgramName = "kvm_mmap_trap";

    /// <summary>The program; it has no variables.</summary>
    public static SeccompProgram Program(Values? vars) => new()
    {
        RuleSets =
        [
            new RuleSet
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [(ulong)Sysno.Mmap] = new PerArg(
                        new AnyValue(),
                        new AnyValue(),
                        SeccompPkg.MaskedEqual(LinuxAbi.PROT_EXEC, 0),
                        // MAP_DENYWRITE is ignored and used only for filtering.
                        SeccompPkg.MaskedEqual(LinuxAbi.MAP_DENYWRITE, 0)),
                }),
                Action = SeccompAction.Trap,
            },
        ],
        Options = new ProgramOptions
        {
            DefaultAction = SeccompAction.Allow,
            BadArchAction = SeccompAction.Allow,
        },
    };

    /// <summary>Precompiles the program. Throws on failure, as Go returns an error.</summary>
    public static List<PcsProgram> PrecompiledPrograms()
    {
        try
        {
            return [PrecompiledSeccomp.Precompile(ProgramName, [], Program)];
        }
        catch (SeccompException e)
        {
            throw new SeccompException($"cannot precompile seccomp program {GoText.Quote(ProgramName)}: {e.Message}", e);
        }
    }
}
