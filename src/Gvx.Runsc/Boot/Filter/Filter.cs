// Port of runsc/boot/filter: filter.go and filter_precompiled.go. The Go
// tree ships the precompiled table with precompilation disabled, so the
// table is empty here too. Go's type and constant re-exports of the config
// package (Options, HostFSAccess, HostFS*) are the config types themselves.

using Gvx.Runsc.Boot.Filter.Config;
using Gvx.Seccomp;
using Gvx.Timing;
using Gvx.Seccomp.PrecompiledSeccomp;
using BpfInstruction = Gvx.Bpf.Instruction;
using FilterConfig = Gvx.Runsc.Boot.Filter.Config.Config;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompProgram = Gvx.Seccomp.Program;
using TimingTimer = Gvx.Timing.Timer;

namespace Gvx.Runsc.Boot.Filter;

/// <summary>Installs seccomp filters that keep a compromised Sentry from making other syscalls (Go: package filter).</summary>
public static class Filter
{
    // Go: debugFilter. Set to true to get a trap on a seccomp violation.
    private const bool DebugFilter = false;

    // Go: precompiledProgramNames, populated at generation time.
    private static readonly string[] s_precompiledProgramNames = [];

    /// <summary>Whether precompilation was disabled at build time (Go: PrecompilationDisabledAtBuildTime).</summary>
    public const bool PrecompilationDisabledAtBuildTime = true;

    /// <summary>The vendor-specific syscalls the host may support (Go: HostVendorSyscalls).</summary>
    public static Dictionary<string, ulong> HostVendorSyscalls() => FilterConfig.HostVendorSyscalls();

    /// <summary>
    /// Installs seccomp filters for the given options (Go: Install). timer,
    /// if not null, records the duration of each step. Throws on failure.
    /// </summary>
    public static void Install(Options opt, TimingTimer? timer = null)
    {
        foreach (string warning in FilterConfig.Warnings(opt))
        {
            Log.Warningf($"*** SECCOMP WARNING: {warning}");
        }
        string key = opt.ConfigKey();
        var (precompiled, usePrecompiled) = GetPrecompiled(key);
        if (usePrecompiled && !DebugFilter)
        {
            Values vars = opt.Vars();
            Log.Debugf($"Loaded precompiled seccomp instructions for options {key}, using variables: {vars}");
            BpfInstruction[]? insns = null;
            try
            {
                insns = precompiled.RenderInstructions(vars);
            }
            catch (SeccompException e) when (e.Message.StartsWith(PrecompiledSeccomp.ErrSyscallVarsNotRenderable, StringComparison.Ordinal))
            {
                Log.Warningf($"PERF: Cannot use precompiled program for config options {key} ({e.Message}), building seccomp program from scratch. This slows down sandbox startup.");
            }
            catch (SeccompException e)
            {
                throw new SeccompException($"cannot render precompiled program for options {key} / vars {vars}: {e.Message}", e);
            }
            if (insns is not null)
            {
                timer.Reached("precompiled seccomp program rendered");
                Seccomp.Seccomp.SetFilter(insns);
                return;
            }
        }
        var seccompOpts = FilterConfig.SeccompOptions(opt);
#pragma warning disable CS0162 // Go's debugFilter branch.
        if (DebugFilter)
        {
            Log.Infof($"Seccomp filter debugging is enabled; seccomp failures will result in a panic stack trace.");
            seccompOpts.DefaultAction = SeccompAction.Trap;
        }
#pragma warning restore CS0162
        else if (!usePrecompiled)
        {
            Log.Warningf($"PERF: No precompiled program found for config options {key}, building seccomp program from scratch. This slows down sandbox startup.");
            if (Log.IsLogging(LogLevel.Debug))
            {
                string[] precompiledKeys = ListPrecompiled();
                Log.Debugf($"Precompiled seccomp-bpf program configuration option variants ({precompiledKeys.Length}):");
                // Go ranges over the slice indexes here, so it logs them.
                for (int k = 0; k < precompiledKeys.Length; k++)
                {
                    Log.Debugf($"  {k}");
                }
            }
        }
        var (rules, denyRules) = FilterConfig.Rules(opt);
        // The .NET runtime's own calls; Go's runtime needs none beyond the rules.
        rules.Merge(DotnetFilters.Rules());
        timer.Reached("seccomp rules computed");
        var program = new SeccompProgram
        {
            RuleSets =
            [
                new RuleSet { Rules = denyRules },
                new RuleSet { Rules = rules, Action = SeccompAction.Allow },
                DotnetFilters.ErrnoRuleSet(),
            ],
            Options = seccompOpts,
        };
        program.Install();
    }

    /// <summary>The precompiled program for programName, if any (Go: GetPrecompiled).</summary>
    public static (PcsProgram Program, bool Ok) GetPrecompiled(string programName) => (new PcsProgram(), false);

    /// <summary>All registered program names (Go: ListPrecompiled).</summary>
    public static string[] ListPrecompiled() => [.. s_precompiledProgramNames];
}
