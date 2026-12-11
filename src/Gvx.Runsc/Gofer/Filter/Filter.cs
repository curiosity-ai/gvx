// Port of runsc/gofer/filter: filter.go, config_cgo.go, config_profile.go,
// and extra_filters.go (the default build; the msan and race variants are
// instrumentation builds that the port does not have).

using Gvx.Seccomp;
using Gvx.Seccomp.PrecompiledSeccomp;
using AbiLinux = Gvx.Abi.Linux;
using BpfInstruction = Gvx.Bpf.Instruction;
using PcsProgram = Gvx.Seccomp.PrecompiledSeccomp.Program;
using SeccompProgram = Gvx.Seccomp.Program;
using Sysno = Gvx.Host.Sysno;

namespace Gvx.Runsc.Gofer.Filter;

/// <summary>Options the gofer filters install from (Go: filter.ConfigOptions).</summary>
public interface IConfigOptions
{
    /// <summary>A unique string for the options that change the rule structure.</summary>
    string ConfigKey();

    /// <summary>Warnings to show the user for these options.</summary>
    string[] Warnings();

    /// <summary>The values that render the precompiled program.</summary>
    Values Vars();

    /// <summary>The allow rules and the deny rules.</summary>
    (SyscallRules Rules, SyscallRules DenyRules) Rules();
}

/// <summary>Package-level declarations of runsc/gofer/filter.</summary>
public static class Filter
{
    // Go: debugFilter. Set to true to make seccomp failures trap.
    private const bool DebugFilter = false;

    /// <summary>The variable name of the gofer's own PID (Go: SelfPIDVarName).</summary>
    public const string SelfPIDVarName = "self_pid";

    /// <summary>Lets the gofer signal only its own threads (Go: SelfPIDFilters).</summary>
    public static SyscallRules SelfPIDFilters(ulong pid) => new(new Dictionary<ulong, ISyscallRule>
    {
        [(ulong)Sysno.Tgkill] = new PerArg(new EqualTo(pid)),
    });

    /// <summary>
    /// Installs seccomp filters for opt, from a precompiled program when one
    /// matches (Go: Install). Throws on failure.
    /// </summary>
    public static void Install<TOpts>(TOpts opt, Func<string, (PcsProgram Program, bool Ok)> getPrecompiled, Func<string[]> listPrecompiled)
        where TOpts : IConfigOptions
    {
        foreach (string warning in opt.Warnings())
        {
            Log.Warningf($"*** SECCOMP WARNING: {warning}");
        }
        string key = opt.ConfigKey();
        var (precompiled, usePrecompiled) = getPrecompiled(key);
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
                Log.Warningf($"PERF: Cannot use precompiled program for config options {key} ({e.Message}), building seccomp program from scratch. This slows down gofer startup.");
            }
            catch (SeccompException e)
            {
                throw new SeccompException($"cannot render precompiled program for options {key} / vars {vars}: {e.Message}", e);
            }
            if (insns is not null)
            {
                Seccomp.Seccomp.SetFilter(insns);
                return;
            }
        }
        var seccompOpts = new ProgramOptions();
#pragma warning disable CS0162 // Go's debugFilter branch.
        if (DebugFilter)
        {
            Log.Infof($"Seccomp filter debugging is enabled; seccomp failures will result in a panic stack trace.");
            seccompOpts.DefaultAction = SeccompAction.Trap;
        }
#pragma warning restore CS0162
        else if (!usePrecompiled)
        {
            Log.Warningf($"PERF: No precompiled program found for config options {key}, building seccomp program from scratch. This slows down gofer startup.");
            if (Log.IsLogging(LogLevel.Debug))
            {
                string[] precompiledKeys = listPrecompiled();
                Log.Debugf($"Precompiled seccomp-bpf program configuration option variants ({precompiledKeys.Length}):");
                foreach (string k in precompiledKeys)
                {
                    Log.Debugf($"  {k}");
                }
            }
        }
        BuildProgram(opt, seccompOpts).Install();
    }

    /// <summary>
    /// The program Install builds when no precompiled one matches: opt's
    /// rules plus the .NET runtime's own calls, which Go's runtime does not
    /// need (<see cref="DotnetFilters.Program"/>).
    /// </summary>
    public static SeccompProgram BuildProgram<TOpts>(TOpts opt, ProgramOptions seccompOpts)
        where TOpts : IConfigOptions
    {
        var (rules, denyRules) = opt.Rules();
        return DotnetFilters.Program(rules, denyRules, seccompOpts);
    }

    /// <summary>The extra rules a cgo build needs (Go: CgoFilters).</summary>
    public static SyscallRules CgoFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        // musl pthread_create uses legacy clone with TID pointers, unlike the
        // Go runtime's clone call. Keep this exact thread-only flag set in
        // the cgo policy; it cannot create a process or a new namespace.
        // https://git.musl-libc.org/cgit/musl/tree/src/thread/pthread_create.c?id=9fa28ece7#n243
        [(ulong)Sysno.Clone] = new PerArg(
            new EqualTo((ulong)(AbiLinux.CLONE_VM | AbiLinux.CLONE_FS | AbiLinux.CLONE_FILES |
                AbiLinux.CLONE_SIGHAND | AbiLinux.CLONE_THREAD | AbiLinux.CLONE_SYSVSEM |
                AbiLinux.CLONE_SETTLS | AbiLinux.CLONE_PARENT_SETTID |
                AbiLinux.CLONE_CHILD_CLEARTID | AbiLinux.CLONE_DETACHED)),
            new AnyValue(), // stack
            new AnyValue(), // parent_tid
            new AnyValue(), // child_tid (amd64), tls (arm64)
            new AnyValue()), // tls (amd64), child_tid (arm64)
        [(ulong)Sysno.Mmap] = new Or(
            new PerArg(
                new AnyValue(),
                new AnyValue(),
                new EqualTo((ulong)AbiLinux.PROT_NONE),
                new EqualTo((ulong)(AbiLinux.MAP_PRIVATE | AbiLinux.MAP_ANONYMOUS | AbiLinux.MAP_NORESERVE))),
            new PerArg(
                new AnyValue(),
                new AnyValue(),
                new AnyValue(),
                new EqualTo((ulong)(AbiLinux.MAP_PRIVATE | AbiLinux.MAP_ANONYMOUS | AbiLinux.MAP_STACK)))),
        // TODO(eperot): remove this syscall seccomp rule
        [(ulong)Sysno.SetRobustList] = new MatchAll(),
        // TODO(eperot): remove this syscall seccomp rule
        [(ulong)Sysno.Clone3] = new MatchAll(),
        // TODO(eperot): remove this syscall seccomp rule
        [(ulong)Sysno.Rseq] = new MatchAll(),
    });

    /// <summary>The extra rules profiling needs (Go: ProfileFilters).</summary>
    public static SyscallRules ProfileFilters() => new(new Dictionary<ulong, ISyscallRule>
    {
        // x/sys/unix defines O_LARGEFILE as 0 on amd64 and arm64.
        [(ulong)Sysno.Openat] = new PerArg(
            new AnyValue(),
            new AnyValue(),
            new EqualTo((ulong)(AbiLinux.O_RDONLY | 0 | AbiLinux.O_CLOEXEC))),
        [(ulong)Sysno.Setitimer] = new MatchAll(),
        [(ulong)Sysno.TimerCreate] = new PerArg(
            new EqualTo((ulong)AbiLinux.CLOCK_THREAD_CPUTIME_ID), /* which */
            new AnyValue(), /* sevp */
            new AnyValue()), /* timerid */
        [(ulong)Sysno.TimerDelete] = new MatchAll(),
        [(ulong)Sysno.TimerSettime] = new PerArg(
            new AnyValue(), /* timerid */
            new EqualTo(0), /* flags */
            new AnyValue(), /* new_value */
            new EqualTo(0)), /* old_value */
    });

    /// <summary>The rules instrumented builds need; none in this build (Go: InstrumentationFilters).</summary>
    public static SyscallRules InstrumentationFilters() => new();
}
