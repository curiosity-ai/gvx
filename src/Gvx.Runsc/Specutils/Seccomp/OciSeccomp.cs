// Port of runsc/specutils/seccomp/seccomp.go, audit_amd64.go, and
// audit_arm64.go: OCI LinuxSeccomp profiles to sentry seccomp filters.

using System.Globalization;
using Gvx.Abi;
using Gvx.Seccomp;
using Gvx.Specs;
using Linux = Gvx.Abi.Linux;
using BpfPkg = Gvx.Bpf.Bpf;
using BpfProgram = Gvx.Bpf.Program;
using SeccompPkg = Gvx.Seccomp.Seccomp;
using SProgram = Gvx.Seccomp.Program;
using SyscallFilter = Gvx.Sentry.Kernel.SyscallFilter;
using SyscallTable = Gvx.Sentry.Kernel.SyscallTable;

namespace Gvx.Runsc.Specutils.Seccomp;

/// <summary>An invalid OCI seccomp profile; the message is Go's error text.</summary>
public sealed class OciSeccompException(string message, Exception? inner = null) : Exception(message, inner);

/// <summary>
/// One entry of LinuxSeccomp.Syscalls (Go: ociRule).
/// </summary>
/// <param name="Sysnos">The syscall numbers the rule applies to.</param>
/// <param name="Rule">Matches the arguments; MatchAll if the entry has no conditions.</param>
/// <param name="Action">Applies when Rule matches.</param>
internal readonly record struct OciRule(ulong[] Sysnos, ISyscallRule Rule, SeccompAction Action);

/// <summary>The action of the rules for one syscall number (Go: syscallAction).</summary>
internal record struct OciSyscallAction(BPFAction Action, bool Fixed, bool Final);

/// <summary>Package functions of runsc/specutils/seccomp.</summary>
public static class OciSeccomp
{
    private static readonly SeccompAction KillThreadAction = SeccompAction.KillThread;
    private static readonly SeccompAction KillProcessAction = SeccompAction.KillProcess;
    private static readonly SeccompAction TrapAction = SeccompAction.Trap;

    // The default errno of SCMP_ACT_ERRNO and code of SCMP_ACT_TRACE, as in runc.
    private static readonly SeccompAction ErrnoAction = SeccompAction.ReturnError.Code((ushort)Gvx.Errors.Errno.EPERM);
    private static readonly SeccompAction TraceAction = SeccompAction.Trace.Code((ushort)Gvx.Errors.Errno.EPERM);
    private static readonly SeccompAction AllowAction = SeccompAction.Allow;
    private static readonly SeccompAction LogAction = SeccompAction.Log;

    // Go: sentry.MaxSyscallNum.
    private const ulong MaxSyscallNum = (ulong)Gvx.Abi.Sentry.Sentry.MaxSyscallNum;

    /// <summary>The host's audit architecture (Go: nativeArchAuditNo).</summary>
    public static uint NativeArchAuditNo => SeccompPkg.LinuxAuditArch;

    /// <summary>
    /// Builds a seccomp filter from an OCI seccomp config (Go: BuildFilter).
    /// Throws <see cref="OciSeccompException"/> with Go's error text.
    /// </summary>
    public static SyscallFilter BuildFilter(LinuxSeccomp s) => BuildFilter(s, NativeArchAuditNo);

    /// <summary>BuildFilter for the given audit architecture; tests pin amd64.</summary>
    internal static SyscallFilter BuildFilter(LinuxSeccomp s, uint auditArch)
    {
        SeccompAction defaultAction;
        try
        {
            defaultAction = ConvertAction(s.DefaultAction, s.DefaultErrnoRet);
        }
        catch (OciSeccompException e)
        {
            throw new OciSeccompException($"seccomp default action: {e.Message}", e);
        }
        List<OciRule> rules;
        try
        {
            rules = ConvertRules(s, auditArch);
        }
        catch (OciSeccompException e)
        {
            throw new OciSeccompException($"invalid seccomp rules: {e.Message}", e);
        }
        return BuildFilterFromRules(rules, defaultAction, auditArch);
    }

    // Go: buildFilter.
    private static SyscallFilter BuildFilterFromRules(List<OciRule> rules, SeccompAction defaultAction, uint auditArch)
    {
        BPFAction defaultBPFAction = defaultAction.BPF(Linux.SECCOMP_RET_KILL_PROCESS);
        Dictionary<ulong, OciSyscallAction> actions = SyscallActions(rules, defaultBPFAction);
        (BPFAction, bool) FixedAction(ulong sysno)
        {
            if (sysno > MaxSyscallNum)
            {
                return (default, false);
            }
            if (!actions.TryGetValue(sysno, out var sa))
            {
                return (defaultBPFAction, true);
            }
            return (sa.Action, sa.Fixed);
        }
        BpfProgram program = BuildProgram(rules, defaultAction, auditArch, sysno => !FixedAction(sysno).Item2);
        return SyscallFilter.NewSyscallFilterWithFixedActions(auditArch, program, sysno => FixedAction((ulong)(long)sysno));
    }

    // Go: buildProgram.
    private static BpfProgram BuildProgram(List<OciRule> rules, SeccompAction defaultAction, uint auditArch, Func<ulong, bool> include)
    {
        var ruleSets = new List<RuleSet>(rules.Count);
        foreach (OciRule r in rules)
        {
            var sysRules = new SyscallRules();
            foreach (ulong sysno in r.Sysnos)
            {
                if (include(sysno))
                {
                    sysRules.Add(sysno, r.Rule);
                }
            }
            if (sysRules.Size() == 0)
            {
                continue;
            }
            ruleSets.Add(new RuleSet { Rules = sysRules, Action = r.Action });
        }
        var prog = new SProgram
        {
            RuleSets = ruleSets,
            Options = new ProgramOptions
            {
                DefaultAction = defaultAction,
                BadArchAction = KillThreadAction,
                AuditArch = auditArch,
            },
        };
        Gvx.Bpf.Instruction[] instrs;
        try
        {
            instrs = prog.Build(out _);
        }
        catch (SeccompException e)
        {
            throw new OciSeccompException($"building seccomp program: {e.Message}", e);
        }
        if (!BpfPkg.TryCompile(instrs, true, out BpfProgram program, out var err))
        {
            throw new OciSeccompException($"compiling seccomp program: {err.Message}");
        }
        return program;
    }

    /// <summary>
    /// Returns the action of each syscall number in rules (Go:
    /// syscallActions). The first matching rule gives the action.
    /// </summary>
    internal static Dictionary<ulong, OciSyscallAction> SyscallActions(List<OciRule> rules, BPFAction defaultAction)
    {
        int numSysnos = 0;
        foreach (OciRule r in rules)
        {
            numSysnos += r.Sysnos.Length;
        }
        var actions = new Dictionary<ulong, OciSyscallAction>(numSysnos);
        foreach (OciRule r in rules)
        {
            BPFAction action = r.Action.BPF(defaultAction);
            foreach (ulong sysno in r.Sysnos)
            {
                if (!actions.TryGetValue(sysno, out var sa))
                {
                    sa = new OciSyscallAction(action, true, false);
                }
                else if (sa.Final)
                {
                    continue;
                }
                else if (sa.Action != action)
                {
                    sa.Fixed = false;
                }
                sa.Final = r.Rule is MatchAll;
                actions[sysno] = sa;
            }
        }
        foreach (ulong sysno in actions.Keys.ToArray())
        {
            var sa = actions[sysno];
            if (!sa.Final && sa.Action != defaultAction)
            {
                sa.Fixed = false;
                actions[sysno] = sa;
            }
        }
        return actions;
    }

    /// <summary>
    /// Returns the number of the named syscall on an architecture (Go:
    /// lookupSyscallNo).
    /// </summary>
    internal static bool TryLookupSyscallNo(uint arch, string name, out uint sysno, out string err)
    {
        SyscallTable? table = arch switch
        {
            Linux.AUDIT_ARCH_X86_64 => Gvx.Sentry.Syscalls.Linux.Linux.AMD64,
            Linux.AUDIT_ARCH_AARCH64 => Gvx.Sentry.Syscalls.Linux.Linux.ARM64,
            _ => null,
        };
        sysno = 0;
        if (table is null)
        {
            err = string.Create(CultureInfo.InvariantCulture, $"unsupported architecture: {arch}");
            return false;
        }
        foreach (var (num, sc) in table.Table)
        {
            if (sc.Name == name)
            {
                sysno = (uint)num;
                err = "";
                return true;
            }
        }
        err = $"syscall {GoText.Quote(name)} not found";
        return false;
    }

    /// <summary>
    /// Converts an OCI action (Go: convertAction). errnoRet is the requested
    /// return code, used only by SCMP_ACT_ERRNO and SCMP_ACT_TRACE.
    /// </summary>
    internal static SeccompAction ConvertAction(string act, ulong? errnoRet)
    {
        switch (act)
        {
            case "SCMP_ACT_KILL":
            case "SCMP_ACT_KILL_THREAD":
                return KillThreadAction;
            case "SCMP_ACT_KILL_PROCESS":
                return KillProcessAction;
            case "SCMP_ACT_TRAP":
                return TrapAction;
            case "SCMP_ACT_ERRNO":
                return WithErrnoRet(ErrnoAction, errnoRet);
            case "SCMP_ACT_TRACE":
                return WithErrnoRet(TraceAction, errnoRet);
            case "SCMP_ACT_LOG":
                return LogAction;
            case "SCMP_ACT_ALLOW":
                return AllowAction;
            default:
                throw new OciSeccompException($"invalid action: {act}");
        }
    }

    // Go: withErrnoRet.
    private static SeccompAction WithErrnoRet(SeccompAction act, ulong? errnoRet)
    {
        if (errnoRet is not { } ret)
        {
            return act;
        }
        if (ret > ushort.MaxValue)
        {
            throw new OciSeccompException(string.Create(CultureInfo.InvariantCulture, $"errnoRet {ret} does not fit in 16 bits"));
        }
        return act.Code((ushort)ret);
    }

    /// <summary>Converts the rules of s, keeping their order (Go: convertRules).</summary>
    internal static List<OciRule> ConvertRules(LinuxSeccomp s, uint auditArch)
    {
        // Architectures only matter for 32-bit syscalls on a 64-bit host,
        // which gVisor does not support, so only the native one is used.
        var rules = new List<OciRule>(s.Syscalls?.Count ?? 0);
        if (s.Syscalls is null)
        {
            return rules;
        }
        foreach (LinuxSyscall syscall in s.Syscalls)
        {
            SeccompAction action = ConvertAction(syscall.Action, syscall.ErrnoRet);
            ISyscallRule rule = new MatchAll();
            if (syscall.Args is { Count: > 0 })
            {
                rule = ConvertArgs(syscall.Args);
            }
            var sysnos = new List<ulong>(syscall.Names?.Count ?? 0);
            foreach (string name in syscall.Names ?? [])
            {
                if (!TryLookupSyscallNo(auditArch, name, out uint no, out _))
                {
                    // Assume the syscall does not exist on this architecture
                    // and ignore it, as runc does.
                    Log.Warningf($"OCI seccomp: ignoring syscall {GoText.Quote(name)}");
                    continue;
                }
                sysnos.Add(no);
            }
            rules.Add(new OciRule([.. sysnos], rule, action));
        }
        return rules;
    }

    // Go: convertArgs.
    private static ISyscallRule ConvertArgs(List<LinuxSeccompArg> args)
    {
        Span<ulong> argCounts = stackalloc ulong[SeccompPkg.RuleIP];
        foreach (LinuxSeccompArg arg in args)
        {
            if (arg.Index >= (ulong)argCounts.Length)
            {
                throw new OciSeccompException(string.Create(CultureInfo.InvariantCulture, $"invalid index: {arg.Index}"));
            }
            argCounts[(int)arg.Index]++;
        }

        // When several conditions name the same argument, any one of them
        // triggers the action (OR); otherwise all must match (AND). This is
        // runc's legacy behavior.
        bool hasMultipleArgs = false;
        foreach (ulong count in argCounts)
        {
            if (count > 1)
            {
                hasMultipleArgs = true;
                break;
            }
        }

        if (hasMultipleArgs)
        {
            var rules = new List<ISyscallRule>(args.Count);
            foreach (LinuxSeccompArg arg in args)
            {
                var r = new PerArg();
                ConvertRule(arg, ref r);
                rules.Add(r);
            }
            return new Or([.. rules]);
        }

        var rule = new PerArg();
        foreach (LinuxSeccompArg arg in args)
        {
            ConvertRule(arg, ref rule);
        }
        return rule;
    }

    // Go: convertRule.
    private static void ConvertRule(LinuxSeccompArg arg, ref PerArg perArg)
    {
        int i = (int)arg.Index;
        perArg[i] = arg.Op switch
        {
            "SCMP_CMP_EQ" => new EqualTo(arg.Value),
            "SCMP_CMP_NE" => new NotEqual(arg.Value),
            "SCMP_CMP_GT" => new GreaterThan(arg.Value),
            "SCMP_CMP_GE" => new GreaterThanOrEqual(arg.Value),
            "SCMP_CMP_LT" => new LessThan(arg.Value),
            "SCMP_CMP_LE" => new LessThanOrEqual(arg.Value),
            "SCMP_CMP_MASKED_EQ" => SeccompPkg.MaskedEqual(arg.Value, arg.ValueTwo),
            _ => throw new OciSeccompException($"unsupported operand: {GoText.Quote(arg.Op)}"),
        };
    }
}
