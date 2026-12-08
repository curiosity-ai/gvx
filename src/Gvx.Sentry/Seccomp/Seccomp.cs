// Port of pkg/seccomp/seccomp.go, seccomp_amd64.go, seccomp_arm64.go, and
// the package-level parts of seccomp_rules.go.
//
// The *_state_autogen.go files are empty for this package.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Bpf;
using BpfPkg = Gvx.Bpf.Bpf;

namespace Gvx.Seccomp;

/// <summary>Package-level constants and functions of pkg/seccomp.</summary>
public static partial class Seccomp
{
    // Offsets into struct seccomp_data (include/linux/seccomp.h).
    internal const uint SeccompDataOffsetNR = 0;
    internal const uint SeccompDataOffsetArch = 4;
    internal const uint SeccompDataOffsetIPLow = 8;
    internal const uint SeccompDataOffsetIPHigh = 12;
    internal const uint SeccompDataOffsetArgs = 16;

    internal static uint SeccompDataOffsetArgLow(int i) => (uint)(SeccompDataOffsetArgs + (i * 8));

    /// <summary>The PerArg slot that matches the instruction pointer.</summary>
    public const int RuleIP = 6;

    /// <summary>The offset to skip one instruction.</summary>
    private const byte SkipOneInst = 1;

    /// <summary>The label of the default action.</summary>
    internal static readonly Label DefaultLabel = new("default_action");

    /// <summary>The bit set in the instruction pointer of a vsyscall page call.</summary>
    private const uint VsyscallPageIPMask = 1u << 31;

    /// <summary>The AUDIT_ARCH of the host (Go: LINUX_AUDIT_ARCH).</summary>
    public static readonly uint LinuxAuditArch = Arch.IsArm64 ? Linux.AUDIT_ARCH_AARCH64 : Linux.AUDIT_ARCH_X86_64;

    /// <summary>The seccomp(2) syscall number of the host (Go: SYS_SECCOMP).</summary>
    public static readonly ulong SysSeccomp = Arch.IsArm64 ? 277UL : 317UL;

    /// <summary>Names syscalls in debug output. Replaceable at startup, as in Go.</summary>
    public static Func<ulong, string> SyscallName { get; set; } = sysno => $"syscall_{sysno}";

    /// <summary>Matches values equal to value after masking with mask.</summary>
    public static IValueMatcher MaskedEqual(ulong mask, ulong value) => new MaskedEqualMatcher(mask, value);

    /// <summary>Matches values with no bits outside allowlist.</summary>
    public static IValueMatcher BitsAllowlist(ulong allowlist) => MaskedEqual(~allowlist, 0);

    /// <summary>Denies creating executable mappings and making existing ones executable.</summary>
    public static SyscallRules DenyNewExecMappings => new(new Dictionary<ulong, ISyscallRule>
    {
        // SYS_MMAP and SYS_MPROTECT; PROT_EXEC is 4.
        [Arch.IsArm64 ? 222UL : 9UL] = new PerArg(new AnyValue(), new AnyValue(), MaskedEqual(4, 4)),
        [Arch.IsArm64 ? 226UL : 10UL] = new PerArg(new AnyValue(), new AnyValue(), MaskedEqual(4, 4)),
    });

    /// <summary>
    /// Writes d into buf and returns the written part. Throws if buf is too
    /// small, where Go panics.
    /// </summary>
    public static Span<byte> DataAsBPFInput(in SeccompData d, Span<byte> buf)
    {
        int size = Marshalling.Marshaller.SizeBytes<SeccompData>();
        if (buf.Length < size)
        {
            throw new InvalidOperationException($"buffer must be at least {size} bytes long");
        }
        Marshalling.Marshaller.MarshalBytes(in d, buf);
        return buf[..size];
    }
}

/// <summary>A label in a syscall program (Go: seccomp.label).</summary>
public readonly record struct Label(string Name)
{
    public override string ToString() => Name;
}

/// <summary>
/// The action of a matched rule set (Go: seccomp.Action, a string). Named
/// SeccompAction so it does not clash with System.Action.
/// </summary>
public readonly record struct SeccompAction(string Value)
{
    /// <summary>ProgramOptions.DefaultAction, or KillProcess if that is Default too.</summary>
    public static readonly SeccompAction Default = new("");
    public static readonly SeccompAction Allow = new("allow");
    public static readonly SeccompAction Trap = new("trap");
    public static readonly SeccompAction KillThread = new("kill_thread");
    public static readonly SeccompAction KillProcess = new("kill_process");
    public static readonly SeccompAction UserNotify = new("user_notify");
    public static readonly SeccompAction Log = new("log");
    public static readonly SeccompAction ReturnError = new("return_error");
    public static readonly SeccompAction Trace = new("trace");

    private string V => Value ?? "";

    /// <summary>Returns an action holding code. Behavior depends on the action.</summary>
    public SeccompAction Code(ushort code)
    {
        int colon = V.IndexOf(':', StringComparison.Ordinal);
        // Go formats the Action prefix with %s, so an empty prefix prints "[default]".
        string prefix = colon != -1 ? new SeccompAction(V[..colon]).ToString() : ToString();
        return new SeccompAction(prefix + ":" + code.ToString("x4", CultureInfo.InvariantCulture));
    }

    public override string ToString() => V.Length == 0 ? "[default]" : V;

    /// <summary>
    /// Returns the BPF action; Default maps to defaultAction. Throws
    /// <see cref="InvalidOperationException"/> with Go's panic text for an
    /// unknown action or a bad code.
    /// </summary>
    public BPFAction BPF(BPFAction defaultAction)
    {
        switch (V)
        {
            case "":
                return defaultAction;
            case "allow":
                return Linux.SECCOMP_RET_ALLOW;
            case "user_notify":
                return Linux.SECCOMP_RET_USER_NOTIF;
            case "log":
                return Linux.SECCOMP_RET_LOG;
            case "trap":
                return Linux.SECCOMP_RET_TRAP;
            case "trace":
                return Linux.SECCOMP_RET_TRACE;
            case "return_error":
                return Linux.SECCOMP_RET_ERRNO;
            case "kill_thread":
                return Linux.SECCOMP_RET_KILL_THREAD;
            case "kill_process":
                return Linux.SECCOMP_RET_KILL_PROCESS;
        }
        int colon = V.IndexOf(':', StringComparison.Ordinal);
        if (colon == -1)
        {
            throw new InvalidOperationException($"unknown seccomp action: {this}");
        }
        var ins = new SeccompAction(V[..colon]);
        string digits = V[(colon + 1)..];
        if (ParseUint16Hex(digits) is not { } code)
        {
            throw new InvalidOperationException($"failed to parse seccomp action: {s_parseError}");
        }
        return ins.BPF(defaultAction).WithReturnCode(code);
    }

    [ThreadStatic]
    private static string? s_parseError;

    /// <summary>Parses s as strconv.ParseUint(s, 16, 16) does, recording Go's error text on failure.</summary>
    private static ushort? ParseUint16Hex(string s)
    {
        string q = GoText.Quote(s);
        if (s.Length == 0)
        {
            s_parseError = $"strconv.ParseUint: parsing {q}: invalid syntax";
            return null;
        }
        ulong n = 0;
        foreach (char c in s)
        {
            int d = c switch
            {
                >= '0' and <= '9' => c - '0',
                >= 'a' and <= 'z' => c - 'a' + 10,
                >= 'A' and <= 'Z' => c - 'A' + 10,
                _ => 99,
            };
            if (d >= 16)
            {
                s_parseError = $"strconv.ParseUint: parsing {q}: invalid syntax";
                return null;
            }
            n = (n * 16) + (ulong)d;
            if (n > 0xffff)
            {
                s_parseError = $"strconv.ParseUint: parsing {q}: value out of range";
                return null;
            }
        }
        return (ushort)n;
    }
}

/// <summary>A set of rules and the action taken when one matches (Go: seccomp.RuleSet).</summary>
public sealed class RuleSet
{
    public SyscallRules Rules { get; set; } = new();

    public SeccompAction Action { get; set; }

    /// <summary>Requires calls to come from the vsyscall page.</summary>
    public bool Vsyscall { get; set; }
}

/// <summary>Options of a seccomp program (Go: seccomp.ProgramOptions).</summary>
public sealed class ProgramOptions
{
    /// <summary>The action when no rule matches.</summary>
    public SeccompAction DefaultAction { get; set; }

    /// <summary>The action when seccomp_data.arch is not the host's.</summary>
    public SeccompAction BadArchAction { get; set; }

    /// <summary>Disables rule and BPF optimizations.</summary>
    public bool SkipOptimizations { get; set; }

    /// <summary>Memoizes optimized rules across builds, if set.</summary>
    public OptimizedRuleCache? RuleCache { get; set; }

    /// <summary>The hottest syscalls, most frequent first; checked linearly before the rest.</summary>
    public ulong[] HotSyscalls { get; set; } = [];

    /// <summary>Returns a shallow copy, as Go copies the struct.</summary>
    public ProgramOptions Clone() => (ProgramOptions)MemberwiseClone();

    internal BPFAction DefaultBPFAction() => DefaultAction.BPF(Linux.SECCOMP_RET_KILL_PROCESS);
}

/// <summary>Information about a program build. Durations are nanoseconds.</summary>
public readonly record struct BuildStats(
    long SizeBeforeOptimizations,
    long SizeAfterOptimizations,
    long BuildDuration,
    long RuleOptimizeDuration,
    long BPFOptimizeDuration);

/// <summary>A complete seccomp program (Go: seccomp.Program).</summary>
public sealed class Program
{
    /// <summary>The rule sets; the first matching one wins.</summary>
    public List<RuleSet> RuleSets { get; set; } = [];

    public ProgramOptions Options { get; set; } = new();

    /// <summary>
    /// Builds the BPF program. Throws <see cref="SeccompException"/> with
    /// Go's message on an error. Like Go, it may rewrite Or and And rules in
    /// the rule sets while optimizing.
    /// </summary>
    public Instruction[] Build(out BuildStats stats)
    {
        long start = Stopwatch.GetTimestamp();
        OrderedRuleSets ors = OrderedRuleSets.Order(RuleSets, Options, out long ruleOptimizeNs);

        BPFAction defaultAction = Options.DefaultBPFAction();
        var possibleActions = new HashSet<BPFAction>();
        foreach (RuleSet rs in RuleSets)
        {
            possibleActions.Add(rs.Action.BPF(defaultAction));
        }

        var program = new SyscallProgram(new ProgramBuilder());

        // Check the architecture first.
        var badArch = new Label("badarch");
        program.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, Seccomp.SeccompDataOffsetArch);
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, Seccomp.LinuxAuditArch, badArch);
        var orsFrag = program.Record();
        ors.Render(program);
        orsFrag.MustHaveJumpedToOrReturned([Seccomp.DefaultLabel], possibleActions);

        program.Label(Seccomp.DefaultLabel);
        program.Ret(defaultAction);

        program.Label(badArch);
        program.Ret(Options.BadArchAction.BPF(defaultAction));

        Instruction[] insns;
        try
        {
            insns = program.Builder.Instructions();
        }
        catch (ProgramBuilderException e)
        {
            throw new SeccompException(e.Message, e);
        }
        long before = insns.Length;
        long buildNs = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds - ruleOptimizeNs;
        long bpfOptimizeNs = 0;
        long after = before;
        if (!Options.SkipOptimizations)
        {
            insns = BpfPkg.Optimize(insns);
            bpfOptimizeNs = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds - buildNs - ruleOptimizeNs;
            after = insns.Length;
            if (Gvx.Log.IsLogging(LogLevel.Debug))
            {
                Gvx.Log.Debugf($"Seccomp program optimized from {before} to {after} instructions; took {buildNs}ns to build and {bpfOptimizeNs}ns to optimize");
            }
        }
        stats = new BuildStats(before, after, buildNs, ruleOptimizeNs, bpfOptimizeNs);
        return insns;
    }

    /// <summary>
    /// Builds the program and installs it on all threads of the process.
    /// Linux only. Go also takes a timing.Timer, which is not ported.
    /// </summary>
    public void Install()
    {
        long total = 0;
        foreach (RuleSet rs in RuleSets)
        {
            total += rs.Rules.Size();
        }
        Gvx.Log.Infof($"Installing seccomp filters for {total} syscalls (action={Options.DefaultAction})");
        Instruction[] insns = Build(out _);
        if (Gvx.Log.IsLogging(LogLevel.Debug))
        {
            string text;
            try
            {
                text = BpfPkg.DecodeInstructions(insns);
            }
            catch (FormatException e)
            {
                text = $"Error: {e.Message}\n";
            }
            Gvx.Log.Debugf($"Seccomp program dump:\n{text}");
        }
        try
        {
            Seccomp.SetFilter(insns);
        }
        catch (Exception e) when (e is SeccompException or Errors.LinuxErrorException)
        {
            throw new SeccompException($"failed to set filter: {e.Message}", e);
        }
        Gvx.Log.Infof($"Seccomp filters installed.");
    }
}

public static partial class Seccomp
{
    /// <summary>
    /// Installs insns as a seccomp filter on every thread of the process
    /// (SECCOMP_FILTER_FLAG_TSYNC), after setting no_new_privs. Linux only;
    /// throws <see cref="PlatformNotSupportedException"/> elsewhere and
    /// <see cref="SeccompException"/> on failure.
    /// </summary>
    public static void SetFilter(ReadOnlySpan<Instruction> insns)
    {
        if (!OperatingSystem.IsLinux())
        {
            throw new PlatformNotSupportedException("seccomp filters need a Linux host");
        }
        int errno = Interop.SeccompHost.SetFilter(MemoryMarshal.AsBytes(insns), (ushort)insns.Length, SysSeccomp, out long tid);
        if (errno != 0)
        {
            throw new Errors.LinuxErrorException((Errors.Errno)errno);
        }
        if (tid != 0)
        {
            throw new SeccompException($"couldn't synchronize filter to TID {tid}");
        }
    }
}

/// <summary>Builds a BPF program for syscall rules (Go: seccomp.syscallProgram).</summary>
public sealed class SyscallProgram
{
    internal SyscallProgram(ProgramBuilder builder) => Builder = builder;

    internal ProgramBuilder Builder { get; }

    /// <summary>Adds a statement.</summary>
    public void Stmt(ushort code, uint k) => Builder.AddStmt(code, k);

    /// <summary>Adds an unconditional jump to label.</summary>
    public void JumpTo(Label label) => Builder.AddDirectJumpLabel(label.Name);

    /// <summary>Jumps to jt if the condition holds; continues otherwise.</summary>
    public void If(ushort code, uint k, Label jt)
    {
        Builder.AddJump(code, k, 0, 1);
        JumpTo(jt);
    }

    /// <summary>Jumps to jf if the condition fails; continues otherwise.</summary>
    public void IfNot(ushort code, uint k, Label jf)
    {
        Builder.AddJump(code, k, 1, 0);
        JumpTo(jf);
    }

    /// <summary>Adds a return of action.</summary>
    public void Ret(BPFAction action) => Stmt(BpfPkg.Ret | BpfPkg.K, action.Value);

    /// <summary>Places label. Throws if it was placed already, where Go panics.</summary>
    public void Label(Label label)
    {
        try
        {
            Builder.AddLabel(label.Name);
        }
        catch (ProgramBuilderException e)
        {
            throw new InvalidOperationException($"cannot add label {GoText.Quote(label.Name)} to program: {e.Message}", e);
        }
    }

    /// <summary>Starts recording added instructions, for outcome assertions.</summary>
    public SyscallProgramFragment Record() => new(Builder.Record());
}

/// <summary>Instructions added since Record (Go: seccomp.syscallProgramFragment).</summary>
public readonly struct SyscallProgramFragment
{
    private readonly Func<ProgramFragment> _get;

    internal SyscallProgramFragment(Func<ProgramFragment> get) => _get = get;

    /// <summary>Asserts that the fragment always jumps to one of labels.</summary>
    public void MustHaveJumpedTo(params ReadOnlySpan<Label> labels) => MustHaveJumpedToOrReturned(labels, null);

    /// <summary>
    /// Asserts that the fragment always jumps to one of labels or returns one
    /// of returns. Throws <see cref="InvalidOperationException"/> with Go's
    /// panic text otherwise.
    /// </summary>
    public void MustHaveJumpedToOrReturned(ReadOnlySpan<Label> labels, HashSet<BPFAction>? returns)
    {
        ProgramFragment fragment = _get();
        FragmentOutcomes o = fragment.Outcomes();
        if (o.MayFallThrough)
        {
            throw new InvalidOperationException($"fragment {fragment} may fall through");
        }
        if ((returns is null || returns.Count == 0) && o.MayReturn())
        {
            throw new InvalidOperationException($"fragment {fragment} may return");
        }
        if (o.MayReturnRegisterA)
        {
            throw new InvalidOperationException($"fragment {fragment} may return register A");
        }
        if (o.MayJumpToKnownOffsetBeyondFragment)
        {
            throw new InvalidOperationException($"fragment {fragment} may jump to an offset beyond the fragment");
        }
        foreach (string jump in o.MayJumpToUnresolvedLabels)
        {
            bool found = false;
            foreach (Label want in labels)
            {
                if (want.Name == jump)
                {
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                throw new InvalidOperationException($"fragment {fragment} may jump to a label {GoText.Quote(jump)} which is not one of [{string.Join(' ', labels.ToArray())}]");
            }
        }
        foreach (BPFAction r in o.MayReturnImmediate)
        {
            if (returns is null || !returns.Contains(r))
            {
                string set = returns is null ? "map[]" : "map[" + string.Join(' ', returns.OrderBy(a => a.Value).Select(a => $"{a}:{{}}")) + "]";
                throw new InvalidOperationException($"fragment {fragment} may return a value {GoText.Quote(r.ToString())} which is not one of {set}");
            }
        }
    }
}

/// <summary>Generates unique labels and tracks where rules jump (Go: seccomp.labelSet).</summary>
public sealed class LabelSet
{
    private readonly string _prefix;
    private long _counter;

    internal LabelSet(string prefix, Label matched = default, Label mismatched = default)
    {
        _prefix = prefix;
        Matched = matched;
        Mismatched = mismatched;
    }

    /// <summary>The label a matching rule jumps to.</summary>
    public Label Matched { get; }

    /// <summary>The label a mismatching rule jumps to.</summary>
    public Label Mismatched { get; }

    /// <summary>Returns a new unique label.</summary>
    public Label NewLabel() => new($"{_prefix}#{_counter++}");

    /// <summary>Returns a nested label set for a sub-rule.</summary>
    public LabelSet Push(string suffix, Label match, Label mismatch) =>
        new(_prefix.Length == 0 ? suffix : $"{_prefix}_{suffix}", match, mismatch);
}

/// <summary>Loads the halves of a 64-bit seccomp_data field into A (Go: seccomp.matchedValue).</summary>
public readonly struct MatchedValue
{
    private readonly SyscallProgram _program;
    private readonly uint _high;
    private readonly uint _low;

    internal MatchedValue(SyscallProgram program, uint high, uint low)
    {
        _program = program;
        _high = high;
        _low = low;
    }

    /// <summary>Loads the high 32 bits into A.</summary>
    public void LoadHigh32Bits() => _program.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, _high);

    /// <summary>Loads the low 32 bits into A.</summary>
    public void LoadLow32Bits() => _program.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, _low);
}

/// <summary>A rule and the action it returns (Go: seccomp.syscallRuleAction).</summary>
internal sealed class SyscallRuleAction(ISyscallRule rule, BPFAction action)
{
    public ISyscallRule Rule = rule;
    public readonly BPFAction Action = action;

    public override string ToString() =>
        Rule is MatchAll ? Action.ToString() : $"({Rule}) => {Action}";
}

/// <summary>What to do for one syscall number (Go: seccomp.singleSyscallRuleSet).</summary>
internal sealed class SingleSyscallRuleSet(ulong sysno, List<SyscallRuleAction> rules, bool vsyscall)
{
    public readonly ulong Sysno = sysno;
    public readonly List<SyscallRuleAction> Rules = rules;
    public readonly bool Vsyscall = vsyscall;

    public void Render(SyscallProgram program, LabelSet ls, Label noMatch)
    {
        var frag = program.Record();
        if (Vsyscall)
        {
            // The vsyscall page has the top bit of RIP set.
            program.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, Seccomp.SeccompDataOffsetIPHigh);
            program.IfNot(BpfPkg.Jmp | BpfPkg.Jset | BpfPkg.K, 1u << 31, noMatch);
        }
        var actions = new HashSet<BPFAction>();
        for (int i = 0; i < Rules.Count; i++)
        {
            SyscallRuleAction ra = Rules[i];
            actions.Add(ra.Action);
            Label nextRule = ls.NewLabel();
            string suffix = $"sysno{Sysno}_rule{i}";
            LabelSet ruleLabels = ls.Push(suffix, ls.NewLabel(), nextRule);
            var ruleFrag = program.Record();
            ra.Rule.Render(program, ruleLabels);
            program.Label(ruleLabels.Matched);
            program.Ret(ra.Action);
            ruleFrag.MustHaveJumpedToOrReturned([nextRule], [ra.Action]);
            program.Label(nextRule);
        }
        program.JumpTo(noMatch);
        frag.MustHaveJumpedToOrReturned([noMatch], actions);
    }

    public override string ToString()
    {
        var sb = new StringBuilder(Vsyscall ? "Vsyscall " : "Syscall  ");
        sb.Append(Sysno.ToString(CultureInfo.InvariantCulture).PadLeft(3)).Append(": ");
        switch (Rules.Count)
        {
            case 0:
                sb.Append("(no rules)");
                break;
            case 1:
                sb.Append(Rules[0]);
                break;
            default:
                sb.Append('{').AppendJoin("; ", Rules).Append('}');
                break;
        }
        return sb.ToString();
    }
}

/// <summary>
/// The rendering order of rule sets: hot non-trivial syscalls linearly,
/// then cold non-trivial and trivial ones as binary search trees (Go:
/// seccomp.orderedRuleSets).
/// </summary>
internal sealed class OrderedRuleSets
{
    public readonly Dictionary<ulong, SingleSyscallRuleSet> HotNonTrivial = [];
    public List<ulong> HotNonTrivialOrder = [];
    public readonly Dictionary<ulong, SingleSyscallRuleSet> ColdNonTrivial = [];
    public readonly Dictionary<ulong, SingleSyscallRuleSet> Trivial = [];

    /// <summary>
    /// Orders the rule sets. Go iterates maps in random order here; the
    /// result does not depend on it unless rule objects are shared, and this
    /// port uses insertion order.
    /// </summary>
    public static OrderedRuleSets Order(List<RuleSet> rules, ProgramOptions options, out long optimizeNs)
    {
        var vsyscallBySysno = new Dictionary<ulong, bool>();
        foreach (RuleSet rs in rules)
        {
            foreach ((ulong sysno, _) in rs.Rules.Entries)
            {
                if (vsyscallBySysno.TryGetValue(sysno, out bool prev))
                {
                    if (prev != rs.Vsyscall)
                    {
                        throw new SeccompException($"syscall {sysno} has conflicting vsyscall checking rules");
                    }
                }
                else
                {
                    vsyscallBySysno[sysno] = rs.Vsyscall;
                }
            }
        }

        var all = new Dictionary<ulong, List<SyscallRuleAction>>();
        BPFAction defaultAction = options.DefaultBPFAction();
        foreach (RuleSet rs in rules)
        {
            BPFAction action = rs.Action.BPF(defaultAction);
            foreach ((ulong sysno, ISyscallRule rule) in rs.Rules.Entries)
            {
                if (!all.TryGetValue(sysno, out List<SyscallRuleAction>? existing))
                {
                    all[sysno] = [new SyscallRuleAction(rule, action)];
                    continue;
                }
                if (existing[^1].Action == action)
                {
                    // Same action as the last rule: union the rules.
                    existing[^1].Rule = new Or(existing[^1].Rule, rule);
                }
                else
                {
                    existing.Add(new SyscallRuleAction(rule, action));
                }
            }
        }

        optimizeNs = 0;
        if (!options.SkipOptimizations)
        {
            long start = Stopwatch.GetTimestamp();
            foreach (List<SyscallRuleAction> ras in all.Values)
            {
                foreach (SyscallRuleAction ra in ras)
                {
                    ra.Rule = Seccomp.OptimizeSyscalls(ra.Rule, options.RuleCache);
                }
            }
            optimizeNs = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        }

        var isTrivial = new Dictionary<ulong, bool>();
        foreach ((ulong sysno, List<SyscallRuleAction> ras) in all)
        {
            foreach (SyscallRuleAction ra in ras)
            {
                bool trivial = ra.Rule is MatchAll && !vsyscallBySysno[sysno];
                isTrivial[sysno] = isTrivial.TryGetValue(sysno, out bool prev) ? prev && trivial : trivial;
            }
        }

        var hotIndex = new Dictionary<ulong, int>();
        for (int i = 0; i < options.HotSyscalls.Length; i++)
        {
            ulong sysno = options.HotSyscalls[i];
            if (!all.ContainsKey(sysno) || isTrivial[sysno] || hotIndex.ContainsKey(sysno))
            {
                continue;
            }
            hotIndex[sysno] = i;
        }
        var ors = new OrderedRuleSets { HotNonTrivialOrder = [.. hotIndex.Keys.OrderBy(s => hotIndex[s])] };
        foreach ((ulong sysno, List<SyscallRuleAction> ras) in all)
        {
            Dictionary<ulong, SingleSyscallRuleSet> sub = isTrivial[sysno] ? ors.Trivial
                : hotIndex.ContainsKey(sysno) ? ors.HotNonTrivial
                : ors.ColdNonTrivial;
            sub[sysno] = new SingleSyscallRuleSet(sysno, ras, vsyscallBySysno[sysno]);
        }
        if (Gvx.Log.IsLogging(LogLevel.Debug))
        {
            ors.Log();
        }
        return ors;
    }

    private void Log()
    {
        Gvx.Log.Debugf($"Ordered seccomp rules:");
        foreach ((string name, Dictionary<ulong, SingleSyscallRuleSet> m) in new[] { ("Hot non-trivial", HotNonTrivial), ("Cold non-trivial", ColdNonTrivial), ("Trivial", Trivial) })
        {
            if (m.Count == 0)
            {
                Gvx.Log.Debugf($"  {name} syscalls: None.");
                continue;
            }
            Gvx.Log.Debugf($"  {name} syscalls:");
            foreach (ulong sysno in m.Keys.Order())
            {
                Gvx.Log.Debugf($"    - {m[sysno]}");
            }
        }
        Gvx.Log.Debugf($"End of ordered seccomp rules.");
    }

    public void Render(SyscallProgram program)
    {
        var ls = new LabelSet("ors");
        var totalFrag = program.Record();
        program.Stmt(BpfPkg.Ld | BpfPkg.Abs | BpfPkg.W, Seccomp.SeccompDataOffsetNR);
        var checkedSysnos = new HashSet<ulong>();

        if (HotNonTrivialOrder.Count > 0)
        {
            Label notHot = ls.NewLabel();
            var hotFrag = program.Record();
            HashSet<BPFAction> actions = RenderLinear(program, ls, checkedSysnos, HotNonTrivial, HotNonTrivialOrder, notHot);
            hotFrag.MustHaveJumpedToOrReturned([notHot, Seccomp.DefaultLabel], actions);
            program.Label(notHot);
        }
        foreach (Dictionary<ulong, SingleSyscallRuleSet> map in new[] { ColdNonTrivial, Trivial })
        {
            if (map.Count == 0)
            {
                continue;
            }
            var frag = program.Record();
            Label noMatch = ls.NewLabel();
            HashSet<BPFAction> actions = RenderBST(program, checkedSysnos, map, noMatch);
            frag.MustHaveJumpedToOrReturned([noMatch, Seccomp.DefaultLabel], actions);
            program.Label(noMatch);
        }
        program.JumpTo(Seccomp.DefaultLabel);

        var allActions = new HashSet<BPFAction>();
        foreach (Dictionary<ulong, SingleSyscallRuleSet> map in new[] { HotNonTrivial, ColdNonTrivial, Trivial })
        {
            foreach (SingleSyscallRuleSet ssrs in map.Values)
            {
                foreach (SyscallRuleAction ra in ssrs.Rules)
                {
                    allActions.Add(ra.Action);
                }
            }
        }
        totalFrag.MustHaveJumpedToOrReturned([Seccomp.DefaultLabel], allActions);
    }

    /// <summary>Checks the syscalls in order, assuming the number is in A.</summary>
    private static HashSet<BPFAction> RenderLinear(SyscallProgram program, LabelSet ls, HashSet<ulong> alreadyChecked, Dictionary<ulong, SingleSyscallRuleSet> map, List<ulong> order, Label noMatch)
    {
        var all = new HashSet<BPFAction>();
        foreach (ulong sysno in order)
        {
            if (!map.TryGetValue(sysno, out SingleSyscallRuleSet? ssrs))
            {
                throw new InvalidOperationException($"syscall {sysno} found in linear order but not map");
            }
            Label next = ls.NewLabel();
            var frag = program.Record();
            var actions = new HashSet<BPFAction>();
            foreach (SyscallRuleAction ra in ssrs.Rules)
            {
                actions.Add(ra.Action);
                all.Add(ra.Action);
            }
            program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, (uint)ssrs.Sysno, next);
            ssrs.Render(program, ls, Seccomp.DefaultLabel);
            frag.MustHaveJumpedToOrReturned([next, Seccomp.DefaultLabel], actions);
            program.Label(next);
        }
        program.JumpTo(noMatch);
        alreadyChecked.UnionWith(order);
        return all;
    }

    /// <summary>Renders a binary search tree over the syscalls in map, assuming the number is in A.</summary>
    private static HashSet<BPFAction> RenderBST(SyscallProgram program, HashSet<ulong> alreadyChecked, Dictionary<ulong, SingleSyscallRuleSet> map, Label searchFailed)
    {
        var actions = new HashSet<BPFAction>();
        foreach (SingleSyscallRuleSet ssrs in map.Values)
        {
            foreach (SyscallRuleAction ra in ssrs.Rules)
            {
                actions.Add(ra.Action);
            }
        }
        ulong[] sorted = [.. map.Keys.Order()];
        var frag = program.Record();
        Node root = Node.Create(sorted);
        root.IsRoot = true;
        var known = new KnownRange(-1, 1L << 32, alreadyChecked);
        root.Traverse(RenderTraversal, known, map, program, searchFailed);
        root.Traverse(RenderRules, known, map, program, searchFailed);
        frag.MustHaveJumpedToOrReturned([searchFailed, Seccomp.DefaultLabel], actions);
        alreadyChecked.UnionWith(map.Keys);
        return actions;
    }

    /// <summary>
    /// Renders the search code of one node: go left if A is smaller, right
    /// if larger, and verify equality unless the path already proved it.
    /// </summary>
    private static void RenderTraversal(Node n, KnownRange rng, Dictionary<ulong, SingleSyscallRuleSet> map, SyscallProgram program, Label searchFailed)
    {
        if (!n.IsRoot)
        {
            program.Label(n.Label);
        }
        ulong sysno = n.Value;
        var frag = program.Record();
        var checkArgs = new Label($"checkArgs_{sysno}");
        long lower = rng.LowerBoundExclusive, upper = rng.UpperBoundExclusive;
        if (n.Left is not null)
        {
            program.IfNot(BpfPkg.Jmp | BpfPkg.Jge | BpfPkg.K, (uint)sysno, n.Left.Label);
            lower = (long)(sysno - 1);
        }
        if (n.Right is not null)
        {
            program.If(BpfPkg.Jmp | BpfPkg.Jgt | BpfPkg.K, (uint)sysno, n.Right.Label);
            upper = (long)(sysno + 1);
        }
        if (lower != (long)(sysno - 1) || upper != (long)(sysno + 1))
        {
            program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, (uint)sysno, searchFailed);
        }
        program.JumpTo(checkArgs);
        frag.MustHaveJumpedTo(Node.LabelOf(n.Left), Node.LabelOf(n.Right), checkArgs, searchFailed);
    }

    /// <summary>Renders the checkArgs_N code with the argument rules of one node.</summary>
    private static void RenderRules(Node n, KnownRange rng, Dictionary<ulong, SingleSyscallRuleSet> map, SyscallProgram program, Label searchFailed)
    {
        ulong sysno = n.Value;
        program.Label(new Label($"checkArgs_{sysno}"));
        var frag = program.Record();
        var actions = new HashSet<BPFAction>();
        foreach (SyscallRuleAction ra in map[sysno].Rules)
        {
            actions.Add(ra.Action);
        }
        map[sysno].Render(program, new LabelSet(n.Label.Name), Seccomp.DefaultLabel);
        frag.MustHaveJumpedToOrReturned([Seccomp.DefaultLabel], actions);
    }

    /// <summary>The syscall numbers known to be excluded on the path to a node (Go: knownRange).</summary>
    private readonly struct KnownRange(long lower, long upper, HashSet<ulong> previouslyChecked)
    {
        public readonly long LowerBoundExclusive = lower;
        public readonly long UpperBoundExclusive = upper;
        public readonly HashSet<ulong> PreviouslyChecked = previouslyChecked;

        /// <summary>Raises the lower bound, then past numbers checked earlier in the program.</summary>
        public KnownRange WithLowerBoundExclusive(long newLower)
        {
            long l = newLower;
            for (; l < UpperBoundExclusive; l++)
            {
                if (!PreviouslyChecked.Contains((ulong)(l + 1)))
                {
                    break;
                }
            }
            return new KnownRange(l, UpperBoundExclusive, PreviouslyChecked);
        }

        /// <summary>Lowers the upper bound, then past numbers checked earlier in the program.</summary>
        public KnownRange WithUpperBoundExclusive(long newUpper)
        {
            long u = newUpper;
            for (; LowerBoundExclusive < u; u--)
            {
                if (!PreviouslyChecked.Contains((ulong)(u - 1)))
                {
                    break;
                }
            }
            return new KnownRange(LowerBoundExclusive, u, PreviouslyChecked);
        }
    }

    private delegate void TraverseFunc(Node n, KnownRange rng, Dictionary<ulong, SingleSyscallRuleSet> map, SyscallProgram program, Label searchFailed);

    /// <summary>A binary search tree node.</summary>
    private sealed class Node(ulong value)
    {
        public readonly ulong Value = value;
        public Node? Left;
        public Node? Right;
        public bool IsRoot;

        public Label Label => new($"node_{Value}");

        /// <summary>Returns the node's label, or the default label for no node.</summary>
        public static Label LabelOf(Node? n) => n?.Label ?? Seccomp.DefaultLabel;

        /// <summary>Builds a balanced tree from sorted numbers. Throws on an empty span.</summary>
        public static Node Create(ReadOnlySpan<ulong> sysnos)
        {
            int i = sysnos.Length / 2;
            var parent = new Node(sysnos[i]);
            if (i > 0)
            {
                parent.Left = Create(sysnos[..i]);
            }
            if (i + 1 < sysnos.Length)
            {
                parent.Right = Create(sysnos[(i + 1)..]);
            }
            return parent;
        }

        public void Traverse(TraverseFunc fn, KnownRange kr, Dictionary<ulong, SingleSyscallRuleSet> map, SyscallProgram program, Label searchFailed)
        {
            fn(this, kr, map, program, searchFailed);
            Left?.Traverse(fn, kr.WithUpperBoundExclusive((long)Value), map, program, searchFailed);
            Right?.Traverse(fn, kr.WithLowerBoundExclusive((long)Value), map, program, searchFailed);
        }
    }
}
