// Port of the syscall rules of pkg/seccomp/seccomp_rules.go and
// SyscallRules.UsefulTestCases from pkg/seccomp/seccomp_fuzz_helpers.go.
//
// Go's Or and And are slices, and optimizer passes rewrite their elements
// in place, so a rule passed to Program.Build may change. Or and And are
// classes here so that the same aliasing holds. PerArg is a Go array value
// and stays a struct.

using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Abi;

namespace Gvx.Seccomp;

/// <summary>Verifies the arguments of one syscall (Go: seccomp.SyscallRule).</summary>
public interface ISyscallRule
{
    /// <summary>
    /// Adds instructions that end up jumping to labelSet.Matched or
    /// labelSet.Mismatched. They never fall through.
    /// </summary>
    void Render(SyscallProgram program, LabelSet labelSet);

    /// <summary>Returns a deep copy.</summary>
    ISyscallRule Copy();

    /// <summary>Replaces each child rule r with fn(r).</summary>
    void Recurse(Func<ISyscallRule, ISyscallRule> fn);

    /// <summary>Writes a unique representation of what the rule does; usable as a cache key.</summary>
    void Repr(StringBuilder sb);

    /// <summary>The Go type name, for messages that print %T.</summary>
    internal string GoType => "seccomp." + GetType().Name;
}

/// <summary>Matches every call.</summary>
public readonly struct MatchAll : ISyscallRule
{
    public void Render(SyscallProgram program, LabelSet labelSet) => program.JumpTo(labelSet.Matched);

    public ISyscallRule Copy() => new MatchAll();

    public void Recurse(Func<ISyscallRule, ISyscallRule> fn)
    {
    }

    public override string ToString() => "true";

    public void Repr(StringBuilder sb) => sb.Append("MatchAll");
}

/// <summary>Shared code of <see cref="Or"/> and <see cref="And"/>.</summary>
public abstract class CompoundRule : ISyscallRule
{
    private protected readonly ISyscallRule[] _rules;

    private protected CompoundRule(ISyscallRule[] rules) => _rules = rules;

    /// <summary>The number of child rules.</summary>
    public int Count => _rules.Length;

    /// <summary>Gets or sets a child rule. Setting it changes every alias, as in Go.</summary>
    public ISyscallRule this[int i]
    {
        get => _rules[i];
        set => _rules[i] = value;
    }

    internal ReadOnlySpan<ISyscallRule> Rules => _rules;

    private protected abstract string Name { get; }

    private protected abstract string Joiner { get; }

    /// <inheritdoc/>
    public void Render(SyscallProgram program, LabelSet labelSet)
    {
        if (_rules.Length == 0)
        {
            throw new InvalidOperationException($"{Name} expression cannot be empty");
        }
        bool isOr = this is Or;
        for (int i = 0; i < _rules.Length; i++)
        {
            var frag = program.Record();
            Label next = labelSet.NewLabel();
            if (isOr)
            {
                _rules[i].Render(program, labelSet.Push($"or[{i}]", labelSet.Matched, next));
                frag.MustHaveJumpedTo(labelSet.Matched, next);
            }
            else
            {
                _rules[i].Render(program, labelSet.Push($"and[{i}]", next, labelSet.Mismatched));
                frag.MustHaveJumpedTo(next, labelSet.Mismatched);
            }
            program.Label(next);
        }
        program.JumpTo(isOr ? labelSet.Mismatched : labelSet.Matched);
    }

    /// <inheritdoc/>
    public abstract ISyscallRule Copy();

    private protected ISyscallRule[] CopyRules()
    {
        var c = new ISyscallRule[_rules.Length];
        for (int i = 0; i < c.Length; i++)
        {
            c[i] = _rules[i].Copy();
        }
        return c;
    }

    /// <inheritdoc/>
    public void Recurse(Func<ISyscallRule, ISyscallRule> fn)
    {
        for (int i = 0; i < _rules.Length; i++)
        {
            _rules[i] = fn(_rules[i]);
        }
    }

    public override string ToString()
    {
        switch (_rules.Length)
        {
            case 0:
                return "invalid";
            case 1:
                return _rules[0].ToString()!;
            default:
                var sb = new StringBuilder("(");
                for (int i = 0; i < _rules.Length; i++)
                {
                    if (i != 0)
                    {
                        sb.Append(Joiner);
                    }
                    sb.Append(_rules[i]);
                }
                return sb.Append(')').ToString();
        }
    }

    /// <inheritdoc/>
    public void Repr(StringBuilder sb)
    {
        sb.Append(Name).Append('{');
        foreach (ISyscallRule r in _rules)
        {
            sb.Append('(');
            r.Repr(sb);
            sb.Append(')');
        }
        sb.Append('}');
    }
}

/// <summary>A disjunction of rules. It may not be empty when rendered.</summary>
public sealed class Or(params ISyscallRule[] rules) : CompoundRule(rules)
{
    private protected override string Name => "Or";

    private protected override string Joiner => " || ";

    /// <inheritdoc/>
    public override ISyscallRule Copy() => new Or(CopyRules());
}

/// <summary>A conjunction of rules. It may not be empty when rendered.</summary>
public sealed class And(params ISyscallRule[] rules) : CompoundRule(rules)
{
    private protected override string Name => "And";

    private protected override string Joiner => " && ";

    /// <inheritdoc/>
    public override ISyscallRule Copy() => new And(CopyRules());
}

/// <summary>Seven matcher slots: six arguments and RIP.</summary>
[InlineArray(7)]
internal struct MatcherSlots
{
    private IValueMatcher? _e0;
}

/// <summary>
/// Verifies syscall arguments and RIP; null slots match anything (Go:
/// seccomp.PerArg, an array of 7 matchers with value semantics).
/// </summary>
public struct PerArg : ISyscallRule
{
    /// <summary>The number of slots.</summary>
    public const int Length = 7;

    private MatcherSlots _m;

    /// <summary>Fills the first slots with matchers; the rest stay null.</summary>
    public PerArg(params ReadOnlySpan<IValueMatcher?> matchers)
    {
        if (matchers.Length > Length)
        {
            throw new IndexOutOfRangeException($"index out of range [{Length}] with length {Length}");
        }
        for (int i = 0; i < matchers.Length; i++)
        {
            _m[i] = matchers[i];
        }
    }

    /// <summary>Gets or sets a slot; slot 6 (<see cref="Seccomp.RuleIP"/>) is RIP.</summary>
    public IValueMatcher? this[int i]
    {
        readonly get => _m[i];
        set => _m[i] = value;
    }

    /// <summary>Returns a copy of this PerArg (Go: clone).</summary>
    internal readonly PerArg Clone() => this;

    /// <inheritdoc/>
    public readonly ISyscallRule Copy() => this;

    /// <inheritdoc/>
    public readonly void Render(SyscallProgram program, LabelSet labelSet)
    {
        for (int i = 0; i < Length; i++)
        {
            IValueMatcher? arg = _m[i];
            if (arg is null)
            {
                continue;
            }
            var frag = program.Record();
            Label next = labelSet.NewLabel();
            string suffix = $"arg[{i}]";
            uint low = Seccomp.SeccompDataOffsetArgLow(i), high = Seccomp.SeccompDataOffsetArgLow(i) + 4;
            if (i == Seccomp.RuleIP)
            {
                low = Seccomp.SeccompDataOffsetIPLow;
                high = Seccomp.SeccompDataOffsetIPHigh;
                suffix = "rip";
            }
            LabelSet ls = labelSet.Push(suffix, next, labelSet.Mismatched);
            arg.Render(program, ls, new MatchedValue(program, high, low));
            frag.MustHaveJumpedTo(ls.Matched, ls.Mismatched);
            program.Label(next);
        }
        program.JumpTo(labelSet.Matched);
    }

    /// <inheritdoc/>
    public readonly void Recurse(Func<ISyscallRule, ISyscallRule> fn)
    {
    }

    public override readonly string ToString()
    {
        var sb = new StringBuilder();
        int written = 0;
        for (int i = 0; i < Length; i++)
        {
            IValueMatcher? arg = _m[i];
            if (arg is null or AnyValue)
            {
                continue;
            }
            if (written != 0)
            {
                sb.Append(" && ");
            }
            string str = arg.ToString()!;
            string varName = i == Seccomp.RuleIP ? "rip" : $"arg[{i}]";
            if (str.Contains("VAL", StringComparison.Ordinal))
            {
                sb.Append(str.Replace("VAL", varName, StringComparison.Ordinal));
            }
            else
            {
                sb.Append(varName).Append(' ').Append(str);
            }
            written++;
        }
        return written switch
        {
            0 => "true",
            1 => sb.ToString(),
            _ => "(" + sb + ")",
        };
    }

    /// <inheritdoc/>
    public readonly void Repr(StringBuilder sb)
    {
        sb.Append('P');
        for (int i = 0; i < Length; i++)
        {
            IValueMatcher? vm = _m[i];
            if (vm is null)
            {
                sb.Append("(nil);");
                continue;
            }
            sb.Append('(');
            int before = sb.Length;
            vm.Repr(sb);
            for (int j = before; j < sb.Length; j++)
            {
                if (sb[j] == ';')
                {
                    string r = sb.ToString(before, sb.Length - before);
                    throw new InvalidOperationException($"ValueMatcher {vm} (type {vm.GoType}) returned representation {GoText.Quote(r)} containing illegal character ';'");
                }
            }
            sb.Append(");");
        }
    }

    /// <summary>Returns the Repr, which identifies the rule's behavior (Go: signature).</summary>
    internal readonly string Signature()
    {
        var sb = new StringBuilder();
        Repr(sb);
        return sb.ToString();
    }

    /// <summary>Formats the slots as Go's %v prints a PerArg inside fmt.Errorf.</summary>
    internal readonly string GoValue() => ToString();
}

/// <summary>Maps syscall numbers to rules (Go: seccomp.SyscallRules, a map wrapper with reference semantics).</summary>
/// <remarks>
/// Go iterates the map in random order. This class keeps insertion order;
/// <see cref="UsefulTestCases()"/> is the only observable difference.
/// </remarks>
public sealed class SyscallRules
{
    private readonly Dictionary<ulong, ISyscallRule> _rules;

    /// <summary>Creates an empty set (Go: NewSyscallRules).</summary>
    public SyscallRules() => _rules = [];

    /// <summary>Wraps rules without copying (Go: MakeSyscallRules).</summary>
    public SyscallRules(Dictionary<ulong, ISyscallRule> rules) => _rules = rules;

    internal IEnumerable<KeyValuePair<ulong, ISyscallRule>> Entries => _rules;

    /// <summary>Returns one line per syscall in ascending order, or "(no rules)".</summary>
    public override string ToString()
    {
        if (_rules.Count == 0)
        {
            return "(no rules)";
        }
        var sb = new StringBuilder();
        foreach (ulong sysno in Sysnos())
        {
            sb.Append("syscall ").Append(sysno).Append(": ").Append(_rules[sysno]).Append('\n');
        }
        return sb.ToString().Trim();
    }

    /// <summary>Returns the number of syscalls with a rule.</summary>
    public int Size() => _rules.Count;

    /// <summary>Returns the syscall numbers with a rule in ascending order.</summary>
    public ulong[] Sysnos()
    {
        ulong[] s = [.. _rules.Keys];
        Array.Sort(s);
        return s;
    }

    /// <summary>Returns the rule for sysno, or null.</summary>
    public ISyscallRule? Get(ulong sysno) => _rules.GetValueOrDefault(sysno);

    /// <summary>Reports whether sysno has a rule.</summary>
    public bool Has(ulong sysno) => _rules.ContainsKey(sysno);

    /// <summary>Adds r, ORing it with any existing rule. Returns this.</summary>
    public SyscallRules Add(ulong sysno, ISyscallRule r)
    {
        _rules[sysno] = _rules.TryGetValue(sysno, out ISyscallRule? cur) ? new Or(cur, r) : r;
        return this;
    }

    /// <summary>Sets the rule for sysno. Throws if one is already set, where Go panics.</summary>
    public SyscallRules Set(ulong sysno, ISyscallRule r)
    {
        if (_rules.TryGetValue(sysno, out ISyscallRule? cur))
        {
            throw new InvalidOperationException($"tried to set syscall rule for sysno={sysno} to {r} but it is already set to {cur}");
        }
        _rules[sysno] = r;
        return this;
    }

    /// <summary>Removes the rule for sysno. Throws if there is none, where Go panics.</summary>
    public void Remove(ulong sysno)
    {
        if (!_rules.Remove(sysno))
        {
            throw new InvalidOperationException($"tried to remove syscall rule for sysno={sysno} but it is not set");
        }
    }

    /// <summary>Adds every rule of other. Returns this.</summary>
    public SyscallRules Merge(SyscallRules other)
    {
        foreach ((ulong sysno, ISyscallRule r) in other._rules)
        {
            Add(sysno, r);
        }
        return this;
    }

    /// <summary>Returns a deep copy.</summary>
    public SyscallRules Copy()
    {
        var c = new Dictionary<ulong, ISyscallRule>(_rules.Count);
        foreach ((ulong sysno, ISyscallRule r) in _rules)
        {
            c[sysno] = r.Copy();
        }
        return new SyscallRules(c);
    }

    /// <summary>
    /// Calls fn on the matcher for argument argNum of every PerArg rule of
    /// sysno. fn returns an error message or null. Throws
    /// <see cref="SeccompException"/> with Go's message when fn fails, when
    /// sysno has no rule, or when a rule is neither PerArg nor compound.
    /// </summary>
    public void ForSingleArgument(ulong sysno, int argNum, Func<IValueMatcher?, string?> fn)
    {
        if (argNum < 0 || argNum >= PerArg.Length)
        {
            throw new SeccompException($"invalid argument number {argNum}");
        }
        if (!Has(sysno))
        {
            throw new SeccompException($"syscall {sysno} has no rules defined");
        }
        string? err = null;
        int callCount = 0;
        ISyscallRule Process(ISyscallRule r)
        {
            callCount++;
            if (r is PerArg pa)
            {
                IValueMatcher? vm = pa[argNum];
                if (fn(vm) is { } gotErr && err is null)
                {
                    err = $"PerArg rule {pa.GoValue()}: arg[{argNum}] = {vm?.ToString() ?? "<nil>"} (type {vm?.GoType ?? "<nil>"}): {gotErr}";
                }
            }
            else
            {
                int before = callCount;
                r.Recurse(Process);
                if (callCount == before)
                {
                    err = $"rule {r} (type: {r.GoType}) is not a PerArg or a recursive rule";
                }
            }
            return r;
        }
        Process(_rules[sysno]);
        if (err is not null)
        {
            throw new SeccompException(err);
        }
    }

    /// <summary>
    /// Returns test inputs that exercise the rules: per syscall, every
    /// combination of each argument's interesting values. Go returns them in
    /// random map order; the port orders them by insertion and argument.
    /// </summary>
    public List<SeccompData> UsefulTestCases() => UsefulTestCases(Seccomp.LinuxAuditArch);

    /// <summary>
    /// <see cref="UsefulTestCases()"/> for the given AUDIT_ARCH, which Go
    /// fixes at build time.
    /// </summary>
    public List<SeccompData> UsefulTestCases(uint auditArch)
    {
        var testCases = new List<SeccompData>();
        foreach ((ulong sysno, ISyscallRule r) in _rules)
        {
            var matchers = new SortedDictionary<int, List<IValueMatcher>>();
            var reprs = new Dictionary<int, HashSet<string>>();
            ISyscallRule Process(ISyscallRule rule)
            {
                rule.Recurse(Process);
                if (rule is not PerArg pa)
                {
                    return rule;
                }
                for (int argNum = 0; argNum < PerArg.Length; argNum++)
                {
                    IValueMatcher arg = pa[argNum] ?? new AnyValue();
                    if (!reprs.TryGetValue(argNum, out HashSet<string>? seen))
                    {
                        reprs[argNum] = seen = [];
                    }
                    if (seen.Add(MatcherRepr.Repr(arg)))
                    {
                        if (!matchers.TryGetValue(argNum, out List<IValueMatcher>? list))
                        {
                            matchers[argNum] = list = [];
                        }
                        list.Add(arg);
                    }
                }
                return rule;
            }
            Process(r);

            var cases = new List<SeccompData> { new() { Nr = (int)sysno, Arch = auditArch } };
            foreach ((int argNum, List<IValueMatcher> vms) in matchers)
            {
                var values = new SortedSet<ulong> { 0 };
                foreach (IValueMatcher vm in vms)
                {
                    values.UnionWith(vm.InterestingValues());
                }
                var next = new List<SeccompData>(cases.Count * values.Count);
                foreach (SeccompData c in cases)
                {
                    foreach (ulong v in values)
                    {
                        SeccompData d = c;
                        if (argNum == Seccomp.RuleIP)
                        {
                            d.InstructionPointer = v;
                        }
                        else
                        {
                            d.Args[argNum] = v;
                        }
                        next.Add(d);
                    }
                }
                cases = next;
            }
            testCases.AddRange(cases);
        }
        return testCases;
    }
}

/// <summary>An error from building or checking seccomp rules, with Go's message.</summary>
public sealed class SeccompException(string message, Exception? inner = null) : Exception(message, inner);
