// Port of pkg/bpf/program_builder.go.

using System.Text;
using Gvx.Abi;

namespace Gvx.Bpf;

/// <summary>Thrown by <see cref="ProgramBuilder"/> with Go's error text.</summary>
public sealed class ProgramBuilderException(string message, Instruction[]? partial = null) : Exception(message)
{
    /// <summary>The partly resolved instructions, when Instructions fails.</summary>
    public Instruction[]? Partial { get; } = partial;
}

/// <summary>Builds a BPF program with jump labels resolved to offsets.</summary>
public sealed class ProgramBuilder
{
    private const byte LabelTarget = byte.MaxValue;
    private const uint LabelDirectTarget = uint.MaxValue;

    /// <summary>A label's sources and target line (-1 until placed).</summary>
    internal sealed class Label
    {
        public readonly List<(int Line, JumpType Type)> Sources = [];
        public int Target = -1;
    }

    // Go keeps labels in a map and resolves them in random order. Dictionary
    // enumerates in insertion order here because labels are only cleared,
    // never removed, so the first reported error is deterministic.
    private readonly Dictionary<string, Label> _labels = [];
    private readonly Dictionary<(int Line, JumpType Type), string> _jumpSourceToLabel = [];
    private readonly HashSet<string> _unusableLabels = [];
    private readonly List<Instruction> _instructions = [];

    internal Label? FindLabel(string name) => _labels.GetValueOrDefault(name);

    internal string? LabelAt(int line, JumpType type) => _jumpSourceToLabel.GetValueOrDefault((line, type));

    internal Instruction InstructionAt(int pc) => _instructions[pc];

    internal int Count => _instructions.Count;

    /// <summary>Adds a statement.</summary>
    public void AddStmt(ushort code, uint k) => _instructions.Add(Bpf.Stmt(code, k));

    /// <summary>Adds a jump.</summary>
    public void AddJump(ushort code, uint k, byte jt, byte jf) => _instructions.Add(Bpf.Jump(code, k, jt, jf));

    /// <summary>Adds an unconditional jump to a label.</summary>
    public void AddDirectJumpLabel(string label)
    {
        AddLabelSource(label, JumpType.JumpDirect);
        AddJump(Bpf.Jmp | Bpf.Ja, LabelDirectTarget, 0, 0);
    }

    /// <summary>Adds a conditional jump whose true target is a label.</summary>
    public void AddJumpTrueLabel(ushort code, uint k, string jtLabel, byte jf)
    {
        AddLabelSource(jtLabel, JumpType.JumpTrue);
        AddJump(code, k, LabelTarget, jf);
    }

    /// <summary>Adds a conditional jump whose false target is a label.</summary>
    public void AddJumpFalseLabel(ushort code, uint k, byte jt, string jfLabel)
    {
        AddLabelSource(jfLabel, JumpType.JumpFalse);
        AddJump(code, k, jt, LabelTarget);
    }

    /// <summary>Adds a conditional jump whose targets are both labels.</summary>
    public void AddJumpLabels(ushort code, uint k, string jtLabel, string jfLabel)
    {
        AddLabelSource(jtLabel, JumpType.JumpTrue);
        AddLabelSource(jfLabel, JumpType.JumpFalse);
        AddJump(code, k, LabelTarget, LabelTarget);
    }

    /// <summary>
    /// Places a label at the current location. A label placed before any
    /// jump refers to it becomes unusable, which catches backward jumps.
    /// Throws <see cref="ProgramBuilderException"/> on Go's error cases.
    /// </summary>
    public void AddLabel(string name)
    {
        if (!_labels.TryGetValue(name, out Label? l))
        {
            if (!_unusableLabels.Add(name))
            {
                throw new ProgramBuilderException($"label {Quote(name)} already set");
            }
            return;
        }
        if (l.Target != -1)
        {
            throw new ProgramBuilderException($"label {Quote(name)} target already set: {l.Target}");
        }
        l.Target = _instructions.Count;
    }

    /// <summary>
    /// Returns the program with all labels resolved. Throws
    /// <see cref="ProgramBuilderException"/>, carrying the partial result, if
    /// resolution fails.
    /// </summary>
    public Instruction[] Instructions()
    {
        string? err = ResolveLabels();
        Instruction[] insns = [.. _instructions];
        return err is null ? insns : throw new ProgramBuilderException(err, insns);
    }

    private void AddLabelSource(string labelName, JumpType t)
    {
        if (!_labels.TryGetValue(labelName, out Label? l))
        {
            _labels[labelName] = l = new Label();
        }
        var src = (_instructions.Count, t);
        l.Sources.Add(src);
        if (_jumpSourceToLabel.TryGetValue(src, out string? existing))
        {
            throw new InvalidOperationException($"label {Quote(existing)} already present at source {{{src.Item1} {(long)t}}}; one source may only have one label");
        }
        _jumpSourceToLabel[src] = labelName;
    }

    private string? ResolveLabels()
    {
        foreach ((string key, Label v) in _labels)
        {
            if (_unusableLabels.Contains(key))
            {
                return $"backwards reference detected for label: {Quote(key)}";
            }
            if (v.Target == -1)
            {
                return $"label target not set: {key}";
            }
            if (v.Target >= _instructions.Count)
            {
                return "target is beyond end of ProgramBuilder";
            }
            foreach ((int line, JumpType type) in v.Sources)
            {
                Instruction inst = _instructions[line];
                if (line >= v.Target)
                {
                    return "cannot jump backwards";
                }
                int offset = v.Target - line - 1;
                switch (type)
                {
                    case JumpType.JumpDirect:
                        // offset is an int and Go's labelDirectTarget is
                        // 2^32-1, so this check never fires on 64-bit hosts.
                        if (inst.K != LabelDirectTarget)
                        {
                            return "jump target is not a label";
                        }
                        inst.K = (uint)offset;
                        break;
                    case JumpType.JumpTrue:
                        if (offset > LabelTarget)
                        {
                            return $"jump offset to label '{key}' is too large: {offset}, inst: {inst.GoValue()}, lineno: {line}";
                        }
                        if (inst.JumpIfTrue != LabelTarget)
                        {
                            return "jump target is not a label";
                        }
                        inst.JumpIfTrue = (byte)offset;
                        break;
                    case JumpType.JumpFalse:
                        if (offset > LabelTarget)
                        {
                            return $"jump offset to label '{key}' is too large: {offset}, inst: {inst.GoValue()}, lineno: {line}";
                        }
                        if (inst.JumpIfFalse != LabelTarget)
                        {
                            return "jump target is not a label";
                        }
                        inst.JumpIfFalse = (byte)offset;
                        break;
                }
                _instructions[line] = inst;
            }
        }
        _labels.Clear();
        return null;
    }

    /// <summary>
    /// Starts recording added instructions. The returned function returns
    /// the fragment recorded so far and may be called repeatedly.
    /// </summary>
    public Func<ProgramFragment> Record()
    {
        int current = _instructions.Count;
        return () => new ProgramFragment(this, current, _instructions.Count);
    }

    /// <summary>Quotes s as Go's %q does for printable text.</summary>
    internal static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        sb.Append('"');
        foreach (Rune r in s.EnumerateRunes())
        {
            switch (r.Value)
            {
                case '"':
                    sb.Append("\\\"");
                    break;
                case '\\':
                    sb.Append("\\\\");
                    break;
                case '\a':
                    sb.Append("\\a");
                    break;
                case '\b':
                    sb.Append("\\b");
                    break;
                case '\f':
                    sb.Append("\\f");
                    break;
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                case '\v':
                    sb.Append("\\v");
                    break;
                default:
                    if (r.Value < 0x20 || r.Value == 0x7f)
                    {
                        sb.Append($"\\x{r.Value:x2}");
                    }
                    else if (Rune.IsControl(r))
                    {
                        sb.Append(r.Value <= 0xffff ? $"\\u{r.Value:x4}" : $"\\U{r.Value:x8}");
                    }
                    else
                    {
                        sb.Append(r.ToString());
                    }
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }
}

/// <summary>
/// Instructions added to a builder since Record was called (Go:
/// bpf.ProgramFragment).
/// </summary>
public readonly struct ProgramFragment
{
    private readonly ProgramBuilder _b;
    private readonly int _fromPC;
    private readonly int _toPC;

    internal ProgramFragment(ProgramBuilder b, int fromPC, int toPC)
    {
        _b = b;
        _fromPC = fromPC;
        _toPC = toPC;
    }

    public override string ToString() => $"fromPC={_fromPC} toPC={_toPC}";

    /// <summary>Returns the possible outcomes of running the fragment.</summary>
    public FragmentOutcomes Outcomes()
    {
        var o = new FragmentOutcomes();
        if (_fromPC == _toPC)
        {
            o.MayFallThrough = true;
            return o;
        }
        for (int pc = _fromPC; pc < _toPC; pc++)
        {
            Instruction ins = _b.InstructionAt(pc);
            bool last = pc == _toPC - 1;
            switch (ins.OpCode & Bpf.InstructionClassMask)
            {
                case Bpf.Ret:
                    switch (ins.OpCode)
                    {
                        case Bpf.Ret | Bpf.K:
                            o.MayReturnImmediate.Add(new BPFAction(ins.K));
                            break;
                        case Bpf.Ret | Bpf.A:
                            o.MayReturnRegisterA = true;
                            break;
                    }
                    break;
                case Bpf.Jmp:
                    foreach (JumpOffset offset in ins.JumpOffsets())
                    {
                        ProgramBuilder.Label? found = null;
                        string? name = _b.LabelAt(pc, offset.Type);
                        if (name is not null)
                        {
                            found = _b.FindLabel(name);
                            // Go dereferences the label here; after
                            // resolution clears the map this is a nil panic.
                            if (found is null)
                            {
                                throw new NullReferenceException();
                            }
                            if (found.Target == -1)
                            {
                                o.MayJumpToUnresolvedLabels.Add(name);
                                continue;
                            }
                        }
                        long target = found is not null ? found.Target : pc + (long)offset.Offset + 1;
                        if (target == _toPC)
                        {
                            o.MayFallThrough = true;
                        }
                        else if (target > _toPC)
                        {
                            o.MayJumpToKnownOffsetBeyondFragment = true;
                        }
                    }
                    break;
                default:
                    if (last)
                    {
                        o.MayFallThrough = true;
                    }
                    break;
            }
        }
        return o;
    }

    /// <summary>Reports whether any instruction in the fragment modifies A.</summary>
    public bool MayModifyRegisterA()
    {
        for (int pc = _fromPC; pc < _toPC; pc++)
        {
            if (_b.InstructionAt(pc).ModifiesRegisterA())
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>The possible outcomes of running a fragment (Go: bpf.FragmentOutcomes).</summary>
public sealed class FragmentOutcomes
{
    /// <summary>The fragment may continue at the instruction after it.</summary>
    public bool MayFallThrough { get; set; }

    /// <summary>The fragment may jump to a known offset past its end.</summary>
    public bool MayJumpToKnownOffsetBeyondFragment { get; set; }

    /// <summary>Labels not yet placed that the fragment may jump to.</summary>
    public HashSet<string> MayJumpToUnresolvedLabels { get; } = [];

    /// <summary>Immediate values the fragment may return.</summary>
    public HashSet<BPFAction> MayReturnImmediate { get; } = [];

    /// <summary>The fragment may return register A.</summary>
    public bool MayReturnRegisterA { get; set; }

    /// <summary>Reports whether the fragment may return for any reason.</summary>
    public bool MayReturn() => MayReturnImmediate.Count > 0 || MayReturnRegisterA;

    /// <summary>Lists the outcomes in Go's order and wording.</summary>
    public override string ToString()
    {
        var s = new List<string>();
        if (MayJumpToKnownOffsetBeyondFragment)
        {
            s.Add("may jump to known offset beyond fragment");
        }
        // Go sorts strings by bytes; ordinal UTF-16 order matches for these.
        foreach (string label in MayJumpToUnresolvedLabels.Order(StringComparer.Ordinal))
        {
            s.Add($"may jump to unresolved label {ProgramBuilder.Quote(label)}");
        }
        if (MayFallThrough)
        {
            s.Add("may fall through");
        }
        foreach (uint v in MayReturnImmediate.Select(a => a.Value).Order())
        {
            s.Add($"may return '0x{v:x}'");
        }
        if (MayReturnRegisterA)
        {
            s.Add("may return register A");
        }
        return s.Count == 0 ? "no outcomes (this should never happen)" : string.Join(", ", s);
    }
}
