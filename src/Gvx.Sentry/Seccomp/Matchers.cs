// Port of the value matchers of pkg/seccomp/seccomp_rules.go and their
// InterestingValues from pkg/seccomp/seccomp_fuzz_helpers.go.

using System.Globalization;
using System.Text;
using Gvx.Bpf;
using BpfPkg = Gvx.Bpf.Bpf;

namespace Gvx.Seccomp;

/// <summary>Verifies a 64-bit syscall argument or RIP value (Go: seccomp.ValueMatcher).</summary>
public interface IValueMatcher
{
    /// <summary>
    /// Writes a representation that is unique to the matcher and its
    /// parameters, without ';'. Used to compare matchers.
    /// </summary>
    void Repr(StringBuilder sb);

    /// <summary>
    /// Adds instructions that jump to labelSet.Matched or
    /// labelSet.Mismatched depending on the value. They never fall through.
    /// </summary>
    void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value);

    /// <summary>Returns values worth testing this matcher against.</summary>
    ulong[] InterestingValues();

    /// <summary>The Go type name, for messages that print %T.</summary>
    internal string GoType => "seccomp." + GetType().Name;
}

/// <summary>Verifies a 32-bit value loaded into A (Go: seccomp.halfValueMatcher).</summary>
internal interface IHalfValueMatcher
{
    void Repr(StringBuilder sb);

    void HalfRender(SyscallProgram program, LabelSet labelSet);

    uint[] InterestingValues();
}

/// <summary>A value matcher that can be expressed as an AND of two 32-bit matchers.</summary>
internal interface ISplittableValueMatcher
{
    SplitMatcher Split();
}

/// <summary>Formatting helpers matching Go's fmt verbs.</summary>
internal static class GoFmt
{
    /// <summary>Formats v as Go's %#x does.</summary>
    public static string Hx(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Quotes s as Go's %q does for printable text.</summary>
    public static string Quote(string s)
    {
        var sb = new StringBuilder(s.Length + 2).Append('"');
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
                case '\n':
                    sb.Append("\\n");
                    break;
                case '\t':
                    sb.Append("\\t");
                    break;
                case '\r':
                    sb.Append("\\r");
                    break;
                default:
                    if (r.Value < 0x20 || r.Value == 0x7f)
                    {
                        sb.Append("\\x").Append(r.Value.ToString("x2", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        sb.Append(r.ToString());
                    }
                    break;
            }
        }
        return sb.Append('"').ToString();
    }

    public static string Repr(IValueMatcher vm)
    {
        var sb = new StringBuilder();
        vm.Repr(sb);
        return sb.ToString();
    }

    public static string Repr(IHalfValueMatcher hvm)
    {
        var sb = new StringBuilder();
        hvm.Repr(sb);
        return sb.ToString();
    }
}

/// <summary>Matches any 32-bit value.</summary>
internal readonly struct HalfAnyValue : IHalfValueMatcher
{
    public override string ToString() => "== *";

    public void Repr(StringBuilder sb) => sb.Append("halfAnyValue");

    public void HalfRender(SyscallProgram program, LabelSet labelSet) => program.JumpTo(labelSet.Matched);

    public uint[] InterestingValues() => [0];
}

/// <summary>Matches one 32-bit value.</summary>
internal readonly struct HalfEqualTo(uint value) : IHalfValueMatcher
{
    public uint Value { get; } = value;

    public override string ToString() => Value == 0 ? "== 0" : "== " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append("halfEq(").Append(GoFmt.Hx(Value)).Append(')');

    public void HalfRender(SyscallProgram program, LabelSet labelSet)
    {
        program.If(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, Value, labelSet.Matched);
        program.JumpTo(labelSet.Mismatched);
    }

    public uint[] InterestingValues() => [Value, Value + 1];
}

/// <summary>Matches 32-bit values with none of the given bits set.</summary>
internal readonly struct HalfNotSet(uint mask) : IHalfValueMatcher
{
    public uint Mask { get; } = mask;

    public override string ToString() => "& " + GoFmt.Hx(Mask) + " == 0";

    public void Repr(StringBuilder sb) => sb.Append("halfNotSet(").Append(GoFmt.Hx(Mask)).Append(')');

    public void HalfRender(SyscallProgram program, LabelSet labelSet)
    {
        program.If(BpfPkg.Jmp | BpfPkg.Jset | BpfPkg.K, Mask, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public uint[] InterestingValues() => [Mask, Mask + 1];
}

/// <summary>Matches 32-bit values equal to Value after masking.</summary>
internal readonly struct HalfMaskedEqual(uint mask, uint value) : IHalfValueMatcher
{
    public uint Mask { get; } = mask;

    public uint Value { get; } = value;

    public override string ToString() => Value == 0
        ? "& " + GoFmt.Hx(Mask) + " == 0"
        : "& " + GoFmt.Hx(Mask) + " == " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) =>
        sb.Append("halfMaskedEqual(").Append(GoFmt.Hx(Mask)).Append(", ").Append(GoFmt.Hx(Value)).Append(')');

    public void HalfRender(SyscallProgram program, LabelSet labelSet)
    {
        program.Stmt(BpfPkg.Alu | BpfPkg.And | BpfPkg.K, Mask);
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, Value, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public uint[] InterestingValues() => [Mask, Mask + 1];
}

/// <summary>
/// A stand-in half matcher with a unique representation, used by
/// extractRepeatedMatchers. Every member but Repr throws.
/// </summary>
internal readonly struct InvalidHalfValueMatcher : IHalfValueMatcher
{
    public void Repr(StringBuilder sb) => sb.Append("invalidHalfValueMatcher");

    public void HalfRender(SyscallProgram program, LabelSet labelSet) => throw new NullReferenceException();

    public uint[] InterestingValues() => throw new NullReferenceException();

    public override string ToString() => throw new NullReferenceException();
}

/// <summary>
/// Verifies both halves of a 64-bit value with AND semantics. An
/// intermediate form that the optimizer produces from splittable matchers.
/// </summary>
internal readonly struct SplitMatcher : IValueMatcher
{
    /// <summary>The Repr of the original matcher, or null.</summary>
    public readonly string? ReprText;
    public readonly IHalfValueMatcher High;
    public readonly IHalfValueMatcher Low;

    public SplitMatcher(string? repr, IHalfValueMatcher high, IHalfValueMatcher low)
    {
        ReprText = repr;
        High = high;
        Low = low;
    }

    public SplitMatcher WithHigh(IHalfValueMatcher high) => new(ReprText, high, Low);

    public SplitMatcher WithLow(IHalfValueMatcher low) => new(ReprText, High, low);

    string IValueMatcher.GoType => "seccomp.splitMatcher";

    public override string ToString()
    {
        if (!string.IsNullOrEmpty(ReprText))
        {
            return ReprText;
        }
        bool highAny = High is HalfAnyValue, lowAny = Low is HalfAnyValue;
        if (highAny && lowAny)
        {
            return "== *";
        }
        if (highAny)
        {
            return $"VAL.low {Low}";
        }
        if (lowAny)
        {
            return $"VAL.high {High}";
        }
        return $"(VAL.high {High} && VAL.low {Low})";
    }

    public void Repr(StringBuilder sb)
    {
        if (!string.IsNullOrEmpty(ReprText))
        {
            sb.Append(ReprText);
            return;
        }
        bool highAny = High is HalfAnyValue, lowAny = Low is HalfAnyValue;
        if (highAny && lowAny)
        {
            sb.Append("split(*)");
            return;
        }
        if (highAny)
        {
            sb.Append("low=");
            Low.Repr(sb);
            return;
        }
        if (lowAny)
        {
            sb.Append("high=");
            High.Repr(sb);
            return;
        }
        sb.Append("(high=");
        High.Repr(sb);
        sb.Append(" && low=");
        Low.Repr(sb);
        sb.Append(')');
    }

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value)
    {
        bool highAny = High is HalfAnyValue, lowAny = Low is HalfAnyValue;
        if (highAny && lowAny)
        {
            program.JumpTo(labelSet.Matched);
            return;
        }
        if (highAny)
        {
            value.LoadLow32Bits();
            Low.HalfRender(program, labelSet);
            return;
        }
        if (lowAny)
        {
            value.LoadHigh32Bits();
            High.HalfRender(program, labelSet);
            return;
        }
        // The low half goes first: most arguments fit in 32 bits, so the high
        // half is checked only once the low half has matched.
        LabelSet lowLabels = labelSet.Push("low", labelSet.NewLabel(), labelSet.Mismatched);
        var lowFrag = program.Record();
        value.LoadLow32Bits();
        Low.HalfRender(program, lowLabels);
        lowFrag.MustHaveJumpedTo(lowLabels.Matched, labelSet.Mismatched);

        program.Label(lowLabels.Matched);
        var highFrag = program.Record();
        value.LoadHigh32Bits();
        High.HalfRender(program, labelSet.Push("high", labelSet.Matched, labelSet.Mismatched));
        highFrag.MustHaveJumpedTo(labelSet.Matched, labelSet.Mismatched);
    }

    public ulong[] InterestingValues()
    {
        uint[] high = High.InterestingValues(), low = Low.InterestingValues();
        var r = new ulong[high.Length * low.Length];
        int n = 0;
        foreach (uint h in high)
        {
            foreach (uint l in low)
            {
                r[n++] = ((ulong)h << 32) | l;
            }
        }
        return r;
    }

    /// <summary>Matches only the high 32 bits.</summary>
    public static SplitMatcher High32BitsMatch(IHalfValueMatcher hvm) => new(null, hvm, new HalfAnyValue());

    /// <summary>Matches only the low 32 bits.</summary>
    public static SplitMatcher Low32BitsMatch(IHalfValueMatcher hvm) => new(null, new HalfAnyValue(), hvm);
}

/// <summary>
/// A stand-in matcher with a unique representation, used by
/// extractRepeatedMatchers. Every member but Repr throws.
/// </summary>
internal readonly struct InvalidValueMatcher : IValueMatcher
{
    string IValueMatcher.GoType => "seccomp.invalidValueMatcher";

    public void Repr(StringBuilder sb) => sb.Append("invalidValueMatcher");

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) => throw new NullReferenceException();

    public ulong[] InterestingValues() => throw new NullReferenceException();

    public override string ToString() => throw new NullReferenceException();
}

/// <summary>Accepts any value.</summary>
public readonly struct AnyValue : IValueMatcher
{
    string IValueMatcher.GoType => "seccomp.AnyValue";

    public override string ToString() => "== *";

    public void Repr(StringBuilder sb) => sb.Append("== *");

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) => program.JumpTo(labelSet.Matched);

    public ulong[] InterestingValues() => [0];
}

/// <summary>Matches one value exactly.</summary>
public readonly struct EqualTo(ulong value) : IValueMatcher, ISplittableValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.EqualTo";

    public override string ToString() => Value == 0 ? "== 0" : "== " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) => Split().Render(program, labelSet, value);

    SplitMatcher ISplittableValueMatcher.Split() => Split();

    internal SplitMatcher Split() =>
        new(GoFmt.Repr(this), new HalfEqualTo((uint)(Value >> 32)), new HalfEqualTo((uint)Value));

    public ulong[] InterestingValues() => Split().InterestingValues();
}

/// <summary>Matches any value but one.</summary>
public readonly struct NotEqual(ulong value) : IValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.NotEqual";

    public override string ToString() => "!= " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    /// <summary>
    /// NotEqual is a disjunction of two halves, so it is not splittable. It is
    /// the inverse of EqualTo, which renders with the labels swapped.
    /// </summary>
    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) =>
        new EqualTo(Value).Render(program, labelSet.Push("inverted", labelSet.Mismatched, labelSet.Matched), value);

    public ulong[] InterestingValues() => new EqualTo(Value).InterestingValues();

    /// <summary>The InterestingValues shared by the ordering matchers.</summary>
    internal static ulong[] OrderingValues(ulong v)
    {
        ulong high = (uint)(v >> 32), low = (uint)v;
        return
        [
            (ulong)(uint)(high + 1) << 32,
            (ulong)(uint)(high - 1) << 32,
            high << 32,
            (high << 32) + low,
            (high << 32) + low + 1,
            (high << 32) + low - 1,
        ];
    }
}

/// <summary>Matches values strictly greater than Value.</summary>
public readonly struct GreaterThan(ulong value) : IValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.GreaterThan";

    public override string ToString() => "> " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value)
    {
        uint high = (uint)(Value >> 32);
        // arg_high >= high ? continue : violation (arg_high < high)
        value.LoadHigh32Bits();
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jge | BpfPkg.K, high, labelSet.Mismatched);
        // arg_high == high ? continue : success (arg_high > high)
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, high, labelSet.Matched);
        // arg_low > low ? success : violation
        value.LoadLow32Bits();
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jgt | BpfPkg.K, (uint)Value, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public ulong[] InterestingValues() => NotEqual.OrderingValues(Value);
}

/// <summary>Matches values greater than or equal to Value.</summary>
public readonly struct GreaterThanOrEqual(ulong value) : IValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.GreaterThanOrEqual";

    public override string ToString() => ">= " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value)
    {
        uint high = (uint)(Value >> 32);
        value.LoadHigh32Bits();
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jge | BpfPkg.K, high, labelSet.Mismatched);
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, high, labelSet.Matched);
        value.LoadLow32Bits();
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jge | BpfPkg.K, (uint)Value, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public ulong[] InterestingValues() => NotEqual.OrderingValues(Value);
}

/// <summary>Matches values strictly less than Value.</summary>
public readonly struct LessThan(ulong value) : IValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.LessThan";

    public override string ToString() => "< " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value)
    {
        uint high = (uint)(Value >> 32);
        value.LoadHigh32Bits();
        program.If(BpfPkg.Jmp | BpfPkg.Jgt | BpfPkg.K, high, labelSet.Mismatched);
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, high, labelSet.Matched);
        value.LoadLow32Bits();
        program.If(BpfPkg.Jmp | BpfPkg.Jge | BpfPkg.K, (uint)Value, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public ulong[] InterestingValues() => NotEqual.OrderingValues(Value);
}

/// <summary>Matches values less than or equal to Value.</summary>
public readonly struct LessThanOrEqual(ulong value) : IValueMatcher
{
    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.LessThanOrEqual";

    public override string ToString() => "<= " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value)
    {
        uint high = (uint)(Value >> 32);
        value.LoadHigh32Bits();
        program.If(BpfPkg.Jmp | BpfPkg.Jgt | BpfPkg.K, high, labelSet.Mismatched);
        program.IfNot(BpfPkg.Jmp | BpfPkg.Jeq | BpfPkg.K, high, labelSet.Matched);
        value.LoadLow32Bits();
        program.If(BpfPkg.Jmp | BpfPkg.Jgt | BpfPkg.K, (uint)Value, labelSet.Mismatched);
        program.JumpTo(labelSet.Matched);
    }

    public ulong[] InterestingValues() => NotEqual.OrderingValues(Value);
}

/// <summary>Matches a file descriptor: a non-negative int32.</summary>
public readonly struct NonNegativeFD : IValueMatcher, ISplittableValueMatcher
{
    string IValueMatcher.GoType => "seccomp.NonNegativeFD";

    public override string ToString() => "is non-negative FD";

    public void Repr(StringBuilder sb) => sb.Append("NonNegativeFD");

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) => Split().Render(program, labelSet, value);

    /// <summary>The high half must be zero and bit 31 of the low half clear.</summary>
    SplitMatcher ISplittableValueMatcher.Split() => Split();

    internal SplitMatcher Split() => new("NonNegativeFD", new HalfEqualTo(0), new HalfNotSet(1u << 31));

    public ulong[] InterestingValues() => Split().InterestingValues();
}

/// <summary>Matches values equal to Value after masking with Mask (Go: seccomp.maskedEqual).</summary>
public readonly struct MaskedEqualMatcher(ulong mask, ulong value) : IValueMatcher, ISplittableValueMatcher
{
    public ulong Mask { get; } = mask;

    public ulong Value { get; } = value;

    string IValueMatcher.GoType => "seccomp.maskedEqual";

    public override string ToString() => "& " + GoFmt.Hx(Mask) + " == " + GoFmt.Hx(Value);

    public void Repr(StringBuilder sb) => sb.Append(ToString());

    public void Render(SyscallProgram program, LabelSet labelSet, MatchedValue value) => Split().Render(program, labelSet, value);

    SplitMatcher ISplittableValueMatcher.Split() => Split();

    internal SplitMatcher Split() => new(
        ToString(),
        new HalfMaskedEqual((uint)(Mask >> 32), (uint)(Value >> 32)),
        new HalfMaskedEqual((uint)Mask, (uint)Value));

    public ulong[] InterestingValues() => Split().InterestingValues();
}
