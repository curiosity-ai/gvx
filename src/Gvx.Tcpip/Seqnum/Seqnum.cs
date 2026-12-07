// Port of pkg/tcpip/seqnum/seqnum.go.
//
// Sequence numbers are 32-bit values that wrap. Comparisons use the signed
// difference, so they stay correct across the wrap as long as the two values
// are less than 2^31 apart.

using System.Runtime.CompilerServices;

namespace Gvx.Tcpip.Seqnum;

/// <summary>The value of a TCP sequence number (Go <c>seqnum.Value</c>).</summary>
public readonly record struct Value(uint Raw)
{
    public static explicit operator Value(uint v) => new(v);

    public static explicit operator uint(Value v) => v.Raw;

    /// <summary>Reports whether this value is before w, i.e. v &lt; w.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool LessThan(Value w) => (int)(Raw - w.Raw) < 0;

    /// <summary>Reports whether v == w or v is before w.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool LessThanEq(Value w) => Raw == w.Raw || LessThan(w);

    /// <summary>Reports whether v is in the range [a, b).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool InRange(Value a, Value b) => Raw - a.Raw < b.Raw - a.Raw;

    /// <summary>Reports whether v is in the window that starts at first and spans size numbers.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool InWindow(Value first, Size size) => InRange(first, first.Add(size));

    /// <summary>Returns the sequence number that follows the window [v, v+s).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Value Add(Size s) => new(Raw + s.Raw);

    /// <summary>Returns the size of the window [v, w).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Size Size(Value w) => new(w.Raw - Raw);

    public override string ToString() => Raw.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>The size of a sequence number window (Go <c>seqnum.Size</c>).</summary>
public readonly record struct Size(uint Raw)
{
    public static explicit operator Size(uint v) => new(v);

    public static explicit operator uint(Size s) => s.Raw;

    public override string ToString() => Raw.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>Mutating helpers that Go declares on <c>*seqnum.Value</c>.</summary>
public static class ValueExtensions
{
    /// <summary>Advances v by s, so that it becomes v + s.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void UpdateForward(ref this Value v, Size s) => v = v.Add(s);
}
