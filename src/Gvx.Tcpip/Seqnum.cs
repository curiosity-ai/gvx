// Port of pkg/tcpip/seqnum/seqnum.go.

using System.Runtime.CompilerServices;

namespace Gvx.Tcpip.Seqnum;

/// <summary>A TCP sequence number (seqnum.Value). Arithmetic wraps at 32 bits.</summary>
public readonly struct Value : IEquatable<Value>
{
    private readonly uint _v;

    public Value(uint v) => _v = v;

    public static explicit operator Value(uint v) => new(v);

    public static explicit operator uint(Value v) => v._v;

    /// <summary>Reports whether v is before w, i.e., v &lt; w.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool LessThan(Value w) => (int)(_v - w._v) < 0;

    /// <summary>Reports whether v == w or v is before w.</summary>
    public bool LessThanEq(Value w) => _v == w._v || LessThan(w);

    /// <summary>Reports whether v is in the range [a, b).</summary>
    public bool InRange(Value a, Value b) => _v - a._v < b._v - a._v;

    /// <summary>Reports whether v is in the window that starts at first and spans size numbers.</summary>
    public bool InWindow(Value first, Size size) => InRange(first, first.Add(size));

    /// <summary>The sequence number following the [v, v+s) window.</summary>
    public Value Add(Size s) => new(_v + (uint)s);

    /// <summary>The size of the window [v, w).</summary>
    public Size Size(Value w) => new(w._v - _v);

    /// <summary>Advances v by s.</summary>
    public static void UpdateForward(ref Value v, Size s) => v = new(v._v + (uint)s);

    public static Value operator +(Value a, Value b) => new(a._v + b._v);

    public static Value operator -(Value a, Value b) => new(a._v - b._v);

    public static bool operator ==(Value a, Value b) => a._v == b._v;

    public static bool operator !=(Value a, Value b) => a._v != b._v;

    public bool Equals(Value other) => _v == other._v;

    public override bool Equals(object? obj) => obj is Value v && v._v == _v;

    public override int GetHashCode() => (int)_v;

    public override string ToString() => _v.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>The size of a sequence number window (seqnum.Size).</summary>
public readonly struct Size : IEquatable<Size>
{
    private readonly uint _v;

    public Size(uint v) => _v = v;

    public static explicit operator Size(uint v) => new(v);

    public static explicit operator uint(Size v) => v._v;

    public static Size operator +(Size a, Size b) => new(a._v + b._v);

    public static Size operator -(Size a, Size b) => new(a._v - b._v);

    public static bool operator ==(Size a, Size b) => a._v == b._v;

    public static bool operator !=(Size a, Size b) => a._v != b._v;

    public static bool operator <(Size a, Size b) => a._v < b._v;

    public static bool operator >(Size a, Size b) => a._v > b._v;

    public static bool operator <=(Size a, Size b) => a._v <= b._v;

    public static bool operator >=(Size a, Size b) => a._v >= b._v;

    public bool Equals(Size other) => _v == other._v;

    public override bool Equals(object? obj) => obj is Size v && v._v == _v;

    public override int GetHashCode() => (int)_v;

    public override string ToString() => _v.ToString(System.Globalization.CultureInfo.InvariantCulture);
}
