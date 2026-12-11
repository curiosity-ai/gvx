// Port of pkg/hostarch/addr.go and addr_range.go.

using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>
/// A user-space virtual address (hostarch.Addr). Every supported host is
/// 64-bit, so the Go uintptr maps to ulong.
/// </summary>
public readonly record struct Addr(ulong Value) : IComparable<Addr>
{
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static implicit operator Addr(ulong v) => new(v);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static explicit operator ulong(Addr a) => a.Value;

    public static Addr operator +(Addr a, ulong b) => new(a.Value + b);
    public static Addr operator -(Addr a, ulong b) => new(a.Value - b);
    public static ulong operator -(Addr a, Addr b) => a.Value - b.Value;
    public static Addr operator &(Addr a, ulong b) => new(a.Value & b);
    public static bool operator <(Addr a, Addr b) => a.Value < b.Value;
    public static bool operator >(Addr a, Addr b) => a.Value > b.Value;
    public static bool operator <=(Addr a, Addr b) => a.Value <= b.Value;
    public static bool operator >=(Addr a, Addr b) => a.Value >= b.Value;

    public int CompareTo(Addr other) => Value.CompareTo(other.Value);

    /// <summary>Returns v + length; ok is false if the sum wraps.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Addr AddLength(ulong length, out bool ok)
    {
        ulong end = Value + length;
        ok = end >= Value;
        return new Addr(end);
    }

    public Addr RoundDown() => new(HostArch.PageRoundDown(Value));

    public Addr RoundUp(out bool ok) => new(HostArch.PageRoundUp(Value, out ok));

    public Addr MustRoundUp() => new(HostArch.MustPageRoundUp(Value));

    public Addr HugeRoundDown() => new(HostArch.HugePageRoundDown(Value));

    public Addr HugeRoundUp(out bool ok) => new(HostArch.HugePageRoundUp(Value, out ok));

    public Addr MustHugeRoundUp() => new(HostArch.MustHugePageRoundUp(Value));

    public ulong PageOffset() => HostArch.PageOffset(Value);

    public bool IsPageAligned() => HostArch.IsPageAligned(Value);

    public ulong HugePageOffset() => HostArch.HugePageOffset(Value);

    public bool IsHugePageAligned() => HostArch.IsHugePageAligned(Value);

    /// <summary>Returns [v, v+length); ok is false if the end wraps.</summary>
    public AddrRange ToRange(ulong length, out bool ok) => new(this, AddLength(length, out ok));

    public AddrRange MustToRange(ulong length)
    {
        var ar = ToRange(length, out bool ok);
        return ok ? ar : throw new OverflowException("hostarch.Addr.ToRange() wraps");
    }

    public override string ToString() => $"0x{Value:x}";
}

/// <summary>A half-open address range [Start, End) (hostarch.AddrRange).</summary>
public readonly record struct AddrRange(Addr Start, Addr End)
{
    public bool WellFormed() => Start <= End;

    public ulong Length() => End - Start;

    public bool Contains(Addr x) => Start <= x && x < End;

    public bool Overlaps(AddrRange r2) => Start < r2.End && r2.Start < End;

    public bool IsSupersetOf(AddrRange r2) => Start <= r2.Start && End >= r2.End;

    /// <summary>Returns the intersection; empty ranges keep the clamped start.</summary>
    public AddrRange Intersect(AddrRange r2)
    {
        Addr s = Start < r2.Start ? r2.Start : Start;
        Addr e = End > r2.End ? r2.End : End;
        if (e < s)
        {
            e = s;
        }
        return new AddrRange(s, e);
    }

    public bool CanSplitAt(Addr x) => Contains(x) && Start < x;

    public bool IsPageAligned() => Start.IsPageAligned() && End.IsPageAligned();

    public bool IsHugePageAligned() => Start.IsHugePageAligned() && End.IsHugePageAligned();

    public override string ToString() => $"[{Start}, {End})";
}
