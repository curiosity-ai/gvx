// Port of pkg/bits.

using System.Numerics;
using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>Bit helpers (pkg/bits).</summary>
public static class Bits
{
    /// <summary>Reports whether every bit in bits is set in mask.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsOn<T>(T mask, T bits) where T : IBinaryInteger<T> => (mask & bits) == bits;

    /// <summary>Reports whether any bit in bits is set in mask.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsAnyOn<T>(T mask, T bits) where T : IBinaryInteger<T> => (mask & bits) != T.Zero;

    /// <summary>Returns a mask with the given bit indexes set.</summary>
    public static T Mask<T>(params ReadOnlySpan<int> indexes) where T : IBinaryInteger<T>
    {
        T ret = T.Zero;
        foreach (int i in indexes)
        {
            ret |= MaskOf<T>(i);
        }
        return ret;
    }

    /// <summary>
    /// Returns T(1) &lt;&lt; i. Go yields 0 when i is at least the bit width;
    /// C# masks the shift count, so the width is checked explicitly.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static T MaskOf<T>(int i) where T : IBinaryInteger<T>
    {
        ArgumentOutOfRangeException.ThrowIfNegative(i);
        return i >= Unsafe.SizeOf<T>() * 8 ? T.Zero : T.One << i;
    }

    /// <summary>Reports whether v is a nonzero power of two.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsPowerOfTwo<T>(T v) where T : IBinaryInteger<T> => v != T.Zero && (v & (v - T.One)) == T.Zero;

    /// <summary>Returns the index of the lowest set bit, or 64 if x is 0.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int TrailingZeros64(ulong x) => BitOperations.TrailingZeroCount(x);

    /// <summary>Returns the index of the highest set bit, or 64 if x is 0.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MostSignificantOne64(ulong x) => x == 0 ? 64 : 63 - BitOperations.LeadingZeroCount(x);

    /// <summary>Enumerates set bit indexes from lowest to highest without allocating.</summary>
    public static SetBitEnumerator ForEachSetBit64(ulong x) => new(x);

    /// <summary>Allocation-free enumerator over the set bits of a 64-bit word.</summary>
    public ref struct SetBitEnumerator(ulong word)
    {
        private ulong _word = word;

        public int Current { get; private set; }

        public readonly SetBitEnumerator GetEnumerator() => this;

        public bool MoveNext()
        {
            if (_word == 0)
            {
                return false;
            }
            Current = BitOperations.TrailingZeroCount(_word);
            _word &= _word - 1;
            return true;
        }
    }
}
