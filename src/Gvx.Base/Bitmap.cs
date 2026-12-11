// Port of pkg/bitmap.

using System.Numerics;
using System.Runtime.CompilerServices;

namespace Gvx;

/// <summary>Callback for <see cref="Bitmap.ForEach{TVisitor}"/>. Return false to stop.</summary>
public interface IBitVisitor
{
    bool Visit(uint index);
}

/// <summary>
/// A growable bit set (pkg/bitmap). Like the Go value type, copies share the
/// block array until one of them grows; call <see cref="Clone"/> for an
/// independent copy.
/// </summary>
/// <remarks>
/// Divergence kept for compatibility: FlipRange and ClearRange throw
/// IndexOutOfRangeException when end equals Size() (Go panics the same way).
/// </remarks>
public struct Bitmap
{
    /// <summary>Largest bit index the bitmap can hold; also the "not found" result.</summary>
    public const uint MaxBitEntryLimit = int.MaxValue;

    private uint _numOnes;
    // _blocks.Length is the capacity; _len is the Go slice length.
    private ulong[] _blocks;
    private int _len;

    /// <summary>Returns a bitmap with room for size bits.</summary>
    public Bitmap(uint size)
    {
        _len = (int)((size + 63) / 64);
        _blocks = _len == 0 ? [] : new ulong[_len];
    }

    public readonly bool IsEmpty() => _numOnes == 0;

    /// <summary>The checkpoint state (Go numOnes and bitBlock): the count of set bits, the blocks (capacity), and the slice length.</summary>
    public readonly (uint NumOnes, ulong[] Blocks, int Length) SaveState() => (_numOnes, _blocks ?? [], _len);

    /// <summary>Restores a bitmap saved by <see cref="SaveState"/>.</summary>
    public static Bitmap FromState(uint numOnes, ulong[] blocks, int length) => new() { _numOnes = numOnes, _blocks = blocks, _len = length };

    /// <summary>Returns the number of bits the bitmap holds (a multiple of 64).</summary>
    public readonly int Size() => _len * 64;

    public readonly uint GetNumOnes() => _numOnes;

    private readonly Span<ulong> Blocks => _blocks.AsSpan(0, _len);

    /// <summary>Extends the bitmap by toGrow bits rounded up to 64. Returns false if too large.</summary>
    public bool TryGrow(uint toGrow)
    {
        uint add = (toGrow + 63) / 64;
        uint newLen = (uint)_len + add;
        if (newLen > MaxBitEntryLimit / 8)
        {
            return false;
        }
        EnsureLength((int)newLen);
        return true;
    }

    private void EnsureLength(int newLen)
    {
        if (newLen <= _len)
        {
            return;
        }
        _blocks ??= [];
        if (newLen > _blocks.Length)
        {
            // Mirror Go's amortized append growth instead of exact resizing.
            int cap = Math.Max(newLen, _blocks.Length < 256 ? _blocks.Length * 2 : _blocks.Length + _blocks.Length / 4);
            Array.Resize(ref _blocks, cap);
        }
        // Blocks past _len may hold stale bits from an earlier Reset or Clone; clear them.
        _blocks.AsSpan(_len, newLen - _len).Clear();
        _len = newLen;
    }

    /// <summary>Returns the smallest set bit, or MaxBitEntryLimit if none.</summary>
    public readonly uint Minimum()
    {
        var blocks = Blocks;
        for (int i = 0; i < blocks.Length; i++)
        {
            if (blocks[i] != 0)
            {
                return (uint)(BitOperations.TrailingZeroCount(blocks[i]) + i * 64);
            }
        }
        return MaxBitEntryLimit;
    }

    /// <summary>Returns the largest set bit, or 0 if none.</summary>
    public readonly uint Maximum()
    {
        var blocks = Blocks;
        for (int i = blocks.Length - 1; i >= 0; i--)
        {
            if (blocks[i] != 0)
            {
                return (uint)(i * 64 + 63 - BitOperations.LeadingZeroCount(blocks[i]));
            }
        }
        return 0;
    }

    /// <summary>Finds the first unset bit at or after start.</summary>
    public readonly bool TryFirstZero(uint start, out uint bit)
    {
        var blocks = Blocks;
        int i = (int)(start / 64);
        if (i >= blocks.Length)
        {
            bit = MaxBitEntryLimit;
            return false;
        }
        ulong w = blocks[i] | ((1UL << (int)(start % 64)) - 1);
        while (true)
        {
            if (w != ulong.MaxValue)
            {
                bit = (uint)(BitOperations.TrailingZeroCount(~w) + i * 64);
                return true;
            }
            if (++i == blocks.Length)
            {
                break;
            }
            w = blocks[i];
        }
        bit = MaxBitEntryLimit;
        return false;
    }

    /// <summary>Finds the first set bit at or after start.</summary>
    public readonly bool TryFirstOne(uint start, out uint bit)
    {
        var blocks = Blocks;
        int i = (int)(start / 64);
        if (i >= blocks.Length)
        {
            bit = MaxBitEntryLimit;
            return false;
        }
        ulong w = blocks[i] & (ulong.MaxValue << (int)(start % 64));
        while (true)
        {
            if (w != 0)
            {
                bit = (uint)(BitOperations.TrailingZeroCount(w) + i * 64);
                return true;
            }
            if (++i == blocks.Length)
            {
                break;
            }
            w = blocks[i];
        }
        bit = MaxBitEntryLimit;
        return false;
    }

    /// <summary>Sets bit i, growing the bitmap if needed.</summary>
    public void Add(uint i)
    {
        int blockNum = (int)(i / 64);
        if (blockNum >= _len)
        {
            EnsureLength(blockNum + 1);
        }
        ref ulong block = ref _blocks[blockNum];
        ulong old = block;
        block = old | (1UL << (int)(i % 64));
        if (block != old)
        {
            _numOnes++;
        }
    }

    /// <summary>Clears bit i. Throws if i is beyond Size(), as Go panics.</summary>
    public void Remove(uint i)
    {
        ref ulong block = ref Blocks[(int)(i / 64)];
        ulong old = block;
        block = old & ~(1UL << (int)(i % 64));
        if (block != old)
        {
            _numOnes--;
        }
    }

    /// <summary>Returns an independent copy.</summary>
    public readonly Bitmap Clone()
    {
        var c = new Bitmap { _numOnes = _numOnes, _len = _len, _blocks = _len == 0 ? [] : new ulong[_len] };
        Blocks.CopyTo(c._blocks);
        return c;
    }

    private readonly ulong CountOnesForBlocks(uint begin, uint end)
    {
        // Go indexes block end/64 even when it is one past the slice; keep the bound check.
        var blocks = Blocks;
        ulong ones = 0;
        for (uint i = begin / 64; i <= end / 64; i++)
        {
            ones += (ulong)BitOperations.PopCount(blocks[(int)i]);
        }
        return ones;
    }

    private readonly ulong CountOnesForAllBlocks()
    {
        ulong ones = 0;
        foreach (ulong w in Blocks)
        {
            ones += (ulong)BitOperations.PopCount(w);
        }
        return ones;
    }

    /// <summary>Returns (1 &lt;&lt; (n+1)) - 1 with Go semantics: n == 63 yields all ones.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong LowMaskThrough(uint n) => n == 63 ? ulong.MaxValue : (1UL << (int)(n + 1)) - 1;

    private readonly void FlipRangeRaw(uint begin, uint end)
    {
        var blocks = Blocks;
        end--;
        int beginBlock = (int)(begin / 64);
        int endBlock = (int)(end / 64);
        if (beginBlock == endBlock)
        {
            blocks[endBlock] ^= (ulong.MaxValue << (int)(begin % 64)) & LowMaskThrough(end % 64);
            return;
        }
        blocks[beginBlock] ^= ~(ulong.MaxValue << (int)(begin % 64));
        for (int i = beginBlock; i < endBlock; i++)
        {
            blocks[i] = ~blocks[i];
        }
        blocks[endBlock] ^= LowMaskThrough(end % 64);
    }

    private readonly void ClearRangeRaw(uint begin, uint end)
    {
        var blocks = Blocks;
        end--;
        int beginBlock = (int)(begin / 64);
        int endBlock = (int)(end / 64);
        if (beginBlock == endBlock)
        {
            blocks[beginBlock] &= ((1UL << (int)(begin % 64)) - 1) | ~LowMaskThrough(end % 64);
            return;
        }
        blocks[beginBlock] &= (1UL << (int)(begin % 64)) - 1;
        blocks.Slice(beginBlock + 1, endBlock - beginBlock - 1).Clear();
        blocks[endBlock] &= ~LowMaskThrough(end % 64);
    }

    /// <summary>Clears bits in [begin, end).</summary>
    public void ClearRange(uint begin, uint end)
    {
        uint blockRange = end / 64 - begin / 64;
        if (blockRange > (uint)(_len / 2))
        {
            ClearRangeRaw(begin, end);
            _numOnes = (uint)CountOnesForAllBlocks();
            return;
        }
        ulong before = CountOnesForBlocks(begin, end);
        ClearRangeRaw(begin, end);
        ulong after = CountOnesForBlocks(begin, end);
        _numOnes += (uint)(after - before);
    }

    /// <summary>Flips bits in [begin, end).</summary>
    public void FlipRange(uint begin, uint end)
    {
        uint blockRange = end / 64 - begin / 64;
        if (blockRange > (uint)(_len / 2))
        {
            FlipRangeRaw(begin, end);
            _numOnes = (uint)CountOnesForAllBlocks();
            return;
        }
        ulong before = CountOnesForBlocks(begin, end);
        FlipRangeRaw(begin, end);
        ulong after = CountOnesForBlocks(begin, end);
        _numOnes += (uint)(after - before);
    }

    /// <summary>Clears every bit without shrinking.</summary>
    public void Reset()
    {
        _numOnes = 0;
        Blocks.Clear();
    }

    /// <summary>
    /// Calls visitor.Visit for each set bit in [start, end) in ascending order
    /// until it returns false. A struct visitor avoids delegate allocation.
    /// </summary>
    public readonly void ForEach<TVisitor>(uint start, uint end, ref TVisitor visitor)
        where TVisitor : IBitVisitor, allows ref struct
    {
        var blocks = Blocks;
        uint blockEnd = Math.Min((end + 63) / 64, (uint)blocks.Length);
        uint baseIdx = start / 64 * 64;
        ulong blockMask = ~((1UL << (int)(start % 64)) - 1);
        for (uint i = start / 64; i < blockEnd; i++)
        {
            if (i == end / 64)
            {
                blockMask &= (1UL << (int)(end % 64)) - 1;
            }
            ulong w = blocks[(int)i] & blockMask;
            blockMask = ulong.MaxValue;
            while (w != 0)
            {
                if (!visitor.Visit(baseIdx + (uint)BitOperations.TrailingZeroCount(w)))
                {
                    return;
                }
                w &= w - 1;
            }
            baseIdx += 64;
        }
    }

    /// <summary>Delegate form of ForEach, for call sites that are not hot.</summary>
    public readonly void ForEach(uint start, uint end, Func<uint, bool> f)
    {
        var v = new FuncVisitor(f);
        ForEach(start, end, ref v);
    }

    private readonly struct FuncVisitor(Func<uint, bool> f) : IBitVisitor
    {
        public bool Visit(uint index) => f(index);
    }

    /// <summary>Returns the set bits in ascending order.</summary>
    public readonly uint[] ToSlice()
    {
        var result = new uint[_numOnes];
        int n = CopySetBitsTo(result);
        return n == result.Length ? result : result[..n];
    }

    /// <summary>Writes set bits into dst; returns the count written. Allocation-free.</summary>
    public readonly int CopySetBitsTo(Span<uint> dst)
    {
        var blocks = Blocks;
        int n = 0;
        for (int i = 0; i < blocks.Length; i++)
        {
            ulong w = blocks[i];
            while (w != 0 && n < dst.Length)
            {
                dst[n++] = (uint)(i * 64 + BitOperations.TrailingZeroCount(w));
                w &= w - 1;
            }
        }
        return n;
    }
}
