// Port of pkg/sentry/fsimpl/ext4lite/bitmap.go.

using System.Numerics;
using System.Runtime.CompilerServices;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The 64 words of a group bitmap.</summary>
[InlineArray(GroupBitmap.Words)]
internal struct BitmapWords
{
    private ulong _e;
}

/// <summary>
/// The allocation bitmap of one group (Go: bitmap). Bit i lives in word i/64,
/// so the little-endian serialization matches the byte layout of ext4. Go
/// passes the array by value in places; the port copies with Clone.
/// </summary>
internal sealed class GroupBitmap
{
    /// <summary>The number of 64-bit words of a group bitmap (Go: bitmapWords).</summary>
    public const int Words = (int)(Ext4lite.BlocksPerGroup / 64);

    public BitmapWords W;

    public GroupBitmap Clone()
    {
        var c = new GroupBitmap();
        c.W = W;
        return c;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Test(uint i) => (W[(int)(i >> 6)] >> (int)(i & 63) & 1) != 0;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Set(uint i) => W[(int)(i >> 6)] |= 1UL << (int)(i & 63);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Clear(uint i) => W[(int)(i >> 6)] &= ~(1UL << (int)(i & 63));

    /// <summary>The number of set bits.</summary>
    public uint Count()
    {
        int n = 0;
        for (int i = 0; i < Words; i++)
        {
            n += BitOperations.PopCount(W[i]);
        }
        return (uint)n;
    }

    /// <summary>
    /// The first index i >= from where neither this nor mask has the bit set.
    /// It returns blocksPerGroup when no index is free.
    /// </summary>
    public uint FirstFree(uint from, GroupBitmap? mask)
    {
        for (uint w = from >> 6; w < Words; w++)
        {
            ulong used = W[(int)w];
            if (mask is not null)
            {
                used |= mask.W[(int)w];
            }
            if (w == from >> 6)
            {
                used |= (1UL << (int)(from & 63)) - 1;
            }
            if (used != ulong.MaxValue)
            {
                return (w << 6) + (uint)BitOperations.TrailingZeroCount(~used);
            }
        }
        return Ext4lite.BlocksPerGroup;
    }

    /// <summary>The length of the run of free bits that starts at i, capped at limit.</summary>
    public uint FreeRun(uint i, uint limit, GroupBitmap? mask)
    {
        uint n = 0;
        while (n < limit && i + n < Ext4lite.BlocksPerGroup)
        {
            uint w = (i + n) >> 6;
            ulong used = W[(int)w];
            if (mask is not null)
            {
                used |= mask.W[(int)w];
            }
            used >>= (int)((i + n) & 63);
            if (used == 0)
            {
                uint step = 64 - ((i + n) & 63);
                n += Math.Min(step, limit - n);
                continue;
            }
            n += Math.Min((uint)BitOperations.TrailingZeroCount(used), limit - n);
            break;
        }
        return n;
    }

    /// <summary>Writes the bitmap into dst, which must hold 512 bytes.</summary>
    public void Encode(Span<byte> dst)
    {
        for (int i = 0; i < Words; i++)
        {
            Ext4lite.Put64(dst, i * 8, W[i]);
        }
    }

    /// <summary>Reads the bitmap from src, which must hold 512 bytes.</summary>
    public void Decode(ReadOnlySpan<byte> src)
    {
        for (int i = 0; i < Words; i++)
        {
            W[i] = Ext4lite.U64(src, i * 8);
        }
    }

    /// <summary>Clears every bit that is set in o.</summary>
    public void AndNot(GroupBitmap o)
    {
        for (int i = 0; i < Words; i++)
        {
            W[i] &= ~o.W[i];
        }
    }

    /// <summary>Sets every bit that is set in o.</summary>
    public void Or(GroupBitmap o)
    {
        for (int i = 0; i < Words; i++)
        {
            W[i] |= o.W[i];
        }
    }

    /// <summary>Reports whether every bit is clear.</summary>
    public bool IsZero()
    {
        for (int i = 0; i < Words; i++)
        {
            if (W[i] != 0)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Sets n bits starting at off.</summary>
    public void SetRange(uint off, uint n)
    {
        for (uint i = off; i < off + n; i++)
        {
            Set(i);
        }
    }

    /// <summary>Clears n bits starting at off.</summary>
    public void ClearRange(uint off, uint n)
    {
        for (uint i = off; i < off + n; i++)
        {
            Clear(i);
        }
    }

    /// <summary>Reports whether at least one bit in [off, off+n) is set.</summary>
    public bool AnySet(uint off, uint n)
    {
        for (uint i = off; i < off + n; i++)
        {
            if (Test(i))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The length of the prefix of [off, off+limit) that is clear.</summary>
    public uint ClearRun(uint off, uint limit)
    {
        uint k = 0;
        while (k < limit && !Test(off + k))
        {
            k++;
        }
        return k;
    }

    /// <summary>Reports whether two bitmaps hold the same bits.</summary>
    public bool SameAs(GroupBitmap o)
    {
        for (int i = 0; i < Words; i++)
        {
            if (W[i] != o.W[i])
            {
                return false;
            }
        }
        return true;
    }
}
