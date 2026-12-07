// Port of pkg/hostarch/addr_range_seq_unsafe.go.

using System.Runtime.CompilerServices;
using System.Text;

namespace Gvx;

/// <summary>
/// A sequence of address ranges with a byte limit. Unlike safemem.BlockSeq,
/// empty ranges are kept, as in Go.
/// </summary>
public readonly struct AddrRangeSeq
{
    // _length == 1: one range [_offset, _offset+_limit); _data is unused.
    // _length > 1: _data[_index.._index+_length), minus _offset bytes of the
    // first range, truncated to _limit bytes.
    private readonly AddrRange[]? _data;
    private readonly int _index;
    private readonly int _length;
    private readonly ulong _offset;
    private readonly ulong _limit;

    private AddrRangeSeq(AddrRange[]? data, int index, int length, ulong offset, ulong limit)
    {
        _data = data;
        _index = index;
        _length = length;
        _offset = offset;
        _limit = limit;
    }

    /// <summary>Returns a sequence holding one range.</summary>
    public static AddrRangeSeq Of(AddrRange ar) => new(null, 0, 1, ar.Start.Value, ar.Length());

    /// <summary>Returns a sequence over the ranges. The array must not change while in use.</summary>
    public static AddrRangeSeq FromSlice(AddrRange[] slice)
    {
        long limit = 0;
        foreach (var ar in slice)
        {
            long len64 = (long)ar.Length();
            if (len64 < 0)
            {
                throw new OverflowException($"Length of AddrRange {ar} overflows int64");
            }
            long sum = limit + len64;
            if (sum < limit)
            {
                throw new OverflowException("Total length of AddrRanges overflows int64");
            }
            limit = sum;
        }
        return FromSliceLimited(slice, 0, slice.Length, limit);
    }

    private static AddrRangeSeq FromSliceLimited(AddrRange[] slice, int start, int count, long limit) => count switch
    {
        0 => default,
        1 => new AddrRangeSeq(null, 0, 1, slice[start].Start.Value, (ulong)limit),
        _ => new AddrRangeSeq(slice, start, count, 0, (ulong)limit),
    };

    /// <summary>Reports whether the sequence has no ranges.</summary>
    public bool IsEmpty => _length == 0;

    /// <summary>Returns the number of ranges, including empty ones.</summary>
    public int NumRanges => _length;

    /// <summary>Returns the number of bytes.</summary>
    public long NumBytes => (long)_limit;

    /// <summary>Returns the first range. Throws if empty.</summary>
    public AddrRange Head()
    {
        if (_length == 0)
        {
            ThrowEmpty();
        }
        if (_length == 1)
        {
            return new AddrRange(_offset, _offset + _limit);
        }
        AddrRange ar = _data![_index];
        ulong start = ar.Start.Value + _offset;
        ulong end = ar.End.Value;
        if (end - start > _limit)
        {
            end = start + _limit;
        }
        return new AddrRange(start, end);
    }

    /// <summary>Returns the sequence without its first range. Throws if empty.</summary>
    public AddrRangeSeq Tail()
    {
        if (_length == 0)
        {
            ThrowEmpty();
        }
        return _length == 1 ? default : ExternalTail();
    }

    private AddrRangeSeq ExternalTail()
    {
        ulong headLen = _data![_index].Length() - _offset;
        long tailLimit = _limit > headLen ? (long)(_limit - headLen) : 0;
        return FromSliceLimited(_data, _index + 1, _length - 1, tailLimit);
    }

    /// <summary>Returns the sequence without its first n bytes. Throws if n is negative.</summary>
    public AddrRangeSeq DropFirst(long n)
    {
        if (n < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), $"invalid n: {n}");
        }
        if ((ulong)n > _limit)
        {
            return default;
        }
        var ars = this;
        switch (ars._length)
        {
            case 0:
                return default;
            case 1:
                if (ars._limit == 0)
                {
                    return default;
                }
                break;
            default:
                if (ars._offset == ars._data![ars._index].Length() || ars._limit == 0)
                {
                    ars = ars.ExternalTail();
                }
                break;
        }
        while (n != 0)
        {
            ulong headLen = ars._length == 1 ? ars._limit : ars._data![ars._index].Length() - ars._offset;
            if ((ulong)n < headLen)
            {
                return new AddrRangeSeq(ars._data, ars._index, ars._length, ars._offset + (ulong)n, ars._limit - (ulong)n);
            }
            n -= (long)headLen;
            ars = ars.Tail();
        }
        return ars;
    }

    /// <summary>Returns the first n bytes. Throws if n is negative.</summary>
    public AddrRangeSeq TakeFirst(long n)
    {
        if (n < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), $"invalid n: {n}");
        }
        return _limit > (ulong)n ? new AddrRangeSeq(_data, _index, _length, _offset, (ulong)n) : this;
    }

    /// <summary>Formats the sequence as Go does.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder("[");
        string sep = "";
        for (var ars = this; !ars.IsEmpty; ars = ars.Tail())
        {
            sb.Append(sep).Append(ars.Head().ToString());
            sep = " ";
        }
        return sb.Append(']').ToString();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowEmpty() => throw new InvalidOperationException("empty AddrRangeSeq");
}
