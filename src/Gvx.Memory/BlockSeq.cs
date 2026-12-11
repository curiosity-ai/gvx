// Port of pkg/safemem/seq_unsafe.go.

using System.Runtime.CompilerServices;
using System.Text;
using Gvx.Errors;

namespace Gvx.Safemem;

/// <summary>
/// A sequence of blocks with a byte limit. Like Go, a single block is stored
/// inline and longer sequences reference the caller's array without copying.
/// </summary>
public readonly struct BlockSeq
{
    // Layout matches Go's 32-byte BlockSeq.
    // Empty: _length == 0.
    // One block: _length is -1 (safe) or -2 (needs safecopy); _data is the
    //   block's array (null for host memory); _start is its offset or address;
    //   _limit is its length.
    // Several blocks: _data is a Block[]; the sequence is
    //   _data[_index.._index+_length), minus _start bytes of the first block,
    //   truncated to _limit bytes.
    private readonly object? _data;
    private readonly nint _start;
    private readonly int _index;
    private readonly int _length;
    private readonly ulong _limit;

    private BlockSeq(object? data, nint start, int index, int length, ulong limit)
    {
        _data = data;
        _start = start;
        _index = index;
        _length = length;
        _limit = limit;
    }

    /// <summary>Returns a sequence holding one block.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static BlockSeq Of(Block b) =>
        b.Len == 0 ? default : new BlockSeq(b.Array, b.Start, 0, b.NeedSafecopy ? -2 : -1, (ulong)b.Len);

    /// <summary>Returns a sequence over the blocks. The array must not change while in use.</summary>
    public static BlockSeq FromSlice(Block[] slice) => FromSlice(slice, 0, slice.Length);

    /// <summary>Returns a sequence over slice[start, start+count).</summary>
    public static BlockSeq FromSlice(Block[] slice, int start, int count)
    {
        _ = slice.AsSpan(start, count);
        int i = SkipEmpty(slice, start, start + count);
        ulong limit = 0;
        for (int j = i; j < start + count; j++)
        {
            ulong sum = limit + (ulong)slice[j].Len;
            if (sum < limit)
            {
                throw new OverflowException("BlockSeq length overflows uint64");
            }
            limit = sum;
        }
        return FromSliceLimited(slice, i, start + count - i, limit);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static BlockSeq FromSliceLimited(Block[] slice, int start, int count, ulong limit) => count switch
    {
        0 => default,
        1 => Of(slice[start].TakeFirst64(limit)),
        _ => new BlockSeq(slice, 0, start, count, limit),
    };

    private static int SkipEmpty(Block[] slice, int start, int end)
    {
        for (int i = start; i < end; i++)
        {
            if (slice[i].Len != 0)
            {
                return i;
            }
        }
        return end;
    }

    /// <summary>Reports whether the sequence holds no bytes.</summary>
    public bool IsEmpty => _length == 0;

    private Block Single => Block.Raw(_data as byte[], _start, (int)_limit, _length == -2);

    private Block[] Multi => (Block[])_data!;

    /// <summary>Returns the number of non-empty blocks.</summary>
    public int NumBlocks()
    {
        int n = 0;
        for (var bs = this; !bs.IsEmpty; bs = bs.Tail())
        {
            n++;
        }
        return n;
    }

    /// <summary>Returns the number of bytes.</summary>
    public ulong NumBytes => _limit;

    /// <summary>Returns the first block. Throws if empty.</summary>
    public Block Head()
    {
        if (_length == 0)
        {
            ThrowEmpty();
        }
        if (_length < 0)
        {
            return Single;
        }
        return Multi[_index].DropFirst64((ulong)_start).TakeFirst64(_limit);
    }

    /// <summary>Returns the sequence without its first block. Throws if empty.</summary>
    public BlockSeq Tail()
    {
        if (_length == 0)
        {
            ThrowEmpty();
        }
        if (_length < 0)
        {
            return default;
        }
        Block[] blocks = Multi;
        ulong headLen = (ulong)blocks[_index].Len - (ulong)_start;
        if (headLen >= _limit)
        {
            return default;
        }
        int end = _index + _length;
        int i = SkipEmpty(blocks, _index + 1, end);
        return FromSliceLimited(blocks, i, end - i, _limit - headLen);
    }

    /// <summary>Returns the sequence without its first n bytes. Throws if n is negative.</summary>
    public BlockSeq DropFirst(int n)
    {
        if (n < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), $"invalid n: {n}");
        }
        return DropFirst64((ulong)n);
    }

    /// <summary>Returns the sequence without its first n bytes.</summary>
    public BlockSeq DropFirst64(ulong n)
    {
        if (n >= _limit)
        {
            return default;
        }
        var bs = this;
        while (true)
        {
            ulong headLen = bs._length < 0 ? bs._limit : (ulong)bs.Multi[bs._index].Len - (ulong)bs._start;
            if (n < headLen)
            {
                // Both forms advance _start; a single block's start is its offset or address.
                return new BlockSeq(bs._data, bs._start + (nint)n, bs._index, bs._length, bs._limit - n);
            }
            n -= headLen;
            bs = bs.Tail();
        }
    }

    /// <summary>Returns the first n bytes. Throws if n is negative.</summary>
    public BlockSeq TakeFirst(int n)
    {
        if (n < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(n), $"invalid n: {n}");
        }
        return TakeFirst64((ulong)n);
    }

    /// <summary>Returns the first n bytes.</summary>
    public BlockSeq TakeFirst64(ulong n)
    {
        if (n == 0)
        {
            return default;
        }
        return _limit > n ? new BlockSeq(_data, _start, _index, _length, n) : this;
    }

    /// <summary>Formats the sequence as Go does.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder("[");
        string sep = "";
        for (var bs = this; !bs.IsEmpty; bs = bs.Tail())
        {
            sb.Append(sep).Append(bs.Head().ToString());
            sep = " ";
        }
        return sb.Append(']').ToString();
    }

    /// <summary>Returns an allocation-free enumerator over the blocks.</summary>
    public Enumerator GetEnumerator() => new(this);

    /// <summary>Enumerates the blocks of a sequence.</summary>
    public struct Enumerator(BlockSeq seq)
    {
        private BlockSeq _rest = seq;
        private Block _current;

        /// <summary>The current block.</summary>
        public readonly Block Current => _current;

        /// <summary>Advances to the next block.</summary>
        public bool MoveNext()
        {
            if (_rest.IsEmpty)
            {
                return false;
            }
            _current = _rest.Head();
            _rest = _rest.Tail();
            return true;
        }
    }

    // DropFirst(c) where head is Head(). Dropping exactly the head equals
    // Tail(): DropFirst returns empty when c reaches the limit, and otherwise
    // lands on the next block with nothing dropped.
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private BlockSeq Advance(Block head, int c) => c == head.Len ? Tail() : DropFirst64((ulong)c);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowEmpty() => throw new InvalidOperationException("empty BlockSeq");

    /// <summary>Copies from srcs to dsts until either ends. n is the count copied.</summary>
    public static Errno CopySeq(BlockSeq dsts, BlockSeq srcs, out ulong n)
    {
        n = 0;
        while (!dsts.IsEmpty && !srcs.IsEmpty)
        {
            Block d = dsts.Head(), s = srcs.Head();
            var e = Block.Copy(d, s, out int c);
            n += (ulong)c;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            dsts = dsts.Advance(d, c);
            srcs = srcs.Advance(s, c);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Like CopySeq, but treats dsts as memory that may change.</summary>
    public static Errno CopySeqToUnsafe(BlockSeq dsts, BlockSeq srcs, out ulong n)
    {
        n = 0;
        while (!dsts.IsEmpty && !srcs.IsEmpty)
        {
            Block d = dsts.Head(), s = srcs.Head();
            var e = Block.Copy(d.WithNeedSafecopy(true), s, out int c);
            n += (ulong)c;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            dsts = dsts.Advance(d, c);
            srcs = srcs.Advance(s, c);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Zeroes every byte of dsts. n is the count zeroed.</summary>
    public static Errno ZeroSeq(BlockSeq dsts, out ulong n)
    {
        n = 0;
        while (!dsts.IsEmpty)
        {
            Block d = dsts.Head();
            var e = Block.Zero(d, out int c);
            n += (ulong)c;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            dsts = dsts.Advance(d, c);
        }
        return Errno.NOERRNO;
    }
}
