// Port of pkg/buffer/buffer.go.
//
// Buffer is a mutable value type, as in Go. Keep it in a field or a local and
// call methods on that storage, never on a copy returned by a property.
// Checkpoint support (buffer_state.go) is not ported yet.

using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Gvx.Tcpip;

namespace Gvx;

/// <summary>Visits views passed by <see cref="Buffer.Apply{TVisitor}"/> and <see cref="Buffer.SubApply{TVisitor}"/>.</summary>
public interface IViewVisitor
{
    /// <summary>Receives a temporary clone of a view; it is released after the call returns.</summary>
    void Visit(View v);
}

/// <summary>
/// A non-contiguous, reference-counted, pooled, copy-on-write byte buffer
/// with O(1) append and prepend (buffer.Buffer).
/// </summary>
public struct Buffer
{
    /// <summary>Largest pooled chunk size (buffer.MaxChunkSize); larger views use the heap.</summary>
    public const int MaxChunkSize = Chunk.MaxChunkSize;

    /// <summary>Amount a full view grows by in <see cref="View.ReadFrom"/> (buffer.ReadSize).</summary>
    public const int ReadSize = View.ReadSize;

    private ViewList _data;
    private long _size;

    /// <summary>Creates a buffer holding a copy of b (MakeWithData).</summary>
    public static Buffer MakeWithData(ReadOnlySpan<byte> b)
    {
        Buffer buf = default;
        if (b.Length == 0)
        {
            return buf;
        }
        buf.Append(View.NewWithData(b));
        return buf;
    }

    /// <summary>Creates a buffer that takes ownership of v (MakeWithView).</summary>
    public static Buffer MakeWithView(View? v)
    {
        Buffer b = default;
        if (v is null)
        {
            return b;
        }
        b._size = v.Size;
        if (b._size == 0)
        {
            v.Release();
            return b;
        }
        b._data.PushBack(v);
        return b;
    }

    /// <summary>Total number of bytes.</summary>
    public readonly long Size => _size;

    /// <summary>Returns the backing list. Callers may not save or modify it.</summary>
    public readonly ViewList AsViewList() => _data;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void RemoveView(View v)
    {
        _data.Remove(v);
        v.Release();
    }

    /// <summary>Frees every view.</summary>
    public void Release()
    {
        for (View? v = _data.Front; v is not null; v = _data.Front)
        {
            RemoveView(v);
        }
        _size = 0;
    }

    /// <summary>Removes the first count bytes; removes everything when count exceeds Size.</summary>
    public void TrimFront(long count) => AdvanceRead(count >= _size ? _size : count);

    /// <summary>Copies bytes from offset into p (io.ReaderAt).</summary>
    public readonly int ReadAt(Span<byte> p, long offset) => ReadAt(p, offset, out _);

    /// <summary>
    /// Copies bytes from offset into p. eof reports Go's io.EOF: fewer than
    /// p.Length bytes were read, or the read ended at the end of the buffer.
    /// </summary>
    public readonly int ReadAt(Span<byte> p, long offset, out bool eof)
    {
        long skipped = 0;
        long done = 0;
        for (View? v = _data.Front; v is not null && done < p.Length; v = v._next)
        {
            long needToSkip = offset - skipped;
            int sz = v.Size;
            if (sz <= needToSkip)
            {
                skipped += sz;
                continue;
            }
            Span<byte> src = v.AsSlice()[checked((int)needToSkip)..];
            Span<byte> dst = p[(int)done..];
            int n = Math.Min(src.Length, dst.Length);
            src[..n].CopyTo(dst);
            skipped += needToSkip;
            done += n;
        }
        eof = done < p.Length || offset + done == _size;
        return (int)done;
    }

    private void AdvanceRead(long count)
    {
        for (View? v = _data.Front; v is not null && count > 0;)
        {
            long sz = v.Size;
            if (sz > count)
            {
                v.TrimFront((int)count);
                _size -= count;
                return;
            }
            View old = v;
            v = v._next;
            RemoveView(old);
            count -= sz;
            _size -= sz;
        }
        if (count > 0)
        {
            ThrowAdvanceRead(count);
        }
    }

    /// <summary>Shrinks the buffer to length bytes; a no-op when length &gt;= Size.</summary>
    public void Truncate(long length)
    {
        if (length < 0)
        {
            ThrowNegativeLength();
        }
        if (length >= _size)
        {
            return;
        }
        for (View? v = _data.Back; v is not null && _size > length; v = _data.Back)
        {
            long sz = v.Size;
            long after = _size - sz;
            if (after < length)
            {
                v._write = v._read + (int)(length - after);
                _size = length;
                break;
            }
            RemoveView(v);
            _size -= sz;
        }
    }

    /// <summary>
    /// Appends bytes until Size reaches length. The new bytes are zero when
    /// zero is set; otherwise their content is the caller's responsibility.
    /// </summary>
    public void GrowTo(long length, bool zero)
    {
        if (length < 0)
        {
            ThrowNegativeLength();
        }
        while (_size < length)
        {
            View? v = _data.Back;
            if (v is null || v.Full)
            {
                v = View.New((int)(length - _size));
                _data.PushBack(v);
            }
            int sz = v.AvailableSize;
            if (sz > length - _size)
            {
                sz = (int)(length - _size);
            }
            if (zero)
            {
                v.AvailableSlice()[..sz].Clear();
            }
            v.Grow(sz);
            _size += sz;
        }
    }

    /// <summary>Prepends src, taking ownership of it.</summary>
    public void Prepend(View? src)
    {
        if (src is null)
        {
            return;
        }
        if (src.Size == 0)
        {
            src.Release();
            return;
        }
        View? v = _data.Front;
        if (v is null || v._read == 0)
        {
            PrependOwned(src);
            return;
        }

        // Fill the free room at the front of the first view when it is not shared.
        if (!v.SharesChunk)
        {
            int avail = v._read;
            int vStart = 0;
            int srcStart = src.Size - avail;
            if (avail > src.Size)
            {
                vStart = avail - src.Size;
                srcStart = 0;
            }
            int old = v._write;
            v._read = vStart;
            int n = v.WriteAt(src.AsSlice()[srcStart..], 0);
            _size += n;
            v._write = old;
            src._write = src._read + srcStart;
            if (src.Size == 0)
            {
                src.Release();
                return;
            }
        }
        PrependOwned(src);
    }

    /// <summary>Appends src, taking ownership of it.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Append(View? src)
    {
        if (src is null)
        {
            return;
        }
        if (src.Size == 0)
        {
            src.Release();
            return;
        }
        View? v = _data.Back;
        if (v is null || v.Full)
        {
            AppendOwned(src);
            return;
        }
        AppendSlow(v, src);
    }

    private void AppendSlow(View v, View src)
    {
        // Fill the back of the last chunk when that does not force a copy.
        if (!v.SharesChunk)
        {
            int writeSz = Math.Min(src.Size, v.AvailableSize);
            int done = v.Write(src.AsSlice()[..writeSz]);
            src.TrimFront(done);
            _size += done;
            if (src.Size == 0)
            {
                src.Release();
                return;
            }
        }
        AppendOwned(src);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void AppendOwned(View v)
    {
        _data.PushBack(v);
        _size += v.Size;
    }

    private void PrependOwned(View v)
    {
        _data.PushFront(v);
        _size += v.Size;
    }

    /// <summary>
    /// Makes bytes [offset, offset+length) contiguous and returns them
    /// (PullUp). Returns false when the range is not inside the buffer. The
    /// segment borrows the buffer's memory and holds no reference.
    /// </summary>
    public bool TryPullUp(long offset, int length, out ArraySegment<byte> view)
    {
        view = default;
        if (length == 0)
        {
            return true;
        }
        var tgt = new Range(offset, offset + length);
        if (tgt.Intersect(new Range(0, _size)).Len != length)
        {
            return false;
        }

        var curr = default(Range);
        View? v = _data.Front;
        for (; v is not null; v = v._next)
        {
            int origLen = v.Size;
            curr.End = curr.Begin + origLen;
            Range x = curr.Intersect(tgt);
            if (x.Len == tgt.Len)
            {
                // This view covers the whole target range.
                Range sub = x.Offset(-curr.Begin);
                if (v.SharesChunk)
                {
                    v.Unshare();
                }
                view = new ArraySegment<byte>(v._chunk.Data, v._read + (int)sub.Begin, (int)sub.Len);
                return true;
            }
            if (x.Len > 0)
            {
                // This view starts the range to merge.
                break;
            }
            curr.Begin += origLen;
        }

        int totLen = 0;
        for (View? n = v; n is not null; n = n._next)
        {
            totLen += n.Size;
            if (curr.Begin + totLen >= tgt.End)
            {
                break;
            }
        }

        // Merge the views; keep the first until the merged view replaces it.
        View merged = View.Rent(Chunk.New(totLen, clearFrom: totLen), 0, totLen);
        Span<byte> dst = merged._chunk.Data;
        int off = 0;
        for (View? n = v; n is not null && off < totLen;)
        {
            Span<byte> src = n.AsSlice();
            src.CopyTo(dst[off..]);
            off += src.Length;
            if (n == v)
            {
                n = n._next;
            }
            else
            {
                View old = n;
                n = n._next;
                RemoveView(old);
            }
        }
        _data.InsertBefore(v!, merged);
        RemoveView(v!);

        Range r = tgt.Offset(-curr.Begin);
        view = new ArraySegment<byte>(merged._chunk.Data, (int)r.Begin, (int)r.Len);
        return true;
    }

    /// <summary>Returns a copy of all bytes, or null when the buffer has no views (Flatten).</summary>
    public readonly byte[]? Flatten()
    {
        if (_data.Front is null)
        {
            return null;
        }
        byte[] data = new byte[_size];
        int off = 0;
        for (View? v = _data.Front; v is not null; v = v._next)
        {
            v.AsSlice().CopyTo(data.AsSpan(off));
            off += v.Size;
        }
        return data;
    }

    /// <summary>Returns a copy-on-write clone; chunks stay shared until written.</summary>
    public readonly Buffer Clone()
    {
        Buffer other = default;
        other._size = _size;
        for (View? v = _data.Front; v is not null; v = v._next)
        {
            other._data.PushBack(v.Clone());
        }
        return other;
    }

    /// <summary>Returns a clone that shares no bytes with any other buffer.</summary>
    public readonly Buffer DeepClone()
    {
        // Go copies through a BufferReader over a Clone into views of at most
        // MaxChunkSize bytes, appended in order. This copies the same bytes
        // into the same views without the temporary clone.
        Buffer nb = default;
        View? src = _data.Front;
        int srcOff = 0;
        long done = 0;
        while (done < _size)
        {
            int vsize = (int)Math.Min(_size - done, MaxChunkSize);
            View v = View.Rent(Chunk.New(vsize, clearFrom: vsize), 0, vsize);
            Span<byte> dst = v._chunk.Data.AsSpan(0, vsize);
            while (dst.Length > 0)
            {
                Span<byte> s = src!.AsSlice()[srcOff..];
                int n = Math.Min(s.Length, dst.Length);
                s[..n].CopyTo(dst);
                dst = dst[n..];
                srcOff += n;
                if (srcOff == src.Size)
                {
                    src = src._next;
                    srcOff = 0;
                }
            }
            nb.Append(v);
            done += vsize;
        }
        return nb;
    }

    /// <summary>Calls visitor with a temporary clone of every view.</summary>
    public readonly void Apply<TVisitor>(ref TVisitor visitor)
        where TVisitor : IViewVisitor, allows ref struct
    {
        for (View? v = _data.Front; v is not null; v = v._next)
        {
            View d = v.Clone();
            visitor.Visit(d);
            d.Release();
        }
    }

    /// <summary>Calls fn with a temporary clone of every view.</summary>
    public readonly void Apply(Action<View> fn)
    {
        var a = new ActionVisitor(fn);
        Apply(ref a);
    }

    /// <summary>
    /// Calls visitor with temporary clones covering [offset, offset+length).
    /// Parts of the range outside the buffer are ignored.
    /// </summary>
    public readonly void SubApply<TVisitor>(long offset, long length, ref TVisitor visitor)
        where TVisitor : IViewVisitor, allows ref struct
    {
        for (View? v = _data.Front; length > 0 && v is not null; v = v._next)
        {
            if (offset >= v.Size)
            {
                offset -= v.Size;
                continue;
            }
            View d = v.Clone();
            if (offset > 0)
            {
                d.TrimFront((int)offset);
                offset = 0;
            }
            if (length < d.Size)
            {
                d._write = d._read + (int)length;
            }
            visitor.Visit(d);
            length -= d.Size;
            d.Release();
        }
    }

    /// <summary>Calls fn with temporary clones covering [offset, offset+length).</summary>
    public readonly void SubApply(long offset, long length, Action<View> fn)
    {
        var a = new ActionVisitor(fn);
        SubApply(offset, length, ref a);
    }

    private readonly struct ActionVisitor(Action<View> fn) : IViewVisitor
    {
        public void Visit(View v) => fn(v);
    }

    /// <summary>Returns the folded one's-complement sum of the bytes from offset on (not complemented).</summary>
    public readonly ushort Checksum(long offset)
    {
        if (offset >= _size)
        {
            return 0;
        }
        View? v = _data.Front;
        while (offset >= v!.Size)
        {
            offset -= v.Size;
            v = v._next;
        }
        Checksumer cs = default;
        cs.Add(v.AsSlice()[checked((int)offset)..]);
        for (v = v._next; v is not null; v = v._next)
        {
            cs.Add(v.AsSlice());
        }
        return cs.Checksum();
    }

    /// <summary>Moves every view of other to the end of this buffer, leaving other empty.</summary>
    public void Merge(ref Buffer other)
    {
        _data.PushBackList(ref other._data);
        _size += other._size;
        other._size = 0;
    }

    /// <summary>
    /// Appends up to count bytes read from r in views of at most
    /// <see cref="MaxChunkSize"/> bytes, and returns the number appended.
    /// Stops early when r ends; Go loops forever in that case.
    /// </summary>
    public long WriteFromReader(Stream r, long count)
    {
        long done = 0;
        while (done < count)
        {
            int vsize = (int)Math.Min(count - done, MaxChunkSize);
            // Go zeroes the whole chunk first; this zeroes only what the read leaves.
            View v = View.Rent(Chunk.New(vsize, clearFrom: vsize), 0, 0);
            int n = 0;
            try
            {
                // The view capacity is at least vsize, so it never grows here.
                Span<byte> dst = v._chunk.Data.AsSpan(0, vsize);
                while (n < vsize)
                {
                    int m = r.Read(dst[n..]);
                    if (m == 0)
                    {
                        break;
                    }
                    n += m;
                }
            }
            finally
            {
                v._chunk.Data.AsSpan(n, vsize - n).Clear();
                v._write = n;
                Append(v);
                done += n;
            }
            if (n < vsize)
            {
                break;
            }
        }
        return done;
    }

    /// <summary>Writes up to count bytes to w without consuming them; call TrimFront afterwards.</summary>
    public readonly long ReadToWriter(Stream w, long count)
    {
        long bytesLeft = count;
        for (View? v = _data.Front; v is not null && bytesLeft > 0; v = v._next)
        {
            Span<byte> s = v.AsSlice();
            if (s.Length > bytesLeft)
            {
                s = s[..(int)bytesLeft];
            }
            // Go writes through a clone; the bytes and the outcome are the same.
            w.Write(s);
            bytesLeft -= s.Length;
        }
        return count - bytesLeft;
    }

    /// <summary>Consumes bytes into p (Buffer.read). Returns 0 when p is empty or the buffer is empty.</summary>
    internal int Read(Span<byte> p)
    {
        if (p.Length == 0 || _size == 0)
        {
            return 0;
        }
        int done = 0;
        View? v = _data.Front;
        while (v is not null && done < p.Length)
        {
            int n = v.Read(p[done..]);
            done += n;
            View? next = v._next;
            if (v.Size == 0)
            {
                RemoveView(v);
            }
            _size -= n;
            v = next;
        }
        return done;
    }

    /// <summary>Consumes one byte, or returns -1 when empty (Buffer.readByte).</summary>
    internal int ReadByte()
    {
        if (_size == 0)
        {
            return -1;
        }
        byte bt = _data.Front!.AsSlice()[0];
        TrimFront(1);
        return bt;
    }

    /// <summary>Returns a reader that consumes this buffer in place (AsBufferReader).</summary>
    [UnscopedRef]
    public BufferReader AsBufferReader() => new(ref this);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowAdvanceRead(long count) =>
        throw new InvalidOperationException($"advanceRead still has {count} bytes remaining");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNegativeLength() => throw new ArgumentOutOfRangeException("length", "negative length provided");

    /// <summary>A half-open byte range (buffer.Range).</summary>
    private struct Range(long begin, long end)
    {
        public long Begin = begin;
        public long End = end;

        public readonly Range Intersect(Range y)
        {
            Range x = this;
            if (x.Begin < y.Begin)
            {
                x.Begin = y.Begin;
            }
            if (x.End > y.End)
            {
                x.End = y.End;
            }
            return x.Begin >= x.End ? default : x;
        }

        public readonly Range Offset(long off) => new(Begin + off, End + off);

        public readonly long Len => Math.Max(0, End - Begin);
    }
}

/// <summary>
/// Reads and consumes a buffer in place (buffer.BufferReader). The reader
/// refers to the buffer's storage, so the buffer must outlive it.
/// </summary>
public ref struct BufferReader
{
    private ref Buffer _b;

    internal BufferReader(ref Buffer b) => _b = ref b;

    /// <summary>Consumes bytes into p. Returns 0 when p is empty or the buffer is empty (Go io.EOF).</summary>
    public readonly int Read(Span<byte> p) => _b.Read(p);

    /// <summary>Consumes one byte, or returns -1 when the buffer is empty (Go io.EOF).</summary>
    public readonly int ReadByte() => _b.ReadByte();

    /// <summary>Releases the buffer.</summary>
    public readonly void Close() => _b.Release();

    /// <summary>Number of unread bytes.</summary>
    public readonly int Len => (int)_b.Size;
}
