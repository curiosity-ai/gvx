// Port of pkg/buffer/view.go and pkg/buffer/view_unsafe.go.
//
// Go's *View is a pooled pointer type, so View is a sealed class. The
// intrusive ViewEntry links (view_list.go) are fields of the class. Go
// io.Reader and io.Writer parameters become System.IO.Stream, where Read
// returning 0 means end of stream.

using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Gvx;

/// <summary>
/// A window into a shared, reference-counted chunk (buffer.View). Buffers hold
/// views in a <see cref="ViewList"/>.
/// </summary>
/// <remarks>
/// Create views with <see cref="New"/>, <see cref="NewSize"/>,
/// <see cref="NewWithData"/>, or <see cref="Clone"/>. Call
/// <see cref="Release"/> when done so the view and its chunk return to their
/// pools. Do not write through <see cref="AsSlice"/>; use the write methods,
/// which copy a shared chunk first.
/// </remarks>
public sealed class View
{
    /// <summary>Amount ReadFrom grows a full view by (buffer.ReadSize).</summary>
    public const int ReadSize = 512;

    private static readonly TieredPool<View> s_pool = new(256, 4096);

    internal View? _next;
    internal View? _prev;
    internal int _read;
    internal int _write;
    internal Chunk _chunk = null!;

    private View()
    {
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static View Rent(Chunk c, int read, int write)
    {
        View v = s_pool.Get() ?? new View();
        v._chunk = c;
        v._read = read;
        v._write = write;
        return v;
    }

    /// <summary>Creates an empty view with capacity at least cap (NewView).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static View New(int cap) => Rent(Chunk.New(cap), 0, 0);

    /// <summary>
    /// The saved fields of the view and its chunk (Go stateify of View and
    /// chunk): the read and write offsets, the chunk's whole memory, and its
    /// reference count.
    /// </summary>
    public void StateFields(out int read, out int write, out ReadOnlySpan<byte> chunkData, out long chunkRefs)
    {
        read = _read;
        write = _write;
        chunkData = _chunk.Data;
        chunkRefs = _chunk.ReadRefs();
    }

    /// <summary>
    /// Creates a view from its saved fields; its chunk holds a copy of
    /// chunkData and one reference.
    /// </summary>
    public static View FromState(int read, int write, ReadOnlySpan<byte> chunkData)
    {
        Chunk c = Chunk.New(chunkData.Length);
        chunkData.CopyTo(c.Data);
        return Rent(c, read, write);
    }

    /// <summary>Creates a zeroed view of exactly size bytes (NewViewSize).</summary>
    public static View NewSize(int size)
    {
        View v = New(size);
        v.Grow(size);
        return v;
    }

    /// <summary>Creates a view holding a copy of data (NewViewWithData).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static View NewWithData(ReadOnlySpan<byte> data)
    {
        View v = Rent(Chunk.New(data.Length, clearFrom: data.Length), 0, data.Length);
        data.CopyTo(v._chunk.Data);
        return v;
    }

    /// <summary>Returns a shallow clone sharing the chunk. The caller must own this view.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public View Clone()
    {
        _chunk.IncRef();
        return Rent(_chunk, _read, _write);
    }

    /// <summary>Releases the chunk and returns this view to the pool.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Release()
    {
        _chunk.DecRef();
        _chunk = null!;
        _next = null;
        _prev = null;
        _read = 0;
        _write = 0;
        s_pool.Put(this);
    }

    /// <summary>Sets the read and write indexes back to zero.</summary>
    public void Reset()
    {
        _read = 0;
        _write = 0;
    }

    /// <summary>The view that follows this one in its list, or null (ViewEntry.Next).</summary>
    public View? Next => _next;

    /// <summary>The view that precedes this one in its list, or null (ViewEntry.Prev).</summary>
    public View? Prev => _prev;

    internal bool SharesChunk
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _chunk.IsShared;
    }

    /// <summary>Reports that no capacity is left to write.</summary>
    public bool Full => _write == _chunk.Data.Length;

    /// <summary>Total size of the chunk.</summary>
    public int Capacity => _chunk.Data.Length;

    /// <summary>Number of readable bytes.</summary>
    public int Size
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _write - _read;
    }

    /// <summary>Number of bytes available for writing.</summary>
    public int AvailableSize => _chunk.Data.Length - _write;

    /// <summary>Reference count of the chunk (tests and diagnostics).</summary>
    internal long ChunkRefs => _chunk.ReadRefs();

    /// <summary>Advances the read index by n.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void TrimFront(int n)
    {
        if (_read + n > _write)
        {
            ThrowTrimPastEnd();
        }
        _read += n;
    }

    /// <summary>Returns the readable bytes. Do not write through the span.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Span<byte> AsSlice() => _chunk.Data.AsSpan(_read, _write - _read);

    /// <summary>Returns the readable bytes as an array segment. Do not write through it.</summary>
    public ArraySegment<byte> AsSegment() => new(_chunk.Data, _read, _write - _read);

    /// <summary>Returns an owned copy of the readable bytes; null when empty, as Go returns nil.</summary>
    public byte[]? ToSlice() => Size == 0 ? null : AsSlice().ToArray();

    /// <summary>Returns a reference to the first byte of the chunk (BasePtr).</summary>
    public ref byte BasePtr() => ref MemoryMarshal.GetArrayDataReference(_chunk.Data);

    /// <summary>
    /// Copies readable bytes into p and consumes them. Returns 0 when p is
    /// empty or the view is empty (Go io.EOF).
    /// </summary>
    public int Read(Span<byte> p)
    {
        if (p.Length == 0 || Size == 0)
        {
            return 0;
        }
        int n = Math.Min(p.Length, Size);
        AsSlice()[..n].CopyTo(p);
        TrimFront(n);
        return n;
    }

    /// <summary>Consumes and returns one byte, or -1 when empty (Go io.EOF).</summary>
    public int ReadByte()
    {
        if (Size == 0)
        {
            return -1;
        }
        return _chunk.Data[_read++];
    }

    /// <summary>Writes the readable bytes to w and consumes them (io.WriterTo).</summary>
    public long WriteTo(Stream w)
    {
        int sz = Size;
        if (sz > 0)
        {
            w.Write(AsSlice());
            TrimFront(sz);
        }
        return sz;
    }

    /// <summary>Copies readable bytes from offset off into p without consuming them (io.ReaderAt).</summary>
    /// <exception cref="ArgumentOutOfRangeException">off is outside [0, Size].</exception>
    public int ReadAt(Span<byte> p, int off)
    {
        if (off < 0 || off > Size)
        {
            ThrowReadAtBounds(Size, off);
        }
        Span<byte> src = AsSlice()[off..];
        int n = Math.Min(p.Length, src.Length);
        src[..n].CopyTo(p);
        return n;
    }

    /// <summary>
    /// Appends p at the write index, growing the chunk when it is too small and
    /// copying it first when another view shares it (io.Writer).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int Write(ReadOnlySpan<byte> p)
    {
        if (AvailableSize < p.Length)
        {
            GrowCap(p.Length - AvailableSize);
        }
        else if (SharesChunk)
        {
            Unshare();
        }
        p.CopyTo(_chunk.Data.AsSpan(_write));
        _write += p.Length;
        return p.Length;
    }

    /// <summary>
    /// Reads r to its end and appends the data, growing the view by
    /// <see cref="ReadSize"/> when full (io.ReaderFrom).
    /// </summary>
    public long ReadFrom(Stream r)
    {
        if (SharesChunk)
        {
            Unshare();
        }
        long n = 0;
        Span<byte> one = stackalloc byte[1];
        while (true)
        {
            if (AvailableSize == 0)
            {
                // Go probes r.Read(nil) for EOF before growing. A Stream cannot
                // report EOF without data, so read one byte first.
                if (r.Read(one) == 0)
                {
                    return n;
                }
                GrowCap(ReadSize);
                _chunk.Data[_write++] = one[0];
                n++;
            }
            int m = r.Read(AvailableSlice());
            if (m == 0)
            {
                return n;
            }
            _write += m;
            n += m;
        }
    }

    /// <summary>
    /// Copies p into the readable bytes starting at off, copying a shared chunk
    /// first. Returns fewer than p.Length bytes when p runs past the write
    /// index (Go io.ErrShortWrite).
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">off is outside [0, Size].</exception>
    public int WriteAt(ReadOnlySpan<byte> p, int off)
    {
        if (off < 0 || off > Size)
        {
            ThrowWriteAtBounds(Size, off);
        }
        if (SharesChunk)
        {
            Unshare();
        }
        Span<byte> dst = AsSlice()[off..];
        int n = Math.Min(p.Length, dst.Length);
        p[..n].CopyTo(dst);
        return n;
    }

    /// <summary>Extends the readable bytes by n, reallocating when capacity is short.</summary>
    public void Grow(int n)
    {
        if (_write + n > Capacity)
        {
            GrowCap(n);
        }
        _write += n;
    }

    /// <summary>Moves the data to a new chunk with capacity at least Capacity + n.</summary>
    private void GrowCap(int n)
    {
        Chunk old = _chunk;
        int size = Size;
        Chunk c = Chunk.New(old.Data.Length + n, clearFrom: size);
        old.Data.AsSpan(_read, size).CopyTo(c.Data);
        _chunk = c;
        _read = 0;
        _write = size;
        old.DecRef();
    }

    /// <summary>Limits the readable bytes to n; a no-op when n &gt;= Size.</summary>
    public void CapLength(int n)
    {
        if (n < 0)
        {
            ThrowNegativeCap();
        }
        if (n > Size)
        {
            n = Size;
        }
        _write = _read + n;
    }

    /// <summary>Returns the writable tail, copying a shared chunk first.</summary>
    internal Span<byte> AvailableSlice()
    {
        if (SharesChunk)
        {
            Unshare();
        }
        return _chunk.Data.AsSpan(_write);
    }

    /// <summary>Replaces a shared chunk with a private copy.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void Unshare()
    {
        Chunk old = _chunk;
        _chunk = old.Clone();
        old.DecRef();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowTrimPastEnd() => throw new InvalidOperationException("cannot trim past the end of a view");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNegativeCap() => throw new ArgumentOutOfRangeException("n", "n must be >= 0");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowReadAtBounds(int size, int off) =>
        throw new ArgumentOutOfRangeException(nameof(off), $"ReadAt(): offset out of bounds: want 0 < off < {size}, got off={off}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowWriteAtBounds(int size, int off) =>
        throw new ArgumentOutOfRangeException(nameof(off), $"write offset out of bounds: want 0 < off < {size}, got off={off}");
}
