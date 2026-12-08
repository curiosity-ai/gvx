// Port of the Cache and dataMemmapFile types of
// pkg/sentry/fsimpl/chunkcache/chunkcache.go.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using HostLock = System.Threading.Lock;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;

namespace Gvx.Sentry.Fsimpl.Chunkcache;

/// <summary>The file-system callbacks of a mapped-page cache (Go: chunkcache.CacheBackend).</summary>
public interface ICacheBackend
{
    IChunkMemory? ChunkMemory();

    ulong FileSizeLocked();

    Errno CanTranslateLocked(bool write);

    Errno PrepareAddMappingLocked();

    /// <summary>Fills dst from the file at off. GoErr.EOF marks a short read at the end.</summary>
    Errno ReadChunkAtLocked(Span<byte> dst, long off);

    Errno FlushLocked(ulong start, ulong end);

    void DropBackendLocked();

    Errno TranslateError(Errno err);
}

/// <summary>
/// The mapped-page chunks and mapping state of a regular file (Go:
/// chunkcache.Cache). Lock order: MapsMu, then DataMu.
/// </summary>
/// <remarks>
/// Translate reports a Go *memmap.BusError through busError, with the
/// wrapped error as the result.
/// </remarks>
public class Cache : IMappable
{
    private ICacheBackend? _backend;

    /// <summary>Set while chunk storage is live.</summary>
    public AtomicBitops.Bool Active;

    /// <summary>Protects Mappings.</summary>
    public readonly HostLock MapsMu = new();

    /// <summary>The mappings of the file.</summary>
    public readonly MappingSet Mappings = new();

    /// <summary>Protects Chunks, WritableMaps, and WBErr.</summary>
    public readonly HostLock DataMu = new();

    /// <summary>The cached chunks by index, or null while detached (Go: a nil map).</summary>
    public Dictionary<ulong, Chunk>? Chunks;

    /// <summary>The number of writable mappings.</summary>
    public long WritableMaps;

    /// <summary>A deferred write-back failure for the next fsync or close.</summary>
    public Errno WBErr;

    private readonly DataMemmapFile _mf;

    /// <summary>Creates a cache with no backend. Call Init before use.</summary>
    public Cache() => _mf = new DataMemmapFile(this);

    /// <summary>The memory file that exposes heap chunks to mappings (Go: &amp;c.mf).</summary>
    public IFile HeapFile => _mf;

    /// <summary>Binds the cache to b.</summary>
    public void Init(ICacheBackend b) => _backend = b;

    private ICacheBackend Backend => _backend!;

    /// <summary>Frees every chunk and releases backend state.</summary>
    public void DropLocked()
    {
        ReleaseAll();
        Backend.DropBackendLocked();
    }

    private void ReleaseAll()
    {
        if (Chunks is not null)
        {
            foreach (Chunk ch in Chunks.Values)
            {
                ch.Release();
            }
        }
        Chunks = null;
        Active.Store(false);
    }

    /// <summary>
    /// Writes back dirty chunks, invalidates mappings, and releases every
    /// chunk. Call it with MapsMu and DataMu held, during PrepareSave.
    /// </summary>
    public Errno FlushAndDropLocked()
    {
        if (_backend is not null && (Active.Load() || (Chunks?.Count ?? 0) > 0))
        {
            Errno flushErr = _backend.FlushLocked(0, ulong.MaxValue);
            Errno err = Chunkcache.Join(WBErr, flushErr);
            if (err != Errno.NOERRNO)
            {
                WBErr = err;
                return err;
            }
        }
        else if (WBErr != Errno.NOERRNO)
        {
            return WBErr;
        }
        WBErr = Errno.NOERRNO;
        if (!Mappings.IsEmpty())
        {
            DataMu.Exit();
            try
            {
                Mappings.InvalidateAll(default);
            }
            finally
            {
                DataMu.Enter();
            }
        }
        if (_backend is not null)
        {
            DropLocked();
        }
        else
        {
            ReleaseAll();
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Binds b to a restored cache and activates chunk storage when
    /// mappings exist. Call it with MapsMu and DataMu held, during CompleteRestore.
    /// </summary>
    public Errno RearmMappedLocked(ICacheBackend b)
    {
        Init(b);
        if (Mappings.IsEmpty())
        {
            return Errno.NOERRNO;
        }
        Errno err = b.PrepareAddMappingLocked();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Chunks ??= [];
        Active.Store(true);
        err = b.CanTranslateLocked(WritableMaps > 0);
        if (err != Errno.NOERRNO)
        {
            DropLocked();
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns and clears a deferred write-back failure.</summary>
    public Errno TakeWritebackErr()
    {
        lock (DataMu)
        {
            Errno err = WBErr;
            WBErr = Errno.NOERRNO;
            return err;
        }
    }

    /// <summary>Records a write-back failure for the next fsync or close.</summary>
    public void NoteWritebackErr(Errno err)
    {
        lock (DataMu)
        {
            WBErr = Chunkcache.Join(WBErr, err);
        }
    }

    /// <summary>Writes back every dirty chunk and returns any deferred write-back failure.</summary>
    public Errno SyncData()
    {
        if (!Active.Load())
        {
            return TakeWritebackErr();
        }
        lock (DataMu)
        {
            Errno err = Chunkcache.Join(WBErr, Backend.FlushLocked(0, ulong.MaxValue));
            WBErr = Errno.NOERRNO;
            return err;
        }
    }

    /// <summary>Writes back the dirty chunks that overlap [start, end).</summary>
    public Errno FlushRange(ulong start, ulong end)
    {
        if (!Active.Load())
        {
            return Errno.NOERRNO;
        }
        lock (DataMu)
        {
            return Backend.FlushLocked(start, end);
        }
    }

    /// <summary>Copies p at off into the cached chunks that exist.</summary>
    public void CopyThroughLocked(long off, ReadOnlySpan<byte> p)
    {
        Dictionary<ulong, Chunk>? chunks = Chunks;
        while (p.Length > 0)
        {
            ulong idx = (ulong)off >> Chunkcache.ChunkShift;
            int within = (int)((ulong)off & (Chunkcache.ChunkSize - 1));
            int n = Math.Min(p.Length, Chunkcache.ChunkSize - within);
            if (chunks is not null && chunks.TryGetValue(idx, out Chunk? ch))
            {
                p[..n].CopyTo(ch.Buf.ToSpan().Slice(within, n));
                ch.NoteWrite(within, within + n);
            }
            off += n;
            p = p[n..];
        }
    }

    /// <summary>Clears the cached bytes in [start, end).</summary>
    public void ZeroLocked(ulong start, ulong end)
    {
        if (end <= start)
        {
            return;
        }
        Dictionary<ulong, Chunk>? chunks = Chunks;
        for (ulong idx = start >> Chunkcache.ChunkShift; idx <= (end - 1) >> Chunkcache.ChunkShift; idx++)
        {
            if (chunks is null || !chunks.TryGetValue(idx, out Chunk? ch))
            {
                continue;
            }
            ulong chBase = idx << Chunkcache.ChunkShift;
            ulong lo = Math.Max(start, chBase) - chBase;
            ulong hi = Math.Min(end, chBase + Chunkcache.ChunkSize) - chBase;
            ch.Buf.ToSpan()[(int)lo..(int)hi].Clear();
            ch.NoteWrite((int)lo, (int)hi);
        }
    }

    /// <summary>Clears the cached bytes of a range that fallocate turned into a hole.</summary>
    public void Punched(ulong off, ulong length)
    {
        if (!Active.Load())
        {
            return;
        }
        lock (DataMu)
        {
            ZeroLocked(off, off + length);
        }
    }

    /// <summary>Removes the chunks at or beyond size and clears tail bytes. Returns the removed chunks.</summary>
    public List<Chunk> ShrinkLocked(ulong size)
    {
        var dropped = new List<Chunk>();
        if (Chunks is null)
        {
            return dropped;
        }
        List<ulong>? remove = null;
        foreach (var (idx, ch) in Chunks)
        {
            ulong chBase = idx << Chunkcache.ChunkShift;
            if (chBase >= size)
            {
                dropped.Add(ch);
                (remove ??= []).Add(idx);
            }
            else if (chBase + Chunkcache.ChunkSize > size)
            {
                ch.Buf.ToSpan()[(int)(size - chBase)..].Clear();
                ch.NoteWrite((int)(size - chBase), Chunkcache.ChunkSize);
            }
        }
        if (remove is not null)
        {
            foreach (ulong idx in remove)
            {
                Chunks.Remove(idx);
            }
        }
        return dropped;
    }

    /// <summary>Invalidates mappings beyond size and releases the dropped chunks.</summary>
    public void InvalidateShrink(ulong size, List<Chunk> dropped)
    {
        ulong pgend = HostArch.PageRoundUp(size, out _);
        Mappings.Invalidate(new MappableRange(pgend, ulong.MaxValue), default);
        foreach (Chunk ch in dropped)
        {
            ch.Release();
        }
    }

    /// <summary>
    /// Runs change, which moves the bytes of the file from start on, and
    /// keeps the cache coherent with the move. See the Go comment on ShiftFrom.
    /// </summary>
    public Errno ShiftFrom(ulong start, Func<Errno> change)
    {
        if (!Active.Load())
        {
            return change();
        }
        List<Chunk>? dropped = null;
        Errno refill = Errno.NOERRNO;
        lock (MapsMu)
        {
            DataMu.Enter();
            Errno err = Backend.FlushLocked(start, ulong.MaxValue);
            if (err != Errno.NOERRNO)
            {
                DataMu.Exit();
                return err;
            }
            err = change();
            if (err != Errno.NOERRNO)
            {
                DataMu.Exit();
                return err;
            }
            if (Chunks is not null)
            {
                List<ulong>? remove = null;
                foreach (var (idx, ch) in Chunks)
                {
                    ulong chBase = idx << Chunkcache.ChunkShift;
                    if (chBase >= start)
                    {
                        (dropped ??= []).Add(ch);
                        (remove ??= []).Add(idx);
                    }
                    else if (chBase + Chunkcache.ChunkSize > start)
                    {
                        Span<byte> tail = ch.Buf.ToSpan()[(int)(start - chBase)..];
                        tail.Clear();
                        err = Backend.ReadChunkAtLocked(tail, (long)start);
                        if (err != Errno.NOERRNO && err != GoErr.EOF)
                        {
                            refill = Chunkcache.Join(refill, err);
                        }
                    }
                }
                if (remove is not null)
                {
                    foreach (ulong idx in remove)
                    {
                        Chunks.Remove(idx);
                    }
                }
            }
            DataMu.Exit();
            ulong pgstart = HostArch.PageRoundDown(start);
            Mappings.Invalidate(new MappableRange(pgstart, ulong.MaxValue), default);
        }
        if (dropped is not null)
        {
            foreach (Chunk ch in dropped)
            {
                ch.Release();
            }
        }
        return refill;
    }

    /// <summary>Returns the chunk at idx, loading it from the backend when absent.</summary>
    public Errno ChunkLocked(ulong idx, out Chunk? ch)
    {
        if (Chunks is not null && Chunks.TryGetValue(idx, out ch))
        {
            return Errno.NOERRNO;
        }
        return LoadChunkLocked(idx, out ch);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Errno LoadChunkLocked(ulong idx, out Chunk? ch)
    {
        ch = null;
        Errno err = Backend.CanTranslateLocked(false);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Chunkcache.NewChunk(Backend.ChunkMemory(), out Chunk? c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Backend.ReadChunkAtLocked(c!.Buf.ToSpan(), (long)(idx << Chunkcache.ChunkShift));
        if (err != Errno.NOERRNO && err != GoErr.EOF)
        {
            c.Release();
            return err;
        }
        // Go writes to the map even when it is nil, which panics.
        Chunks![idx] = c;
        ch = c;
        return Errno.NOERRNO;
    }

    /// <summary>Implements IMappable.AddMapping.</summary>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            lock (DataMu)
            {
                Errno err = Backend.PrepareAddMappingLocked();
                if (err != Errno.NOERRNO)
                {
                    return Backend.TranslateError(err);
                }
                Mappings.AddMapping(ms, ar, offset, writable);
                if (writable)
                {
                    WritableMaps++;
                }
                return Errno.NOERRNO;
            }
        }
    }

    /// <summary>Implements IMappable.RemoveMapping.</summary>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Mappings.RemoveMapping(ms, ar, offset, writable);
            lock (DataMu)
            {
                if (writable && WritableMaps > 0)
                {
                    WritableMaps--;
                }
                Errno err = Backend.FlushLocked(0, ulong.MaxValue);
                if (err != Errno.NOERRNO)
                {
                    WBErr = Chunkcache.Join(WBErr, err);
                }
                if (Mappings.IsEmpty())
                {
                    DropLocked();
                }
            }
        }
    }

    /// <summary>Implements IMappable.CopyMapping.</summary>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    /// <summary>Implements IMappable.InvalidateUnsavable.</summary>
    public Errno InvalidateUnsavable(IContext ctx) => Backend.TranslateError(SyncData());

    /// <summary>Implements IMappable.MayUseHugepages. hostfs and ext4lite return false.</summary>
    public virtual bool MayUseHugepages() => false;

    /// <summary>Flags the chunks that overlap [start, end) as dirty.</summary>
    public void MarkDirtyLocked(ulong start, ulong end)
    {
        Dictionary<ulong, Chunk>? chunks = Chunks;
        for (ulong idx = start >> Chunkcache.ChunkShift; idx <= (end - 1) >> Chunkcache.ChunkShift; idx++)
        {
            if (chunks is not null && chunks.TryGetValue(idx, out Chunk? ch))
            {
                ch.Dirty = true;
            }
        }
    }

    /// <summary>Implements IMappable.Translate.</summary>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        lock (DataMu)
        {
            ts = [];
            busError = true;
            Errno err = Backend.CanTranslateLocked(at.Write);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong pgend = HostArch.PageRoundUp(Backend.FileSizeLocked(), out _);
            bool beyondEOF = false;
            if (required.End > pgend)
            {
                if (required.Start >= pgend)
                {
                    return GoErr.EOF;
                }
                beyondEOF = true;
                required.End = pgend;
            }
            if (optional.End > pgend)
            {
                optional.End = pgend;
            }
            MappableRange mr = Chunkcache.MaxFillRange(required, optional);
            for (ulong idx = mr.Start >> Chunkcache.ChunkShift; idx <= (mr.End - 1) >> Chunkcache.ChunkShift; idx++)
            {
                err = ChunkLocked(idx, out _);
                if (err != Errno.NOERRNO)
                {
                    if (idx << Chunkcache.ChunkShift < required.End)
                    {
                        return Backend.TranslateError(err);
                    }
                    mr.End = idx << Chunkcache.ChunkShift;
                    break;
                }
            }
            AccessType perms = AccessType.ReadExecute;
            if (at.Write)
            {
                MarkDirtyLocked(mr.Start, mr.End);
                perms = perms with { Write = true };
            }
            ts = Chunkcache.Translations(Chunks!, mr, perms, _mf);
            if (beyondEOF)
            {
                return GoErr.EOF;
            }
            busError = false;
            return Errno.NOERRNO;
        }
    }

    // Go: dataMemmapFile. Exposes the heap chunks of a Cache as a memmap.File.
    private sealed class DataMemmapFile(Cache cache) : IFile
    {
        public void IncRef(FileRange fr, uint memCgID)
        {
        }

        public void DecRef(FileRange fr)
        {
        }

        public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
        {
            Cache c = cache;
            lock (c.DataMu)
            {
                bs = default;
                if (fr.Length() == 0)
                {
                    return Errno.NOERRNO;
                }
                // One block per chunk that fr touches.
                var blocks = new Block[(int)(((fr.End - 1) >> Chunkcache.ChunkShift) - (fr.Start >> Chunkcache.ChunkShift) + 1)];
                int i = 0;
                for (ulong off = fr.Start; off < fr.End;)
                {
                    ulong idx = off >> Chunkcache.ChunkShift;
                    Errno err = c.ChunkLocked(idx, out Chunk? ch);
                    if (err != Errno.NOERRNO)
                    {
                        // Go wraps the error in a *BusError; IFile has no field for it.
                        return c.Backend.TranslateError(err);
                    }
                    ulong chBase = idx << Chunkcache.ChunkShift;
                    ulong end = Math.Min(fr.End - chBase, Chunkcache.ChunkSize);
                    blocks[i++] = ch!.Buf.DropFirst64(off - chBase).TakeFirst64(end - (off - chBase));
                    off = chBase + end;
                }
                if (at.Write)
                {
                    c.MarkDirtyLocked(fr.Start, fr.End);
                }
                bs = BlockSeq.FromSlice(blocks);
                return Errno.NOERRNO;
            }
        }

        public MemoryType MemoryType() => MemmapPkg.DefaultMemoryType();

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

        public Errno DataFD(FileRange fr, out long fd)
        {
            fd = -1;
            return Errno.ENODEV;
        }

        public long FD() => -1;
    }
}
