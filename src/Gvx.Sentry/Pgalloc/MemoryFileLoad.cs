// Port of MemoryFile.LoadFrom, importMetadataProto, validateMetadataProto,
// readBoundedBytes, IsAsyncLoading, AwaitLoadAll, and
// getClientFileRangeSettings (pkg/sentry/pgalloc/save_restore.go and
// save_restore_xplat.go). Pages files load asynchronously (AsyncPageLoad.cs).

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.Usage;
using Gvx.State;
using Gvx.State.Wire;
using PgPb = Gvx.Sentry.Pgalloc.Proto;
using StateT = Gvx.State.State;

namespace Gvx.Sentry.Pgalloc;

public sealed partial class MemoryFile
{
    // Go: maxLoadMetadataBytes, the bound on the serialized metadata.
    private const ulong MaxLoadMetadataBytes = 256 << 20;

    // Go: maxLoadChunks, the bound on the chunks of a loaded file.
    private const ulong MaxLoadChunks = 1 << 17;

    /// <summary>
    /// Loads the metadata and committed pages that SaveTo wrote to r into
    /// this empty file (Go: LoadFrom). With opts.PagesFile, the page contents
    /// come from the pages file at opts.PagesFileOffset, which advances.
    /// </summary>
    public void LoadFrom(IContext ctx, Stream r, LoadOpts? opts = null)
    {
        opts ??= new LoadOpts();
        // LoadFromImpl hands the callback to the page loader once it
        // registers this file, and clears opts.DoneCallback.
        try
        {
            LoadFromImpl(r, opts);
        }
        catch (Exception e)
        {
            opts.DoneCallback?.Invoke(e);
            throw;
        }
        opts.DoneCallback?.Invoke(null);
    }

    /// <summary>
    /// Reports whether asynchronous page loading runs or failed for good
    /// (Go: IsAsyncLoading).
    /// </summary>
    public bool IsAsyncLoading() => Volatile.Read(ref _asyncPageLoad) is not null;

    /// <summary>
    /// Blocks until asynchronous page loading has loaded every page (Go:
    /// AwaitLoadAll). Returns at once when no loading runs.
    /// </summary>
    public Errno AwaitLoadAll() =>
        Volatile.Read(ref _asyncPageLoad) is { } amfl ? amfl.AwaitLoad(new FileRange(0, HostArch.PageRoundDown(ulong.MaxValue))) : Errno.NOERRNO;

    private void LoadFromImpl(Stream r, LoadOpts opts)
    {
        Span<byte> lengthBuf = stackalloc byte[8];
        if (!ReadFull(r, lengthBuf))
        {
            throw new StateException("failed to read metadata length: unexpected EOF");
        }
        ulong length = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(lengthBuf);
        if (length > MaxLoadMetadataBytes)
        {
            throw new StateException($"metadata length {length} exceeds the limit of {MaxLoadMetadataBytes} bytes");
        }
        byte[] data = ReadBoundedBytes(r, length);
        PgPb.MemoryFileMetadataProto pb;
        try
        {
            pb = PgPb.MemoryFileMetadataProto.Parser.ParseFrom(data);
        }
        catch (Google.Protobuf.InvalidProtocolBufferException e)
        {
            throw new StateException($"failed to unmarshal metadata: {e.Message}");
        }
        if (ValidateMetadataProto(pb) is { } verr)
        {
            throw new StateException($"invalid metadata: {verr}");
        }
        ulong fileSize;
        _mu.Lock();
        try
        {
            ImportMetadataProto(pb);
            ChunkInfo[] chunks = ChunksLoad();
            fileSize = (ulong)chunks.Length * ChunkSize;
            if (chunks.Length == 0)
            {
                if (TruncateHostFile(_file, 0) is var terr && terr != Errors.Errno.NOERRNO)
                {
                    throw new StateException($"failed to truncate MemoryFile: {terr}");
                }
            }
            else
            {
                if (ExtendBackingChunksLocked(0, fileSize, chunks) is var eerr && eerr != Errors.Errno.NOERRNO)
                {
                    throw new StateException($"failed to mmap MemoryFile: {eerr}");
                }
                Volatile.Write(ref _chunks, chunks);
                // Go: commitLoadedRanges.
                for (var maseg = _memAcct.FirstSegment(); maseg.Ok; maseg = maseg.NextSegment())
                {
                    if (CommitRange(new FileRange(maseg.Start, maseg.End)) is var cerr && cerr != Errors.Errno.NOERRNO)
                    {
                        throw new StateException($"failed to commit MemoryFile ranges: {cerr}");
                    }
                }
                for (int i = 0; i < chunks.Length; i++)
                {
                    MadviseChunkMapping(chunks[i].Mapping, ChunkSize, chunks[i].Huge);
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }

        // Register this MemoryFile with async page loading if a pages file
        // has been provided. The loader thread takes the pages file's locks
        // before _mu, so registration happens with _mu unlocked.
        AsyncMemoryFileLoad? amfl = null;
        if (opts.PagesFile is { } pf)
        {
            object? df = null;
            if (pf.NeedRegisterDestinationFD())
            {
                Errno rerr = pf.RegisterDestinationFD((int)_file, fileSize, GetClientFileRangeSettings(fileSize), out df);
                if (rerr != Errno.NOERRNO)
                {
                    throw new StateException($"failed to register MemoryFile with pages file: {rerr.Message()}");
                }
            }
            amfl = new AsyncMemoryFileLoad(this, pf, df, opts.DoneCallback);
            lock (pf.AmflsMu)
            {
                if (pf.Err() is { } perr)
                {
                    throw new StateException(perr.Message);
                }
                pf.Amfls.Add(amfl);
            }
            Volatile.Write(ref _asyncPageLoad, amfl);
            opts.DoneCallback = null;
        }
        try
        {
            LoadPages(r, opts, amfl);
        }
        finally
        {
            if (amfl is not null)
            {
                lock (amfl.Pf.AmflsMu)
                {
                    lock (amfl.Pf.Mu)
                    {
                        amfl.LfDone = true;
                        if (amfl.Unloaded.IsEmpty())
                        {
                            // The loader thread does this when Unloaded becomes
                            // empty with LfDone set; it is already empty here,
                            // possibly because the MemoryFile was empty.
                            amfl.Pf.FinishLocked(amfl);
                        }
                    }
                }
            }
        }
    }

    // Loads committed pages and reconstructs memory accounting state. With
    // amfl, it records where the loader thread reads each range.
    private void LoadPages(Stream r, LoadOpts opts, AsyncMemoryFileLoad? amfl)
    {
        ChunkInfo[] chunks = ChunksLoad();
        var wr = new Reader(r);
        bool minUnloadedInit = false;
        _mu.Lock();
        try
        {
            for (var maseg = _memAcct.FirstSegment(); maseg.Ok; maseg = maseg.NextSegment())
            {
                MemAcctInfo ma = maseg.Value;
                if (!ma.KnownCommitted)
                {
                    continue;
                }
                var maFR = new FileRange(maseg.Start, maseg.End);
                ulong amount = maFR.Length();
                if (amfl is not null)
                {
                    // Record where to read data.
                    if (!minUnloadedInit)
                    {
                        minUnloadedInit = true;
                        amfl.MinUnloaded = maFR.Start;
                    }
                    lock (amfl.Pf.Mu)
                    {
                        amfl.Unloaded.InsertRange(maFR, new AplUnloadedInfo { Off = opts.PagesFileOffset });
                    }
                    opts.PagesFileOffset += amount;
                    amfl.Pf.NotifyPending();
                }
                else
                {
                    (ulong hlen, bool obj) = StateT.ReadHeader(wr);
                    if (obj)
                    {
                        throw new StateException("unexpected object");
                    }
                    if (hlen != amount)
                    {
                        throw new StateException($"mismatched segment: expected {amount}, got {hlen}");
                    }
                    for (ulong off = maFR.Start; off < maFR.End;)
                    {
                        ChunkInfo c = chunks[(int)(off / ChunkSize)];
                        ulong end = Math.Min(maFR.End, (off & ~ChunkMask) + ChunkSize);
                        if (!ReadFull(r, SliceAt(c, new FileRange(off, end))))
                        {
                            throw new StateException("failed to read pages: unexpected EOF");
                        }
                        off = end;
                    }
                }
                // Restored pages are known committed, which accounting scans
                // skip, so account for them here.
                _knownCommittedBytes += amount;
                if (!_opts.DisableMemoryAccounting)
                {
                    Accounting().Inc(amount, ma.Kind, ma.MemCgID);
                }
            }
        }
        finally
        {
            _mu.Unlock();
        }
    }

    // Go: getClientFileRangeSettings.
    private ClientFileRangeSetting[]? GetClientFileRangeSettings(ulong fileSize)
    {
        if (!_opts.AdviseHugepage && !_opts.AdviseNoHugepage)
        {
            return null;
        }
        var cfrs = new List<ClientFileRangeSetting>();
        ForEachChunk(new FileRange(0, fileSize), (in ChunkInfo chunk, FileRange chunkFR) =>
        {
            if (chunk.Huge)
            {
                if (_opts.AdviseHugepage)
                {
                    cfrs.Add(new ClientFileRangeSetting(chunkFR, ClientFileRangeProperty.PropertyHugepage));
                }
            }
            else if (_opts.AdviseNoHugepage)
            {
                cfrs.Add(new ClientFileRangeSetting(chunkFR, ClientFileRangeProperty.PropertyNoHugepage));
            }
            return true;
        });
        return cfrs.Count == 0 ? null : [.. cfrs];
    }

    // The asynchronous page load of this file, or null (Go: asyncPageLoad).
    private AsyncMemoryFileLoad? _asyncPageLoad;

    internal void ClearAsyncPageLoad() => Volatile.Write(ref _asyncPageLoad, null);

    internal void LockForLoad() => _mu.Lock();

    internal void UnlockForLoad() => _mu.Unlock();

    internal void IncRefLockedForLoad(FileRange fr) => IncRefLocked(fr);

    // The iovec collection of Go's combine: appends the mappings of fr to
    // iovecs, merging contiguous ones, until iovecs is full. Returns the
    // bytes covered.
    internal ulong CollectLoadIovecs(FileRange fr, Iovec[] iovecs, ref int count)
    {
        ChunkInfo[] chunks = ChunksLoad();
        ulong n = 0;
        ulong chunkStart = fr.Start & ~ChunkMask;
        int i = (int)(fr.Start / ChunkSize);
        while (chunkStart < fr.End)
        {
            FileRange cfr = fr.Intersect(new FileRange(chunkStart, chunkStart + ChunkSize));
            nint bs = chunks[i].Mapping + (nint)(cfr.Start & ChunkMask);
            ulong len = cfr.Length();
            if (count > 0 && iovecs[count - 1].Base + (nint)iovecs[count - 1].Len == bs)
            {
                iovecs[count - 1].Len += len;
                n += len;
            }
            else if (count < iovecs.Length)
            {
                iovecs[count++] = new Iovec { Base = bs, Len = len };
                n += len;
            }
            chunkStart += ChunkSize;
            i++;
        }
        return n;
    }

    // Go: importMetadataProto.
    private void ImportMetadataProto(PgPb.MemoryFileMetadataProto pb)
    {
        if (pb.Version != 1)
        {
            throw new StateException($"failed to import metadata: unsupported MemoryFileMetadataProto version {pb.Version}");
        }
        _subreleased.Clear();
        foreach ((ulong k, ulong v) in pb.Subreleased)
        {
            _subreleased[k] = v;
        }
        var chunks = new ChunkInfo[pb.Chunks.Count];
        for (int i = 0; i < chunks.Length; i++)
        {
            chunks[i].Huge = pb.Chunks[i].Huge;
        }
        Volatile.Write(ref _chunks, chunks);
        _memAcct.RemoveAll();
        foreach (PgPb.MemAcctRangeProto s in pb.MemAcct)
        {
            _memAcct.InsertRange(new Segment.Range<ulong>(s.Start, s.End), new MemAcctInfo((MemoryKind)s.Kind, s.MemCgId, s.KnownCommitted, false, 0));
        }
        _unfreeSmall.RemoveAll();
        foreach (PgPb.UnfreeRangeProto s in pb.UnfreeSmall)
        {
            _unfreeSmall.InsertRange(new Segment.Range<ulong>(s.Start, s.End), new UnfreeInfo(s.Refs));
        }
        _unfreeHuge.RemoveAll();
        foreach (PgPb.UnfreeRangeProto s in pb.UnfreeHuge)
        {
            _unfreeHuge.InsertRange(new Segment.Range<ulong>(s.Start, s.End), new UnfreeInfo(s.Refs));
        }
        _unwasteSmall.RemoveAll();
        foreach (PgPb.FileRangeProto s in pb.UnwasteSmall)
        {
            _unwasteSmall.InsertRange(new Segment.Range<ulong>(s.Start, s.End), default);
        }
        _unwasteHuge.RemoveAll();
        foreach (PgPb.FileRangeProto s in pb.UnwasteHuge)
        {
            _unwasteHuge.InsertRange(new Segment.Range<ulong>(s.Start, s.End), default);
        }
    }

    // Go: validateMetadataProto. Returns the error text, or null.
    private string? ValidateMetadataProto(PgPb.MemoryFileMetadataProto pb)
    {
        ulong nrChunks = (ulong)pb.Chunks.Count;
        if (nrChunks > MaxLoadChunks || nrChunks > MaxChunks)
        {
            return $"{nrChunks} chunks exceed the limit of {MaxLoadChunks}";
        }
        ulong fileSize = nrChunks * ChunkSize;
        if (_opts.MaxLoadBytes != 0 && fileSize > _opts.MaxLoadBytes)
        {
            return $"{nrChunks} chunks need a {fileSize} byte file, above the limit of {_opts.MaxLoadBytes} bytes";
        }
        var errs = new List<string>();
        void Check<T>(string name, IList<T> segs, ulong limit, Func<T, (ulong Start, ulong End)> get)
        {
            ulong pageMask = HostArch.PageSize - 1;
            ulong prevEnd = 0;
            for (int i = 0; i < segs.Count; i++)
            {
                (ulong start, ulong end) = get(segs[i]);
                string? e = null;
                if (start >= end)
                {
                    e = $"{name}[{i}] has the empty or inverted range [{Hex(start)}, {Hex(end)})";
                }
                else if ((start & pageMask) != 0 || (end != ulong.MaxValue && (end & pageMask) != 0))
                {
                    e = $"{name}[{i}] range [{Hex(start)}, {Hex(end)}) is not page-aligned";
                }
                else if (end > limit)
                {
                    e = $"{name}[{i}] range [{Hex(start)}, {Hex(end)}) exceeds the backing file size {Hex(limit)}";
                }
                else if (start < prevEnd)
                {
                    e = $"{name}[{i}] range [{Hex(start)}, {Hex(end)}) overlaps or precedes the previous range";
                }
                if (e is not null)
                {
                    errs.Add(e);
                    return;
                }
                prevEnd = end;
            }
        }
        Check("mem_acct", pb.MemAcct, fileSize, s => (s.Start, s.End));
        Check("unfree_small", pb.UnfreeSmall, ulong.MaxValue, s => (s.Start, s.End));
        Check("unfree_huge", pb.UnfreeHuge, ulong.MaxValue, s => (s.Start, s.End));
        Check("unwaste_small", pb.UnwasteSmall, ulong.MaxValue, s => (s.Start, s.End));
        Check("unwaste_huge", pb.UnwasteHuge, ulong.MaxValue, s => (s.Start, s.End));
        return errs.Count == 0 ? null : string.Join("\n", errs);
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    // Go: readBoundedBytes. A corrupt length cannot allocate more than twice
    // the bytes that r holds.
    private static byte[] ReadBoundedBytes(Stream r, ulong n)
    {
        const int firstChunk = 64 << 10;
        if (n <= firstChunk)
        {
            byte[] small = new byte[n];
            if (!ReadFull(r, small))
            {
                throw new StateException("failed to read metadata: unexpected EOF");
            }
            return small;
        }
        byte[] buf = new byte[firstChunk];
        ulong have = 0;
        while (have < n)
        {
            if (have == (ulong)buf.Length)
            {
                System.Array.Resize(ref buf, (int)Math.Min((ulong)buf.Length * 2, n));
            }
            int want = (int)(Math.Min((ulong)buf.Length, n) - have);
            if (!ReadFull(r, buf.AsSpan((int)have, want)))
            {
                throw new StateException("failed to read metadata: unexpected EOF");
            }
            have += (ulong)want;
        }
        return buf;
    }

    private static bool ReadFull(Stream r, Span<byte> b)
    {
        while (b.Length > 0)
        {
            int n = r.Read(b);
            if (n <= 0)
            {
                return false;
            }
            b = b[n..];
        }
        return true;
    }

    /// <summary>The main MemoryFile of a context (Go: MemoryFileFromContext).</summary>
    internal static MemoryFile? FromContext(IContext ctx) => MemoryFileFromContext(ctx);
}
