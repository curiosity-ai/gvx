// Port of MemoryFile.LoadFrom, importMetadataProto, validateMetadataProto,
// and readBoundedBytes (pkg/sentry/pgalloc/save_restore.go and
// save_restore_xplat.go). Pages files are read synchronously (PagesFile.cs).

using Gvx.Errors;
using Gvx.Sentry.Memmap;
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
        if (opts.DoneCallback is not { } done)
        {
            LoadFromImpl(r, opts);
            return;
        }
        try
        {
            LoadFromImpl(r, opts);
        }
        catch (Exception e)
        {
            done(e);
            throw;
        }
        done(null);
    }

    /// <summary>
    /// Reports whether asynchronous page loading runs or failed (Go:
    /// IsAsyncLoading). The port loads pages inside LoadFrom, so it is
    /// always false.
    /// </summary>
    public bool IsAsyncLoading() => false;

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
        _mu.Lock();
        try
        {
            ImportMetadataProto(pb);
            ChunkInfo[] chunks = ChunksLoad();
            ulong fileSize = (ulong)chunks.Length * ChunkSize;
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

            AsyncPagesFileLoad? pf = opts.PagesFile;
            object? df = null;
            if (pf is not null)
            {
                if (pf.Err() is { } perr)
                {
                    throw new StateException(perr.Message);
                }
                if (pf.NeedRegisterDestinationFD())
                {
                    Errno rerr = pf.RegisterDestinationFD((int)_file, fileSize, out df);
                    if (rerr != Errno.NOERRNO)
                    {
                        throw new StateException($"failed to register MemoryFile with pages file: {rerr.Message()}");
                    }
                }
            }

            // Load committed pages and reconstruct memory accounting state.
            var wr = new Reader(r);
            for (var maseg = _memAcct.FirstSegment(); maseg.Ok; maseg = maseg.NextSegment())
            {
                MemAcctInfo ma = maseg.Value;
                if (!ma.KnownCommitted)
                {
                    continue;
                }
                var maFR = new FileRange(maseg.Start, maseg.End);
                ulong amount = maFR.Length();
                if (pf is not null)
                {
                    ulong pfOff = opts.PagesFileOffset;
                    for (ulong off = maFR.Start; off < maFR.End;)
                    {
                        ChunkInfo c = chunks[(int)(off / ChunkSize)];
                        ulong end = Math.Min(maFR.End, (off & ~ChunkMask) + ChunkSize);
                        pf.Read(df, new FileRange(off, end), pfOff + (off - maFR.Start), c.Mapping + (nint)(off & ChunkMask));
                        off = end;
                    }
                    opts.PagesFileOffset += amount;
                    if (pf.Err() is { } lerr)
                    {
                        throw new StateException(lerr.Message);
                    }
                    _knownCommittedBytes += amount;
                    if (!_opts.DisableMemoryAccounting)
                    {
                        Accounting().Inc(amount, ma.Kind, ma.MemCgID);
                    }
                    continue;
                }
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
