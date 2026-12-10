// Port of pkg/sentry/fsimpl/tmpfs/fscheckpoint.go: MemoryFileOf,
// FSCheckpointWrite, and the filesystem checkpoint tar callbacks, which
// store the MemoryFile offsets of regular file data instead of the data.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Oci;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using MemoryFileT = Gvx.Sentry.Pgalloc.MemoryFile;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Tmpfs;

/// <summary>Filesystem checkpoint entry points of tmpfs.</summary>
public static class FSCheckpoint
{
    /// <summary>The MemoryFile of a tmpfs filesystem, or null for other filesystems (Go MemoryFileOf).</summary>
    public static MemoryFileT? MemoryFileOf(VfsFilesystem vfsfs) => (vfsfs.Impl() as Filesystem)?.Mf;

    /// <summary>
    /// Writes the tree of a tmpfs filesystem to dst (Go FSCheckpointWrite).
    /// Regular files hold their size and MemoryFile segments, not their
    /// data; callers save the MemoryFile separately. Throws IOException with
    /// Go's text, also for a filesystem that is not tmpfs.
    /// </summary>
    /// <remarks>Precondition: the kernel is paused and quiesced.</remarks>
    public static void Write(IContext ctx, VfsFilesystem vfsfs, Stream dst)
    {
        if (vfsfs.Impl() is not Filesystem fs)
        {
            throw new IOException($"non-tmpfs filesystem: {GoTypeName(vfsfs.Impl())}");
        }
        fs.TarWrite(ctx, dst, new FsckptTarWriterCallbacks());
    }

    private static string GoTypeName(object? impl) => impl is null ? "<nil>" : "*" + impl.GetType().Name;
}

// One segment of a regular file's data: the file range and its MemoryFile
// offset (Go fsckptRegularFileSegment, marshalled as three little-endian
// uint64s).
internal readonly record struct FsckptRegularFileSegment(ulong Start, ulong End, ulong Value)
{
    public const int SizeBytes = 24;
}

// Go: fsckptTarWriterCallbacks.
internal sealed class FsckptTarWriterCallbacks : ITarWriterCallbacks
{
    private readonly Dictionary<RegularFile, (ulong Size, List<FsckptRegularFileSegment> Data)> _files = new(ReferenceEqualityComparer.Instance);

    private (ulong Size, List<FsckptRegularFileSegment> Data) Checkpoint(RegularFile rf)
    {
        if (_files.TryGetValue(rf, out (ulong Size, List<FsckptRegularFileSegment> Data) crf))
        {
            return crf;
        }
        rf.DataMu.RLock();
        try
        {
            var data = new List<FsckptRegularFileSegment>();
            for (var seg = rf.Data.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                data.Add(new FsckptRegularFileSegment(seg.Start, seg.End, seg.Value));
            }
            crf = (rf.RacySize, data);
        }
        finally
        {
            rf.DataMu.RUnlock();
        }
        _files[rf] = crf;
        return crf;
    }

    public long RegularFileSize(RegularFile rf) => 8 + ((long)Checkpoint(rf).Data.Count * FsckptRegularFileSegment.SizeBytes);

    public void RegularFileWrite(IContext ctx, RegularFile rf, GoTarWriter tw)
    {
        (ulong size, List<FsckptRegularFileSegment> data) = Checkpoint(rf);
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(buf, size);
        try
        {
            tw.Write(buf);
        }
        catch (IOException e)
        {
            throw new IOException($"failed to write file size to tar: {e.Message}", e);
        }
        var segs = new byte[data.Count * FsckptRegularFileSegment.SizeBytes];
        for (int i = 0; i < data.Count; i++)
        {
            Span<byte> b = segs.AsSpan(i * FsckptRegularFileSegment.SizeBytes);
            BinaryPrimitives.WriteUInt64LittleEndian(b, data[i].Start);
            BinaryPrimitives.WriteUInt64LittleEndian(b[8..], data[i].End);
            BinaryPrimitives.WriteUInt64LittleEndian(b[16..], data[i].Value);
        }
        try
        {
            if (segs.Length > 0)
            {
                tw.Write(segs);
            }
        }
        catch (IOException e)
        {
            throw new IOException($"failed to write file segments to tar: {e.Message}", e);
        }
    }
}

// Go: fsckptTarReaderCallbacks.
internal sealed class FsckptTarReaderCallbacks(Filesystem fs) : ITarReaderCallbacks
{
    public void RegularFileRead(IContext ctx, TarHeader hdr, TarReader tr, RegularFile rf)
    {
        if (hdr.Size < 8)
        {
            throw new IOException($"header size {hdr.Size} too small for regular file size");
        }
        long remSize = hdr.Size - 8;
        if (remSize % FsckptRegularFileSegment.SizeBytes != 0)
        {
            throw new IOException($"header size {hdr.Size} is not 8 + integer multiple of {FsckptRegularFileSegment.SizeBytes}");
        }
        var buf = new byte[8];
        if (ReadFull(tr, buf) is { } err)
        {
            throw new IOException($"failed to read file size from tar: {err.Message}", err);
        }
        ulong size = BinaryPrimitives.ReadUInt64LittleEndian(buf);
        var raw = new byte[remSize];
        if (ReadFull(tr, raw) is { } serr)
        {
            throw new IOException($"failed to read file segments from tar: {serr.Message}", serr);
        }
        int n = (int)(remSize / FsckptRegularFileSegment.SizeBytes);
        ApplySegments(rf, size, raw, n);
    }

    // io.ReadFull: io.ErrUnexpectedEOF after a partial read.
    private static Exception? ReadFull(TarReader tr, Span<byte> p)
    {
        int got = GoIO.TryReadFull(tr, p, out Exception? err);
        if (err is null || got == p.Length)
        {
            return null;
        }
        return got > 0 ? GoIO.NoEOF(err) : err;
    }

    private void ApplySegments(RegularFile rf, ulong size, byte[] raw, int n)
    {
        lock (rf.Mu)
        {
            rf.DataMu.Lock();
            try
            {
                ulong pages = 0;
                for (int i = 0; i < n; i++)
                {
                    ReadOnlySpan<byte> b = raw.AsSpan(i * FsckptRegularFileSegment.SizeBytes);
                    pages += (BinaryPrimitives.ReadUInt64LittleEndian(b[8..]) - BinaryPrimitives.ReadUInt64LittleEndian(b)) >> HostArch.PageShift;
                }
                if (!fs.AccountPages(pages))
                {
                    throw new IOException($"restored filesystem would exceed size limit of {fs.MaxSizeInPages} pages");
                }
                rf.StoreSize(size);
                var gap = rf.Data.FirstGap();
                for (int i = 0; i < n; i++)
                {
                    ReadOnlySpan<byte> b = raw.AsSpan(i * FsckptRegularFileSegment.SizeBytes);
                    var mr = new MappableRange(BinaryPrimitives.ReadUInt64LittleEndian(b), BinaryPrimitives.ReadUInt64LittleEndian(b[8..]));
                    gap = rf.Data.Insert(gap, mr, BinaryPrimitives.ReadUInt64LittleEndian(b[16..])).NextGap();
                }
            }
            finally
            {
                rf.DataMu.Unlock();
            }
        }
    }
}
