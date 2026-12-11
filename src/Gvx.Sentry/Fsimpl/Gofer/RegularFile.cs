// Port of pkg/sentry/fsimpl/gofer/regular_file.go: regular file I/O through
// the page cache, and memmap.Mappable for dentries.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using DirtySet = Gvx.Sentry.Fsutil.DirtySet;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using FsutilPkg = Gvx.Sentry.Fsutil.Fsutil;
using SyncLock = System.Threading.Lock;
using VfsFns = Gvx.Sentry.Vfs.Vfs;
using static Gvx.Sentry.Fsutil.FileRangeIteratorExtensions;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>A regular file description with shared dentry handles (Go regularFileFD).</summary>
internal sealed partial class RegularFileFD(FileLocks locks) : GoferFD(locks)
{
    // The file offset, protected by _mu.
    private readonly SyncLock _mu = new();
    private long _off;

    /// <summary>Go newRegularFileFD.</summary>
    public static Errno New(Mount mnt, Dentry d, uint flags, Credentials creds, out RegularFileFD? fd)
    {
        var rfd = new RegularFileFD(d.Inode.Locks);
        Errno err = rfd.Vfsfd.Init(rfd, flags, creds, mnt, d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
        if (err != Errno.NOERRNO)
        {
            fd = null;
            return err;
        }
        if (d.Inode.MmapFD >= 0)
        {
            FsmetricPkg.GoferOpensHost.Increment();
        }
        else
        {
            FsmetricPkg.GoferOpens9P.Increment();
        }
        fd = rfd;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public override Errno OnClose(IContext ctx)
    {
        if (!Vfsfd.IsWritable())
        {
            return Errno.NOERRNO;
        }
        Inode i = Dentry().Inode;
        if (i.Fs.Opts.Interop == InteropMode.InteropModeExclusive)
        {
            // Dirty pages that are not written back now make a flush RPC
            // ineffective; skip it then.
            i.DataMu.RLock();
            bool haveDirtyPages = !i.Dirty.IsEmpty();
            i.DataMu.RUnlock();
            if (haveDirtyPages)
            {
                return Errno.NOERRNO;
            }
        }
        return i.Flush(ctx);
    }

    /// <inheritdoc/>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        Dentry d = Dentry();
        return d.DoAllocate(ctx, offset, length, () => d.Inode.AllocateImpl(ctx, mode, offset, length));
    }

    /// <inheritdoc/>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        long start = FsmetricPkg.StartReadWait();
        Dentry d = Dentry();
        Errno err = PReadCore(ctx, d, dst, offset, opts, out n);
        if (d.Inode.ReadFD >= 0)
        {
            FsmetricPkg.GoferReadsHost.Increment();
            FsmetricPkg.FinishReadWait(FsmetricPkg.GoferReadWaitHost, start);
        }
        else
        {
            FsmetricPkg.GoferReads9P.Increment();
            FsmetricPkg.FinishReadWait(FsmetricPkg.GoferReadWait9P, start);
        }
        return err;
    }

    private Errno PReadCore(IContext ctx, Dentry d, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // Check that flags are supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        // Check for reading at EOF before calling into MM (but not under
        // InteropModeShared, which makes the size unreliable).
        if (d.Inode.CachedMetadataAuthoritative() && (ulong)offset >= d.Inode.Size)
        {
            return GoErr.EOF;
        }

        Errno readErr;
        if ((Vfsfd.StatusFlags() & Linux.O_DIRECT) != 0)
        {
            // Write dirty cached pages that the read touches back to the remote file.
            Errno err = d.Writeback(ctx, offset, dst.NumBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            DentryReadWriter rw = DentryReadWriter.Get(ctx, d, offset);
            // Require the read to go to the remote file.
            rw.Direct = true;
            readErr = dst.CopyOutFrom(ctx, rw, out n);
            DentryReadWriter.Put(rw);
            if (d.Fs.Opts.Interop != InteropMode.InteropModeShared)
            {
                // Compare Linux's mm/filemap.c:do_generic_file_read() => file_accessed().
                d.TouchAtimeLocked(Vfsfd.Mount());
            }
        }
        else
        {
            DentryReadWriter rw = DentryReadWriter.Get(ctx, d, offset);
            readErr = dst.CopyOutFrom(ctx, rw, out n);
            DentryReadWriter.Put(rw);
            if (d.Fs.Opts.Interop != InteropMode.InteropModeShared)
            {
                d.TouchAtime(Vfsfd.Mount());
            }
        }
        return readErr;
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) =>
        Pwrite(ctx, src, offset, opts, out n, out _);

    // Returns the bytes written and the final offset, which PWrite ignores.
    private Errno Pwrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long written, out long finalOff)
    {
        written = 0;
        finalOff = offset;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // Check that flags are supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        // As in Linux, a write of no bytes changes nothing, including the
        // file offset with O_APPEND.
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }

        Dentry d = Dentry();
        Inode i = d.Inode;
        lock (i.MetadataMu)
        {
            uint statusFlags = Vfsfd.StatusFlags();
            // With O_APPEND, make sure the file size is up to date. This races
            // with external size changes after the metadata update.
            if ((statusFlags & Linux.O_APPEND) != 0 && !i.CachedMetadataAuthoritative())
            {
                Errno rerr = d.RefreshSizeLocked(ctx);
                if (rerr != Errno.NOERRNO)
                {
                    return rerr;
                }
            }

            // With O_APPEND, write at the file size. MetadataMu suffices to read it.
            if ((statusFlags & Linux.O_APPEND) != 0)
            {
                offset = (long)i.Size;
                finalOff = offset;
            }
            Errno err = VfsFns.CheckLimit(ctx, offset, src.NumBytes, out long limit);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            src = src.TakeFirst(limit);

            if (i.Fs.Opts.Interop != InteropMode.InteropModeShared)
            {
                // Compare Linux's __generic_file_write_iter() => file_update_time().
                d.TouchCMtimeLocked();
            }

            DentryReadWriter rw = DentryReadWriter.Get(ctx, d, offset);
            try
            {
                if ((statusFlags & Linux.O_DIRECT) != 0)
                {
                    err = WriteCache(ctx, d, offset, src);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Require the write to go to the remote file.
                    rw.Direct = true;
                }

                err = src.CopyInTo(ctx, rw, out long n);
                if (err != Errno.NOERRNO)
                {
                    written = n;
                    finalOff = offset + n;
                    return err;
                }
                if (n > 0 && (statusFlags & (Linux.O_DSYNC | Linux.O_SYNC)) != 0)
                {
                    // If either step fails, O_DSYNC or O_SYNC semantics can't
                    // be guaranteed, so report nothing written, as Linux's
                    // generic_write_sync() does.
                    err = d.Writeback(ctx, offset, src.NumBytes);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    bool dataOnly = (statusFlags & Linux.O_SYNC) == 0 && (statusFlags & Linux.O_DSYNC) != 0;
                    err = d.SyncRemoteFile(ctx, dataOnly);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }

                // As with Linux, writing clears the setuid and setgid bits.
                if (n > 0)
                {
                    uint oldMode = i.Mode;
                    uint newMode = VfsFns.ClearSUIDAndSGID(oldMode);
                    if (newMode != oldMode)
                    {
                        err = i.Chmod(ctx, (ushort)newMode);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        i.Mode = newMode;
                    }
                }
                written = n;
                finalOff = offset + n;
                return Errno.NOERRNO;
            }
            finally
            {
                DentryReadWriter.Put(rw);
            }
        }
    }

    private static Errno WriteCache(IContext ctx, Dentry d, long offset, IOSequence src)
    {
        // Write dirty cached pages that the write touches back to the remote file.
        Errno err = d.Writeback(ctx, offset, src.NumBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Remove touched pages from the cache.
        ulong pgstart = HostArch.PageRoundDown((ulong)offset);
        ulong pgend = HostArch.PageRoundUp((ulong)(offset + src.NumBytes), out bool pgok);
            if (!pgok)
        {
            return Errno.EINVAL;
        }
        var mr = new MappableRange(pgstart, pgend);
        var freed = new List<FileRange>();

        Inode i = d.Inode;
        i.DataMu.Lock();
        i.Cache.RemoveRangeWith(mr, cseg => freed.Add(new FileRange(cseg.Value, cseg.Value + cseg.Range.Length())));
        i.DataMu.Unlock();

        // Invalidate mappings of removed pages.
        lock (i.MapsMu)
        {
            i.Mappings.Invalidate(mr, new InvalidateOpts());
        }

        // Finally free the pages removed from the cache.
        MemoryFile mf = i.Fs.Mf;
        foreach (FileRange fr in freed)
        {
            mf.DecRef(fr);
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = Pwrite(ctx, src, _off, opts, out n, out long off);
            _off = off;
            return err;
        }
    }

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        lock (_mu)
        {
            Errno err = RegularFileSeekLocked(ctx, Dentry(), _off, offset, whence, out result);
            if (err != Errno.NOERRNO)
            {
                result = 0;
                return err;
            }
            _off = result;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Calculates the new offset of a seek on a regular file (Go regularFileSeekLocked).</summary>
    public static Errno RegularFileSeekLocked(IContext ctx, Dentry d, long fdOffset, long offset, int whence, out long result)
    {
        result = 0;
        switch (whence)
        {
            case Linux.SEEK_SET:
                // Use offset as specified.
                break;
            case Linux.SEEK_CUR:
                offset += fdOffset;
                break;
            case Linux.SEEK_END:
            case Linux.SEEK_DATA:
            case Linux.SEEK_HOLE:
                {
                    // Ensure the file size is up to date.
                    if (!d.Inode.CachedMetadataAuthoritative())
                    {
                        Errno err = d.Inode.UpdateMetadata(ctx);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    long size = (long)d.Inode.Size;
                    // SEEK_DATA and SEEK_HOLE treat the file as one block of data.
                    switch (whence)
                    {
                        case Linux.SEEK_END:
                            offset += size;
                            break;
                        case Linux.SEEK_DATA:
                            if (offset >= size)
                            {
                                return Errno.ENXIO;
                            }
                            break;
                        case Linux.SEEK_HOLE:
                            if (offset >= size)
                            {
                                return Errno.ENXIO;
                            }
                            offset = size;
                            break;
                    }
                    break;
                }
            default:
                return Errno.EINVAL;
        }
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        result = offset;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Sync(IContext ctx, SyncOptions opts) => Dentry().SyncCachedFile(ctx, false, opts.DataOnly);

    /// <inheritdoc/>
    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        Dentry d = Dentry();
        FilesystemOptions fsopts = d.Fs.Opts;
        // Force sentry page caching at your own risk.
        if (!fsopts.ForcePageCache)
        {
            bool needHostFD;
            switch (fsopts.Interop)
            {
                case InteropMode.InteropModeExclusive:
                    // Any mapping is fine.
                    needHostFD = false;
                    break;
                case InteropMode.InteropModeWritethrough:
                    // Shared writable mappings need a host FD to flush
                    // memory-mapped writes synchronously.
                    needHostFD = !opts.Private && opts.MaxPerms.Write;
                    break;
                case InteropMode.InteropModeShared:
                    // All mappings need a host FD to be coherent with other users.
                    needHostFD = true;
                    break;
                default:
                    throw new InvalidOperationException($"unknown InteropMode {fsopts.Interop}");
            }
            if (needHostFD && d.Inode.MmapFD < 0)
            {
                return Errno.ENODEV;
            }
        }
        opts.SentryOwnedContent = fsopts.ForcePageCache;
        return VfsFns.GenericConfigureMMap(Vfsfd, d, opts);
    }
}

/// <summary>
/// Reads and writes a dentry's file at an offset (Go dentryReadWriter).
/// Instances are pooled per thread, as Go pools them with sync.Pool.
/// </summary>
internal sealed class DentryReadWriter : IReader, IWriter
{
    [ThreadStatic]
    private static DentryReadWriter? t_cached;

    private IContext _ctx = null!;
    private Dentry _d = null!;
    private ulong _off;
    public bool Direct;
    private bool _inUse;

    public static DentryReadWriter Get(IContext ctx, Dentry d, long offset)
    {
        DentryReadWriter rw = t_cached ??= new DentryReadWriter();
        if (rw._inUse)
        {
            rw = new DentryReadWriter();
        }
        rw._inUse = true;
        rw._ctx = ctx;
        rw._d = d;
        rw._off = (ulong)offset;
        rw.Direct = false;
        return rw;
    }

    public static void Put(DentryReadWriter rw)
    {
        rw._ctx = null!;
        rw._d = null!;
        rw._inUse = false;
    }

    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        n = 0;
        if (dsts.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        Inode i = _d.Inode;
        FilesystemOptions opts = i.Fs.Opts;

        // With a mappable host FD (needed for coherence with memory-mapped
        // I/O), under InteropModeShared (no caching), or with O_DIRECT, read
        // directly from the read handle without locking DataMu.
        i.HandleMu.RLock();
        try
        {
            Handle h = i.ReadHandle();
            if ((i.MmapFD >= 0 && !opts.ForcePageCache) || opts.Interop == InteropMode.InteropModeShared || Direct)
            {
                Errno herr = h.ReadToBlocksAt(_ctx, dsts, _off, out n);
                _off += n;
                return herr;
            }
            return ReadCached(i, h, dsts, out n);
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    // Reads from and through the cache. HandleMu is locked for reading.
    private Errno ReadCached(Inode i, Handle h, BlockSeq dsts, out ulong n)
    {
        MemoryFile mf = i.Fs.Mf;
        bool fillCache = mf.ShouldCacheEvictable();
        if (fillCache)
        {
            i.DataMu.Lock();
        }
        else
        {
            i.DataMu.RLock();
        }
        try
        {
            // Compute the range to read (limited by size, overflow-checked).
            ulong end = i.Size;
            if (_off >= end)
            {
                n = 0;
                return GoErr.EOF;
            }
            ulong rend = _off + dsts.NumBytes;
            if (rend > _off && rend < end)
            {
                end = rend;
            }

            ulong done = 0;
            var (seg, gap) = i.Cache.Find(_off);
            while (_off < end)
            {
                var mr = new MappableRange(_off, end);
                if (seg.Ok)
                {
                    // Get internal mappings from the cache.
                    Errno err = mf.MapInternal(seg.FileRangeOf(((MappableRange)seg.Range).Intersect(mr)), AccessType.ReadOnly, out BlockSeq ims);
                    if (err != Errno.NOERRNO)
                    {
                        n = done;
                        return err;
                    }
                    // Copy from internal mappings.
                    err = BlockSeq.CopySeq(dsts, ims, out ulong cn);
                    done += cn;
                    _off += cn;
                    dsts = dsts.DropFirst64(cn);
                    if (err != Errno.NOERRNO)
                    {
                        n = done;
                        return err;
                    }
                    (seg, gap) = seg.NextNonEmpty();
                }
                else if (gap.Ok)
                {
                    MappableRange gapMR = ((MappableRange)gap.Range).Intersect(mr);
                    if (fillCache)
                    {
                        // Read into the cache, then read from the cache.
                        Errno err = FillGap(i, mf, h, gap, gapMR);
                        (seg, gap) = i.Cache.Find(_off);
                        if (!seg.Ok)
                        {
                            n = done;
                            return err;
                        }
                        // err may have come from part of the gap outside gapMR
                        // (beyond EOF, say); if it matters and persists, a
                        // later iteration runs into it again.
                    }
                    else
                    {
                        // Read directly from the file.
                        BlockSeq gapDsts = dsts.TakeFirst64(gapMR.Length());
                        Errno err = h.ReadToBlocksAt(_ctx, gapDsts, gapMR.Start, out ulong rn);
                        done += rn;
                        _off += rn;
                        dsts = dsts.DropFirst64(rn);
                        // Partial reads are fine, but we must stop reading.
                        if (rn != gapDsts.NumBytes || err != Errno.NOERRNO)
                        {
                            n = done;
                            return err;
                        }
                        seg = gap.NextSegment();
                        gap = default;
                    }
                }
            }
            n = done;
            return Errno.NOERRNO;
        }
        finally
        {
            if (fillCache)
            {
                i.DataMu.Unlock();
            }
            else
            {
                i.DataMu.RUnlock();
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Errno FillGap(Inode i, MemoryFile mf, Handle h, Fsutil.FileRangeSet.GapIterator gap, MappableRange gapMR)
    {
        ulong gapEnd = HostArch.PageRoundUp(gapMR.End, out _);
        var reqMR = new MappableRange(HostArch.PageRoundDown(gapMR.Start), gapEnd);
        var optMR = (MappableRange)gap.Range;
        Errno err = i.Cache.Fill(_ctx, reqMR, RegularFileOps.MaxFillRange(reqMR, optMR), i.Size, mf, new AllocOpts
        {
            Kind = MemoryKind.PageCache,
            MemCgID = MemoryFile.MemoryCgroupIDFromContext(_ctx),
            Mode = AllocationMode.AllocateAndWritePopulate,
        }, h.ReadToBlocksAt, out _);
        mf.MarkEvictable(i, new EvictableRange(optMR.Start, optMR.End));
        return err;
    }

    /// <inheritdoc/>
    /// <remarks>Preconditions: the inode's MetadataMu is locked.</remarks>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        n = 0;
        if (srcs.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        Inode i = _d.Inode;
        FilesystemOptions opts = i.Fs.Opts;

        // With a mappable host FD, under InteropModeShared, or with O_DIRECT,
        // write directly to the write handle without locking DataMu.
        i.HandleMu.RLock();
        try
        {
            Handle h = i.WriteHandle();
            if ((i.MmapFD >= 0 && !opts.ForcePageCache) || opts.Interop == InteropMode.InteropModeShared || Direct)
            {
                Errno herr = h.WriteFromBlocksAt(_ctx, srcs, _off, out n);
                _off += n;
                i.DataMu.Lock();
                if (_off > i.Size)
                {
                    // The remote file's size is extended implicitly by the
                    // write-back.
                    i.Size = _off;
                }
                i.DataMu.Unlock();
                return herr;
            }
            return WriteCached(i, h, srcs, out n);
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    // Writes to and through the cache. HandleMu is locked for reading.
    private Errno WriteCached(Inode i, Handle h, BlockSeq srcs, out ulong n)
    {
        MemoryFile mf = i.Fs.Mf;
        i.DataMu.Lock();
        try
        {
            // Compute the range to write (overflow-checked).
            ulong start = _off;
            ulong end = _off + srcs.NumBytes;
            if (end <= _off)
            {
                end = long.MaxValue;
            }

            ulong done = 0;
            Errno retErr = Errno.NOERRNO;
            var (seg, gap) = i.Cache.Find(_off);
            while (_off < end)
            {
                var mr = new MappableRange(_off, end);
                if (seg.Ok)
                {
                    // Get internal mappings from the cache.
                    MappableRange segMR = ((MappableRange)seg.Range).Intersect(mr);
                    Errno err = mf.MapInternal(seg.FileRangeOf(segMR), AccessType.WriteOnly, out BlockSeq ims);
                    if (err != Errno.NOERRNO)
                    {
                        retErr = err;
                        break;
                    }
                    // Copy to internal mappings.
                    err = BlockSeq.CopySeq(ims, srcs, out ulong cn);
                    done += cn;
                    _off += cn;
                    srcs = srcs.DropFirst64(cn);
                    i.Dirty.MarkDirty(segMR);
                    if (err != Errno.NOERRNO)
                    {
                        retErr = err;
                        break;
                    }
                    (seg, gap) = seg.NextNonEmpty();
                }
                else if (gap.Ok)
                {
                    // Write directly to the file. Writes never fill the cache,
                    // which could turn small writes into read-modify-write cycles.
                    MappableRange gapMR = ((MappableRange)gap.Range).Intersect(mr);
                    BlockSeq gapSrcs = srcs.TakeFirst64(gapMR.Length());
                    Errno err = h.WriteFromBlocksAt(_ctx, gapSrcs, gapMR.Start, out ulong wn);
                    done += wn;
                    _off += wn;
                    srcs = srcs.DropFirst64(wn);
                    // Partial writes are fine, but we must stop writing.
                    if (wn != gapSrcs.NumBytes || err != Errno.NOERRNO)
                    {
                        retErr = err;
                        break;
                    }
                    seg = gap.NextSegment();
                    gap = default;
                }
            }
            if (_off > i.Size)
            {
                // The remote file's size is extended implicitly by the write-back.
                i.Size = _off;
            }
            // Under InteropModeWritethrough, flush written data back now.
            if (i.Fs.Opts.Interop == InteropMode.InteropModeWritethrough && done != 0)
            {
                Errno err = FsutilPkg.SyncDirty(_ctx, new MappableRange(start, _off), i.Cache, i.Dirty, i.Size, mf, h.WriteFromBlocksAt);
                if (err != Errno.NOERRNO)
                {
                    // We have no idea how many bytes were actually flushed.
                    _off = start;
                    done = 0;
                    retErr = err;
                }
            }
            n = done;
            return retErr;
        }
        finally
        {
            i.DataMu.Unlock();
        }
    }
}

/// <summary>Package helpers of regular_file.go.</summary>
internal static class RegularFileOps
{
    /// <summary>Go maxFillRange.</summary>
    public static MappableRange MaxFillRange(MappableRange required, MappableRange optional)
    {
        const ulong maxReadahead = 64 << 10; // 64 KB, chosen arbitrarily
        if (required.Length() >= maxReadahead)
        {
            return required;
        }
        if (optional.Length() <= maxReadahead)
        {
            return optional;
        }
        optional.Start = required.Start;
        if (optional.Length() <= maxReadahead)
        {
            return optional;
        }
        optional.End = optional.Start + maxReadahead;
        return optional;
    }
}

internal sealed partial class Dentry
{
    /// <summary>Writes dirty cached pages in [offset, offset+size) back (Go dentry.writeback).</summary>
    public Errno Writeback(IContext ctx, long offset, long size)
    {
        if (size == 0)
        {
            return Errno.NOERRNO;
        }
        Inode i = Inode;
        i.HandleMu.RLock();
        try
        {
            Handle h = i.WriteHandle();
            i.DataMu.Lock();
            try
            {
                // Compute the range of valid bytes (overflow-checked).
                ulong dentrySize = i.Size;
                if ((ulong)offset >= dentrySize)
                {
                    return Errno.NOERRNO;
                }
                long end = (long)dentrySize;
                long rend = offset + size;
                if (rend > offset && rend < end)
                {
                    end = rend;
                }
                return FsutilPkg.SyncDirty(ctx, new MappableRange((ulong)offset, (ulong)end), i.Cache, i.Dirty, dentrySize, Fs.Mf, h.WriteFromBlocksAt);
            }
            finally
            {
                i.DataMu.Unlock();
            }
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    private bool MayCachePagesInMemoryFile() => Fs.Opts.ForcePageCache || Fs.Opts.Interop != InteropMode.InteropModeShared;

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        Inode i = Inode;
        // Do this unconditionally, since whether there is a host FD can
        // change across save/restore.
        i.MmapFile.AddMapping(ar, offset);
        lock (i.MapsMu)
        {
            List<MappableRange> mapped = i.Mappings.AddMapping(ms, ar, offset, writable);
            if (MayCachePagesInMemoryFile())
            {
                // Evict refuses to evict memory-mapped pages, so tell the
                // MemoryFile not to bother trying.
                MemoryFile mf = Fs.Mf;
                foreach (MappableRange r in mapped)
                {
                    mf.MarkUnevictable(i, new EvictableRange(r.Start, r.End));
                }
            }
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        Inode i = Inode;
        i.MmapFile.RemoveMapping(ar, offset);
        lock (i.MapsMu)
        {
            List<MappableRange> unmapped = i.Mappings.RemoveMapping(ms, ar, offset, writable);
            if (MayCachePagesInMemoryFile())
            {
                // Pages no longer mapped by the application are unused; allow
                // the MemoryFile to evict them when necessary.
                MemoryFile mf = Fs.Mf;
                i.DataMu.Lock();
                try
                {
                    foreach (MappableRange r in unmapped)
                    {
                        // Unmapped pages can no longer be dirtied through a
                        // writable mapping.
                        i.Dirty.AllowClean(r);
                        mf.MarkEvictable(i, new EvictableRange(r.Start, r.End));
                    }
                }
                finally
                {
                    i.DataMu.Unlock();
                }
            }
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    // A host-FD translation stopped at the page-rounded cached size, for hosts
    // where safecopy cannot recover from SIGBUS. A required range past it is
    // a bus error (GoErr.EOF), with the part before the end still translated.
    private Errno TranslateHostFDToEOF(MappableRange required, MappableRange mr, out Translation[] ts, out bool busError)
    {
        busError = false;
        ulong hostEnd = HostArch.PageRoundUp(Inode.Size, out _);
        if (required.Start >= hostEnd)
        {
            ts = [];
            busError = true;
            return GoErr.EOF;
        }
        if (mr.End > hostEnd)
        {
            mr.End = hostEnd;
        }
        ts = [new Translation(mr, Inode.MmapFile, mr.Start, AccessType.AnyAccess)];
        if (required.End > hostEnd)
        {
            busError = true;
            return GoErr.EOF;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        Inode i = Inode;
        i.HandleMu.RLock();
        try
        {
            if (i.MmapFD >= 0 && !Fs.Opts.ForcePageCache)
            {
                MappableRange mr = optional;
                if (Fs.Opts.LimitHostFDTranslation)
                {
                    mr = RegularFileOps.MaxFillRange(required, optional);
                }
                // The translation runs past the end of the host file; a
                // copy-on-write copy stops at the first page that raises
                // SIGBUS, which safecopy recovers from. Hosts without fault
                // recovery stop at the page-rounded size instead, as the page
                // cache path below does (docs/port/divergences.md).
                if (!Gvx.Interop.SafecopyHost.Enabled)
                {
                    return TranslateHostFDToEOF(required, mr, out ts, out busError);
                }
                ts = [new Translation(mr, i.MmapFile, mr.Start, AccessType.AnyAccess)];
                return Errno.NOERRNO;
            }

            uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
            i.DataMu.Lock();
            try
            {
                // Constrain translations to the size (rounded up) to avoid
                // pages that may be concurrently truncated.
                ulong pgend = HostArch.PageRoundUp(i.Size, out _);
                bool beyondEOF = false;
                if (required.End > pgend)
                {
                    if (required.Start >= pgend)
                    {
                        ts = [];
                        busError = true;
                        return GoErr.EOF;
                    }
                    beyondEOF = true;
                    required.End = pgend;
                }
                if (optional.End > pgend)
                {
                    optional.End = pgend;
                }

                MemoryFile mf = Fs.Mf;
                Handle h = i.ReadHandle();
                Errno cerr = i.Cache.Fill(ctx, required, RegularFileOps.MaxFillRange(required, optional), i.Size, mf, new AllocOpts
                {
                    Kind = MemoryKind.PageCache,
                    MemCgID = memCgID,
                    Mode = AllocationMode.AllocateAndWritePopulate,
                }, h.ReadToBlocksAt, out _);

                var list = new List<Translation>();
                ulong translatedEnd = 0;
                for (var seg = i.Cache.FindSegment(required.Start); seg.Ok && seg.Start < required.End; seg = seg.NextNonEmpty().Seg)
                {
                    MappableRange segMR = ((MappableRange)seg.Range).Intersect(optional);
                    AccessType perms = AccessType.ReadExecute;
                    if (at.Write)
                    {
                        // From now on, this memory can be dirtied through the
                        // mapping at any time.
                        i.Dirty.KeepDirty(segMR);
                        perms = new AccessType(perms.Read, true, perms.Execute);
                    }
                    list.Add(new Translation(segMR, mf, seg.FileRangeOf(segMR).Start, perms));
                    translatedEnd = segMR.End;
                }
                ts = [.. list];

                // Don't return the error from Fill if it occurred outside required.
                if (translatedEnd < required.End && cerr != Errno.NOERRNO)
                {
                    busError = true;
                    return cerr;
                }
                if (beyondEOF)
                {
                    busError = true;
                    return GoErr.EOF;
                }
                return Errno.NOERRNO;
            }
            finally
            {
                i.DataMu.Unlock();
            }
        }
        finally
        {
            i.HandleMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx)
    {
        Inode i = Inode;
        // Whether there is a host FD can change across save/restore, so
        // invalidate all translations unconditionally.
        lock (i.MapsMu)
        {
            i.Mappings.InvalidateAll(new InvalidateOpts());

            // Write the cache back so that a host FD after restore sees
            // coherent contents.
            MemoryFile mf = Fs.Mf;
            i.HandleMu.RLock();
            try
            {
                Handle h = i.WriteHandle();
                i.DataMu.Lock();
                try
                {
                    Errno err = FsutilPkg.SyncDirtyAll(ctx, i.Cache, i.Dirty, i.Size, mf, h.WriteFromBlocksAt);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Discard the cache so that it is not saved; no new
                    // translations can have been returned since the
                    // invalidation above.
                    i.Cache.DropAll(mf);
                    i.Dirty.RemoveAllAndAccount();
                    return Errno.NOERRNO;
                }
                finally
                {
                    i.DataMu.Unlock();
                }
            }
            finally
            {
                i.HandleMu.RUnlock();
            }
        }
    }
}
