// Port of pkg/sentry/fsimpl/gofer/special_file.go: file descriptions with
// per-FD handles for pipes, sockets, devices, and (with
// disable_file_handle_sharing) regular files.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using FdNotifier = Gvx.Fdnotifier.Fdnotifier;
using FileMode = Gvx.Abi.FileMode;
using FsmetricPkg = Gvx.Sentry.Fsmetric;
using MmapCachedFile = Gvx.Sentry.Fsutil.MmapCachedFile;
using SyncLock = System.Threading.Lock;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>
/// A file description with its own handle that never buffers I/O (Go
/// specialFileFD).
/// </summary>
internal sealed partial class SpecialFileFD : GoferFD, IMappable
{
    // ReleaseMu synchronizes closing Handle with SyncImpl.
    private RWMutex _releaseMu;

    // The handle used for file I/O. Immutable, except on release.
    public Handle Handle;

    // IsRegularFile is true for regular files with disable_file_handle_sharing.
    private readonly bool _isRegularFile;

    // Seekable is true for regular files and character and block devices.
    private readonly bool _seekable;

    // HaveQueue is true if the queue receives host readiness events.
    private bool _haveQueue;
    private readonly Queue _queue = new();

    // The file offset of a seekable file, protected by _mu.
    private readonly SyncLock _mu = new();
    private long _off;

    // Data read from a pipe before a save; protected by _bufMu.
    private readonly SyncLock _bufMu = new();
    private uint _haveBuf;
    private byte[]? _buf;

    // MmapFile provides mappings of Handle.Fd.
    private readonly MmapCachedFile _mmapFile = new();

    // Links the FD into Filesystem.SpecialFileFDs.
    public readonly LinkedListNode<SpecialFileFD> Entry;

    private SpecialFileFD(Handle h, FileLocks locks, bool isRegularFile, bool seekable)
        : base(locks)
    {
        Handle = h;
        _isRegularFile = isRegularFile;
        _seekable = seekable;
        Entry = new LinkedListNode<SpecialFileFD>(this);
    }

    /// <summary>Go newSpecialFileFD.</summary>
    public static Errno New(Handle h, Mount mnt, Dentry d, uint flags, Credentials creds, out SpecialFileFD? fd)
    {
        fd = null;
        uint ftype = d.Inode.FileType();
        bool seekable = ftype == Linux.S_IFREG || ftype == Linux.S_IFCHR || ftype == Linux.S_IFBLK;
        var sfd = new SpecialFileFD(h, d.Inode.Locks, ftype == Linux.S_IFREG, seekable);
        Errno err = sfd.InitWaitQueue(ftype);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = sfd.Vfsfd.Init(sfd, flags, creds, mnt, d.Vfsd, new FileDescriptionOptions
        {
            AllowDirectIO = true,
            DenyPRead = !seekable,
            DenyPWrite = !seekable,
            SpecialFile = new FileMode((ushort)ftype).IsSpecialFile(),
        });
        if (err != Errno.NOERRNO)
        {
            if (sfd._haveQueue)
            {
                FdNotifier.RemoveFD(h.Fd);
            }
            return err;
        }
        sfd._mmapFile.SetFD(h.Fd);
        lock (d.Fs.SyncMu)
        {
            d.Fs.SpecialFileFDs.AddLast(sfd.Entry);
        }
        if (h.Fd >= 0)
        {
            FsmetricPkg.GoferOpensHost.Increment();
        }
        else
        {
            FsmetricPkg.GoferOpens9P.Increment();
        }
        fd = sfd;
        return Errno.NOERRNO;
    }

    // Attaches the file's waiters to its host FD (Go initWaitQueue).
    private Errno InitWaitQueue(uint ftype)
    {
        if (Handle.Fd < 0)
        {
            return Errno.NOERRNO;
        }
        switch (ftype)
        {
            case Linux.S_IFIFO:
            case Linux.S_IFSOCK:
            case Linux.S_IFCHR:
                Errno err = FdNotifier.AddFD(Handle.Fd, _queue);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _haveQueue = true;
                break;
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        if (_haveQueue)
        {
            FdNotifier.RemoveFD(Handle.Fd);
        }
        _releaseMu.Lock();
        // Forget the host FD, which the MmapFile closes.
        Handle.Fd = -1;
        Handle.Close(ctx);
        _releaseMu.Unlock();

        Filesystem fs = Filesystem();
        lock (fs.SyncMu)
        {
            if (Entry.List is not null)
            {
                fs.SpecialFileFDs.Remove(Entry);
            }
        }

        _mmapFile.MappableRelease();
    }

    /// <inheritdoc/>
    public override Errno OnClose(IContext ctx)
    {
        if (!Vfsfd.IsWritable())
        {
            return Errno.NOERRNO;
        }
        return LisafsInode.FlushFD(Handle.FdLisa);
    }

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        if (_haveQueue)
        {
            return FdNotifier.NonBlockingPoll(Handle.Fd, mask);
        }
        return base.Readiness(mask);
    }

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        if (_haveQueue)
        {
            _queue.EventRegister(e);
            Errno err = FdNotifier.UpdateFD(Handle.Fd);
            if (err != Errno.NOERRNO)
            {
                _queue.EventUnregister(e);
                return err;
            }
            return Errno.NOERRNO;
        }
        return base.EventRegister(e);
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e)
    {
        if (_haveQueue)
        {
            _queue.EventUnregister(e);
            Errno err = FdNotifier.UpdateFD(Handle.Fd);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"UpdateFD:{err.Message()}");
            }
            return;
        }
        base.EventUnregister(e);
    }

    /// <inheritdoc/>
    public override bool Epollable() => _haveQueue || base.Epollable();

    /// <inheritdoc/>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        if (_isRegularFile)
        {
            Dentry d = Dentry();
            Handle h = Handle;
            return d.DoAllocate(ctx, offset, length, () => h.Allocate(ctx, mode, offset, length));
        }
        return base.Allocate(ctx, mode, offset, length);
    }

    /// <inheritdoc/>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        long start = FsmetricPkg.StartReadWait();
        Errno err = PReadCore(ctx, dst, offset, opts, out n);
        if (Handle.Fd >= 0)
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

    private Errno PReadCore(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (_seekable && offset < 0)
        {
            return Errno.EINVAL;
        }
        // Check that flags are supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }

        Dentry d = Dentry();
        if (d.Inode.CachedMetadataAuthoritative())
        {
            d.TouchAtime(Vfsfd.Mount());
        }

        long bufN = 0;
        if (Volatile.Read(ref _haveBuf) != 0)
        {
            Errno berr = Errno.NOERRNO;
            lock (_bufMu)
            {
                if (_buf is { Length: > 0 })
                {
                    berr = dst.CopyOut(ctx, _buf, out int cn);
                    dst = dst.DropFirst(cn);
                    _buf = _buf[cn..];
                    if (_buf.Length == 0)
                    {
                        Volatile.Write(ref _haveBuf, 0);
                        _buf = null;
                    }
                    bufN = cn;
                    if (offset >= 0)
                    {
                        offset += bufN;
                    }
                }
            }
            if (berr != Errno.NOERRNO)
            {
                n = bufN;
                return berr;
            }
        }

        var rw = new HandleReadWriter(ctx, Handle, offset);
        Errno err = dst.CopyOutFrom(ctx, rw, out long rn);
        if (err == Errno.EAGAIN)
        {
            err = Errno.EWOULDBLOCK;
        }
        n = bufN + rn;
        return err;
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        if (!_seekable)
        {
            return PRead(ctx, dst, -1, opts, out n);
        }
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
        if (_seekable && offset < 0)
        {
            return Errno.EINVAL;
        }
        // Check that flags are supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        // As in Linux, a write of no bytes changes nothing.
        if (src.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }

        Dentry d = Dentry();
        Inode i = d.Inode;
        bool metadataLocked = false;
        try
        {
            if (_isRegularFile)
            {
                // With O_APPEND, make sure the file size is up to date.
                if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0 && !i.CachedMetadataAuthoritative())
                {
                    Errno uerr = i.UpdateMetadata(ctx);
                    if (uerr != Errno.NOERRNO)
                    {
                        return uerr;
                    }
                }

                // Hold MetadataMu *while* writing to a regular file.
                i.MetadataMu.Enter();
                metadataLocked = true;

                // With O_APPEND, write at the file size.
                if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
                {
                    offset = (long)i.Size;
                    finalOff = offset;
                }
                Errno lerr = VfsFns.CheckLimit(ctx, offset, src.NumBytes, out long limit);
                if (lerr != Errno.NOERRNO)
                {
                    return lerr;
                }
                src = src.TakeFirst(limit);
            }

            if (i.CachedMetadataAuthoritative())
            {
                if (_isRegularFile)
                {
                    d.TouchCMtimeLocked();
                }
                else
                {
                    d.TouchCMtime();
                }
            }

            // The handle always writes to the remote file, as if O_DIRECT is
            // set; invalidate written pages in the mappings.
            ulong pgstart = HostArch.PageRoundDown((ulong)offset);
            ulong pgend = HostArch.PageRoundUp((ulong)(offset + src.NumBytes), out bool pgok);
            if (!pgok)
            {
                return Errno.EINVAL;
            }
            var mr = new MappableRange(pgstart, pgend);
            lock (i.MapsMu)
            {
                i.Mappings.Invalidate(mr, new InvalidateOpts());
            }

            var rw = new HandleReadWriter(ctx, Handle, offset);
            Errno err = src.CopyInTo(ctx, rw, out long wn);
            if (wn > 0 && (Vfsfd.StatusFlags() & (Linux.O_DSYNC | Linux.O_SYNC)) != 0)
            {
                // If the sync fails, O_DSYNC or O_SYNC semantics can't be
                // guaranteed, so report nothing written.
                uint statusFlags = Vfsfd.StatusFlags();
                bool dataOnly = (statusFlags & Linux.O_SYNC) == 0 && (statusFlags & Linux.O_DSYNC) != 0;
                Errno serr = SyncImpl(ctx, false, dataOnly);
                if (serr != Errno.NOERRNO)
                {
                    return serr;
                }
            }
            if (err == Errno.EAGAIN)
            {
                err = Errno.EWOULDBLOCK;
            }
            // Update the offset if it is valid.
            if (offset >= 0)
            {
                offset += wn;
            }
            // Update the file size of regular files. MetadataMu is locked.
            if (_isRegularFile && (ulong)offset > i.Size)
            {
                i.DataMu.Lock();
                i.Size = (ulong)offset;
                i.DataMu.Unlock();
            }
            written = wn;
            finalOff = offset;
            return err;
        }
        finally
        {
            if (metadataLocked)
            {
                i.MetadataMu.Exit();
            }
        }
    }

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        if (!_seekable)
        {
            return PWrite(ctx, src, -1, opts, out n);
        }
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
        result = 0;
        if (!_seekable)
        {
            return Errno.ESPIPE;
        }
        lock (_mu)
        {
            Errno err = RegularFileFD.RegularFileSeekLocked(ctx, Dentry(), _off, offset, whence, out result);
            if (err != Errno.NOERRNO)
            {
                result = 0;
                return err;
            }
            _off = result;
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public override Errno Sync(IContext ctx, SyncOptions opts) => SyncImpl(ctx, false, opts.DataOnly);

    /// <summary>Go specialFileFD.sync.</summary>
    public Errno SyncImpl(IContext ctx, bool forFilesystemSync, bool dataOnly)
    {
        // Lock to avoid racing with Release.
        _releaseMu.RLock();
        try
        {
            Errno err = dataOnly ? Handle.SyncData(ctx) : Handle.Sync(ctx);
            if (err != Errno.NOERRNO)
            {
                if (!forFilesystemSync)
                {
                    return err;
                }
                // Only return err if sync was reasonably expected to succeed
                // (a regular file opened for writing).
                if (_isRegularFile && Vfsfd.IsWritable())
                {
                    return err;
                }
                Log.Debugf($"gofer.specialFileFD.sync: syncing non-writable or non-regular-file FD failed: {err.Message()}");
            }
            return Errno.NOERRNO;
        }
        finally
        {
            _releaseMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (Handle.Fd < 0 || Filesystem().Opts.ForcePageCache)
        {
            return Errno.ENODEV;
        }
        return VfsFns.GenericConfigureMMap(Vfsfd, this, opts);
    }

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        _mmapFile.AddMapping(ar, offset);
        Dentry d = Dentry();
        lock (d.Inode.MapsMu)
        {
            d.Inode.Mappings.AddMapping(ms, ar, offset, writable);
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        _mmapFile.RemoveMapping(ar, offset);
        Dentry d = Dentry();
        lock (d.Inode.MapsMu)
        {
            d.Inode.Mappings.RemoveMapping(ms, ar, offset, writable);
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        MappableRange mr = optional;
        if (Filesystem().Opts.LimitHostFDTranslation)
        {
            mr = RegularFileOps.MaxFillRange(required, optional);
        }
        ts = [new Translation(mr, _mmapFile, mr.Start, AccessType.AnyAccess)];
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx)
    {
        Dentry d = Dentry();
        lock (d.Inode.MapsMu)
        {
            d.Inode.Mappings.InvalidateAll(new InvalidateOpts());
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go specialFileFD.updateMetadata.</summary>
    public Errno UpdateMetadata(IContext ctx)
    {
        Dentry d = Dentry();
        lock (d.Inode.MetadataMu)
        {
            return d.Inode.UpdateMetadataLocked(ctx, Handle);
        }
    }
}

/// <summary>Reads and writes a handle at an offset (Go handleReadWriter).</summary>
internal sealed class HandleReadWriter(IContext ctx, Handle h, long offset) : IReader, IWriter
{
    private ulong _off = (ulong)offset;

    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
    {
        Errno err = h.ReadToBlocksAt(ctx, dsts, _off, out n);
        _off += n;
        return err;
    }

    /// <inheritdoc/>
    public Errno WriteFromBlocks(BlockSeq srcs, out ulong n)
    {
        Errno err = h.WriteFromBlocksAt(ctx, srcs, _off, out n);
        _off += n;
        return err;
    }
}
