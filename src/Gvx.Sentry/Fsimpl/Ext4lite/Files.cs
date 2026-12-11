// Port of pkg/sentry/fsimpl/ext4lite/regular_file.go, directory.go,
// mmap.go, open.go, setstat.go, xattr_vfs.go, special.go, and the VFS part
// of trim.go (FITRIM).
//
// FileData.FlushLocked writes the dirty chunks in index order; Go walks the
// chunk map in random order (docs/port/divergences.md). The written bytes
// are the same.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using BlockdevOp = Gvx.Sentry.Blockdev.Op;
using ChunkcachePkg = Gvx.Sentry.Fsimpl.Chunkcache.Chunkcache;
using FileMode = Gvx.Abi.FileMode;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using HostLock = System.Threading.Lock;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>The mapped-page cache of a regular file (Go: fileData).</summary>
internal sealed partial class FileData : Cache, ICacheBackend
{
    private readonly Ext4Inode _ino;

    public FileData(Ext4Inode ino)
    {
        _ino = ino;
        Init(this);
    }

    public IChunkMemory? ChunkMemory() => _ino.Fs.Vol?.ChunkMemory();

    public ulong FileSizeLocked() => _ino.Size();

    public Errno TranslateError(Errno err) => err;

    public void DropBackendLocked()
    {
    }

    public Errno CanTranslateLocked(bool write) => Chunks is null ? Errno.ENODEV : Errno.NOERRNO;

    public Errno PrepareAddMappingLocked()
    {
        if (Chunks is null)
        {
            Chunks = [];
            Active.Store(true);
        }
        return Errno.NOERRNO;
    }

    public Errno ReadChunkAtLocked(Span<byte> dst, long off) => Ext4lite.ReadErrno(_ino.N!.ReadAt(dst, off, out _));

    /// <summary>Writes the dirty chunks that overlap [start, end).</summary>
    public Errno FlushLocked(ulong start, ulong end)
    {
        if (Chunks is null || Chunks.Count == 0)
        {
            return Errno.NOERRNO;
        }
        var idxs = new List<ulong>(Chunks.Keys);
        idxs.Sort();
        Errno first = Errno.NOERRNO;
        bool wrote = false;
        foreach (ulong idx in idxs)
        {
            Chunk ch = Chunks[idx];
            ulong bas = idx << ChunkcachePkg.ChunkShift;
            if (!ch.Dirty || bas >= end || bas + ChunkcachePkg.ChunkSize <= start)
            {
                continue;
            }
            Ext4Error? err = WriteChunkLocked(ch, bas, ref wrote);
            if (err is not null)
            {
                if (first == Errno.NOERRNO)
                {
                    first = Ext4Error.ToLinuxErr(err);
                }
                continue;
            }
            ch.Dirty = WritableMaps > 0;
        }
        if (wrote)
        {
            _ino.TouchMCtime();
        }
        return first;
    }

    private Ext4Error? WriteChunkLocked(Chunk ch, ulong bas, ref bool wrote)
    {
        Node n = _ino.N!;
        Span<byte> cur = stackalloc byte[Ext4lite.BlockSize];
        for (ulong off = 0; off < ChunkcachePkg.ChunkSize; off += Ext4lite.BlockSize)
        {
            ulong pos = bas + off;
            Span<byte> page = ch.Span.Slice((int)off, Ext4lite.BlockSize);
            Ext4Error? err = n.ReadAt(cur, (long)pos, out int k);
            if (err is not null && !err.Is(Ext4lite.EOF))
            {
                return err;
            }
            if (k == 0 || cur[..k].SequenceEqual(page[..k]))
            {
                continue;
            }
            err = n.WriteBackAt(page[..k], (long)pos, out int w);
            if (err is not null)
            {
                return err;
            }
            if (w > 0)
            {
                wrote = true;
            }
        }
        return null;
    }

    /// <summary>Copies a write into the mapped pages; a write past the old size zeroes the gap.</summary>
    public void WriteThrough(ulong oldSize, long off, ReadOnlySpan<byte> p)
    {
        if (!Active.Load())
        {
            return;
        }
        lock (DataMu)
        {
            if ((ulong)off > oldSize)
            {
                ZeroLocked(oldSize, (ulong)off);
            }
            CopyThroughLocked(off, p);
        }
    }

    /// <summary>Updates the mapped pages after the size changed from old to size.</summary>
    public void Truncated(ulong old, ulong size)
    {
        if (!Active.Load())
        {
            return;
        }
        if (size >= old)
        {
            lock (DataMu)
            {
                ZeroLocked(old, size);
            }
            return;
        }
        List<Chunk> dropped;
        lock (MapsMu)
        {
            lock (DataMu)
            {
                dropped = ShrinkLocked(size);
            }
            InvalidateShrink(size, dropped);
        }
    }

    /// <summary>Writes back (when flush) and drops every chunk.</summary>
    public Errno Release(bool flush)
    {
        Errno err = Errno.NOERRNO;
        if (flush)
        {
            lock (_ino.Wmu)
            {
                err = SyncData();
            }
        }
        lock (MapsMu)
        {
            lock (DataMu)
            {
                DropLocked();
            }
        }
        return err;
    }

    /// <summary>Drops every chunk before a checkpoint save.</summary>
    public void DropForSave()
    {
        lock (MapsMu)
        {
            bool hadMappings = !Mappings.IsEmpty();
            List<Chunk> dropped;
            lock (DataMu)
            {
                dropped = Chunks is null ? [] : [.. Chunks.Values];
                if (hadMappings || WritableMaps > 0)
                {
                    Chunks = [];
                    Active.Store(true);
                }
                else
                {
                    Chunks = null;
                    Active.Store(false);
                }
            }
            if (hadMappings)
            {
                Mappings.InvalidateAll(new InvalidateOpts());
            }
            foreach (Chunk ch in dropped)
            {
                ch.Release();
            }
        }
    }
}

public static partial class Ext4lite
{
    /// <summary>The Errno of a node read: io.EOF stays GoErr.EOF, everything else is toLinuxErr.</summary>
    internal static Errno ReadErrno(Ext4Error? err)
    {
        if (err is null)
        {
            return Errno.NOERRNO;
        }
        if (ReferenceEquals(err, EOF))
        {
            return GoErr.EOF;
        }
        return Ext4Error.ToLinuxErr(err);
    }

    internal static StatxTimestamp StatxTimestamp(Tstamp t) => new() { Sec = t.Sec, Nsec = t.Nsec };

    internal const long MinTimeSec = -(1L << 31);
    internal const long MaxTimeSec = (3L << 32) + (1L << 31) - 1;

    internal static Tstamp TimeFromStatx(StatxTimestamp ts, Tstamp now)
    {
        if (ts.Nsec == Linux.UTIME_NOW)
        {
            return now;
        }
        return new Tstamp(Math.Min(Math.Max(ts.Sec, MinTimeSec), MaxTimeSec), ts.Nsec);
    }

    internal static byte DirentType(byte ft) => ft switch
    {
        FtRegular => Linux.DT_REG,
        FtDir => Linux.DT_DIR,
        FtChar => Linux.DT_CHR,
        FtBlock => Linux.DT_BLK,
        FtFIFO => Linux.DT_FIFO,
        FtSocket => Linux.DT_SOCK,
        FtSymlink => Linux.DT_LNK,
        _ => Linux.DT_UNKNOWN,
    };

    internal static ushort ClearPrivsMode(Credentials? creds, ushort mode, uint uid, uint gid) => (ushort)FsutilxPkg.ClearPrivsMode(creds, mode, uid, gid);
}

internal sealed partial class Ext4Inode
{
    public Statx Statx()
    {
        NodeAttr a = Attr();
        uint rmaj = 0;
        uint rmin = 0;
        if (Kind == Ext4lite.ModeChar || Kind == Ext4lite.ModeBlock)
        {
            (rmaj, rmin) = Ext4lite.DecodeRdev(a.Rdev);
        }
        return FsutilxPkg.NewStatx(new Fsutilx.StatxAttr
        {
            Blksize = Ext4lite.BlockSize,
            Nlink = a.Links,
            UID = a.Uid,
            GID = a.Gid,
            Mode = a.Mode,
            Ino = Ino,
            Size = a.Size,
            Blocks = a.Nblocks * (Ext4lite.BlockSize / 512),
            Atime = Ext4lite.StatxTimestamp(a.Atime),
            Mtime = Ext4lite.StatxTimestamp(a.Mtime),
            Ctime = Ext4lite.StatxTimestamp(a.Ctime),
            Btime = Ext4lite.StatxTimestamp(a.Crtime),
            DevMajor = Fs.Dev!.Major,
            DevMinor = Fs.Dev.Minor,
            RdevMajor = rmaj,
            RdevMinor = rmin,
        });
    }

    public void TouchAtime(Mount mnt)
    {
        if (Fs.AtimeOff(mnt))
        {
            return;
        }
        SetAtime(mnt);
    }

    public void SetAtime(Mount mnt)
    {
        if (mnt.CheckBeginWrite() != Errno.NOERRNO)
        {
            return;
        }
        try
        {
            Tstamp now = Fs.Now();
            Node n = N!;
            n.Mu.Lock();
            n.Atime = now;
            n.MarkDirtyLocked();
            n.Mu.Unlock();
        }
        finally
        {
            mnt.EndWrite();
        }
    }

    public Ext4Error? TruncatePolicy(ulong size, AllocPolicy policy)
    {
        lock (Wmu)
        {
            return TruncatePolicyLocked(size, policy);
        }
    }

    public Ext4Error? TruncatePolicyLocked(ulong size, AllocPolicy policy)
    {
        ulong old = Size();
        Ext4Error? err = N!.TruncatePolicy(size, policy);
        if (err is not null)
        {
            return Ext4lite.ToWriteOpErr(err);
        }
        Data.Truncated(old, size);
        TouchMCtime();
        return null;
    }

    public Errno SetStat(IContext ctx, Credentials creds, Mount mnt, SetStatOptions opts)
    {
        uint mask = opts.Stat.Mask;
        if (mask == 0)
        {
            return Errno.NOERRNO;
        }
        (FileMode mode, KUID uid, KGID gid) = Owner();
        Errno err = FsutilxPkg.CheckSetStat(ctx, creds, ref opts, mode, uid, gid);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.NeedWritePerm)
        {
            err = WriteCount.CheckWrite();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        Statx stat = opts.Stat;
        bool clearPrivsOpt = opts.ClearPrivs;
        return Fs.WriteOp(mnt, policy =>
        {
            bool bumpC = false;
            if ((mask & Linux.STATX_SIZE) != 0)
            {
                Errno terr = FsutilxPkg.CheckTruncateFileType(Kind);
                if (terr != Errno.NOERRNO)
                {
                    return Ext4Error.Of(terr);
                }
                Ext4Error? e = TruncatePolicy(stat.Size, policy);
                if (e is not null)
                {
                    return e;
                }
            }
            Tstamp now = Fs.Now();
            bool clearPrivs = clearPrivsOpt;
            Mutate(n =>
            {
                if ((mask & Linux.STATX_UID) != 0)
                {
                    n.Uid = stat.UID;
                    bumpC = true;
                }
                if ((mask & Linux.STATX_GID) != 0)
                {
                    n.Gid = stat.GID;
                    bumpC = true;
                }
                if ((mask & Linux.STATX_MODE) != 0)
                {
                    ushort m = (ushort)((n.Mode & Ext4lite.ModeTypeMask) | (stat.Mode & 0xFFF));
                    if (clearPrivs)
                    {
                        m = (ushort)FsutilxPkg.ClearSUIDAndSGID(m);
                        clearPrivs = false;
                    }
                    n.Mode = m;
                    bumpC = true;
                }
                if (clearPrivs)
                {
                    n.Mode = (ushort)FsutilxPkg.ClearSUIDAndSGID(n.Mode);
                    bumpC = true;
                }
                if ((mask & Linux.STATX_ATIME) != 0)
                {
                    n.Atime = Ext4lite.TimeFromStatx(stat.Atime, now);
                    bumpC = true;
                }
                if ((mask & Linux.STATX_MTIME) != 0)
                {
                    n.Mtime = Ext4lite.TimeFromStatx(stat.Mtime, now);
                    bumpC = true;
                }
                if ((mask & Linux.STATX_CTIME) != 0)
                {
                    n.Ctime = Ext4lite.TimeFromStatx(stat.Ctime, now);
                    bumpC = false;
                }
                if (bumpC)
                {
                    n.Ctime = now;
                }
            });
            if (clearPrivsOpt)
            {
                Ext4Error? e = N!.RemoveXattrPolicy(Linux.XATTR_SECURITY_CAPABILITY, policy);
                if (e is not null && !Ext4lite.LinuxIs(Errno.ENODATA, e))
                {
                    return Ext4lite.ToWriteOpErr(e);
                }
            }
            return null;
        });
    }

    /// <summary>Removes security.capability after a write, as Linux does.</summary>
    public Ext4Error? KillCapabilityPolicy(AllocPolicy policy)
    {
        Node n = N!;
        n.Mu.RLock();
        bool has = n.FileACL != 0 || (n.Xa is not null && n.Xa.Entries.Count > 0);
        n.Mu.RUnlock();
        if (!has)
        {
            return null;
        }
        Ext4Error? err = n.RemoveXattrPolicy(Linux.XATTR_SECURITY_CAPABILITY, policy);
        if (err is not null && !Ext4lite.LinuxIs(Errno.ENODATA, err))
        {
            return Ext4lite.ToWriteOpErr(err);
        }
        return null;
    }

    /// <summary>Writes the dirty mapped pages in [start, end) to the volume.</summary>
    public Ext4Error? FlushMapped(ulong start, ulong end)
    {
        if (!Data.Active.Load())
        {
            return null;
        }
        lock (Wmu)
        {
            Errno err = Data.FlushRange(start, end);
            return err == Errno.NOERRNO ? null : Ext4Error.Of(err);
        }
    }

    public Errno ListXattr(Credentials creds, ulong size, out List<string>? names)
    {
        names = null;
        Ext4Error? err = N!.ListXattr(out List<string>? all);
        if (err is not null)
        {
            return Ext4Error.ToLinuxErr(err);
        }
        return FsutilxPkg.FilterXattrList(all!, creds, size, out names);
    }

    public Errno GetXattr(Credentials creds, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        (FileMode mode, KUID uid, KGID gid) = Owner();
        Errno err = FsutilxPkg.CheckGetXattr(creds, mode, uid, gid, opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ext4Error? gerr = N!.GetXattr(opts.Name, out byte[]? raw);
        if (gerr is not null)
        {
            return Ext4Error.ToLinuxErr(gerr);
        }
        return FsutilxPkg.FinishGetXattr(creds, opts, raw, out value);
    }

    public Errno SetXattr(Credentials creds, Mount mnt, SetXattrOptions opts)
    {
        (FileMode mode, KUID uid, KGID gid) = Owner();
        Errno err = FsutilxPkg.CheckSetXattr(creds, mode, uid, gid, opts.Name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FsutilxPkg.PrepareSetXattrValue(creds, uid, gid, opts, out byte[] value);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        bool create = (opts.Flags & Linux.XATTR_CREATE) != 0;
        bool replace = (opts.Flags & Linux.XATTR_REPLACE) != 0;
        string name = opts.Name;
        return Fs.WriteOp(mnt, policy =>
        {
            Ext4Error? e = N!.SetXattrPolicy(name, value, create, replace, policy);
            if (e is not null)
            {
                return Ext4lite.ToWriteOpErr(e);
            }
            TouchCtime();
            return null;
        });
    }

    public Errno RemoveXattr(Credentials creds, Mount mnt, string name)
    {
        (FileMode mode, KUID uid, KGID gid) = Owner();
        Errno err = FsutilxPkg.CheckRemoveXattr(creds, mode, uid, gid, name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Fs.WriteOp(mnt, policy =>
        {
            Ext4Error? e = N!.RemoveXattrPolicy(name, policy);
            if (e is not null)
            {
                return Ext4lite.ToWriteOpErr(e);
            }
            TouchCtime();
            return null;
        });
    }
}

internal sealed partial class Ext4Filesystem
{
    public bool AtimeOff(Mount mnt) => ReadOnly || mnt.Options().Flags.NoATime;

    /// <summary>Writes the mapped pages of ino and flushes the volume (fsync).</summary>
    public Errno SyncInode(Ext4Inode ino)
    {
        Ext4Error? flushErr = RetryFlushHeld(() => ino.FlushMapped(0, ulong.MaxValue));
        Errno wb;
        lock (ino.Wmu)
        {
            wb = ino.Data.TakeWritebackErr();
        }
        Ext4Error? errs = Ext4Error.Join(wb == Errno.NOERRNO ? null : Ext4Error.Of(wb), flushErr);
        Ext4Error? serr = V!.Sync();
        return Ext4Error.ToLinuxErr(Ext4Error.Join(errs, serr));
    }

    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            return OpenTmpfile(ctx, rp, opts, out fd);
        }
        Errno err;
        if ((opts.Flags & Linux.O_CREAT) == 0)
        {
            Lock(ctx);
            err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            if (err != Errno.NOERRNO)
            {
                Unlock(ctx);
                return err;
            }
            d!.IncRef();
            Unlock(ctx);
            try
            {
                return d.Open(ctx, rp, opts, false, out fd);
            }
            finally
            {
                d.DecRef(ctx);
            }
        }
        bool mustCreate = (opts.Flags & Linux.O_EXCL) != 0;
        var start = (Ext4Dentry)rp.Start().Impl();
        Lock(ctx);
        bool unlocked = false;
        void DoUnlock()
        {
            if (!unlocked)
            {
                Unlock(ctx);
                unlocked = true;
            }
        }
        try
        {
            if (rp.Done())
            {
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                start.IncRef();
                DoUnlock();
                try
                {
                    return start.Open(ctx, rp, opts, false, out fd);
                }
                finally
                {
                    start.DecRef(ctx);
                }
            }
            while (true)
            {
                err = WalkParentDirLocked(ctx, rp, start, out Ext4Dentry? parent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = parent!.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (rp.MustBeDir())
                {
                    return Errno.EISDIR;
                }
                var name = new ByteString(rp.Component);
                err = StepLocked(ctx, rp, parent, out Ext4Dentry? child, out bool followed);
                if (followed)
                {
                    if (mustCreate)
                    {
                        return Errno.EEXIST;
                    }
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    start = parent;
                    continue;
                }
                if (err == Errno.ENOENT)
                {
                    if (IsDot(name.Span) || IsDotDot(name.Span))
                    {
                        return Errno.EISDIR;
                    }
                    if (parent.Dead)
                    {
                        return Errno.ENOENT;
                    }
                    err = parent.Inode.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    Ext4Inode? ino = null;
                    err = WriteOp(rp.Mount(), policy =>
                    {
                        (KUID uid, KGID gid, _) = parent.Inode.NewOwner(rp.Credentials());
                        return NewChildLocked(parent, name, (ushort)(Ext4lite.ModeRegular | ((uint)opts.Mode & 0xFFF)), uid, gid, 0, null, policy, out ino);
                    });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    child = NewDentryLocked(parent, name, ino!);
                    child.IncRef();
                    DoUnlock();
                    try
                    {
                        err = child.Open(ctx, rp, opts, true, out fd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        fd!.SetCreated();
                        parent.Inode.Watches.Notify(ctx, name.Span, Linux.IN_CREATE, 0, EventType.PathEvent, false);
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        child.DecRef(ctx);
                    }
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (mustCreate)
                {
                    return Errno.EEXIST;
                }
                if (rp.MustBeDir() && !child!.Inode.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                child!.IncRef();
                DoUnlock();
                try
                {
                    return child.Open(ctx, rp, opts, false, out fd);
                }
                finally
                {
                    child.DecRef(ctx);
                }
            }
        }
        finally
        {
            DoUnlock();
        }
    }

    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Lock(ctx);
        Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
        if (err != Errno.NOERRNO)
        {
            Unlock(ctx);
            return err;
        }
        d!.IncRef();
        Unlock(ctx);
        try
        {
            err = d.Inode.SetStat(ctx, rp.Credentials(), rp.Mount(), opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
            if (ev != 0)
            {
                d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            d.DecRef(ctx);
        }
    }

    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            return err != Errno.NOERRNO ? err : d!.Inode.ListXattr(rp.Credentials(), size, out names);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        Lock(ctx);
        try
        {
            Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
            return err != Errno.NOERRNO ? err : d!.Inode.GetXattr(rp.Credentials(), opts, out value);
        }
        finally
        {
            Unlock(ctx);
        }
    }

    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts)
    {
        Lock(ctx);
        Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
        if (err != Errno.NOERRNO)
        {
            Unlock(ctx);
            return err;
        }
        err = d!.Inode.SetXattr(rp.Credentials(), rp.Mount(), opts);
        Unlock(ctx);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name)
    {
        Lock(ctx);
        Errno err = ResolveLocked(ctx, rp, out Ext4Dentry? d);
        if (err != Errno.NOERRNO)
        {
            Unlock(ctx);
            return err;
        }
        err = d!.Inode.RemoveXattr(rp.Credentials(), rp.Mount(), name);
        Unlock(ctx);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }
}

internal sealed partial class Ext4DentryOps
{
}

/// <summary>The open entry points of a dentry (Go: dentry.open and friends).</summary>
internal static class Ext4DentryOpen
{
    public static Errno Open(this Ext4Dentry d, IContext ctx, ResolvingPath rp, OpenOptions opts, bool afterCreate, out FileDescription? fd)
    {
        fd = null;
        AccessTypes ats = VfsPkg.AccessTypesForOpenFlags(opts);
        Ext4Inode ino = d.Inode;
        if (opts.FileExec && !ino.IsRegular() && !ino.IsSymlink())
        {
            return Errno.EACCES;
        }
        Errno err;
        if (!afterCreate)
        {
            err = ino.CheckPermissions(rp.Credentials(), ats);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (ats.MayWrite() && ino.IsRegular())
            {
                if (d.Fs.ReadOnly)
                {
                    return Errno.EROFS;
                }
                err = ino.WriteCount.CheckWrite();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
        }
        switch (ino.Kind)
        {
            case Ext4lite.ModeRegular:
                err = RegularFD.Open(ctx, d, rp, opts, afterCreate, out fd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!afterCreate && (opts.Flags & Linux.O_TRUNC) != 0)
                {
                    err = d.ClearPrivsAfterTruncate(rp.Mount(), rp.Credentials());
                    if (err != Errno.NOERRNO)
                    {
                        fd!.DecRef(ctx);
                        fd = null;
                        return err;
                    }
                }
                return Errno.NOERRNO;
            case Ext4lite.ModeDir:
                return DirFD.Open(d, rp, opts, ats, out fd);
            case Ext4lite.ModeSymlink:
                return Errno.ELOOP;
            default:
            {
                (uint major, uint minor) = Ext4lite.DecodeRdev(ino.Attr().Rdev);
                return ChunkcachePkg.OpenSpecial(ctx, rp, d.Vfsd, opts, ino.Kind, ino.Pipe, ino.Locks, major, minor, out fd);
            }
        }
    }

    private static Errno ClearPrivsAfterTruncate(this Ext4Dentry d, Mount mnt, Credentials creds) =>
        d.Fs.WriteOp(mnt, policy =>
        {
            d.Inode.Mutate(n => n.Mode = Ext4lite.ClearPrivsMode(creds, n.Mode, n.Uid, n.Gid));
            return d.Inode.KillCapabilityPolicy(policy);
        });
}

/// <summary>The description of an open regular file (Go: regularFD).</summary>
internal sealed partial class RegularFD : FileDescriptionImpl, IFallocateModeServer
{
    public readonly FileDescription Vfsfd = new();
    private readonly Ext4Dentry _d;
    private readonly HostLock _mu = new();
    private long _off;

    private RegularFD(Ext4Dentry d)
    {
        _d = d;
        InitLocks(d.Inode.Locks);
    }

    public static Errno Open(IContext ctx, Ext4Dentry d, ResolvingPath rp, OpenOptions opts, bool afterCreate, out FileDescription? result)
    {
        result = null;
        var fd = new RegularFD(d);
        Mount mnt = rp.Mount();
        Errno err = fd.Vfsfd.Init(fd, opts.Flags, rp.Credentials(), mnt, d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!afterCreate && (opts.Flags & Linux.O_TRUNC) != 0)
        {
            err = d.Fs.WriteOp(mnt, policy => d.Inode.TruncatePolicy(0, policy));
            if (err != Errno.NOERRNO)
            {
                fd.Vfsfd.DecRef(ctx);
                return err;
            }
        }
        result = fd.Vfsfd;
        return Errno.NOERRNO;
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno OnClose(IContext ctx) => _d.Inode.Data.TakeWritebackErr();

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = _d.Inode.Statx();
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Ext4FileOps.SetStat(_d, Vfsfd, ctx, opts);

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = _d.Fs.StatFS();
        return Errno.NOERRNO;
    }

    private struct NodeReadAt(Node n) : IReadAt
    {
        public readonly Errno ReadAt(Span<byte> p, long off, out int n2) => Ext4lite.ReadErrno(n.ReadAt(p, off, out n2));
    }

    // One reader per thread serves every read, so a read allocates nothing.
    private sealed class NodeReader : IReader
    {
        private Node? _n;
        private long _off;

        public void Set(Node? n, long off)
        {
            _n = n;
            _off = off;
        }

        public Errno ReadToBlocks(BlockSeq dsts, out ulong n)
        {
            var r = new NodeReadAt(_n!);
            Errno err = ChunkcachePkg.ReadAtToBlocks(dsts, _off, ref r, out n, out long newOff);
            _off = newOff;
            return err;
        }
    }

    [ThreadStatic]
    private static NodeReader? t_reader;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        Errno err = FsutilxPkg.CheckRWFlags(opts.Flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        long want = dst.NumBytes;
        if (want == 0)
        {
            return Errno.NOERRNO;
        }
        Ext4Inode ino = _d.Inode;
        ulong end = (ulong)offset + (ulong)want;
        if (end < (ulong)offset)
        {
            end = ulong.MaxValue;
        }
        Ext4Error? ferr = ino.FlushMapped((ulong)offset, end);
        if (ferr is not null)
        {
            return Ext4Error.ToLinuxErr(ferr);
        }
        NodeReader r = t_reader ??= new NodeReader();
        r.Set(ino.N!, offset);
        err = dst.CopyOutFrom(ctx, r, out long read);
        r.Set(null, 0);
        n = read;
        if (read > 0)
        {
            _d.Fs.Dev!.AccountIO(ctx, BlockdevOp.Read, (ulong)read, 1);
            ino.TouchAtime(Vfsfd.Mount());
        }
        if (err == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        if (err == GoErr.EOF)
        {
            return read > 0 ? Errno.NOERRNO : GoErr.EOF;
        }
        return err;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) =>
        DoPWrite(ctx, src, offset, opts, out n, out _);

    // nodeWriter: writes through the engine and the mapped pages.
    private sealed class NodeWriter(Ext4Inode ino, long off, AllocPolicy policy) : IWriter
    {
        public long Off = off;

        public Errno WriteFromBlocks(BlockSeq srcs, out ulong done)
        {
            done = 0;
            foreach (Block b in srcs)
            {
                ReadOnlySpan<byte> p = b.ToSpan();
                Node n = ino.N!;
                n.Mu.RLock();
                ulong oldSize = n.Size;
                n.Mu.RUnlock();
                Ext4Error? err = n.WriteAtPolicy(p, Off, policy, out int w);
                if (w > 0)
                {
                    ino.Data.WriteThrough(oldSize, Off, p[..w]);
                    Off += w;
                    done += (ulong)w;
                }
                if (err is not null)
                {
                    return Ext4lite.HoldErrno(err);
                }
                if (w < p.Length)
                {
                    return GoErr.ShortWrite;
                }
            }
            return Errno.NOERRNO;
        }
    }

    private Errno DoPWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long written, out long finalOff)
    {
        written = 0;
        finalOff = offset;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        Errno err = FsutilxPkg.CheckRWFlags(opts.Flags);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ext4Filesystem fs = _d.Fs;
        if (fs.ReadOnly)
        {
            return Errno.EROFS;
        }
        IOSequence cur = src;
        long pos = offset;
        long total = 0;
        Errno werr = Errno.NOERRNO;
        bool retryKillCap = false;
        for (int retry = 0; ; retry++)
        {
            AllocPolicy policy = retry > 0 ? AllocPolicy.GrowHeld : AllocPolicy.ReuseHeld;
            err = PWriteGated(ctx, cur, pos, opts, policy, retryKillCap, out long n, out long end, out bool killCapFailed);
            total += n;
            finalOff = end;
            werr = err;
            if (err != Ext4lite.SpaceHeldErrno || retry > 0)
            {
                break;
            }
            if (fs.V!.HasHeld())
            {
                Ext4Error? serr = fs.V.Sync();
                if (serr is not null)
                {
                    if (total > 0)
                    {
                        fs.Dev!.AccountIO(ctx, BlockdevOp.Write, (ulong)total, 1);
                    }
                    written = total;
                    return Ext4Error.ToLinuxErr(serr);
                }
            }
            cur = cur.DropFirst(n);
            pos = end;
            retryKillCap = killCapFailed;
        }
        if (total > 0)
        {
            fs.Dev!.AccountIO(ctx, BlockdevOp.Write, (ulong)total, 1);
        }
        written = total;
        if (werr != Errno.NOERRNO)
        {
            return werr == Ext4lite.SpaceHeldErrno ? Errno.ENOSPC : werr;
        }
        bool durable = (Vfsfd.StatusFlags() & (Linux.O_DSYNC | Linux.O_SYNC)) != 0 || (opts.Flags & (Linux.RWF_DSYNC | Linux.RWF_SYNC)) != 0;
        if (total > 0 && durable)
        {
            err = fs.SyncInode(_d.Inode);
            if (err != Errno.NOERRNO)
            {
                written = 0;
                finalOff = offset;
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    private Errno PWriteGated(IContext ctx, IOSequence src, long offset, WriteOptions opts, AllocPolicy policy, bool retryKillCap, out long written, out long finalOff, out bool killCapFailed)
    {
        written = 0;
        finalOff = offset;
        killCapFailed = false;
        Ext4Filesystem fs = _d.Fs;
        Ext4Inode ino = _d.Inode;
        Ext4Error? terr = fs.V!.Throttle();
        if (terr is not null)
        {
            return Ext4lite.HoldErrno(terr);
        }
        fs.V.Gate.EnterOp();
        try
        {
            lock (ino.Wmu)
            {
                Ext4Error? kerr;
                if (retryKillCap)
                {
                    kerr = ino.KillCapabilityPolicy(policy);
                    if (kerr is not null)
                    {
                        killCapFailed = true;
                        return Ext4lite.HoldErrno(kerr);
                    }
                    if (src.NumBytes == 0)
                    {
                        return Errno.NOERRNO;
                    }
                }
                if (FsutilxPkg.AppendsWrite(Vfsfd.StatusFlags(), opts.Flags))
                {
                    offset = (long)ino.Size();
                    finalOff = offset;
                }
                if (Gvx.Sentry.Limits.Limits.FromContext(ctx) is not null)
                {
                    Errno lerr = VfsPkg.CheckLimit(ctx, offset, src.NumBytes, out long limit);
                    if (lerr != Errno.NOERRNO)
                    {
                        return lerr;
                    }
                    src = src.TakeFirst(limit);
                }
                if (src.NumBytes == 0)
                {
                    return Errno.NOERRNO;
                }
                var w = new NodeWriter(ino, offset, policy);
                Errno err = src.CopyInTo(ctx, w, out long n);
                if (n > 0)
                {
                    Tstamp now = fs.Now();
                    Credentials? creds = AuthPkg.CredentialsFromContext(ctx);
                    Node nd = ino.N!;
                    nd.Mu.Lock();
                    nd.Mtime = now;
                    nd.Ctime = now;
                    nd.Mode = Ext4lite.ClearPrivsMode(creds, nd.Mode, nd.Uid, nd.Gid);
                    nd.MarkDirtyLocked();
                    nd.Mu.Unlock();
                    kerr = ino.KillCapabilityPolicy(policy);
                    if (kerr is not null)
                    {
                        written = n;
                        finalOff = offset + n;
                        killCapFailed = true;
                        return Ext4lite.HoldErrno(kerr);
                    }
                }
                written = n;
                finalOff = offset + n;
                return err;
            }
        }
        finally
        {
            fs.V.Gate.Exit();
        }
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_mu)
        {
            Errno err = DoPWrite(ctx, src, _off, opts, out n, out long off);
            _off = off;
            return err;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        lock (_mu)
        {
            Ext4Inode ino = _d.Inode;
            Errno err = FsutilxPkg.SeekOffset(_off, offset, whence, (out long sz) => { sz = (long)ino.Size(); return Errno.NOERRNO; }, (long off, bool seekData, out long res) =>
            {
                res = 0;
                if (off < 0)
                {
                    return Errno.ENXIO;
                }
                Ext4Error? ferr = ino.FlushMapped(0, ulong.MaxValue);
                if (ferr is not null)
                {
                    return Ext4Error.ToLinuxErr(ferr);
                }
                if (off >= (long)ino.Size())
                {
                    return Errno.ENXIO;
                }
                if (seekData)
                {
                    if (!ino.N!.SeekData((ulong)off, out ulong p))
                    {
                        return Errno.ENXIO;
                    }
                    res = (long)p;
                    return Errno.NOERRNO;
                }
                res = (long)ino.N!.SeekHole((ulong)off);
                return Errno.NOERRNO;
            }, out long newOff);
            result = 0;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _off = newOff;
            result = newOff;
            return Errno.NOERRNO;
        }
    }

    public override Errno Sync(IContext ctx, SyncOptions opts) => _d.Fs.SyncInode(_d.Inode);

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        Errno err = FsutilxPkg.ParseFallocateMode(mode, FsutilxPkg.Ext4FallocateModes, out Fsutilx.FallocateOp op, out bool keepSize);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FsutilxPkg.CheckFallocateRange(offset, length, Ext4lite.MaxFileSize, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Ext4Inode ino = _d.Inode;
        bool checkLimit = !keepSize && (op == Fsutilx.FallocateOp.FallocateReserve || (op == Fsutilx.FallocateOp.FallocateZeroRange && offset + length > ino.Size()));
        err = FsutilxPkg.CheckFallocateLimit(ctx, offset, length, checkLimit);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return _d.Fs.WriteOp(Vfsfd.Mount(), policy => AllocateLocked(ino, op, offset, length, keepSize, policy));
    }

    private static Ext4Error? AllocateLocked(Ext4Inode ino, Fsutilx.FallocateOp op, ulong offset, ulong length, bool keepSize, AllocPolicy policy)
    {
        lock (ino.Wmu)
        {
            ulong old = ino.Size();
            Errno ferr;
            Ext4Error? err;
            switch (op)
            {
                case Fsutilx.FallocateOp.FallocatePunchHole:
                    ferr = ino.Data.FlushRange(offset, offset + length);
                    if (ferr != Errno.NOERRNO)
                    {
                        return Ext4lite.ToWriteOpErr(Ext4Error.Of(ferr));
                    }
                    err = ino.N!.PunchHolePolicy(offset, length, policy);
                    if (err is not null)
                    {
                        return Ext4lite.ToWriteOpErr(err);
                    }
                    ino.Data.Punched(offset, length);
                    break;
                case Fsutilx.FallocateOp.FallocateZeroRange:
                    ferr = ino.Data.FlushRange(offset, offset + length);
                    if (ferr != Errno.NOERRNO)
                    {
                        return Ext4lite.ToWriteOpErr(Ext4Error.Of(ferr));
                    }
                    err = ino.N!.ZeroRangePolicy(offset, length, keepSize, policy);
                    if (err is not null)
                    {
                        return Ext4lite.ToWriteOpErr(err);
                    }
                    ino.Data.Punched(offset, length);
                    ino.Data.Truncated(old, ino.Size());
                    break;
                case Fsutilx.FallocateOp.FallocateCollapseRange:
                case Fsutilx.FallocateOp.FallocateInsertRange:
                {
                    bool insert = op == Fsutilx.FallocateOp.FallocateInsertRange;
                    Ext4Error? inner = null;
                    ferr = ino.Data.ShiftFrom(offset, () =>
                    {
                        inner = insert ? ino.N!.InsertRangePolicy(offset, length, policy) : ino.N!.CollapseRangePolicy(offset, length, policy);
                        return inner is null ? Errno.NOERRNO : Ext4lite.HoldErrno(inner);
                    });
                    if (ferr != Errno.NOERRNO)
                    {
                        return Ext4lite.ToWriteOpErr(inner ?? Ext4Error.Of(ferr));
                    }
                    break;
                }
                default:
                    err = ino.N!.PreallocatePolicy(offset, length, keepSize, policy);
                    if (err is not null)
                    {
                        return Ext4lite.ToWriteOpErr(err);
                    }
                    ino.Data.Truncated(old, ino.Size());
                    break;
            }
            ino.TouchMCtime();
            return null;
        }
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        Errno err = VfsPkg.GenericConfigureMMap(Vfsfd, _d.Inode.Data, opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        opts.SentryOwnedContent = true;
        return Errno.NOERRNO;
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        Ext4FileOps.Ioctl(_d, Vfsfd, ctx, uio, sysno, args, out result, base.Ioctl);

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        _d.Inode.ListXattr(AuthPkg.CredentialsFromContext(ctx)!, size, out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        _d.Inode.GetXattr(AuthPkg.CredentialsFromContext(ctx)!, opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Ext4FileOps.SetXattr(_d, Vfsfd, ctx, opts);

    public override Errno RemoveXattr(IContext ctx, string name) => Ext4FileOps.RemoveXattr(_d, Vfsfd, ctx, name);
}

/// <summary>The description of an open directory (Go: dirFD).</summary>
internal sealed partial class DirFD : DirectoryFileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    private readonly Ext4Dentry _d;
    private readonly HostLock _mu = new();
    private long _pos;

    private DirFD(Ext4Dentry d)
    {
        _d = d;
        InitLocks(d.Inode.Locks);
    }

    public static Errno Open(Ext4Dentry d, ResolvingPath rp, OpenOptions opts, AccessTypes ats, out FileDescription? result)
    {
        result = null;
        if ((opts.Flags & Linux.O_CREAT) != 0 || (ats & AccessTypes.MayWrite) != 0)
        {
            return Errno.EISDIR;
        }
        if ((opts.Flags & Linux.O_DIRECT) != 0)
        {
            return Errno.EINVAL;
        }
        var fd = new DirFD(d);
        Errno err = fd.Vfsfd.Init(fd, opts.Flags, rp.Credentials(), rp.Mount(), d.Vfsd, new FileDescriptionOptions { AllowDirectIO = true });
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        result = fd.Vfsfd;
        return Errno.NOERRNO;
    }

    public override void Release(IContext ctx)
    {
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = _d.Inode.Statx();
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => Ext4FileOps.SetStat(_d, Vfsfd, ctx, opts);

    public override Errno StatFS(IContext ctx, out Statfs statfs)
    {
        statfs = _d.Fs.StatFS();
        return Errno.NOERRNO;
    }

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        lock (_mu)
        {
            Ext4Inode inode = _d.Inode;
            Ext4Error? err = inode.N!.EntriesFrom((ulong)_pos, out List<DirEnt>? ents);
            if (err is not null)
            {
                return Ext4Error.ToLinuxErr(err);
            }
            inode.TouchAtime(Vfsfd.Mount());
            foreach (DirEnt e in ents!)
            {
                var d = new Dirent { Name = e.Name, Type = Ext4lite.DirentType(e.Ft), Ino = e.Ino, NextOff = (long)e.Next };
                Errno cerr = cb.Handle(d);
                if (cerr != Errno.NOERRNO)
                {
                    return cerr;
                }
                _pos = (long)e.Next;
            }
            return Errno.NOERRNO;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        lock (_mu)
        {
            Errno err = FsutilxPkg.SeekBasic(_pos, offset, whence, (out long sz) => { sz = (long)_d.Inode.Size(); return Errno.NOERRNO; }, out long newOff);
            result = 0;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            _pos = newOff;
            result = newOff;
            return Errno.NOERRNO;
        }
    }

    public override Errno Sync(IContext ctx, SyncOptions opts) => _d.Fs.SyncInode(_d.Inode);

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        Ext4FileOps.Ioctl(_d, Vfsfd, ctx, uio, sysno, args, out result, base.Ioctl);

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        _d.Inode.ListXattr(AuthPkg.CredentialsFromContext(ctx)!, size, out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        _d.Inode.GetXattr(AuthPkg.CredentialsFromContext(ctx)!, opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Ext4FileOps.SetXattr(_d, Vfsfd, ctx, opts);

    public override Errno RemoveXattr(IContext ctx, string name) => Ext4FileOps.RemoveXattr(_d, Vfsfd, ctx, name);
}

/// <summary>The methods that every ext4lite description shares (Go: fileDescription).</summary>
internal static class Ext4FileOps
{
    internal delegate Errno IoctlBase(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result);

    public static Errno SetStat(Ext4Dentry d, FileDescription vfsfd, IContext ctx, SetStatOptions opts)
    {
        Errno err = d.Inode.SetStat(ctx, AuthPkg.CredentialsFromContext(ctx)!, vfsfd.Mount(), opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
        if (ev != 0)
        {
            d.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
        }
        return Errno.NOERRNO;
    }

    public static Errno SetXattr(Ext4Dentry d, FileDescription vfsfd, IContext ctx, SetXattrOptions opts)
    {
        Errno err = d.Inode.SetXattr(AuthPkg.CredentialsFromContext(ctx)!, vfsfd.Mount(), opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    public static Errno RemoveXattr(Ext4Dentry d, FileDescription vfsfd, IContext ctx, string name)
    {
        Errno err = d.Inode.RemoveXattr(AuthPkg.CredentialsFromContext(ctx)!, vfsfd.Mount(), name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        d.InotifyWithParent(ctx, Linux.IN_ATTRIB, 0, EventType.InodeEvent);
        return Errno.NOERRNO;
    }

    /// <summary>Handles FITRIM and delegates every other command.</summary>
    public static Errno Ioctl(Ext4Dentry d, FileDescription vfsfd, IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result, IoctlBase fallback)
    {
        result = 0;
        if (args[1].Uint() != Ext4lite.IoctlFITRIM)
        {
            return fallback(ctx, uio, sysno, args, out result);
        }
        Credentials? creds = AuthPkg.CredentialsFromContext(ctx);
        if (creds is null || !creds.HasRootCapability(Linux.CAP_SYS_ADMIN))
        {
            return Errno.EPERM;
        }
        if (d.Fs.ReadOnly)
        {
            return Errno.EROFS;
        }
        Mount mnt = vfsfd.Mount();
        Errno err = mnt.CheckBeginWrite();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            Addr addr = args[2].Pointer();
            if (addr == 0)
            {
                return Errno.EFAULT;
            }
            byte[] raw = new byte[Ext4lite.FstrimRangeLen];
            err = uio.CopyIn(ctx, addr, raw, new IOOpts(), out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong start = Ext4lite.U64(raw, 0);
            ulong length = Ext4lite.U64(raw, 8);
            ulong minlen = Ext4lite.U64(raw, 16);
            Ext4Error? terr = d.Fs.Vol!.Trim(start, length, minlen, out ulong trimmed);
            if (terr is not null)
            {
                return Ext4Error.ToLinuxErr(terr);
            }
            Ext4lite.Put64(raw, 8, trimmed);
            return uio.CopyOut(ctx, addr, raw, new IOOpts(), out _);
        }
        finally
        {
            mnt.EndWrite();
        }
    }
}
