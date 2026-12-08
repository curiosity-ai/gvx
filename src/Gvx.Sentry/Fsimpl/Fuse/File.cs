// Port of pkg/sentry/fsimpl/fuse/file.go, directory.go, and regular_file.go.
//
// Go embeds fileDescription in directoryFD and regularFileFD; here they
// derive from the abstract FuseFileDescription. The memmap and page cache
// fields of regularFileFD are unused in Go and are not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using SyncLock = System.Threading.Lock;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Fuse;

/// <summary>The common FUSE file description (Go fileDescription).</summary>
internal abstract class FuseFileDescription : FileDescriptionImpl
{
    internal readonly FileDescription Vfsfd = new();

    /// <summary>The file handle used in userspace.</summary>
    internal ulong Fh;

    /// <summary>Whether the file cannot seek.</summary>
    internal bool Nonseekable;

    /// <summary>Whether FUSE should use direct I/O.</summary>
    internal bool DirectIO;

    /// <summary>The flag returned by open.</summary>
    internal uint OpenFlag;

    /// <summary>The file offset of directories (Go fileDescription.off).</summary>
    internal AtomicBitops.Int64 Off;

    /// <summary>Installs the inode's file locks (Go LockFD.Init).</summary>
    internal void SetLocks(FileLocks locks) => InitLocks(locks);

    internal KDentry Dentry() => (KDentry)Vfsfd.Dentry().Impl();

    internal FuseInode Inode() => (FuseInode)Dentry().Inode();

    internal VfsFilesystem Filesystem() => Vfsfd.VirtualDentry().Mount.Filesystem();

    internal uint StatusFlags() => Vfsfd.StatusFlags();

    /// <summary>Sends FUSE_RELEASE or FUSE_RELEASEDIR as a forced background request (Go Release).</summary>
    public override void Release(IContext ctx)
    {
        // Nothing to release if the server does not implement open.
        FuseInode inode = Inode();
        FuseFilesystem fs = inode.Fs;
        if (fs.Conn.NoOpen)
        {
            return;
        }
        var @in = new FUSEReleaseIn { Fh = Fh, Flags = StatusFlags() };
        lock (inode.AttrMu)
        {
            uint opcode = (uint)(inode.FileModeLocked().IsDir() ? Linux.FUSE_RELEASEDIR : Linux.FUSE_RELEASE);
            Request req = fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, opcode, in @in);
            req.Force = true;
            fs.Conn.CallAsync(ctx, req);
        }
    }

    /// <summary>Sends FUSE_FLUSH, which must reach the server even if the task is killed (Go OnClose).</summary>
    public override Errno OnClose(IContext ctx)
    {
        FuseInode inode = Inode();
        FuseFilesystem fs = inode.Fs;
        lock (inode.AttrMu)
        {
            if (fs.Conn.NoOpen)
            {
                return Errno.NOERRNO;
            }
            if ((OpenFlag & Linux.FOPEN_NOFLUSH) != 0 || fs.Conn.NoFlush.Load())
            {
                return Errno.NOERRNO;
            }
            var @in = new FUSEFlushIn { Fh = Fh, LockOwner = 0 };
            Request req = fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, Linux.FUSE_FLUSH, in @in);
            req.Force = true;
            Errno err = fs.Conn.Call(ctx, req, out Response? res);
            if (err == Errno.ERESTARTSYS)
            {
                // The task had to stop while waiting. close(2) cannot restart,
                // and the FD is closed anyway, so report success.
                return Errno.NOERRNO;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = res!.Error();
            if (err != Errno.NOERRNO)
            {
                // As in Linux, a server without FLUSH is not an error.
                if (err == Errno.ENOSYS)
                {
                    fs.Conn.NoFlush.Store(true);
                    return Errno.NOERRNO;
                }
                return err;
            }
            return Errno.NOERRNO;
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.NOERRNO;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        return Errno.NOERRNO;
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        Inode().Stat(ctx, Filesystem(), opts, out stat);

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        var creds = AuthPkg.CredentialsFromContext(ctx);
        FuseInode inode = Inode();
        lock (inode.AttrMu)
        {
            Errno err = VfsFns.CheckSetStat(ctx, creds, ref opts, inode.FileModeLocked(), null, new Kernel.Auth.KUID(inode.Uid.Load()), new Kernel.Auth.KGID(inode.Gid.Load()));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return inode.SetAttr(ctx, opts, new FhOptions { UseFh = true, Fh = Fh });
        }
    }

    /// <summary>Sends FUSE_FSYNC in the background, ignoring the reply as Linux does (Go Sync).</summary>
    public override Errno Sync(IContext ctx, SyncOptions opts)
    {
        FuseInode inode = Inode();
        lock (inode.AttrMu)
        {
            FuseFilesystem fs = inode.Fs;
            // Nothing to do if the server does not implement open.
            if (fs.Conn.NoOpen)
            {
                return Errno.EINVAL;
            }
            uint syncFlags = 0;
            if (opts.DataOnly)
            {
                syncFlags |= Linux.FUSE_FSYNC_FDATASYNC;
            }
            var @in = new FUSEFsyncIn { Fh = Fh, FsyncFlags = syncFlags };
            Request req = fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, Linux.FUSE_FSYNC, in @in);
            // No callback handles the reply in AsyncCallBack.
            fs.Conn.CallAsync(ctx, req);
            return Errno.NOERRNO;
        }
    }

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) => Inode().GetXattr(ctx, opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts) => Inode().SetXattr(ctx, opts);

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) => Inode().ListXattr(ctx, size, out names);

    public override Errno RemoveXattr(IContext ctx, string name) => Inode().RemoveXattr(ctx, name);
}

/// <summary>A FUSE directory file description (Go directoryFD).</summary>
internal sealed class DirectoryFD : FuseFileDescription
{
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EISDIR;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno OnClose(IContext ctx) => Errno.NOERRNO;

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        switch (whence)
        {
            case Linux.SEEK_SET:
                if (offset < 0)
                {
                    return Errno.EINVAL;
                }
                Off.Store(offset);
                result = offset;
                return Errno.NOERRNO;
            case Linux.SEEK_CUR:
                long newOffset = Off.Load() + offset;
                if (newOffset < 0)
                {
                    return Errno.EINVAL;
                }
                Off.Store(newOffset);
                result = newOffset;
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>Lists one FUSE_READDIR reply (Go IterDirents). READDIRPLUS is not supported.</summary>
    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        var @in = new FUSEReadIn
        {
            Fh = Fh,
            Offset = (ulong)Off.Load(),
            Size = Linux.FUSE_PAGE_SIZE,
            Flags = StatusFlags(),
        };
        FuseInode inode = Inode();
        Request req = inode.Fs.Conn.NewRequest(AuthPkg.CredentialsFromContext(ctx), FuseInode.PidFromContext(ctx), inode.NodeID, Linux.FUSE_READDIR, in @in);
        Errno err = inode.Fs.Conn.Call(ctx, req, out Response? res);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = res!.Error();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var @out = new FUSEDirents();
        err = res.UnmarshalPayloadM(ref @out);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        foreach (FUSEDirent fuseDirent in @out.Dirents)
        {
            if (fuseDirent.Name.Length == 0)
            {
                return Errno.EIO;
            }
            long nextOff = (long)fuseDirent.Meta.Off;
            var dirent = new Dirent
            {
                Name = fuseDirent.Name,
                Type = (byte)fuseDirent.Meta.Type,
                Ino = fuseDirent.Meta.Ino,
                NextOff = nextOff,
            };
            err = cb.Handle(dirent);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Off.Store(nextOff);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>A FUSE regular file description (Go regularFileFD).</summary>
internal sealed class RegularFileFD : FuseFileDescription
{
    // OffMu protects RegOff, the file offset.
    private readonly SyncLock _offMu = new();
    private long _off;

    /// <summary>Sends FUSE_FALLOCATE (Go Allocate).</summary>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        if ((mode & ~(ulong)(Linux.FALLOC_FL_KEEP_SIZE | Linux.FALLOC_FL_PUNCH_HOLE | Linux.FALLOC_FL_ZERO_RANGE)) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        var @in = new FUSEFallocateIn { Fh = Fh, Offset = offset, Length = length, Mode = (uint)mode };
        FuseInode i = Inode();
        Errno err = i.CallNoReply(ctx, Linux.FUSE_FALLOCATE, in @in);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        lock (i.AttrMu)
        {
            if ((mode & Linux.FALLOC_FL_KEEP_SIZE) == 0)
            {
                ulong newSize = offset + length;
                if (newSize > i.Size.Load())
                {
                    i.Size.Store(newSize);
                    i.Fs.Conn.AttributeVersion.Add(1);
                }
            }
            i.TouchCMtime();
        }
        return Errno.NOERRNO;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_offMu)
        {
            FuseInode inode = Inode();
            lock (inode.AttrMu)
            {
                switch (whence)
                {
                    case Linux.SEEK_SET:
                        break;
                    case Linux.SEEK_CUR:
                        offset += _off;
                        break;
                    case Linux.SEEK_END:
                        offset += (long)inode.Size.Load();
                        break;
                    default:
                        return Errno.EINVAL;
                }
                if (offset < 0)
                {
                    return Errno.EINVAL;
                }
                _off = offset;
                result = offset;
                return Errno.NOERRNO;
            }
        }
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // Only RWF_HIPRI is supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        long size = dst.NumBytes;
        if (size == 0)
        {
            return Errno.NOERRNO;
        }
        if (size > uint.MaxValue)
        {
            // FUSE sizes are 32 bits.
            return Errno.EINVAL;
        }

        FuseInode inode = Inode();
        lock (inode.AttrMu)
        {
            // Reading beyond EOF: refresh the size if it is stale.
            if ((ulong)(offset + size) > inode.Size.Load())
            {
                Errno rerr = inode.ReviseAttr(ctx, Linux.FUSE_GETATTR_FH, Fh);
                if (rerr != Errno.NOERRNO)
                {
                    return rerr;
                }
                // Still past EOF after the refresh.
                if ((ulong)offset >= inode.Size.Load())
                {
                    return GoErr.EOF;
                }
            }

            // Truncate the read to the file size.
            ulong fileSize = inode.Size.Load();
            if ((ulong)(offset + size) > fileSize)
            {
                size = (long)fileSize - offset;
            }

            Errno err = inode.Fs.ReadInPages(ctx, this, (ulong)offset, (uint)size, out ReadPages pages, out uint read);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                // Short read.
                if (read < (uint)size)
                {
                    size = read;
                }

                // Copy the bytes to dst; one buffer unless the read was split.
                long copied = 0;
                for (int b = 0; b < pages.Count; b++)
                {
                    ReadOnlySpan<byte> buffer = pages[b];
                    long toCopy = buffer.Length;
                    if (copied + toCopy > size)
                    {
                        toCopy = size - copied;
                    }
                    err = dst.DropFirst(copied).CopyOut(ctx, buffer[..(int)toCopy], out int cp);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (cp != toCopy)
                    {
                        return Errno.EIO;
                    }
                    copied += toCopy;
                }
                n = copied;
                return Errno.NOERRNO;
            }
            finally
            {
                pages.Clear();
            }
        }
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        lock (_offMu)
        {
            Errno err = PRead(ctx, dst, _off, opts, out n);
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n) =>
        PWriteImpl(ctx, src, offset, opts, out n, out _);

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        lock (_offMu)
        {
            Errno err = PWriteImpl(ctx, src, _off, opts, out n, out long off);
            _off = off;
            return err;
        }
    }

    // pwrite writes src at offset and returns the count and the new offset.
    private Errno PWriteImpl(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n, out long newOff)
    {
        n = 0;
        newOff = offset;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        // Only RWF_HIPRI is supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }

        FuseInode inode = Inode();
        lock (inode.AttrMu)
        {
            // O_APPEND writes at the end. kernfs does not pass O_APPEND to
            // Open, so this is never true yet.
            if ((Vfsfd.StatusFlags() & Linux.O_APPEND) != 0)
            {
                offset = (long)inode.Size.Load();
                newOff = offset;
            }

            long srclen = src.NumBytes;
            if (srclen > uint.MaxValue)
            {
                // FUSE sizes are 32 bits.
                return Errno.EINVAL;
            }
            if (offset + srclen < offset)
            {
                return Errno.EINVAL;
            }

            Errno err = VfsFns.CheckLimit(ctx, offset, srclen, out long limit);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (limit == 0)
            {
                // Return before any side effects.
                return Errno.NOERRNO;
            }
            src = src.TakeFirst(limit);

            err = inode.Fs.Write(ctx, this, offset, src, out long written, out offset);
            newOff = offset;
            if (written == 0)
            {
                // srclen is not zero, so this is an error or a short write (EIO).
                return err != Errno.NOERRNO ? err : Errno.EIO;
            }

            if (offset > (long)inode.Size.Load())
            {
                inode.Size.Store((ulong)offset);
                inode.Fs.Conn.AttributeVersion.Add(1);
            }
            inode.TouchCMtime();
            n = written;
            return err;
        }
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts) => Errno.ENOSYS;
}
