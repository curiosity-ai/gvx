// Port of pkg/sentry/fsimpl/gofer/directory.go (synthetic dentries and
// directoryFD) and the fileDescription type of gofer.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>Options of NewSyntheticDentry (Go createSyntheticOpts).</summary>
internal struct CreateSyntheticOpts
{
    public ByteString Name;
    public FileMode Mode;
    public KUID Kuid;
    public KGID Kgid;

    // The endpoint of a synthetic socket, or null.
    public IBoundEndpoint? Endpoint;

    // The pipe of a synthetic named pipe, or null.
    public VFSPipe? Pipe;
}

internal sealed partial class Filesystem
{
    /// <summary>Creates a synthetic file (Go newSyntheticDentry). The dentry has one reference, held by its parent.</summary>
    public Dentry NewSyntheticDentry(in CreateSyntheticOpts opts)
    {
        long now = NowNanos();
        var inode = new Inode(this)
        {
            Ino = NextIno(),
            DevMinor = DevMinor,
        };
        inode.Mode = opts.Mode.Value;
        inode.Uid = opts.Kuid.Value;
        inode.Gid = opts.Kgid.Value;
        inode.BlockSize = (uint)HostArch.PageSize; // arbitrary
        inode.Atime = now;
        inode.Mtime = now;
        inode.Ctime = now;
        inode.Btime = now;
        inode.BtimeValid = true;
        inode.Nlink = 2;
        switch (opts.Mode.FileType().Value)
        {
            case Linux.S_IFDIR:
                // Nothing else needs to be done.
                break;
            case Linux.S_IFSOCK:
                inode.Endpoint = opts.Endpoint;
                break;
            case Linux.S_IFIFO:
                inode.Pipe = opts.Pipe;
                break;
            default:
                throw new InvalidOperationException($"failed to create synthetic file of unrecognized type: {opts.Mode.FileType()}");
        }
        var child = new Dentry(inode)
        {
            Refs = 1, // held by parent.
        };
        return child;
    }
}

/// <summary>
/// The common part of gofer file descriptions (Go fileDescription). Go's
/// LockBSD and LockPOSIX overrides only log once; the port logs nothing.
/// </summary>
internal abstract partial class GoferFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    protected GoferFD(FileLocks locks) => InitLocks(locks);

    public Filesystem Filesystem() => (Filesystem)Vfsfd.Mount().Filesystem().Impl();

    public Dentry Dentry() => (Dentry)Vfsfd.Dentry().Impl();

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        Dentry d = Dentry();
        const uint validMask = Linux.STATX_MODE | Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_ATIME | Linux.STATX_MTIME | Linux.STATX_CTIME | Linux.STATX_SIZE | Linux.STATX_BLOCKS | Linux.STATX_BTIME;
        if (!d.Inode.CachedMetadataAuthoritative() && (opts.Mask & validMask) != 0 && opts.Sync != Linux.AT_STATX_DONT_SYNC)
        {
            // Use the special file's handle for the stat if available, for
            // the same reason UpdateMetadataLocked prefers open FDs.
            Errno err = this is SpecialFileFD sffd ? sffd.UpdateMetadata(ctx) : d.Inode.UpdateMetadata(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        d.StatTo(ref stat);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Filesystem fs = Filesystem();
        fs.RenameMu.RLock();
        try
        {
            return Dentry().SetStat(ctx, Auth.CredentialsFromContext(ctx), ref opts, Vfsfd.Mount());
        }
        finally
        {
            fs.RenameMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names)
    {
        Dentry d = Dentry();
        d.Fs.RenameMu.RLock();
        try
        {
            return d.ListXattr(ctx, size, out names);
        }
        finally
        {
            d.Fs.RenameMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value)
    {
        Dentry d = Dentry();
        d.Fs.RenameMu.RLock();
        try
        {
            return d.GetXattr(ctx, Auth.CredentialsFromContext(ctx), opts, out value);
        }
        finally
        {
            d.Fs.RenameMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        Dentry d = Dentry();
        d.Fs.RenameMu.RLock();
        try
        {
            return d.SetXattr(ctx, Auth.CredentialsFromContext(ctx), opts);
        }
        finally
        {
            d.Fs.RenameMu.RUnlock();
        }
    }

    /// <inheritdoc/>
    public override Errno RemoveXattr(IContext ctx, string name)
    {
        Dentry d = Dentry();
        d.Fs.RenameMu.RLock();
        try
        {
            return d.RemoveXattr(ctx, Auth.CredentialsFromContext(ctx), name);
        }
        finally
        {
            d.Fs.RenameMu.RUnlock();
        }
    }
}

/// <summary>A gofer directory file description (Go directoryFD).</summary>
internal sealed partial class DirectoryFD(FileLocks locks) : GoferFD(locks)
{
    private readonly SyncLock _mu = new();
    private long _off;
    private List<Dirent>? _dirents;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    // Go DirectoryFileDescriptionDefaultImpl.

    /// <inheritdoc/>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EISDIR;

    /// <inheritdoc/>
    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    /// <inheritdoc/>
    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        lock (_mu)
        {
            Dentry d = Dentry();
            if (_dirents is null)
            {
                Errno err = d.GetDirents(ctx, out List<Dirent>? ds);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _dirents = ds;
            }

            if (d.Inode.CachedMetadataAuthoritative())
            {
                d.TouchAtime(Vfsfd.Mount());
            }

            while (_off < _dirents!.Count)
            {
                Errno err = cb.Handle(_dirents[(int)_off]);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    if (offset == 0)
                    {
                        // Make the next IterDirents call GetDirents again.
                        _dirents = null;
                    }
                    _off = offset;
                    result = _off;
                    return Errno.NOERRNO;
                case Linux.SEEK_CUR:
                    offset += _off;
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    // Don't clear the dirents in this case, even if offset == 0.
                    _off = offset;
                    result = _off;
                    return Errno.NOERRNO;
                default:
                    return Errno.EINVAL;
            }
        }
    }

    /// <inheritdoc/>
    public override Errno Sync(IContext ctx, SyncOptions opts) => Dentry().SyncRemoteFile(ctx, opts.DataOnly);
}

internal sealed partial class Dentry
{
    /// <summary>
    /// Returns the directory's entries (Go dentry.getDirents).
    /// Preconditions: the dentry is a directory with a directoryFD.
    /// </summary>
    public Errno GetDirents(IContext ctx, out List<Dirent>? result)
    {
        result = null;
        // Read all entries while holding OpMu to exclude directory mutations;
        // 9P2000.L does not define readdir under concurrent mutation.
        // RenameMu is needed for Parent and must be locked before OpMu.
        Fs.RenameMu.RLock();
        try
        {
            OpMu.RLock();
            try
            {
                // ChildrenMu is held for the whole function, which also
                // serializes concurrent GetDirents calls.
                lock (ChildrenMu)
                {
                    if (Dirents is not null)
                    {
                        result = Dirents;
                        return Errno.NOERRNO;
                    }

                    // 9P2000.L's readdir may not return "." and "..", so
                    // generate them here.
                    Dentry parent = Fstree.ParentOrSelf(this);
                    var dirents = new List<Dirent>
                    {
                        new() { Name = ByteString.FromString("."), Type = Linux.DT_DIR, Ino = Inode.Ino, NextOff = 1 },
                        new() { Name = ByteString.FromString(".."), Type = (byte)(parent.Inode.Mode >> 12), Ino = parent.Inode.Ino, NextOff = 2 },
                    };
                    HashSet<ByteString>? realChildren = null;
                    if (!Inode.IsSynthetic())
                    {
                        if (SyntheticChildren != 0 && Fs.Opts.Interop == InteropMode.InteropModeShared)
                        {
                            // Record the real children so that synthetic
                            // children are not listed twice.
                            realChildren = new HashSet<ByteString>(Kernfs.NameComparer.Instance);
                        }
                        Inode.HandleMu.RLock();
                        Errno err;
                        try
                        {
                            if (!Inode.IsReadHandleOk())
                            {
                                // The calling directoryFD opened a readable handle.
                                throw new InvalidOperationException("gofer.dentry.getDirents called without a readable handle");
                            }
                            err = Inode.GetDirentsLocked(ctx, this, (name, key, dType) =>
                            {
                                dirents.Add(new Dirent
                                {
                                    Name = name,
                                    Ino = Fs.InoFromKey(key),
                                    NextOff = dirents.Count + 1,
                                    Type = dType,
                                });
                                realChildren?.Add(name);
                            });
                        }
                        finally
                        {
                            Inode.HandleMu.RUnlock();
                        }
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }

                    // Emit entries for synthetic children. Go walks the
                    // children map in random order; the port walks it in
                    // insertion order.
                    if (SyntheticChildren != 0 && Children is not null)
                    {
                        foreach (KeyValuePair<ByteString, Dentry?> kv in Children)
                        {
                            Dentry? child = kv.Value;
                            if (child is null || !child.Inode.IsSynthetic())
                            {
                                continue;
                            }
                            if (realChildren is not null && realChildren.Contains(kv.Key))
                            {
                                continue;
                            }
                            dirents.Add(new Dirent
                            {
                                Name = kv.Key,
                                Type = (byte)(child.Inode.Mode >> 12),
                                Ino = child.Inode.Ino,
                                NextOff = dirents.Count + 1,
                            });
                        }
                    }
                    // Cache dirents for future directoryFDs if permitted.
                    if (Inode.CachedMetadataAuthoritative())
                    {
                        Dirents = dirents;
                        ChildrenSet = new HashSet<ByteString>(dirents.Count, Kernfs.NameComparer.Instance);
                        foreach (Dirent de in dirents)
                        {
                            ChildrenSet.Add(de.Name);
                        }
                    }
                    result = dirents;
                    return Errno.NOERRNO;
                }
            }
            finally
            {
                OpMu.RUnlock();
            }
        }
        finally
        {
            Fs.RenameMu.RUnlock();
        }
    }
}
