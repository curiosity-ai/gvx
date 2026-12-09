// Port of pkg/sentry/fsimpl/kernfs/fd_impl_util.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>The SEEK_END behavior of directory FDs (Go SeekEndConfig).</summary>
public enum SeekEndConfig : long
{
    /// <summary>The end is after the final static entry. The default.</summary>
    SeekEndStaticEntries = 0,

    /// <summary>The end is at offset 0.</summary>
    SeekEndZero = 1,
}

/// <summary>Configuration for GenericDirectoryFD (Go GenericDirectoryFDOptions).</summary>
public struct GenericDirectoryFDOptions
{
    public SeekEndConfig SeekEnd;
}

/// <summary>
/// A file description for a directory inode whose children live in
/// OrderedChildren (Go GenericDirectoryFD). IterDirents holds the FD lock
/// throughout and the children lock while visiting children; its callback
/// must not seek or iterate this FD or touch the same children.
/// </summary>
public partial class GenericDirectoryFD : DirectoryFileDescriptionImpl
{
    private static readonly ByteString s_dot = ByteString.FromString(".");
    private static readonly ByteString s_dotDot = ByteString.FromString("..");

    private readonly FileDescription _vfsfd = new();
    private SeekEndConfig _seekEnd;
    private OrderedChildren _children = null!;

    private readonly System.Threading.Lock _mu = new();

    // _off is the current directory offset. Protected by _mu.
    private long _off;

    /// <summary>Creates a GenericDirectoryFD on d.</summary>
    public static Errno NewGenericDirectoryFD(Mount m, Dentry d, Credentials creds, OrderedChildren children, FileLocks locks, in OpenOptions opts, GenericDirectoryFDOptions fdOpts, out GenericDirectoryFD? fd)
    {
        fd = null;
        var gfd = new GenericDirectoryFD();
        Errno err = gfd.Init(children, locks, opts, fdOpts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = gfd._vfsfd.Init(gfd, opts.Flags, creds, m, d.VFSDentry(), default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Initializes the FD for a derived class, which must then initialize
    /// VFSFileDescription() with itself as the implementation.
    /// </summary>
    public Errno Init(OrderedChildren children, FileLocks locks, in OpenOptions opts, GenericDirectoryFDOptions fdOpts)
    {
        if ((VfsFns.AccessTypesForOpenFlags(opts) & AccessTypes.MayWrite) != 0)
        {
            // Directories cannot be opened for writing.
            return Errno.EISDIR;
        }
        InitLocks(locks);
        _seekEnd = fdOpts.SeekEnd;
        _children = children;
        return Errno.NOERRNO;
    }

    /// <summary>The vfs file description of this FD.</summary>
    public FileDescription VFSFileDescription() => _vfsfd;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    private VfsFilesystem FilesystemOf() => _vfsfd.VirtualDentry().Mount.Filesystem();

    private Dentry DentryOf() => (Dentry)_vfsfd.Dentry().Impl();

    private Inode InodeOf() => DentryOf().Inode();

    /// <inheritdoc/>
    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        lock (_mu)
        {
            var opts = new StatOptions { Mask = Linux.STATX_INO };
            Errno err;
            // Handle ".".
            if (_off == 0)
            {
                err = InodeOf().Stat(ctx, FilesystemOf(), opts, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = cb.Handle(new Dirent { Name = s_dot, Type = Linux.DT_DIR, Ino = stat.Ino, NextOff = 1 });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }

            // Handle "..".
            if (_off == 1)
            {
                Inode parentInode = Fstree.ParentOrSelf(DentryOf()).Inode();
                err = parentInode.Stat(ctx, FilesystemOf(), opts, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = cb.Handle(new Dirent { Name = s_dotDot, Type = new Abi.FileMode(stat.Mode).DirentType(), Ino = stat.Ino, NextOff = 2 });
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }

            // Handle static children.
            _children.Mu.RLock();
            try
            {
                // _off counts "." and "..", which the children do not track.
                long childIdx = _off - 2;
                for (Slot? it = _children.NthLocked(childIdx); it is not null; it = it.Next)
                {
                    err = it.Inode.Stat(ctx, FilesystemOf(), opts, out Statx stat);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = cb.Handle(new Dirent { Name = it.Name, Type = new Abi.FileMode(stat.Mode).DirentType(), Ino = stat.Ino, NextOff = _off + 1 });
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    _off++;
                }

                long relOffset = _off - _children.CountLocked() - 2;
                err = InodeOf().IterDirents(ctx, _vfsfd.Mount(), cb, _off, relOffset, out long newOff);
                _off = newOff;
                return err;
            }
            finally
            {
                _children.Mu.RUnlock();
            }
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
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                case Linux.SEEK_END:
                    switch (_seekEnd)
                    {
                        case SeekEndConfig.SeekEndStaticEntries:
                            _children.Mu.RLock();
                            offset += _children.CountLocked();
                            offset += 2; // "." and ".." are not tracked in the children.
                            _children.Mu.RUnlock();
                            break;
                        case SeekEndConfig.SeekEndZero:
                            break;
                        default:
                            throw new InvalidOperationException($"Invalid GenericDirectoryFD.seekEnd = {(long)_seekEnd}");
                    }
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

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) => InodeOf().Stat(ctx, FilesystemOf(), opts, out stat);

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) =>
        InodeOf().SetStat(ctx, FilesystemOf(), Auth.CredentialsFromContext(ctx), opts);
}
