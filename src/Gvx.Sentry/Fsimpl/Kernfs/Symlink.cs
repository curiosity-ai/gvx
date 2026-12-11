// Port of pkg/sentry/fsimpl/kernfs/symlink.go and the InodeSymlink helper of
// inode_impl_util.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>A symlink inode with an immutable target (Go StaticSymlink).</summary>
public partial class StaticSymlink : Inode
{
    private ByteString _target;

    /// <summary>Creates a symlink pointing to target.</summary>
    public static StaticSymlink NewStaticSymlink(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, ByteString target)
    {
        var inode = new StaticSymlink();
        inode.Init(ctx, creds, devMajor, devMinor, ino, target);
        return inode;
    }

    /// <summary>Initializes the symlink.</summary>
    public void Init(IContext ctx, Credentials creds, uint devMajor, uint devMinor, ulong ino, ByteString target)
    {
        _target = target;
        InitAttrs(ctx, creds, devMajor, devMinor, ino, new FileMode((ushort)(Linux.ModeSymlink | 0x1FF /* 0777 */)));
    }

    /// <summary>Symlinks cannot be opened (Go InodeSymlink.Open).</summary>
    public override Errno Open(IContext ctx, ResolvingPath rp, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        return Errno.ELOOP;
    }

    /// <inheritdoc/>
    public override Errno Readlink(IContext ctx, Mount mnt, out ByteString target)
    {
        target = _target;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = default;
        target = _target;
        return Errno.NOERRNO;
    }

    /// <summary>Symlink attributes cannot be changed.</summary>
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => Errno.EPERM;
}
