// Port of pkg/sentry/fsimpl/sockfs/sockfs.go: the filesystem behind
// anonymous sockets.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Sockfs;

/// <summary>Package-level functions of sockfs.</summary>
public static class Sockfs
{
    /// <summary>
    /// Sets up and returns a new sockfs filesystem (Go NewFilesystem).
    /// There should be one instance, backing a global socket mount.
    /// </summary>
    public static Errno NewFilesystem(VirtualFilesystem vfsObj, out VfsFilesystem? fs)
    {
        fs = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var sfs = new SockfsFilesystem(devMinor);
        sfs.VFSFilesystem().Init(vfsObj, SockfsFilesystemType.Instance, sfs);
        fs = sfs.VFSFilesystem();
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns a new sockfs dentry with one reference (Go NewDentry).
    /// mnt.Filesystem() must come from NewFilesystem.
    /// </summary>
    public static VfsDentry NewDentry(IContext ctx, Mount mnt)
    {
        var fs = (SockfsFilesystem)mnt.Filesystem().Impl();
        // The file mode matches net/socket.c:sock_alloc.
        var filemode = new FileMode((ushort)(Linux.S_IFSOCK | 0x1FF /* 0777 */));
        var i = new SockfsInode();
        i.InitAttrs(ctx, Auth.CredentialsFromContext(ctx), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), filemode);
        var d = new KDentry();
        d.Init(fs, i);
        return d.VFSDentry();
    }
}

internal sealed partial class SockfsFilesystemType : IFilesystemType
{
    public static readonly SockfsFilesystemType Instance = new();

    // Registering sockfs is unnecessary, except that it would then show up
    // in /proc/filesystems. That is a minor difference from Linux.
    public string Name() => "sockfs";

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root) =>
        throw new InvalidOperationException("sockfs.filesystemType.GetFilesystem should never be called");
}

internal sealed partial class SockfsFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        KInode inode = ((KDentry)vd.Dentry.Impl()).Inode();
        b.PrependComponent(Encoding.UTF8.GetBytes(string.Create(CultureInfo.InvariantCulture, $"socket:[{inode.Ino()}]")));
        return VfsFns.PrependPathSyntheticError;
    }

    public override string MountOptions() => "";
}

/// <summary>A socket inode (Go sockfs.inode): anonymous, not a directory, with no-op references.</summary>
internal sealed partial class SockfsInode : KInode
{
    public override bool Anonymous() => true;

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        return Errno.ENXIO;
    }

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.SOCKFS_MAGIC);
        return Errno.NOERRNO;
    }
}
