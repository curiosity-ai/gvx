// Port of pkg/sentry/fsimpl/kernfs/synthetic_directory.go and
// synthetic_directory_refs.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Sentry.Fsimpl.Kernfs;

/// <summary>A directory created by MkdirAt with ForSyntheticMountpoint (Go syntheticDirectory).</summary>
internal sealed class SyntheticDirectory : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    public static SyntheticDirectory New(IContext ctx, Credentials creds, FileMode perm)
    {
        if ((perm.Value & ~Linux.PermissionsMask) != 0)
        {
            throw new InvalidOperationException($"perm contains non-permission bits: 0{Convert.ToString(perm.Value, 8)}");
        }
        var dir = new SyntheticDirectory();
        dir._refs.InitRefs(dir);
        dir.InitAttrs(ctx, creds, 0, 0, 0, new FileMode((ushort)(Linux.S_IFDIR | perm.Value)));
        dir.Children.Init(new OrderedChildrenOptions { Writable = true });
        return dir;
    }

    public long ReadRefs() => _refs.ReadRefs();

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public override Errno Open(IContext ctx, ResolvingPath rp, Dentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts, default, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out Inode? inode)
    {
        inode = null;
        if (!opts.ForSyntheticMountpoint)
        {
            return Errno.EPERM;
        }
        SyntheticDirectory subdir = New(ctx, Auth.CredentialsFromContext(ctx), new FileMode((ushort)(opts.Mode.Value & Linux.PermissionsMask)));
        Errno err = Children.Insert(name, subdir);
        if (err != Errno.NOERRNO)
        {
            subdir.DecRef(ctx);
            return err;
        }
        TouchCMtime(ctx);
        inode = subdir;
        return Errno.NOERRNO;
    }

    // Redundant, since Lookup never creates these inodes and they are always
    // valid; they are not temporary and leave only by RmDir.
    public override bool Keep() => true;

    public string RefType() => "kernfs.syntheticDirectory";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}
