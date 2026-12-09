// Port of pkg/sentry/fsimpl/devpts/external.go: replica nodes for terminals
// that devpts does not implement, such as host TTYs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>
/// A replica node for a terminal that devpts does not implement (Go
/// ExternalReplica). Opening it opens the terminal through its TTY
/// operations. The node holds no reference on the terminal: its owner calls
/// Remove when the terminal goes away, and OpenTTY must fail after that.
/// </summary>
public sealed partial class ExternalReplica : KInode, Host.ITTYNode
{
    private readonly RootInode _root;
    private readonly uint _n;
    private readonly TTY _tty;

    private ExternalReplica(RootInode root, uint n, TTY tty)
    {
        _root = root;
        _n = n;
        _tty = tty;
    }

    /// <summary>
    /// Creates a replica node for tty in the devpts filesystem whose root is
    /// vd, owned as if creds created a pty, and gives tty the node's device
    /// number (Go AddExternalReplica). Throws with Go's message when vd is not
    /// a devpts root.
    /// </summary>
    public static Errno AddExternalReplica(IContext ctx, VirtualDentry vd, Credentials creds, TTY tty, out ExternalReplica? replica)
    {
        replica = null;
        if (vd.Mount.Filesystem().Impl() is not DevptsFilesystem)
        {
            throw new VfsException($"{GoTypeName(vd.Mount.Filesystem().Impl())} is not a devpts filesystem", Errno.EINVAL);
        }
        if (vd.Dentry.Impl() is not KDentry kd || kd.Inode() is not RootInode root)
        {
            throw new VfsException("dentry is not the root of a devpts filesystem", Errno.EINVAL);
        }
        lock (root.Mu)
        {
            Errno err = root.AllocateIndexLocked(out uint idx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var er = new ExternalReplica(root, idx, tty);
            root.InitReplicaAttrs(ctx, er, creds, idx);
            tty.SetDeviceID(Linux.UNIX98_PTY_REPLICA_MAJOR, idx);
            root.Externals[idx] = er;
            replica = er;
            return Errno.NOERRNO;
        }
    }

    private static string GoTypeName(object o) => "*" + o.GetType().Name;

    /// <summary>The pty index of the node.</summary>
    public uint Index() => _n;

    /// <summary>Removes the node and clears the device number of its terminal (Go Remove).</summary>
    public void Remove(IContext ctx)
    {
        lock (_root.Mu)
        {
            if (_root.Externals.TryGetValue(_n, out var er) && er == this)
            {
                _root.Externals.Remove(_n);
                _tty.SetDeviceID(0, 0);
            }
        }
    }

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        Errno err = _tty.OpenTTY(ctx, rp.Mount(), d.VFSDentry(), opts, out fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (KernelT.TaskFromContext(ctx) is { } tsk && (opts.Flags & Linux.O_NOCTTY) == 0)
        {
            // Opening the node sets the controlling TTY when possible (tty_open).
            _ = tsk.ThreadGroup().SetControllingTTY(ctx, _tty, false, fd!.IsReadable());
        }
        return Errno.NOERRNO;
    }

    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name)
    {
        lock (_root.Mu)
        {
            return _root.Externals.TryGetValue(_n, out var er) && er == this;
        }
    }

    public override Errno Stat(IContext ctx, VfsFilesystem fs, StatOptions opts, out Statx stat)
    {
        Errno err = base.Stat(ctx, fs, opts, out stat);
        if (err != Errno.NOERRNO)
        {
            stat = default;
            return err;
        }
        stat.Blksize = 1024;
        stat.RdevMajor = Linux.UNIX98_PTY_REPLICA_MAJOR;
        stat.RdevMinor = _n;
        return Errno.NOERRNO;
    }

    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts)
    {
        if ((opts.Stat.Mask & Linux.STATX_SIZE) != 0)
        {
            return Errno.EINVAL;
        }
        return SetStatAttrs(ctx, fs, creds, opts);
    }

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = Vfs.Vfs.GenericStatFS(Linux.DEVPTS_SUPER_MAGIC);
        return Errno.NOERRNO;
    }
}
