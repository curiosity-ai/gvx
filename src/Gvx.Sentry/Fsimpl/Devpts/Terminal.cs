// Port of pkg/sentry/fsimpl/devpts/terminal.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using KernelT = Gvx.Sentry.Kernel.Kernel;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>A pseudoterminal (Go Terminal). It implements the kernel TTY operations.</summary>
public sealed partial class Terminal : ITTYOperations
{
    /// <summary>The terminal index. Immutable.</summary>
    internal readonly uint N;

    // The devpts root of the terminal. Immutable.
    internal readonly RootInode Root;

    // The line discipline. Immutable once set by RootInode.AllocateTerminal.
    internal LineDiscipline Ld = null!;

    /// <summary>The controlling process of the master end. Immutable.</summary>
    internal TTY MasterKTTY = null!;

    /// <summary>The controlling process of the replica end. Immutable.</summary>
    internal TTY ReplicaKTTY = null!;

    internal Terminal(uint n, RootInode root)
    {
        N = n;
        Root = root;
    }

    /// <summary>
    /// A devpts terminal lives as long as its master file description and the
    /// root's replica map, not by reference count.
    /// </summary>
    public void IncRef()
    {
    }

    /// <inheritdoc/>
    public void DecRef(IContext ctx)
    {
    }

    /// <summary>Opens the replica end (Go OpenTTY).</summary>
    public Errno OpenTTY(IContext ctx, Mount mnt, Dentry vfsd, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        var tsk = KernelT.TaskFromContext(ctx);
        if (tsk is null)
        {
            return Errno.EIO;
        }
        ReplicaInode? ri;
        lock (Root.Mu)
        {
            Root.Replicas.TryGetValue(ReplicaKTTY.Index(), out ri);
        }
        if (ri is null)
        {
            return Errno.EIO;
        }
        var rfd = new ReplicaFileDescription(ri);
        Errno err = rfd.Init(opts.Flags, tsk.Credentials(), mnt, vfsd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((opts.Flags & Linux.O_NOCTTY) == 0)
        {
            // Opening a replica sets the controlling TTY when possible; an
            // error means it cannot, and is ignored (Linux tty_open).
            _ = tsk.ThreadGroup().SetControllingTTY(ctx, ReplicaKTTY, false, rfd.Vfsfd.IsReadable());
        }
        ri.T.Ld.ReplicaOpen();
        fd = rfd.Vfsfd;
        return Errno.NOERRNO;
    }
}
