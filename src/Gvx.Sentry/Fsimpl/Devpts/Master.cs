// Port of pkg/sentry/fsimpl/devpts/master.go and the master half of
// vmin_xplat.go.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using Marshaller = Gvx.Marshalling.Marshaller;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using UnimplPkg = Gvx.Sentry.Unimpl.Unimpl;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

using Task = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>The inode of the master end, ptmx (Go masterInode).</summary>
internal sealed partial class MasterInode(RootInode root) : KInode
{
    internal readonly FileLocks Locks = new();

    // The devpts root.
    internal readonly RootInode Root = root;

    /// <summary>Opening ptmx allocates a terminal (Go Open).</summary>
    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = Root.AllocateTerminal(ctx, rp.Credentials(), out Terminal? t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var mfd = new MasterFileDescription(this, t!);
        err = mfd.Init(opts.Flags, rp.Credentials(), rp.Mount(), d.VFSDentry());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = mfd.Vfsfd;
        return Errno.NOERRNO;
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
        stat.RdevMajor = Linux.TTYAUX_MAJOR;
        stat.RdevMinor = Linux.PTMX_MINOR;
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

/// <summary>A file description of the master end (Go masterFileDescription).</summary>
internal sealed partial class MasterFileDescription(MasterInode inode, Terminal t) : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    internal readonly MasterInode Inode = inode;
    internal readonly Terminal T = t;

    public Errno Init(uint flags, Credentials creds, Mount mnt, Dentry d)
    {
        InitLocks(Inode.Locks);
        return Vfsfd.Init(this, flags, creds, mnt, d, new FileDescriptionOptions
        {
            DenyPRead = true,
            DenyPWrite = true,
            SpecialFile = true,
        });
    }

    /// <summary>Closes the master end and wakes every replica waiter (Go Release and releaseMaster).</summary>
    public override void Release(IContext ctx)
    {
        Inode.Root.MasterClose(ctx, T);
        T.Ld.ReplicaWaiter.Notify(Replica.HangupEvents);
    }

    public override Errno EventRegister(Entry e)
    {
        T.Ld.MasterWaiter.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => T.Ld.MasterWaiter.EventUnregister(e);

    public override EventMask Readiness(EventMask mask) => T.Ld.MasterReadiness();

    public override bool Epollable() => true;

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) => T.Ld.OutputQueueRead(ctx, dst, out n);

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n) => T.Ld.InputQueueWrite(ctx, src, out n);

    // Wakes blocked replica readers after a successful TCSETS (Go finishMasterTermios).
    private Errno FinishTermios(Errno err)
    {
        if (err == Errno.NOERRNO)
        {
            T.Ld.ReplicaWaiter.Notify(EventMask.ReadableEvents);
        }
        return err;
    }

    public override Errno Ioctl(IContext ctx, IIO io, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        var t = KernelT.TaskFromContext(ctx);
        if (t is null)
        {
            // ioctl(2) may only be called from a task goroutine.
            return Errno.ENOTTY;
        }
        uint cmd = args[1].Uint();
        switch (cmd)
        {
            case Linux.FIONREAD: // == TIOCINQ
                return T.Ld.OutputQueueReadSize(t, args);
            case Linux.TCGETS:
                // TCGETS on the master returns the replica's termios.
                return T.Ld.GetTermios(t, args);
            case Linux.TCGETS2:
                return T.Ld.GetTermios2(t, args);
            case Linux.TCSETS:
            case Linux.TCSETSW:
                // Draining output is a no-op for PTYs.
                return FinishTermios(T.Ld.SetTermios(t, args, false));
            case Linux.TCSETSF:
                return FinishTermios(T.Ld.SetTermios(t, args, true));
            case Linux.TCSETS2:
            case Linux.TCSETSW2:
                return FinishTermios(T.Ld.SetTermios2(t, args, false));
            case Linux.TCSETSF2:
                return FinishTermios(T.Ld.SetTermios2(t, args, true));
            case Linux.TCSBRK:
                // tcdrain and break are no-ops for ptys.
                return Errno.NOERRNO;
            case Linux.TCFLSH:
                return T.Ld.TcFlush(PtyEndpoint.Master, args[2].Uint());
            case Linux.TIOCGPTN:
                {
                    uint n = T.N;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in n);
                }
            case Linux.TIOCSPTLCK:
                // Pretend to implement pty locking.
                return Errno.NOERRNO;
            case Linux.TIOCGWINSZ:
                return T.Ld.WindowSize(t, args);
            case Linux.TIOCSWINSZ:
                return T.Ld.SetWindowSize(t, args);
            case Linux.TIOCSCTTY:
                // Make the replica the controlling terminal of the caller.
                return t.ThreadGroup().SetControllingTTY(ctx, T.ReplicaKTTY, args[2].Int() == 1, Vfsfd.IsReadable());
            case Linux.TIOCNOTTY:
                // Linux compares the caller's controlling TTY with the master
                // TTY struct, so TIOCNOTTY on a master fails.
                return Errno.ENOTTY;
            case Linux.TIOCGPGRP:
                {
                    int ret = ForegroundProcessGroupID(t).Value;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in ret);
                }
            case Linux.TIOCSPGRP:
                {
                    Errno err = Marshaller.CopyIn(t, args[2].Pointer(), out int pgid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return t.ThreadGroup().SetForegroundProcessGroupID(ctx, T.ReplicaKTTY, new ProcessGroupID(pgid));
                }
            case Linux.TIOCGSID:
                {
                    // On the master, TIOCGSID returns the replica's session
                    // and does not require the caller to be in it.
                    Errno err = t.ThreadGroup().SessionID(T.ReplicaKTTY, false, out SessionID sid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int ret = sid.Value;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in ret);
                }
            case Linux.TIOCPKT:
                {
                    Errno err = Marshaller.CopyIn(t, args[2].Pointer(), out int mode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    T.Ld.SetPacketMode(mode);
                    return Errno.NOERRNO;
                }
            case Linux.TIOCGPKT:
                {
                    int mode = T.Ld.GetPacketMode();
                    return Marshaller.CopyOut(t, args[2].Pointer(), in mode);
                }
            case Linux.TIOCGPTPEER:
                return OpenPeer(t, args[2].Uint(), out result);
            default:
                Replica.MaybeEmitUnimplementedEvent(ctx, sysno, cmd);
                return Errno.ENOTTY;
        }
    }

    // Opens the replica as a new fd of t (TIOCGPTPEER).
    private Errno OpenPeer(Task t, uint flags, out ulong result)
    {
        result = 0;
        Mount masterMnt = Vfsfd.Mount();
        // devpts files are always in kernfs mounts, but check anyway.
        if (masterMnt.Root().Impl() is not KDentry)
        {
            return Errno.EINVAL;
        }
        // Look the replica up. devpts is not writable, so userspace cannot
        // replace the file. GetDentryAt plus OpenTTY skips the DAC checks
        // that TIOCGPTPEER exists in part to skip.
        var rootVD = new VirtualDentry(masterMnt, masterMnt.Root());
        var pop = new PathOperation
        {
            Root = rootVD,
            Start = rootVD,
            Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(T.N.ToString(CultureInfo.InvariantCulture))),
        };
        Errno err = t.Kernel().VFS().GetDentryAt(t, t.Credentials(), ref pop, new GetDentryOptions(), out VirtualDentry replicaD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // Landlock does not check this open, so a restricted task may not use it.
            if (t.Credentials().LandlockDomain is not null)
            {
                return Errno.EACCES;
            }
            err = T.OpenTTY(t, masterMnt, replicaD.Dentry, new OpenOptions { Flags = flags & ~(uint)Linux.O_CLOEXEC }, out FileDescription? replica);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = t.NewFDFrom(0, replica!, new FDFlags((flags & Linux.O_CLOEXEC) != 0), out int fd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                result = (ulong)(long)fd;
                return Errno.NOERRNO;
            }
            finally
            {
                replica!.DecRef(t);
            }
        }
        finally
        {
            replicaD.DecRef(t);
        }
    }

    // The foreground process group ID of the replica session (Go masterForegroundProcessGroupID).
    private ProcessGroupID ForegroundProcessGroupID(Task t)
    {
        if (T.ReplicaKTTY.ThreadGroup() is { } ttyTG &&
            ttyTG.ForegroundProcessGroup(T.ReplicaKTTY, out ProcessGroup? fg) == Errno.NOERRNO && fg is not null)
        {
            return t.PIDNamespace().IDOfProcessGroup(fg);
        }
        return default;
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        return Inode.SetStat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), creds, opts);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        Inode.Stat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);
}
