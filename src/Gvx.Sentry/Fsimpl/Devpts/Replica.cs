// Port of pkg/sentry/fsimpl/devpts/replica.go and the replica half of
// vmin_xplat.go: POSIX VMIN and VTIME reads, and hangup after the master
// closes.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using Marshaller = Gvx.Marshalling.Marshaller;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;
using UnimplPkg = Gvx.Sentry.Unimpl.Unimpl;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

using Task = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>Package helpers shared by the replica and master files.</summary>
internal static class Replica
{
    /// <summary>The 0.1-second step of c_cc[VTIME], in nanoseconds (Go vtimeUnit).</summary>
    public const long VtimeUnit = 100_000_000;

    /// <summary>The events that wake a blocking replica read (Go replicaReadEvents).</summary>
    public const EventMask ReadEvents = EventMask.ReadableEvents | EventMask.EventHUp | EventMask.EventErr;

    /// <summary>Replica readiness after the master closes, as Linux hung_up_tty_poll (Go replicaHangupEvents).</summary>
    public const EventMask HangupEvents = EventMask.ReadableEvents | EventMask.WritableEvents | EventMask.EventErr | EventMask.EventHUp;

    /// <summary>The preadv2 flags replica reads accept (Go supportedReplicaReadFlags).</summary>
    public const uint SupportedReadFlags = (uint)(Linux.RWF_HIPRI | Linux.RWF_DSYNC | Linux.RWF_SYNC) | FsutilxPkg.RWFNoWait;

    /// <summary>Emits an unimplemented event for known but unsupported commands (Go maybeEmitUnimplementedEvent).</summary>
    public static void MaybeEmitUnimplementedEvent(IContext ctx, ulong sysno, uint cmd)
    {
        switch (cmd)
        {
            case Linux.TIOCSETD:
            case Linux.TIOCSBRK:
            case Linux.TIOCCBRK:
            case Linux.TCSBRKP:
            case Linux.TIOCSTI:
            case Linux.TIOCCONS:
            case Linux.FIONBIO:
            case Linux.TIOCEXCL:
            case Linux.TIOCNXCL:
            case Linux.TIOCGEXCL:
            case Linux.TIOCGETD:
            case Linux.TIOCVHANGUP:
            case Linux.TIOCGDEV:
            case Linux.TIOCMGET:
            case Linux.TIOCMSET:
            case Linux.TIOCMBIC:
            case Linux.TIOCMBIS:
            case Linux.TIOCGICOUNT:
            case Linux.TIOCSSERIAL:
                UnimplPkg.EmitUnimplementedEvent(ctx, sysno);
                break;
        }
    }

    /// <summary>The byte count that completes a noncanonical read (Go nonCanonTarget).</summary>
    public static long NonCanonTarget(byte vmin, long reqBytes)
    {
        if (vmin == 0)
        {
            return 1;
        }
        return Math.Min(Math.Min(vmin, reqBytes), LineDiscipline.NonCanonMaxBytes);
    }
}

/// <summary>The inode of the replica end (Go replicaInode).</summary>
internal sealed partial class ReplicaInode(RootInode root, Terminal t) : KInode
{
    internal readonly FileLocks Locks = new();

    /// <summary>The devpts root.</summary>
    internal readonly RootInode Root = root;

    /// <summary>The connected terminal.</summary>
    internal readonly Terminal T = t;

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd) =>
        T.OpenTTY(ctx, rp.Mount(), d.VFSDentry(), opts, out fd);

    /// <summary>Valid while the replica exists.</summary>
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name)
    {
        lock (Root.Mu)
        {
            return Root.Replicas.ContainsKey(T.N);
        }
    }

    /// <summary>Whether the master end closed (Go hungUp).</summary>
    internal bool HungUp()
    {
        lock (Root.Mu)
        {
            return !Root.Replicas.ContainsKey(T.N);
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
        stat.RdevMinor = T.N;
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

/// <summary>A file description of the replica end (Go replicaFileDescription).</summary>
internal sealed partial class ReplicaFileDescription(ReplicaInode inode) : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();
    internal readonly ReplicaInode Inode = inode;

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

    private LineDiscipline Ld => Inode.T.Ld;

    public override void Release(IContext ctx) => Ld.ReplicaClose();

    public override Errno EventRegister(Entry e)
    {
        Ld.ReplicaWaiter.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => Ld.ReplicaWaiter.EventUnregister(e);

    /// <summary>Hangup events once the master closes (Go readinessReplica).</summary>
    public override EventMask Readiness(EventMask mask) => Inode.HungUp() ? Replica.HangupEvents : Ld.ReplicaReadiness();

    public override bool Epollable() => true;

    /// <summary>Writes the output queue, or fails with EIO after hangup (Go writeReplica).</summary>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        if (Inode.HungUp())
        {
            n = 0;
            return Errno.EIO;
        }
        return Ld.OutputQueueWrite(ctx, src, out n);
    }

    // Wakes blocked replica readers after a successful TCSETS (Go finishReplicaTermios).
    private Errno FinishTermios(Errno err)
    {
        if (err == Errno.NOERRNO)
        {
            Ld.ReplicaWaiter.Notify(EventMask.ReadableEvents);
        }
        return err;
    }

    private bool InodeValid(IContext ctx) => Inode.Valid(ctx, null!, default);

    /// <summary>Reads in canonical mode or POSIX VMIN and VTIME mode (Go readReplica).</summary>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if ((opts.Flags & ~Replica.SupportedReadFlags) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        long origCount = dst.NumBytes;
        if (origCount == 0)
        {
            return Errno.NOERRNO;
        }
        bool statusNonblock = (Vfsfd.StatusFlags() & Linux.O_NONBLOCK) != 0;
        bool nowait = (opts.Flags & FsutilxPkg.RWFNoWait) != 0;

        Errno err = Ld.ReadInputOnce(ctx, dst, out long got, out bool canon, out byte vmin, out byte vtime);
        if (canon)
        {
            if (err == Errno.NOERRNO)
            {
                n = got;
                return Errno.NOERRNO;
            }
            if (err != Errno.EAGAIN)
            {
                return err;
            }
            if (!InodeValid(ctx))
            {
                return Errno.NOERRNO;
            }
            return Errno.EAGAIN;
        }

        if (err != Errno.NOERRNO && err != Errno.EAGAIN)
        {
            return err;
        }

        // POSIX noncanonical case D (VMIN == 0, VTIME == 0) polls.
        if (vmin == 0 && vtime == 0)
        {
            n = got;
            return Errno.NOERRNO;
        }

        long target = Replica.NonCanonTarget(vmin, origCount);
        if (got >= target)
        {
            n = got;
            return Errno.NOERRNO;
        }
        if (nowait || statusNonblock)
        {
            if (got > 0)
            {
                n = got;
                return Errno.NOERRNO;
            }
            if (!InodeValid(ctx))
            {
                return Errno.NOERRNO;
            }
            return Errno.EAGAIN;
        }
        if (!InodeValid(ctx))
        {
            n = got;
            return Errno.NOERRNO;
        }
        return ReadNonCanonSlow(ctx, dst.DropFirst(got), origCount, got, vmin, vtime, out n);
    }

    // Waits for more bytes or VTIME expiry in cases A, B, and C (Go readNonCanonSlow).
    private Errno ReadNonCanonSlow(IContext ctx, IOSequence dst, long origCount, long total, byte vmin, byte vtime, out long n)
    {
        bool haveTimeout = false;
        long remaining = 0;
        if ((vmin == 0 && vtime > 0) || (total > 0 && vtime > 0))
        {
            haveTimeout = true;
            remaining = vtime * Replica.VtimeUnit;
        }

        var w = Entry.NewChannelEntry(Replica.ReadEvents, out var ch);
        Ld.ReplicaWaiter.EventRegister(w);
        try
        {
            while (true)
            {
                Errno err = Ld.ReadInputOnce(ctx, dst, out long got, out bool canon, out byte curMin, out byte curTime);
                if (got > 0)
                {
                    total += got;
                    dst = dst.DropFirst(got);
                    if (canon || (curMin == 0 && curTime == 0))
                    {
                        n = total;
                        return Errno.NOERRNO;
                    }
                    if (total >= Replica.NonCanonTarget(curMin, origCount) || dst.NumBytes == 0)
                    {
                        n = total;
                        return Errno.NOERRNO;
                    }
                    if (curTime > 0)
                    {
                        haveTimeout = true;
                        remaining = curTime * Replica.VtimeUnit;
                    }
                    else
                    {
                        haveTimeout = false;
                    }
                    continue;
                }
                if (err != Errno.NOERRNO && err != Errno.EAGAIN)
                {
                    n = total;
                    return total > 0 ? Errno.NOERRNO : err;
                }
                if (!InodeValid(ctx))
                {
                    n = total;
                    return Errno.NOERRNO;
                }
                if (canon)
                {
                    n = total;
                    return total > 0 ? Errno.NOERRNO : Errno.EAGAIN;
                }
                if (curMin == 0)
                {
                    if (total > 0 || curTime == 0)
                    {
                        n = total;
                        return Errno.NOERRNO;
                    }
                    if (!haveTimeout)
                    {
                        haveTimeout = true;
                        remaining = curTime * Replica.VtimeUnit;
                    }
                }
                else
                {
                    if (total >= Replica.NonCanonTarget(curMin, origCount))
                    {
                        n = total;
                        return Errno.NOERRNO;
                    }
                    if (curTime == 0 || total == 0)
                    {
                        haveTimeout = false;
                    }
                    else if (!haveTimeout)
                    {
                        haveTimeout = true;
                        remaining = curTime * Replica.VtimeUnit;
                    }
                }
                if (haveTimeout && remaining <= 0)
                {
                    n = total;
                    return Errno.NOERRNO;
                }

                Errno berr = ctx.BlockWithTimeout(ch, haveTimeout, remaining, out long rem);
                if (berr != Errno.NOERRNO)
                {
                    if (haveTimeout && berr != Errno.EINTR && (berr == Errno.ETIMEDOUT || rem == 0))
                    {
                        Errno rerr = Ld.ReadInputOnce(ctx, dst, out long last, out _, out _, out _);
                        if (last > 0)
                        {
                            n = total + last;
                            return Errno.NOERRNO;
                        }
                        if (rerr != Errno.NOERRNO && rerr != Errno.EAGAIN && total == 0)
                        {
                            n = 0;
                            return rerr;
                        }
                        n = total;
                        return Errno.NOERRNO;
                    }
                    n = total;
                    if (total > 0)
                    {
                        return Errno.NOERRNO;
                    }
                    return Errno.EINTR;
                }
                remaining = rem;
            }
        }
        finally
        {
            Ld.ReplicaWaiter.EventUnregister(w);
        }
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
        TTY tty = Inode.T.ReplicaKTTY;
        uint cmd = args[1].Uint();
        switch (cmd)
        {
            case Linux.FIONREAD: // == TIOCINQ
                return Ld.InputQueueReadSize(t, args);
            case Linux.TCGETS:
                return Ld.GetTermios(t, args);
            case Linux.TCGETS2:
                return Ld.GetTermios2(t, args);
            case Linux.TCSETS:
            case Linux.TCSETSW:
                // Draining output is a no-op for PTYs.
                return FinishTermios(Ld.SetTermios(t, args, false));
            case Linux.TCSETSF:
                // Pending input is discarded.
                return FinishTermios(Ld.SetTermios(t, args, true));
            case Linux.TCSETS2:
            case Linux.TCSETSW2:
                return FinishTermios(Ld.SetTermios2(t, args, false));
            case Linux.TCSETSF2:
                return FinishTermios(Ld.SetTermios2(t, args, true));
            case Linux.TCSBRK:
                return Errno.NOERRNO;
            case Linux.TCFLSH:
                return Ld.TcFlush(PtyEndpoint.Replica, args[2].Uint());
            case Linux.TIOCGPTN:
                {
                    uint n = Inode.T.N;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in n);
                }
            case Linux.TIOCGWINSZ:
                return Ld.WindowSize(t, args);
            case Linux.TIOCSWINSZ:
                return Ld.SetWindowSize(t, args);
            case Linux.TIOCSCTTY:
                return t.ThreadGroup().SetControllingTTY(ctx, tty, args[2].Int() == 1, Vfsfd.IsReadable());
            case Linux.TIOCNOTTY:
                return t.ThreadGroup().ReleaseControllingTTY(ctx, tty);
            case Linux.TIOCGPGRP:
                {
                    Errno err = t.ThreadGroup().ForegroundProcessGroupID(tty, out ProcessGroupID pgid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int ret = pgid.Value;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in ret);
                }
            case Linux.TIOCSPGRP:
                {
                    Errno err = Marshaller.CopyIn(t, args[2].Pointer(), out int pgid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    return t.ThreadGroup().SetForegroundProcessGroupID(ctx, tty, new ProcessGroupID(pgid));
                }
            case Linux.TIOCGSID:
                {
                    // The replica must be the caller's controlling terminal.
                    Errno err = t.ThreadGroup().SessionID(tty, true, out SessionID sid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    int ret = sid.Value;
                    return Marshaller.CopyOut(t, args[2].Pointer(), in ret);
                }
            default:
                Replica.MaybeEmitUnimplementedEvent(ctx, sysno, cmd);
                return Errno.ENOTTY;
        }
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts)
    {
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        return Inode.SetStat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), creds, opts);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat) =>
        Inode.Stat(ctx, Vfsfd.VirtualDentry().Mount.Filesystem(), opts, out stat);
}
