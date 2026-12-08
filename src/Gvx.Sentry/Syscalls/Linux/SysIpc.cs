// Port of pkg/sentry/syscalls/linux/sys_shm.go, sys_msgqueue.go,
// sys_sem.go, and sys_mq.go. POSIX queue names are strings in the C#
// mq registry; they are decoded as UTF-8.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Shm;
using static Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;
using KTask = Gvx.Sentry.Kernel.Task;
using MqAccess = Gvx.Sentry.Kernel.Mq.AccessType;
using MqOpenOpts = Gvx.Sentry.Kernel.Mq.OpenOpts;
using MqPkg = Gvx.Sentry.Kernel.Mq.Mq;
using MsgqMessage = Gvx.Sentry.Kernel.Msgqueue.Message;
using SemSet = Gvx.Sentry.Kernel.Semaphore.Set;
using SemidDS = Gvx.Abi.Amd64.SemidDS;
using ShmSeg = Gvx.Sentry.Kernel.Shm.Shm;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // sys_shm.go.

    /// <summary>shmget(2).</summary>
    public static Errno Shmget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int key = args[0].Int();
        ulong size = args[1].SizeT();
        int flag = args[2].Int();
        bool priv = key == IPC_PRIVATE;
        bool create = (flag & IPC_CREAT) == IPC_CREAT;
        bool exclusive = (flag & IPC_EXCL) == IPC_EXCL;
        var mode = new FileMode((ushort)(flag & 0x1ff));
        int pid = t.ThreadGroup().ID().Value;
        var err = t.IPCNamespace()!.ShmRegistry().FindOrCreate(t, pid, key, size, mode, priv, create, exclusive, out var segment);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)(long)segment!.ID();
        segment.DecRef(t);
        return Errno.NOERRNO;
    }

    private static ShmSeg? FindSegment(KTask t, int id) => t.IPCNamespace()!.ShmRegistry().FindByID(id);

    /// <summary>shmat(2).</summary>
    public static Errno Shmat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flag = args[2].Int();
        var segment = FindSegment(t, args[0].Int());
        if (segment is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            var err = segment.ConfigureAttach(t, args[1].Pointer(), new AttachOpts(
                (flag & SHM_EXEC) == SHM_EXEC, (flag & SHM_RDONLY) == SHM_RDONLY, (flag & SHM_REMAP) == SHM_REMAP), out var opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.MemoryManager()!.MMap(t, opts!, out var addr);
            rval = addr.Value;
            return err;
        }
        finally
        {
            segment.DecRef(t);
        }
    }

    /// <summary>shmdt(2).</summary>
    public static Errno Shmdt(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.MemoryManager()!.DetachShm(t, args[0].Pointer()));

    /// <summary>shmctl(2).</summary>
    public static Errno Shmctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int id = args[0].Int();
        int cmd = args[1].Int();
        var buf = args[2].Pointer();
        var r = t.IPCNamespace()!.ShmRegistry();
        switch (cmd)
        {
            case SHM_STAT:
            case IPC_STAT:
                {
                    var segment = FindSegment(t, id);
                    if (segment is null)
                    {
                        return Errno.EINVAL;
                    }
                    try
                    {
                        var err = segment.IPCStat(t, out var stat);
                        if (err == Errno.NOERRNO)
                        {
                            err = t.CopyOut(buf, stat);
                        }
                        return err;
                    }
                    finally
                    {
                        segment.DecRef(t);
                    }
                }
            case IPC_INFO:
                return t.CopyOut(buf, r.IPCInfo());
            case SHM_INFO:
                return t.CopyOut(buf, r.ShmInfo());
        }
        var seg = FindSegment(t, id);
        if (seg is null)
        {
            return Errno.EINVAL;
        }
        try
        {
            switch (cmd)
            {
                case IPC_SET:
                    {
                        var err = t.CopyIn(buf, out ShmidDS ds);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        return seg.Set(t, ds);
                    }
                case IPC_RMID:
                    return seg.MarkDestroyed(t);
                case SHM_LOCK:
                case SHM_UNLOCK:
                    UnimplementedCounter.EmitEvent(t, sysno);
                    return Errno.NOERRNO;
                default:
                    return Errno.EINVAL;
            }
        }
        finally
        {
            seg.DecRef(t);
        }
    }

    // sys_msgqueue.go.

    /// <summary>msgget(2).</summary>
    public static Errno Msgget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int key = args[0].Int();
        int flag = args[1].Int();
        var err = t.IPCNamespace()!.MsgqueueRegistry().FindOrCreate(t, key, new FileMode((ushort)(flag & 0x1ff)),
            key == IPC_PRIVATE, (flag & IPC_CREAT) == IPC_CREAT, (flag & IPC_EXCL) == IPC_EXCL, out var queue);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)(long)queue!.ID();
        return Errno.NOERRNO;
    }

    /// <summary>msgsnd(2).</summary>
    public static Errno Msgsnd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int id = args[0].Int();
        var msgAddr = args[1].Pointer();
        long size = args[2].Int64();
        int flag = args[3].Int();
        if (size < 0 || size > MSGMAX)
        {
            return Errno.EINVAL;
        }
        bool wait = (flag & IPC_NOWAIT) != IPC_NOWAIT;
        int pid = t.ThreadGroup().ID().Value;
        var buf = new MsgBuf(new byte[size]);
        var err = t.CopyIn(msgAddr, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.IPCNamespace()!.MsgqueueRegistry().FindByID(id, out var queue);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return queue!.Send(t, new MsgqMessage(buf.Type, buf.Text), wait, pid);
    }

    /// <summary>msgrcv(2).</summary>
    public static Errno Msgrcv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int id = args[0].Int();
        var msgAddr = args[1].Pointer();
        ulong size = args[2].Uint64();
        long mType = args[3].Int64();
        int flags = args[4].Int();
        if ((flags & MSG_COPY) != 0 && (flags & (IPC_NOWAIT | MSG_EXCEPT)) != IPC_NOWAIT)
        {
            return Errno.EINVAL;
        }
        var err = t.IPCNamespace()!.MsgqueueRegistry().FindByID(id, out var queue);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = queue!.Receive(t, mType, size, flags, t.ThreadGroup().ID().Value, out var msg);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var text = msg!.Text;
        if ((ulong)text.Length > size)
        {
            text = text[..(int)size];
        }
        var buf = new MsgBuf(text) { Type = msg.Type };
        err = t.CopyOut(msgAddr, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)text.Length;
        return Errno.NOERRNO;
    }

    /// <summary>msgctl(2).</summary>
    public static Errno Msgctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int id = args[0].Int();
        int cmd = args[1].Int();
        var buf = args[2].Pointer();
        var creds = t.Credentials();
        var r = t.IPCNamespace()!.MsgqueueRegistry();
        switch (cmd)
        {
            case IPC_INFO:
                return t.CopyOut(buf, r.IPCInfo(t));
            case MSG_INFO:
                return t.CopyOut(buf, r.MsgInfo(t));
            case IPC_RMID:
                return r.Remove(id, creds);
        }
        var err = r.FindByID(id, out var queue);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        switch (cmd)
        {
            case MSG_STAT:
            case IPC_STAT:
                {
                    err = queue!.Stat(t, out var stat);
                    return err != Errno.NOERRNO ? err : t.CopyOut(buf, stat);
                }
            case MSG_STAT_ANY:
                {
                    err = queue!.StatAny(t, out var stat);
                    return err != Errno.NOERRNO ? err : t.CopyOut(buf, stat);
                }
            case IPC_SET:
                {
                    if (t.CopyIn(buf, out MsqidDS ds) != Errno.NOERRNO)
                    {
                        return Errno.EINVAL;
                    }
                    return queue!.Set(t, ds);
                }
            default:
                return Errno.EINVAL;
        }
    }

    // sys_sem.go.

    private const ulong SemOpsMax = 500;

    /// <summary>semget(2).</summary>
    public static Errno Semget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int key = args[0].Int();
        int nsems = args[1].Int();
        int flag = args[2].Int();
        var err = t.IPCNamespace()!.SemaphoreRegistry().FindOrCreate(t, key, nsems, new FileMode((ushort)(flag & 0x1ff)),
            key == IPC_PRIVATE, (flag & IPC_CREAT) == IPC_CREAT, (flag & IPC_EXCL) == IPC_EXCL, out var set);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)(long)set!.ID();
        return Errno.NOERRNO;
    }

    /// <summary>semtimedop(2).</summary>
    public static Errno Semtimedop(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        if (args[3].Pointer().Value == 0)
        {
            return Semop(t, sysno, args, out rval, out ctrl);
        }
        rval = 0;
        ctrl = null;
        ulong nsops = args[2].SizeT();
        if (nsops <= 0)
        {
            return Errno.EINVAL;
        }
        if (nsops > SemOpsMax)
        {
            return Errno.E2BIG;
        }
        var ops = new Sembuf[nsops];
        var err = t.CopyInSpan<Sembuf>(args[1].Pointer(), ops, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = t.CopyIn(args[3].Pointer(), out Timespec timeout);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (timeout.Sec < 0 || timeout.Nsec < 0 || timeout.Nsec >= 1_000_000_000)
        {
            return Errno.EINVAL;
        }
        err = SemTimedOp(t, args[0].Int(), ops, true, timeout.ToDuration());
        return err == Errno.ETIMEDOUT ? Errno.EAGAIN : err;
    }

    /// <summary>semop(2).</summary>
    public static Errno Semop(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong nsops = args[2].SizeT();
        if (nsops <= 0)
        {
            return Errno.EINVAL;
        }
        if (nsops > SemOpsMax)
        {
            return Errno.E2BIG;
        }
        var ops = new Sembuf[nsops];
        var err = t.CopyInSpan<Sembuf>(args[1].Pointer(), ops, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SemTimedOp(t, args[0].Int(), ops, false, 1_000_000_000);
    }

    private static Errno SemTimedOp(KTask t, int id, Sembuf[] ops, bool haveTimeout, long timeout)
    {
        var set = t.IPCNamespace()!.SemaphoreRegistry().FindByID(id);
        if (set is null)
        {
            return Errno.EINVAL;
        }
        var creds = t.Credentials();
        int pid = t.Kernel().RootPIDNamespace().IDOfThreadGroup(t.ThreadGroup()).Value;
        while (true)
        {
            var err = set.ExecuteOps(t, ops, creds, pid, out var ch, out int num);
            if (ch is null || err != Errno.NOERRNO)
            {
                return err;
            }
            // Go discards the remaining time, so each retry waits the full timeout.
            err = t.BlockWithTimeout(ch, haveTimeout, timeout, out _);
            if (err != Errno.NOERRNO)
            {
                set.AbortWait(num, ch);
                return err;
            }
        }
    }

    private static SemSet? FindSemSet(KTask t, int id) => t.IPCNamespace()!.SemaphoreRegistry().FindByID(id);

    /// <summary>semctl(2).</summary>
    public static Errno Semctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int id = args[0].Int();
        int num = args[1].Int();
        int cmd = args[2].Int();
        var creds = t.Credentials();
        var r = t.IPCNamespace()!.SemaphoreRegistry();
        int rootPID = t.Kernel().RootPIDNamespace().IDOfThreadGroup(t.ThreadGroup()).Value;
        switch (cmd)
        {
            case SETVAL:
                {
                    int val = args[3].Int();
                    if (val > short.MaxValue)
                    {
                        return Errno.ERANGE;
                    }
                    var set = FindSemSet(t, id);
                    return set is null ? Errno.EINVAL : set.SetVal(t, num, (short)val, creds, rootPID);
                }
            case SETALL:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var vals = new ushort[set.Size()];
                    var err = t.CopyInSpan<ushort>(args[3].Pointer(), vals, out _);
                    return err != Errno.NOERRNO ? err : set.SetValAll(t, vals, creds, rootPID);
                }
            case GETVAL:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = set.GetVal(num, creds, out short v);
                    rval = (ulong)(long)v;
                    return err;
                }
            case GETALL:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = set.GetValAll(creds, out var vals);
                    return err != Errno.NOERRNO ? err : t.CopyOutSpan<ushort>(args[3].Pointer(), vals, out _);
                }
            case IPC_RMID:
                return r.Remove(id, creds);
            case IPC_SET:
                {
                    var err = t.CopyIn(args[3].Pointer(), out SemidDS s);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var set = FindSemSet(t, id);
                    return set is null ? Errno.EINVAL : set.Set_(t, s);
                }
            case GETPID:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = set.GetPID(num, creds, out int gpid);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    var tg = t.PIDNamespace().ThreadGroupWithID(gpid);
                    rval = tg is null ? 0 : (ulong)(long)tg.ID().Value;
                    return Errno.NOERRNO;
                }
            case IPC_STAT:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = set.GetStat(creds, out var ds);
                    return err != Errno.NOERRNO ? err : t.CopyOut(args[3].Pointer(), ds);
                }
            case GETZCNT:
            case GETNCNT:
                {
                    var set = FindSemSet(t, id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = cmd == GETZCNT ? set.CountZeroWaiters(num, creds, out ushort c) : set.CountNegativeWaiters(num, creds, out c);
                    rval = c;
                    return err;
                }
            case IPC_INFO:
                {
                    var err = t.CopyOut(args[3].Pointer(), r.IPCInfo());
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rval = (ulong)(long)r.HighestIndex();
                    return Errno.NOERRNO;
                }
            case SEM_INFO:
                {
                    var err = t.CopyOut(args[3].Pointer(), r.SemInfo());
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rval = (ulong)(long)r.HighestIndex();
                    return Errno.NOERRNO;
                }
            case SEM_STAT:
            case SEM_STAT_ANY:
                {
                    var set = r.FindByIndex(id);
                    if (set is null)
                    {
                        return Errno.EINVAL;
                    }
                    var err = cmd == SEM_STAT ? set.GetStat(creds, out var ds) : set.GetStatAny(creds, out ds);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = t.CopyOut(args[3].Pointer(), ds);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    rval = (ulong)(long)set.ID();
                    return Errno.NOERRNO;
                }
            default:
                return Errno.EINVAL;
        }
    }

    // sys_mq.go.

    /// <summary>mq_open(2).</summary>
    public static Errno MqOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flag = args[1].Int();
        ulong mode = args[2].ModeT();
        var attrAddr = args[3].Pointer();
        var err = t.CopyInString(args[0].Pointer(), MqPkg.MaxName, out var name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        bool rOnly = (flag & O_RDONLY) == O_RDONLY;
        bool wOnly = (flag & O_WRONLY) == O_WRONLY;
        bool readWrite = (flag & O_RDWR) == O_RDWR;
        MqAttr? attr = null;
        if (attrAddr.Value != 0)
        {
            err = t.CopyIn(attrAddr, out MqAttr a);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            attr = a;
        }
        var access = readWrite ? MqAccess.ReadWrite : wOnly ? MqAccess.WriteOnly : rOnly ? MqAccess.ReadOnly : default;
        var opts = new MqOpenOpts
        {
            Name = name.ToString(),
            Access = access,
            Create = (flag & O_CREAT) == O_CREAT,
            Exclusive = (flag & O_EXCL) == O_EXCL,
            Block = (flag & O_NONBLOCK) != O_NONBLOCK,
        };
        err = t.IPCNamespace()!.PosixQueues()!.FindOrCreate(t, opts, new FileMode((ushort)mode), attr, out var queue);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, queue!, new FDFlags((flag & O_CLOEXEC) != 0), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)(long)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            queue!.DecRef(t);
        }
    }

    /// <summary>mq_unlink(2).</summary>
    public static Errno MqUnlink(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = t.CopyInString(args[0].Pointer(), MqPkg.MaxName, out var name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return t.IPCNamespace()!.PosixQueues()!.Remove(t, name.ToString());
    }
}
