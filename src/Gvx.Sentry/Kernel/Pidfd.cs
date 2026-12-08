// Port of pkg/sentry/kernel/pidfd.go: pidfds (pidfd_open(2),
// pidfd_send_signal(2), pidfd_getfd(2), and CLONE_PIDFD).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using AtomicBool = Gvx.AtomicBitops.Bool;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Kernel;

/// <summary>/proc/[pid] inodes, through which pidfd syscalls also accept procfs fds (Go: TaskOwnedInode).</summary>
public interface ITaskOwnedInode
{
    /// <summary>The task of the inode, or null.</summary>
    Task? TaskFromProcPIDInode();
}

// A task as pidfds see it; at most one per task (Go: pid).
internal sealed partial class PidStruct
{
    // The task, until it is reaped (Go: t).
    private Task? _t;

    // For a non-leader thread, set when it becomes a zombie. For a leader,
    // set when it becomes a zombie and its group has no other tasks.
    public AtomicBool Ready;

    public readonly WaiterQueue Notifier = new();

    public PidStruct(Task t) => _t = t;

    public Task? T
    {
        get => Volatile.Read(ref _t);
        set => Volatile.Write(ref _t, value);
    }

    public Task? Swap(Task? t) => Interlocked.Exchange(ref _t, t);
}

/// <summary>The file description of a pidfd (Go: pidFD).</summary>
public sealed partial class PidFD : FileDescriptionImpl
{
    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    // Whether the pidfd names a thread (PIDFD_THREAD); immutable.
    internal readonly bool IsThread;

    // The pid struct every pidfd of the task shares; immutable.
    internal readonly PidStruct Pid;

    internal PidFD(PidStruct pid, bool isThread)
    {
        Pid = pid;
        IsThread = isThread;
    }

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        // A zombie makes the pidfd readable (for a group pidfd, only once the
        // group is empty); a reaped task adds a hangup (pidfd_open(2)).
        if (Pid.T is null)
        {
            return EventMask.EventHUp | EventMask.ReadableEvents;
        }
        if (Pid.Ready.Load())
        {
            return EventMask.ReadableEvents;
        }
        return 0;
    }

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        Pid.Notifier.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => Pid.Notifier.EventUnregister(e);

    /// <inheritdoc/>
    public override bool Epollable() => true;

    /// <inheritdoc/>
    public override Errno RegisterFileAsyncHandler(FileDescription fd) => Errno.EINVAL;

    /// <inheritdoc/>
    public override void UnregisterFileAsyncHandler(FileDescription fd)
    {
    }

    // The live task of the pidfd (Go: liveTask).
    internal Errno LiveTask(out Task? t)
    {
        t = null;
        if (Pid.Ready.Load())
        {
            return Errno.ESRCH;
        }
        var target = Pid.T;
        if (target is null || target.ExitState() >= TaskExitState.TaskExitZombie)
        {
            return Errno.ESRCH;
        }
        t = target;
        return Errno.NOERRNO;
    }
}

public sealed partial class Task
{
    // The task's pid struct, or null (Go: pid). Protected by the TaskSet mutex.
    internal PidStruct? Pid;

    /// <summary>Looks up fd in t's current table from any goroutine; the caller owns the reference (Go: GetFileAndFlags).</summary>
    public FileDescription? GetFileAndFlags(int fd, out FDFlags flags)
    {
        lock (Mu)
        {
            if (FdTable is null)
            {
                flags = default;
                return null;
            }
            return FdTable.Get(fd, out flags);
        }
    }

    /// <summary>Implements pidfd_open(2). Returns a file with a reference (Go: PIDFDOpen).</summary>
    public Errno PIDFDOpen(ThreadID tid, bool isThread, bool nonBlock, out FileDescription? file)
    {
        file = null;
        PidStruct? pid;
        Errno err;
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            err = PidStructFromTIDLocked(tid, isThread, out pid);
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
        return err != Errno.NOERRNO ? err : PidFDOpen(pid!, isThread, nonBlock, out file);
    }

    internal Errno PidFDOpen(PidStruct pid, bool isThread, bool nonBlock, out FileDescription? file)
    {
        file = null;
        var f = new PidFD(pid, isThread);
        var vd = K.VFS().NewAnonVirtualDentry("[pidfd]");
        try
        {
            uint flags = nonBlock ? (uint)Linux.O_NONBLOCK : 0;
            var err = f.Vfsfd.Init(f, flags, Credentials(), vd.Mount, vd.Dentry, new FileDescriptionOptions { UseDentryMetadata = true });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            file = f.Vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(this);
        }
    }

    /// <summary>Implements pidfd_getfd(2) (Go: PIDFDGetFD).</summary>
    public Errno PIDFDGetFD(int pidfd, int targetfd, uint flags, out ulong fdOut)
    {
        fdOut = 0;
        var file = GetFile(pidfd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not PidFD pfd)
            {
                return Errno.EBADF;
            }
            var err = pfd.LiveTask(out var target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!CanTrace(target!, true))
            {
                return Errno.EPERM;
            }
            var targetFile = target!.GetFileAndFlags(targetfd, out _);
            if (targetFile is null)
            {
                return Errno.EBADF;
            }
            try
            {
                // "The close-on-exec flag (FD_CLOEXEC; see fcntl(2)) is set on
                // the file descriptor returned by pidfd_getfd()."
                err = NewFDFrom(0, targetFile, new FDFlags(true), out int fd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                fdOut = (ulong)fd;
                return Errno.NOERRNO;
            }
            finally
            {
                targetFile.DecRef(this);
            }
        }
        finally
        {
            file.DecRef(this);
        }
    }

    /// <summary>
    /// The thread group of pidfd pfdNum, and whether it is non-blocking (Go:
    /// ThreadGroupFromPIDFD). EINVAL for a PIDFD_THREAD pidfd.
    /// </summary>
    public Errno ThreadGroupFromPIDFD(int pfdNum, out ThreadGroup? tg, out bool nonBlock)
    {
        tg = null;
        nonBlock = false;
        var err = PidFDFromFDNum(pfdNum, out var pfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (pfd!.IsThread)
        {
            return Errno.EINVAL;
        }
        var target = pfd.Pid.T;
        if (target is null)
        {
            return Errno.ESRCH;
        }
        tg = target.ThreadGroup();
        nonBlock = (pfd.Vfsfd.StatusFlags() & Linux.O_NONBLOCK) != 0;
        return Errno.NOERRNO;
    }

    private Errno PidFDFromFDNum(int pfdNum, out PidFD? pfd)
    {
        pfd = null;
        var file = GetFile(pfdNum);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            pfd = file.Impl() as PidFD;
            return pfd is null ? Errno.EBADF : Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(this);
        }
    }

    internal Errno PidStructFromTIDLocked(ThreadID tid, bool isThread, out PidStruct? pid)
    {
        pid = null;
        if (!Tg.Pidns.Tasks.TryGetValue(tid, out var target))
        {
            return Errno.ESRCH;
        }
        bool isLeader = target == target.Tg.LeaderLocked;
        if (!isThread && !isLeader)
        {
            return Errno.ENOENT;
        }
        if (target.ExitState() == TaskExitState.TaskExitDead)
        {
            return Errno.ESRCH;
        }
        if (target.Pid is not null)
        {
            pid = target.Pid;
            return Errno.NOERRNO;
        }
        target.Pid = new PidStruct(target);
        bool isZombie = target.ExitStateLocked() == TaskExitState.TaskExitZombie;
        if (isLeader)
        {
            if (isZombie && target.Tg.TasksCount == 1)
            {
                target.Pid.Ready.Store(true);
            }
        }
        else if (isZombie)
        {
            target.Pid.Ready.Store(true);
        }
        pid = target.Pid;
        return Errno.NOERRNO;
    }

    // Invalidates pidfds of t when it is reaped, or gives up its PID while
    // becoming the group leader in execve (Go: notifyPIDFDsOnDeathLocked).
    internal void NotifyPIDFDsOnDeathLocked()
    {
        if (Pid is { } pid)
        {
            // Let the pid struct stop referring to t.
            if (pid.Swap(null) is null)
            {
                return;
            }
            pid.Notifier.Notify(EventMask.ReadableEvents | EventMask.EventHUp);
            Pid = null;
        }
    }

    // Marks pidfds of t readable (Go: notifyPIDFDsLocked): for a non-leader
    // when it becomes a zombie; for a leader when it is the group's last task.
    internal void NotifyPIDFDsLocked()
    {
        if (Pid is { } pid)
        {
            if (pid.Ready.Swap(true))
            {
                return;
            }
            pid.Notifier.Notify(EventMask.ReadableEvents);
        }
    }

    // The task of a /proc/[pid] file (Go: taskFromProcPIDFD).
    private static Errno TaskFromProcPIDFD(FileDescription vfsfd, out Task? t)
    {
        t = null;
        if (vfsfd.Dentry().Impl() is not KDentry d || d.Inode() is not ITaskOwnedInode i)
        {
            return Errno.EBADF;
        }
        t = i.TaskFromProcPIDInode();
        return t is null ? Errno.ESRCH : Errno.NOERRNO;
    }

    /// <summary>
    /// Sends a signal to the task or group of a pidfd or /proc/[pid] file
    /// (Go: PIDFDSendSignal). info may be null.
    /// </summary>
    public Errno PIDFDSendSignal(FileDescription vfsfd, Signal sig, SignalInfo? info, uint flags)
    {
        var pfd = vfsfd.Impl() as PidFD;
        Task? target;
        Errno err;
        if (pfd is not null)
        {
            target = pfd.Pid.T;
            err = target is null ? Errno.ESRCH : Errno.NOERRNO;
        }
        else
        {
            err = TaskFromProcPIDFD(vfsfd, out target);
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint effectiveFlags = flags;
        if (pfd is not null && effectiveFlags == 0)
        {
            effectiveFlags = pfd.IsThread ? (uint)Linux.PIDFD_SIGNAL_THREAD : Linux.PIDFD_SIGNAL_THREAD_GROUP;
        }
        if (effectiveFlags == 0)
        {
            effectiveFlags = Linux.PIDFD_SIGNAL_THREAD_GROUP;
        }
        SignalInfo si;
        if (info is null)
        {
            si = new SignalInfo { Signo = (int)sig.Value, Code = (int)Linux.SI_USER };
            si.SetPID(target!.PIDNamespace().IDOfTask(this).Value);
            si.SetUID((int)Credentials().RealKUID.In(target.UserNamespace()).OrOverflow().Value);
        }
        else
        {
            si = info.Value;
            if (si.Signo != (int)sig.Value)
            {
                return Errno.EINVAL;
            }
            // No spoofing, unless to self.
            if (si.Code >= 0 || si.Code == (int)Linux.SI_TKILL)
            {
                if (target != this || effectiveFlags == Linux.PIDFD_SIGNAL_PROCESS_GROUP)
                {
                    return Errno.EPERM;
                }
            }
        }
        if (!MayKill(target!, sig))
        {
            return Errno.EPERM;
        }
        switch (effectiveFlags)
        {
            case Linux.PIDFD_SIGNAL_THREAD:
                return target!.SendSignalFrom(this, si);
            case Linux.PIDFD_SIGNAL_THREAD_GROUP:
                return target!.SendGroupSignalFrom(this, si);
            case Linux.PIDFD_SIGNAL_PROCESS_GROUP:
                {
                    var tg = target!.ThreadGroup();
                    var pg = tg.ProcessGroup()!;
                    if (pg.Originator() != tg)
                    {
                        return Errno.EINVAL;
                    }
                    return pg.SendSignalFrom(this, si);
                }
            default:
                Log.Warningf($"Unexpected error in PIDFDSendSignal with flags {flags}");
                return Errno.EINVAL;
        }
    }

    /// <summary>The task of a pidfd or /proc/[pid] file (Go: PIDFDTask).</summary>
    public static Errno PIDFDTask(FileDescription vfsfd, out Task? t)
    {
        if (vfsfd.Impl() is PidFD pfd)
        {
            return pfd.LiveTask(out t);
        }
        var err = TaskFromProcPIDFD(vfsfd, out t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (t!.ExitState() >= TaskExitState.TaskExitZombie)
        {
            t = null;
            return Errno.ESRCH;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// The thread IDs of a pidfd's task in each PID namespace from its own up
    /// to observer's, deepest first (Go: ObservedTIDsForPIDFD).
    /// </summary>
    public static Errno ObservedTIDsForPIDFD(FileDescription vfsfd, Task observer, out int[]? tids)
    {
        tids = null;
        if (vfsfd.Impl() is not PidFD pfd)
        {
            return Errno.EBADF;
        }
        var target = pfd.Pid.T;
        if (target is null)
        {
            tids = [-1];
            return Errno.NOERRNO;
        }
        var tNS = observer.PIDNamespace();
        var targetNS = target.PIDNamespace();
        if (tNS.IDOfTask(target).Value == 0)
        {
            tids = [0];
            return Errno.NOERRNO;
        }
        var list = new List<int>();
        for (var cur = targetNS; cur is not null; cur = cur.Parent)
        {
            list.Add(cur.IDOfTask(target).Value);
            if (cur == tNS)
            {
                break;
            }
        }
        tids = [.. list];
        return Errno.NOERRNO;
    }
}
