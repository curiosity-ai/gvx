// Port of pkg/sentry/syscalls/linux/sys_thread.go, sys_clone_amd64.go,
// sys_clone_arm64.go, and sys_rusage.go. ptrace, pidfds, setns, and
// unshare need kernel features that stage 1 lacks; they stay ENOSYS stubs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using FspathPath = Gvx.Fspath.Path;
using ArchKind = Gvx.Sentry.Arch.Arch;
using KTask = Gvx.Sentry.Kernel.Task;
using KtimePkg = Gvx.Sentry.Ktime.Ktime;
using UsageCPUStats = Gvx.Sentry.Usage.CPUStats;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>The largest total size of execve arguments (Go: ExecMaxTotalSize).</summary>
    public const int ExecMaxTotalSize = 2 * 1024 * 1024;

    /// <summary>The largest execve argument (Go: ExecMaxElemSize).</summary>
    public static readonly int ExecMaxElemSize = 32 * (int)HostArch.PageSize;

    /// <summary>getppid(2).</summary>
    public static Errno Getppid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var parent = t.Parent();
        if (parent is null)
        {
            return Ok(out rval, out ctrl);
        }
        return Ok(out rval, out ctrl, (ulong)(long)t.PIDNamespace().IDOfThreadGroup(parent.ThreadGroup()).Value);
    }

    /// <summary>getpid(2).</summary>
    public static Errno Getpid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = (ulong)(long)t.ThreadGroup().ID().Value;
        return Errno.NOERRNO;
    }

    /// <summary>gettid(2).</summary>
    public static Errno Gettid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, (ulong)(long)t.ThreadID().Value);

    /// <summary>execve(2).</summary>
    public static Errno Execve(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ExecveAt(t, AT_FDCWD, args[0].Pointer(), args[1].Pointer(), args[2].Pointer(), 0, out rval, out ctrl);

    /// <summary>execveat(2).</summary>
    public static Errno Execveat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ExecveAt(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].Pointer(), args[4].Int(), out rval, out ctrl);

    private static Errno CopyExecVector(KTask t, Addr addr, out List<ByteString> vec)
    {
        var err = t.CopyInVector(addr, ExecMaxElemSize, ExecMaxTotalSize, out vec);
        if (err == Errno.ENAMETOOLONG || err == Errno.ENOMEM)
        {
            return Errno.E2BIG;
        }
        return err;
    }

    private static Errno ExecveAt(KTask t, int dirfd, Addr pathnameAddr, Addr argvAddr, Addr envvAddr, int flags, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if ((flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyInString(pathnameAddr, PATH_MAX, out var pathname);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        List<ByteString> argv = [], envv = [];
        if (argvAddr.Value != 0)
        {
            err = CopyExecVector(t, argvAddr, out argv);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (envvAddr.Value != 0)
        {
            err = CopyExecVector(t, envvAddr, out envv);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var root = t.FSContext().RootDirectory();
        FileDescription? executable = null;
        bool closeOnExec = false;
        try
        {
            var path = FspathPath.Parse(pathname);
            if (dirfd != AT_FDCWD && !path.Absolute)
            {
                if (!path.HasComponents() && (flags & AT_EMPTY_PATH) == 0)
                {
                    return Errno.ENOENT;
                }
                var dirfile = t.FDTable()!.Get(dirfd, out var dirfileFlags);
                if (dirfile is null)
                {
                    return Errno.EBADF;
                }
                var start = dirfile.VirtualDentry();
                start.IncRef();
                dirfile.DecRef(t);
                closeOnExec = dirfileFlags.CloseOnExec;
                var pop = new PathOperation { Root = root, Start = start, Path = path, FollowFinalSymlink = (flags & AT_SYMLINK_NOFOLLOW) == 0 };
                var opts = new OpenOptions { Flags = (uint)O_RDONLY, FileExec = true };
                err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out executable);
                start.DecRef(t);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                bool hasComponents = path.HasComponents();
                pathname = ByteString.FromString(hasComponents ? $"/dev/fd/{dirfd}/{pathname}" : $"/dev/fd/{dirfd}");
            }
        }
        finally
        {
            root.DecRef(t);
        }
        ctrl = t.Execve([.. argv], [.. envv], flags, pathname, executable, closeOnExec);
        return Errno.NOERRNO;
    }

    /// <summary>exit(2).</summary>
    public static Errno Exit(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        t.PrepareExit(WaitStatusExit(args[0].Int() & 0xff));
        rval = 0;
        ctrl = SyscallControl.CtrlDoExit;
        return Errno.NOERRNO;
    }

    /// <summary>exit_group(2).</summary>
    public static Errno ExitGroup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        t.PrepareGroupExit(WaitStatusExit(args[0].Int() & 0xff));
        rval = 0;
        ctrl = SyscallControl.CtrlDoExit;
        return Errno.NOERRNO;
    }

    // Go: clone.
    private static Errno CloneImpl(KTask t, long flags, Addr stack, Addr parentTID, Addr childTID, Addr tls, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if ((flags & CLONE_PIDFD) != 0)
        {
            if ((flags & CLONE_PARENT_SETTID) != 0 || (flags & CLONE_DETACHED) != 0)
            {
                return Errno.EINVAL;
            }
        }
        var cargs = new CloneArgs
        {
            Flags = (ulong)((uint)flags & ~(uint)CSIGNAL),
            ChildTID = childTID.Value,
            ParentTID = parentTID.Value,
            ExitSignal = (ulong)(flags & CSIGNAL),
            Stack = stack.Value,
            TLS = tls.Value,
        };
        if ((flags & CLONE_PIDFD) != 0)
        {
            cargs.Pidfd = parentTID.Value;
        }
        var err = t.Clone(cargs, out var ntid, out ctrl);
        rval = (ulong)(long)ntid.Value;
        return err;
    }

    /// <summary>clone(2), with the argument order of the task's architecture.</summary>
    public static Errno Clone(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        long flags = args[0].Int();
        if (t.Arch().Arch() == ArchKind.ARM64)
        {
            // sys_clone_arm64.go: flags, stack, parent_tid, tls, child_tid.
            return CloneImpl(t, flags, args[1].Pointer(), args[2].Pointer(), args[4].Pointer(), args[3].Pointer(), out rval, out ctrl);
        }
        // sys_clone_amd64.go: flags, stack, parent_tid, child_tid, tls.
        return CloneImpl(t, flags, args[1].Pointer(), args[2].Pointer(), args[3].Pointer(), args[4].Pointer(), out rval, out ctrl);
    }

    /// <summary>fork(2).</summary>
    public static Errno Fork(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        CloneImpl(t, SIGCHLD, default, default, default, default, out rval, out ctrl);

    /// <summary>vfork(2).</summary>
    public static Errno Vfork(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        CloneImpl(t, CLONE_VM | CLONE_VFORK | SIGCHLD, default, default, default, default, out rval, out ctrl);

    /// <summary>clone3(2).</summary>
    public static Errno Clone3(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var cloneArgsPointer = args[0].Pointer();
        long size = (long)args[1].SizeT();
        if (size < CLONE_ARGS_SIZE_VER0 || size > CLONE_ARGS_SIZE_VER2)
        {
            return Errno.EINVAL;
        }
        var cloneArgs = default(CloneArgs);
        if (cloneArgsPointer.Value != 0)
        {
            var e = t.CopyInN(cloneArgsPointer, (int)size, ref cloneArgs, out _);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
        }
        if ((cloneArgs.Flags & CLONE_DETACHED) != 0)
        {
            return Errno.EINVAL;
        }
        if ((cloneArgs.Flags & (CLONE_THREAD | CLONE_PARENT)) != 0 && cloneArgs.ExitSignal != 0)
        {
            return Errno.EINVAL;
        }
        var err = t.Clone(cloneArgs, out var ntid, out ctrl);
        if (err != Errno.NOERRNO)
        {
            ctrl = null;
            return err;
        }
        rval = (ulong)(long)ntid.Value;
        return Errno.NOERRNO;
    }

    private static Errno ParseCommonWaitOptions(WaitOptions wopts, int options)
    {
        switch (options & (WCLONE | WALL))
        {
            case 0:
                wopts.NonCloneTasks = true;
                break;
            case WCLONE:
                wopts.CloneTasks = true;
                break;
            case WALL:
                wopts.NonCloneTasks = true;
                wopts.CloneTasks = true;
                break;
            default:
                return Errno.EINVAL;
        }
        if ((options & WCONTINUED) != 0)
        {
            wopts.Events |= KernelConsts.EventGroupContinue;
        }
        if ((options & WNOHANG) == 0)
        {
            wopts.BlockInterruptErr = Errno.ERESTARTSYS;
        }
        if ((options & WNOTHREAD) == 0)
        {
            wopts.SiblingChildren = true;
        }
        return Errno.NOERRNO;
    }

    private static Errno Wait4Impl(KTask t, int pid, Addr statusAddr, int options, Addr rusageAddr, out ulong rval)
    {
        rval = 0;
        if ((options & ~(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE)) != 0)
        {
            return Errno.EINVAL;
        }
        var wopts = new WaitOptions { Events = KernelConsts.EventExit | KernelConsts.EventTraceeStop, ConsumeEvent = true };
        if (pid < -1)
        {
            wopts.SpecificPGID = new ProcessGroupID(-pid);
        }
        else if (pid == 0)
        {
            wopts.SpecificPGID = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup()!);
        }
        else if (pid > 0)
        {
            wopts.SpecificTID = pid;
        }
        var err = ParseCommonWaitOptions(wopts, options);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((options & WUNTRACED) != 0)
        {
            wopts.Events |= KernelConsts.EventChildGroupStop;
        }
        err = t.Wait(wopts, out var wr);
        if (err != Errno.NOERRNO)
        {
            return err == KernelConsts.ErrNoWaitableEvent ? Errno.NOERRNO : err;
        }
        if (statusAddr.Value != 0)
        {
            err = t.CopyOut(statusAddr, wr!.Status.Value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (rusageAddr.Value != 0)
        {
            err = t.CopyOut(rusageAddr, GetRusage(wr!.Task, RUSAGE_BOTH));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        rval = (ulong)(long)wr!.TID.Value;
        return Errno.NOERRNO;
    }

    /// <summary>wait4(2).</summary>
    public static Errno Wait4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return Wait4Impl(t, args[0].Int(), args[1].Pointer(), (int)args[2].Uint(), args[3].Pointer(), out rval);
    }

    /// <summary>waitpid(2).</summary>
    public static Errno WaitPid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return Wait4Impl(t, args[0].Int(), args[1].Pointer(), (int)args[2].Uint(), default, out rval);
    }

    /// <summary>waitid(2).</summary>
    public static Errno Waitid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int idtype = args[0].Int();
        int id = args[1].Int();
        var infop = args[2].Pointer();
        int options = (int)args[3].Uint();
        var rusageAddr = args[4].Pointer();
        if ((options & ~(WNOHANG | WEXITED | WSTOPPED | WCONTINUED | WNOWAIT | WNOTHREAD | WALL | WCLONE)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((options & (WEXITED | WSTOPPED | WCONTINUED)) == 0)
        {
            return Errno.EINVAL;
        }
        var wopts = new WaitOptions { Events = KernelConsts.EventTraceeStop, ConsumeEvent = (options & WNOWAIT) == 0 };
        switch (idtype)
        {
            case P_ALL:
                break;
            case P_PID:
                wopts.SpecificTID = id;
                break;
            case P_PGID:
                wopts.SpecificPGID = new ProcessGroupID(id);
                break;
            case P_PIDFD:
                if (id < 0)
                {
                    return Errno.EINVAL;
                }
                {
                    var perr = t.ThreadGroupFromPIDFD(id, out var ptg, out bool nonblock);
                    if (perr != Errno.NOERRNO)
                    {
                        return perr;
                    }
                    wopts.SpecificThreadGroup = ptg;
                    if (nonblock)
                    {
                        wopts.NonBlock = true;
                    }
                    break;
                }
            default:
                return Errno.EINVAL;
        }
        var err = ParseCommonWaitOptions(wopts, options);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((options & WEXITED) != 0)
        {
            wopts.Events |= KernelConsts.EventExit;
        }
        if ((options & WSTOPPED) != 0)
        {
            wopts.Events |= KernelConsts.EventChildGroupStop;
        }
        err = t.Wait(wopts, out var wr);
        if (err != Errno.NOERRNO)
        {
            if (err == KernelConsts.ErrNoWaitableEvent)
            {
                if (wopts.NonBlock && (options & WNOHANG) == 0)
                {
                    return Errno.EAGAIN;
                }
                if (infop.Value != 0)
                {
                    return t.CopyOut(infop, default(SignalInfo));
                }
                return Errno.NOERRNO;
            }
            return err;
        }
        if (rusageAddr.Value != 0)
        {
            err = t.CopyOut(rusageAddr, GetRusage(wr!.Task, RUSAGE_BOTH));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (infop.Value == 0)
        {
            return Errno.NOERRNO;
        }
        var si = new SignalInfo { Signo = (int)SIGCHLD };
        si.SetPID(wr!.TID.Value);
        si.SetUID((int)wr.UID.Value);
        var s = wr.Status;
        if (s.Exited())
        {
            si.Code = CLD_EXITED;
            si.SetStatus((int)s.ExitStatus());
        }
        else if (s.Signaled())
        {
            si.Code = s.CoreDumped() ? CLD_DUMPED : CLD_KILLED;
            si.SetStatus((int)s.TerminationSignal().Value);
        }
        else if (s.Stopped())
        {
            if (wr.Event == KernelConsts.EventTraceeStop)
            {
                si.Code = CLD_TRAPPED;
                si.SetStatus((int)s.PtraceEvent());
            }
            else
            {
                si.Code = CLD_STOPPED;
                si.SetStatus((int)s.StopSignal().Value);
            }
        }
        else if (s.Continued())
        {
            si.Code = CLD_CONTINUED;
            si.SetStatus((int)SIGCONT);
        }
        else
        {
            Log.Warningf($"waitid got incomprehensible wait status {s.Value}");
        }
        return t.CopyOut(infop, si);
    }

    /// <summary>set_tid_address(2).</summary>
    public static Errno SetTidAddress(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        t.SetClearTID(args[0].Pointer());
        return Ok(out rval, out ctrl, (ulong)(long)t.ThreadID().Value);
    }

    /// <summary>sched_yield(2).</summary>
    public static Errno SchedYield(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        t.Yield();
        return Ok(out rval, out ctrl);
    }

    /// <summary>sched_setaffinity(2).</summary>
    public static Errno SchedSetaffinity(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        ulong size = args[1].SizeT();
        KTask? task = t;
        if (tid != 0)
        {
            task = t.PIDNamespace().TaskWithID(tid);
            if (task is null)
            {
                return Errno.ESRCH;
            }
            if (!CanSetTaskNice(t, task))
            {
                return Errno.EPERM;
            }
        }
        var mask = CPUSet.New(t.Kernel().ApplicationCores());
        if (size > mask.SizeBytes)
        {
            size = mask.SizeBytes;
        }
        var err = t.CopyInBytes(args[2].Pointer(), mask.AsSpan()[..(int)size], out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return task.SetCPUMask(mask);
    }

    /// <summary>sched_getaffinity(2).</summary>
    public static Errno SchedGetaffinity(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        ulong size = args[1].SizeT();
        if ((size & (t.Arch().Width() - 1)) > 0)
        {
            return Errno.EINVAL;
        }
        var task = t;
        if (tid != 0)
        {
            task = t.PIDNamespace().TaskWithID(tid);
            if (task is null)
            {
                return Errno.ESRCH;
            }
        }
        var mask = task.CPUMask();
        if (size < mask.SizeBytes)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyOutBytes(args[2].Pointer(), mask.AsSpan(), out _);
        rval = mask.SizeBytes;
        return err;
    }

    private static bool CanSetTaskNice(KTask tSrc, KTask tDst)
    {
        var srcCreds = tSrc.Credentials();
        var dstCreds = tDst.Credentials();
        return srcCreds.EffectiveKUID == dstCreds.RealKUID ||
            srcCreds.EffectiveKUID == dstCreds.EffectiveKUID ||
            srcCreds.HasCapabilityIn(new Capability(CAP_SYS_NICE), dstCreds.UserNamespace);
    }

    private const ulong SupportedSchedFlags = 0;

    /// <summary>sched_setattr(2).</summary>
    public static Errno SchedSetattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        var schedAttrAddr = args[1].Pointer();
        uint flags = args[2].Uint();
        if (flags != 0 || tid < 0 || schedAttrAddr.Value == 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInSchedAttr(t, schedAttrAddr, out var schedAttr);
        if (err == Errno.E2BIG)
        {
            err = t.CopyOut(schedAttrAddr, (uint)SCHED_ATTR_SIZE_LATEST);
            return err != Errno.NOERRNO ? err : Errno.E2BIG;
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var task = t;
        if (tid != 0)
        {
            task = t.PIDNamespace().TaskWithID(tid);
            if (task is null)
            {
                return Errno.ESRCH;
            }
            if (!CanSetTaskNice(t, task))
            {
                return Errno.EPERM;
            }
        }
        if ((schedAttr.SchedFlags & ~SupportedSchedFlags) != 0)
        {
            return Errno.EINVAL;
        }
        uint policy = schedAttr.SchedPolicy;
        if (!IsSchedulerSupported(policy))
        {
            return Errno.EINVAL;
        }
        if (schedAttr.SchedPriority != 0)
        {
            return Errno.EINVAL;
        }
        if (schedAttr.SchedRuntime != 0 || schedAttr.SchedDeadline != 0 || schedAttr.SchedPeriod != 0)
        {
            return Errno.EINVAL;
        }
        if (schedAttr.SchedUtilMin != 0 || schedAttr.SchedUtilMax != 0)
        {
            return Errno.EINVAL;
        }
        task.SetScheduler(policy);
        if (policy == SCHED_NORMAL || policy == SCHED_BATCH)
        {
            task.SetNiceness(schedAttr.SchedNice);
        }
        return Errno.NOERRNO;
    }

    private static Errno CopyInSchedAttr(KTask t, Addr addr, out SchedAttr schedAttr)
    {
        schedAttr = default;
        var err = t.CopyIn(addr, out uint size);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (size == 0)
        {
            size = SCHED_ATTR_SIZE_VER0;
        }
        if (size < SCHED_ATTR_SIZE_VER0 || size > HostArch.PageSize)
        {
            return Errno.E2BIG;
        }
        err = t.CopyInN(addr, (int)Math.Min(size, (uint)SCHED_ATTR_SIZE_LATEST), ref schedAttr, out _);
        if (err != Errno.NOERRNO)
        {
            schedAttr = default;
            return err;
        }
        if (size > SCHED_ATTR_SIZE_LATEST)
        {
            var buf = new byte[size - SCHED_ATTR_SIZE_LATEST];
            err = t.CopyInBytes(addr + (ulong)SCHED_ATTR_SIZE_LATEST, buf, out _);
            if (err != Errno.NOERRNO)
            {
                schedAttr = default;
                return err;
            }
            foreach (byte b in buf)
            {
                if (b != 0)
                {
                    schedAttr = default;
                    return Errno.E2BIG;
                }
            }
        }
        if ((schedAttr.SchedFlags & (SCHED_FLAG_UTIL_CLAMP_MIN | SCHED_FLAG_UTIL_CLAMP_MAX)) != 0 && size < SCHED_ATTR_SIZE_VER1)
        {
            schedAttr = default;
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>sched_getattr(2).</summary>
    public static Errno SchedGetattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int tid = args[0].Int();
        var schedAttrAddr = args[1].Pointer();
        uint schedAttrSize = args[2].Uint();
        uint flags = args[3].Uint();
        if (flags != 0 || tid < 0 || schedAttrAddr.Value == 0)
        {
            return Errno.EINVAL;
        }
        if (schedAttrSize < SCHED_ATTR_SIZE_VER0 || schedAttrSize > HostArch.PageSize)
        {
            return Errno.EINVAL;
        }
        var task = t;
        if (tid != 0)
        {
            task = t.PIDNamespace().TaskWithID(tid);
            if (task is null)
            {
                return Errno.ESRCH;
            }
        }
        var ret = new SchedAttr { SchedPolicy = task.GetScheduler(), SchedNice = (int)task.Niceness() };
        uint size = Math.Min(schedAttrSize, (uint)SCHED_ATTR_SIZE_LATEST);
        ret.Size = size;
        return t.CopyOutN(schedAttrAddr, (int)size, ret, out _);
    }

    /// <summary>ioprio_set(2).</summary>
    public static Errno IOPrioset(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int which = args[0].Int();
        int who = args[1].Int();
        int ioprio = args[2].Int();
        var (ioclass, _) = UnwrapIOPrio(ioprio);
        switch (ioclass)
        {
            case IOPRIO_CLASS_RT:
                if (!t.HasRootCapability(new Capability(CAP_SYS_ADMIN)) && !t.HasRootCapability(new Capability(CAP_SYS_NICE)))
                {
                    return Errno.EPERM;
                }
                break;
            case IOPRIO_CLASS_BE:
            case IOPRIO_CLASS_IDLE:
                break;
            case IOPRIO_CLASS_NONE:
                if (ioprio != 0)
                {
                    return Errno.EINVAL;
                }
                break;
            default:
                return Errno.EINVAL;
        }
        switch (which)
        {
            case IOPRIO_WHO_PROCESS:
                {
                    var task = t;
                    if (who != 0)
                    {
                        task = t.PIDNamespace().TaskWithID(who);
                        if (task is null)
                        {
                            return Errno.ESRCH;
                        }
                        if (!CanSetTaskNice(t, task))
                        {
                            return Errno.EPERM;
                        }
                    }
                    task.SetIOPrio(ioprio);
                    return Errno.NOERRNO;
                }
            case IOPRIO_WHO_PGRP:
            case IOPRIO_WHO_USER:
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>ioprio_get(2).</summary>
    public static Errno IOPrioget(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int which = args[0].Int();
        int who = args[1].Int();
        switch (which)
        {
            case IOPRIO_WHO_PROCESS:
                {
                    var task = t;
                    if (who != 0)
                    {
                        task = t.PIDNamespace().TaskWithID(who);
                        if (task is null)
                        {
                            return Errno.ESRCH;
                        }
                        if (!CanSetTaskNice(t, task))
                        {
                            return Errno.EPERM;
                        }
                    }
                    rval = (ulong)(long)task.GetIOPrio();
                    return Errno.NOERRNO;
                }
            case IOPRIO_WHO_PGRP:
            case IOPRIO_WHO_USER:
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>getcpu(2).</summary>
    public static Errno Getcpu(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var cpu = args[0].Pointer();
        var node = args[1].Pointer();
        if (cpu.Value != 0)
        {
            var err = t.CopyOut(cpu, t.CPU());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (node.Value != 0)
        {
            var err = t.MemoryManager()!.ZeroOut(t, node, 4, default, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>setpgid(2).</summary>
    public static Errno Setpgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int pid = args[0].Int();
        var pgid = new ProcessGroupID(args[1].Int());
        var tg = t.ThreadGroup();
        if (pid != 0)
        {
            var ot = t.PIDNamespace().TaskWithID(pid);
            if (ot is null)
            {
                return Errno.ESRCH;
            }
            tg = ot.ThreadGroup();
            if (tg.Leader() != ot)
            {
                return Errno.EINVAL;
            }
            if (tg != t.ThreadGroup() && (tg.Leader()!.Parent() is not { } p || p.ThreadGroup() != t.ThreadGroup()))
            {
                return Errno.ESRCH;
            }
        }
        var defaultPGID = new ProcessGroupID(t.PIDNamespace().IDOfThreadGroup(tg).Value);
        if (pgid.Value == 0)
        {
            pgid = defaultPGID;
        }
        else if (pgid.Value < 0)
        {
            return Errno.EINVAL;
        }
        if (tg != t.ThreadGroup() && tg.Execed())
        {
            return Errno.EACCES;
        }
        if (pgid == defaultPGID)
        {
            var err = tg.CreateProcessGroup();
            if (err != Errno.NOERRNO)
            {
                return t.PIDNamespace().IDOfProcessGroup(tg.ProcessGroup()!) == defaultPGID ? Errno.NOERRNO : err;
            }
        }
        else
        {
            var err = tg.JoinProcessGroup(t.PIDNamespace(), pgid);
            if (err != Errno.NOERRNO)
            {
                return t.PIDNamespace().IDOfProcessGroup(tg.ProcessGroup()!) == pgid ? Errno.NOERRNO : err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>getpgrp(2).</summary>
    public static Errno Getpgrp(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, (ulong)(long)t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup()!).Value);

    /// <summary>getpgid(2).</summary>
    public static Errno Getpgid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int tid = args[0].Int();
        if (tid == 0)
        {
            return Getpgrp(t, sysno, args, out rval, out ctrl);
        }
        var target = t.PIDNamespace().TaskWithID(tid);
        if (target is null)
        {
            return Fail(out rval, out ctrl, Errno.ESRCH);
        }
        return Ok(out rval, out ctrl, (ulong)(long)t.PIDNamespace().IDOfProcessGroup(target.ThreadGroup().ProcessGroup()!).Value);
    }

    /// <summary>setsid(2).</summary>
    public static Errno Setsid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        var err = t.ThreadGroup().CreateSession(out var sid);
        if (err != Errno.NOERRNO)
        {
            return Fail(out rval, out ctrl, err);
        }
        return Ok(out rval, out ctrl, (ulong)(long)sid.Value);
    }

    /// <summary>getsid(2).</summary>
    public static Errno Getsid(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int tid = args[0].Int();
        if (tid == 0)
        {
            return Ok(out rval, out ctrl, (ulong)(long)t.PIDNamespace().IDOfSession(t.ThreadGroup().Session()).Value);
        }
        var target = t.PIDNamespace().TaskWithID(tid);
        if (target is null)
        {
            return Fail(out rval, out ctrl, Errno.ESRCH);
        }
        return Ok(out rval, out ctrl, (ulong)(long)t.PIDNamespace().IDOfSession(target.ThreadGroup().Session()).Value);
    }

    /// <summary>getpriority(2).</summary>
    public static Errno Getpriority(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int which = args[0].Int();
        int who = args[1].Int();
        switch (which)
        {
            case PRIO_PROCESS:
                {
                    var task = who == 0 ? t : t.PIDNamespace().TaskWithID(who);
                    if (task is null)
                    {
                        return Fail(out rval, out ctrl, Errno.ESRCH);
                    }
                    return Ok(out rval, out ctrl, (ulong)(20 - task.Niceness()));
                }
            case PRIO_USER:
            case PRIO_PGRP:
                return Ok(out rval, out ctrl);
            default:
                return Fail(out rval, out ctrl, Errno.EINVAL);
        }
    }

    /// <summary>setpriority(2).</summary>
    public static Errno Setpriority(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int which = args[0].Int();
        int who = args[1].Int();
        int niceval = args[2].Int();
        switch (which)
        {
            case PRIO_PROCESS:
                {
                    var task = t;
                    if (who != 0)
                    {
                        task = t.PIDNamespace().TaskWithID(who);
                        if (task is null)
                        {
                            return Fail(out rval, out ctrl, Errno.ESRCH);
                        }
                        if (!CanSetTaskNice(t, task))
                        {
                            return Fail(out rval, out ctrl, Errno.EPERM);
                        }
                    }
                    task.SetNiceness(niceval);
                    return Ok(out rval, out ctrl);
                }
            case PRIO_USER:
            case PRIO_PGRP:
                return Ok(out rval, out ctrl);
            default:
                return Fail(out rval, out ctrl, Errno.EINVAL);
        }
    }

    // sys_rusage.go.

    // Go: Task.MaxRSS.
    private static ulong MaxRSS(KTask t, int which)
    {
        ulong maxRSS = 0;
        var tg = t.ThreadGroup();
        switch (which)
        {
            case RUSAGE_CHILDREN:
                return tg.ChildMaxRSS;
            case RUSAGE_BOTH:
            case RUSAGE_SELF:
            case RUSAGE_THREAD:
                if (which == RUSAGE_BOTH)
                {
                    maxRSS = tg.ChildMaxRSS;
                }
                maxRSS = Math.Max(maxRSS, tg.MaxRSS);
                if (t.MemoryManager() is { } mm)
                {
                    maxRSS = Math.Max(maxRSS, mm.MaxResidentSetSize());
                }
                return maxRSS;
            default:
                return 0;
        }
    }

    private static Rusage GetRusage(KTask t, int which)
    {
        UsageCPUStats cs = default;
        switch (which)
        {
            case RUSAGE_SELF:
                cs = t.ThreadGroup().CPUStats();
                break;
            case RUSAGE_CHILDREN:
                cs = t.ThreadGroup().JoinedChildCPUStats();
                break;
            case RUSAGE_THREAD:
                cs = t.CPUStats();
                break;
            case RUSAGE_BOTH:
                cs = t.ThreadGroup().CPUStats();
                cs.Accumulate(t.ThreadGroup().JoinedChildCPUStats());
                break;
        }
        return new Rusage
        {
            UTime = NsecToTimeval(cs.UserTime),
            STime = NsecToTimeval(cs.SysTime),
            NVCSw = (long)cs.VoluntarySwitches,
            MaxRSS = (long)(MaxRSS(t, which) / 1024),
        };
    }

    /// <summary>getrusage(2).</summary>
    public static Errno Getrusage(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int which = args[0].Int();
        if (which != RUSAGE_SELF && which != RUSAGE_CHILDREN && which != RUSAGE_THREAD)
        {
            return Errno.EINVAL;
        }
        return t.CopyOut(args[1].Pointer(), GetRusage(t, which));
    }

    /// <summary>times(2).</summary>
    public static Errno Times(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        var addr = args[0].Pointer();
        rval = (ulong)(KtimePkg.NowFromContext(t).Nanoseconds() / ClockTick);
        if (addr.Value == 0)
        {
            return Errno.NOERRNO;
        }
        var cs1 = t.ThreadGroup().CPUStats();
        var cs2 = t.ThreadGroup().JoinedChildCPUStats();
        var r = new Tms
        {
            UTime = ClockTFromDuration(cs1.UserTime),
            STime = ClockTFromDuration(cs1.SysTime),
            CUTime = ClockTFromDuration(cs2.UserTime),
            CSTime = ClockTFromDuration(cs2.SysTime),
        };
        var err = t.CopyOut(addr, r);
        if (err != Errno.NOERRNO)
        {
            rval = 0;
        }
        return err;
    }
}
