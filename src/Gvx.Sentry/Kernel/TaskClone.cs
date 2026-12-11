// Port of pkg/sentry/kernel/task_clone.go: Clone (with CLONE_PIDFD), vfork
// stops, and UnshareFdTable; Setns and Unshare are in TaskNamespaces.cs.
// Seccheck points and ptrace clone events are not ported yet.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using AuthKey = Gvx.Sentry.Kernel.Auth.Key;
using InetNamespace = Gvx.Sentry.Inet.Namespace;

namespace Gvx.Sentry.Kernel;

/// <summary>Stops a vfork parent until the child execs or exits (Go: vforkStop).</summary>
internal sealed class VforkStop : ITaskStop
{
    public static readonly VforkStop Instance = new();

    public bool Killable() => true;
}

public sealed partial class Task
{
    /// <summary>Implements clone(2) (Go: Clone).</summary>
    public Errno Clone(in CloneArgs args, out ThreadID ntid, out SyscallControl? ctrl)
    {
        ntid = default;
        ctrl = null;
        ulong flags = args.Flags;
        if ((flags & ~KernelConsts.SupportedCloneFlags) != 0)
        {
            return Errno.EINVAL;
        }
        if (!K.Cgroup2FS().EverMounted() && (flags & (Linux.CLONE_NEWCGROUP | Linux.CLONE_INTO_CGROUP)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & (Linux.CLONE_SIGHAND | Linux.CLONE_VM)) == Linux.CLONE_SIGHAND)
        {
            return Errno.EINVAL;
        }
        if ((flags & (Linux.CLONE_SIGHAND | Linux.CLONE_CLEAR_SIGHAND)) == (Linux.CLONE_SIGHAND | Linux.CLONE_CLEAR_SIGHAND))
        {
            return Errno.EINVAL;
        }
        if (args.SetTID != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if ((flags & (Linux.CLONE_THREAD | Linux.CLONE_SIGHAND)) == Linux.CLONE_THREAD)
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.CLONE_THREAD) != 0 && ((flags & Linux.CLONE_NEWPID) != 0 || ChildPIDNamespace is not null))
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.CLONE_NEWPID) != 0 && ChildPIDNamespace is not null)
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.CLONE_NEWUSER) != 0 && (flags & (Linux.CLONE_THREAD | Linux.CLONE_FS)) != 0)
        {
            return Errno.EINVAL;
        }
        if (args.ExitSignal != 0 && !new Signal((long)args.ExitSignal).IsValid())
        {
            return Errno.EINVAL;
        }
        if ((flags & (Linux.CLONE_FS | Linux.CLONE_NEWNS)) == (Linux.CLONE_FS | Linux.CLONE_NEWNS))
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.CLONE_PARENT) != 0 && Tg.IsInitIn(PIDNamespace()))
        {
            return Errno.EINVAL;
        }
        if (P.PullFullState(MemoryManager()!.AddressSpace()!, Arch()) is not null)
        {
            ForceSignal(new Signal(Linux.SIGILL), true);
            SendSignal(Signals.SignalInfoPriv(new Signal(Linux.SIGILL)));
            return Errno.EFAULT;
        }
        var creds = Credentials();
        var userns = creds.UserNamespace;
        var cleanups = new List<Action>();
        bool release = false;
        try
        {
            if ((flags & Linux.CLONE_NEWUSER) != 0)
            {
                if (IsChrooted())
                {
                    return Errno.EPERM;
                }
                var uerr = creds.NewChildUserNamespace(out var newUserns);
                if (uerr != Errno.NOERRNO)
                {
                    return uerr;
                }
                userns = newUserns!;
                userns.SetInode(Fsimpl.Nsfs.Nsfs.NewInode(this, K.NsfsMount, new UserNamespaceAdapter(userns)));
            }
            else
            {
                userns.IncRef();
            }
            var usernsFinal = userns;
            cleanups.Add(() => usernsFinal.DecRef(this));
            if ((flags & (Linux.CLONE_NEWPID | Linux.CLONE_NEWNET | Linux.CLONE_NEWUTS | Linux.CLONE_NEWIPC | Linux.CLONE_NEWCGROUP | Linux.CLONE_NEWNS)) != 0 &&
                !creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), userns))
            {
                return Errno.EPERM;
            }
            var utsns = _utsns!;
            if ((flags & Linux.CLONE_NEWUTS) != 0)
            {
                utsns = utsns.Clone(userns);
                utsns.SetInode(Fsimpl.Nsfs.Nsfs.NewInode(this, K.NsfsMount, utsns));
            }
            else
            {
                utsns.IncRef();
            }
            cleanups.Add(() => utsns.DecRef(this));
            var ipcns = _ipcns!;
            if ((flags & Linux.CLONE_NEWIPC) != 0)
            {
                ipcns = new IPCNamespace(userns);
                ipcns.InitPosixQueues(this, K.VFS(), creds);
                ipcns.SetInode(Fsimpl.Nsfs.Nsfs.NewInode(this, K.NsfsMount, ipcns));
            }
            else
            {
                ipcns.IncRef();
            }
            cleanups.Add(() => ipcns.DecRef(this));
            CgroupNamespace cgroupns;
            if ((flags & Linux.CLONE_NEWCGROUP) != 0)
            {
                // The new namespace is rooted at the current cgroup of t, even
                // if the child goes elsewhere through CLONE_INTO_CGROUP (Linux
                // copy_cgroup_ns()).
                cgroupns = K.NewCgroupNamespace(this, Cgroup2(), userns);
            }
            else
            {
                cgroupns = CgroupNamespace()!;
                cgroupns.IncRef();
            }
            cleanups.Add(() => cgroupns.DecRef(this));
            var netns = _netns;
            if ((flags & Linux.CLONE_NEWNET) != 0)
            {
                netns = InetNamespace.NewNamespace(netns!, userns);
                netns.SetInode(Fsimpl.Nsfs.Nsfs.NewInode(this, K.NsfsMount, netns));
            }
            else
            {
                netns?.IncRef();
            }
            cleanups.Add(() => netns?.DecRef(this));

            TaskImage curImage;
            AuthKey? sessionKeyring;
            lock (Mu)
            {
                curImage = Image;
                sessionKeyring = _sessionKeyring;
            }
            var ferr = curImage.Fork(this, K, (flags & Linux.CLONE_VM) != 0, out var image);
            if (ferr != Errno.NOERRNO)
            {
                return ferr;
            }
            cleanups.Add(() => image!.Release(this));
            if ((flags & Linux.CLONE_NEWUSER) != 0)
            {
                // If the task is in a new user namespace, it cannot share keys.
                sessionKeyring = null;
            }
            image!.Arch!.SetReturn(0);
            if (args.Stack != 0)
            {
                image.Arch.SetStack(args.Stack + args.StackSize);
            }
            if ((flags & Linux.CLONE_SETTLS) != 0 && !image.Arch.SetTLS(args.TLS))
            {
                return Errno.EPERM;
            }
            FSContext fsContext;
            if ((flags & Linux.CLONE_FS) == 0 || (flags & Linux.CLONE_NEWNS) != 0)
            {
                fsContext = FSContext().Fork();
            }
            else
            {
                fsContext = FSContext();
                if (!fsContext.Share())
                {
                    return Errno.EAGAIN;
                }
            }
            var mntns = _mountNamespace!;
            if ((flags & Linux.CLONE_NEWNS) != 0)
            {
                var root = fsContext.RootField;
                var cwd = fsContext.CwdField;
                var merr = K.VFS().CloneMountNamespace(this, userns, mntns, ref root, ref cwd, K, out var newMntns);
                fsContext.RootField = root;
                fsContext.CwdField = cwd;
                if (merr != Errno.NOERRNO)
                {
                    return merr;
                }
                mntns = newMntns!;
            }
            else
            {
                mntns.IncRef();
            }
            cleanups.Add(() => mntns.DecRef(this));
            FDTable fdTable;
            if ((flags & Linux.CLONE_FILES) == 0)
            {
                fdTable = FdTable!.Fork(this, KernelConsts.MaxFdLimit);
            }
            else
            {
                fdTable = FdTable!;
                fdTable.IncRef();
            }
            var pidns = Tg.Pidns;
            PIDNamespace? newPidns = null;
            if (ChildPIDNamespace is not null)
            {
                pidns = ChildPIDNamespace;
            }
            else if ((flags & Linux.CLONE_NEWPID) != 0)
            {
                pidns = newPidns = pidns.NewChild(this, K, userns);
            }
            try
            {
                var tg = Tg;
                var rseqAddr = default(Addr);
                uint rseqSignature = 0;
                if ((flags & Linux.CLONE_THREAD) == 0)
                {
                    var sh = Tg.SignalHandlersField;
                    if ((flags & Linux.CLONE_SIGHAND) == 0)
                    {
                        sh = (flags & Linux.CLONE_CLEAR_SIGHAND) == 0 ? sh.Fork() : sh.Reset();
                    }
                    var termSig = new Signal((long)args.ExitSignal);
                    if ((flags & Linux.CLONE_PARENT) != 0)
                    {
                        Tg.Pidns.Owner.Mu.RLock();
                        termSig = Tg.TerminationSignalField;
                        Tg.Pidns.Owner.Mu.RUnlock();
                    }
                    tg = K.NewThreadGroup(pidns, sh, termSig, Tg.Limits().GetCopy());
                    tg.OomScoreAdj.Store(Tg.OomScoreAdj.Load());
                    tg.CoredumpFilter.Store(Tg.CoredumpFilter.Load());
                    rseqAddr = RseqAddr;
                    rseqSignature = RseqSignature;
                }
                var uc = UserCountersField;
                if (uc.Uid != creds.RealKUID)
                {
                    uc = K.GetUserCounters(creds.RealKUID);
                }
                var childCreds = creds;
                if (userns != creds.UserNamespace)
                {
                    childCreds = creds.ForkIntoUserNamespace(userns);
                }
                var cfg = new TaskConfig
                {
                    Kernel = K,
                    ThreadGroup = tg,
                    SignalMask = SignalMask(),
                    TaskImage = image,
                    FSContext = fsContext,
                    FDTable = fdTable,
                    Credentials = childCreds,
                    NoNewPrivs = GetNoNewPrivs(),
                    Niceness = Niceness(),
                    NetworkNamespace = netns,
                    AllowedCPUMask = CPUMask(),
                    UTSNamespace = utsns,
                    IPCNamespace = ipcns,
                    MountNamespace = mntns,
                    RSeqAddr = rseqAddr,
                    RSeqSignature = rseqSignature,
                    SessionKeyring = sessionKeyring,
                    ContainerID = ContainerID(),
                    UserCounters = uc,
                    Personality = _personality.Load(),
                    Origin = Origin,
                    CgroupNamespace = cgroupns,
                    CgroupFD = args.Cgroup,
                    CloneIntoCgroup = (flags & Linux.CLONE_INTO_CGROUP) != 0,
                    MakePIDFD = (flags & Linux.CLONE_PIDFD) != 0,
                };
                if ((flags & (Linux.CLONE_THREAD | Linux.CLONE_PARENT)) == 0)
                {
                    cfg.Parent = this;
                }
                else
                {
                    cfg.InheritParent = this;
                }
                var nerr = Tg.Pidns.Owner.NewTask(this, cfg, out var nt);
                release = true;
                if (nerr != Errno.NOERRNO)
                {
                    if ((flags & Linux.CLONE_THREAD) == 0)
                    {
                        tg.Release(this);
                    }
                    return nerr;
                }
                if ((flags & Linux.CLONE_VM) == 0 || (flags & Linux.CLONE_VFORK) != 0)
                {
                    nt!.SetSignalStack(SignalStack());
                }
                var tid = nt!.K.Tasks!.Root.IDOfTask(nt);
                try
                {
                    int pidFD = -1;
                    if ((flags & Linux.CLONE_PIDFD) != 0)
                    {
                        var perr = ClonePidFD(nt, (flags & Linux.CLONE_THREAD) != 0, new Addr(args.Pidfd), out pidFD);
                        if (perr != Errno.NOERRNO)
                        {
                            FailCloneAfterTaskCreation(nt);
                            return perr;
                        }
                    }
                    if (Seccheck.Seccheck.Global.Enabled(Seccheck.Point.Clone))
                    {
                        var serr = SendCloneSeccheck(nt, flags);
                        if (serr != Errno.NOERRNO)
                        {
                            FailCloneAfterTaskCreation(nt);
                            if (pidFD != -1)
                            {
                                FdTable!.Remove(this, pidFD)?.DecRef(this);
                            }
                            return serr;
                        }
                    }
                    // "If fork/clone and execve are allowed by @prog, any child
                    // processes will be constrained to the same filters and
                    // system call ABI as the parent." -
                    // Documentation/prctl/seccomp_filter.txt
                    nt.SeccompState = SeccompState;
                    if ((flags & Linux.CLONE_VFORK) != 0)
                    {
                        nt.VforkParent = this;
                    }
                    if ((flags & Linux.CLONE_CHILD_CLEARTID) != 0)
                    {
                        nt.SetClearTID(new Addr(args.ChildTID));
                    }
                    if ((flags & Linux.CLONE_CHILD_SETTID) != 0)
                    {
                        Span<byte> b = stackalloc byte[4];
                        BitConverter.TryWriteBytes(b, nt.ThreadID().Value);
                        nt.MemoryManager()!.CopyOut(this, new Addr(args.ChildTID), b, default, out _);
                    }
                    ntid = Tg.Pidns.IDOfTask(nt);
                    if ((flags & Linux.CLONE_PARENT_SETTID) != 0)
                    {
                        Span<byte> b = stackalloc byte[4];
                        BitConverter.TryWriteBytes(b, ntid.Value);
                        CopyOutBytes(new Addr(args.ParentTID), b, out _);
                    }
                    var kind = PtraceCloneKind.Clone;
                    if ((flags & Linux.CLONE_VFORK) != 0)
                    {
                        kind = PtraceCloneKind.Vfork;
                    }
                    else if (args.ExitSignal == (ulong)Linux.SIGCHLD)
                    {
                        kind = PtraceCloneKind.Fork;
                    }
                    if (PtraceClone(kind, nt, flags))
                    {
                        ctrl = (flags & Linux.CLONE_VFORK) != 0
                            ? new SyscallControl(new RunSyscallAfterPtraceEventClone(nt, ntid), false)
                            : new SyscallControl(RunSyscallAfterPtraceEventClone.NoVfork, false);
                        return Errno.NOERRNO;
                    }
                    if ((flags & Linux.CLONE_VFORK) != 0)
                    {
                        MaybeBeginVforkStop(nt);
                        ctrl = new SyscallControl(new RunSyscallAfterVforkStop(ntid), false);
                    }
                    return Errno.NOERRNO;
                }
                finally
                {
                    nt.Start(tid);
                }
            }
            finally
            {
                newPidns?.DecRef(this);
            }
        }
        finally
        {
            if (!release)
            {
                for (int i = cleanups.Count - 1; i >= 0; i--)
                {
                    cleanups[i]();
                }
            }
        }
    }

    // Installs a pidfd of nt and copies its number to addr; on failure the
    // descriptor is removed again.
    private Errno ClonePidFD(Task nt, bool isThread, Addr addr, out int fd)
    {
        fd = -1;
        var err = PidFDOpen(nt.Pid!, isThread, false, out var vfsfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = NewFDFrom(0, vfsfd!, new FDFlags(true), out fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Span<byte> b = stackalloc byte[4];
            BitConverter.TryWriteBytes(b, fd);
            err = CopyOutBytes(addr, b, out _);
            if (err != Errno.NOERRNO)
            {
                FdTable!.Remove(this, fd)?.DecRef(this);
            }
            return err;
        }
        finally
        {
            vfsfd!.DecRef(this);
        }
    }

    // Makes a task that clone created quietly exit (Go:
    // failCloneAfterTaskCreation). It was visible since NewTask, so it cannot
    // simply be dropped.
    private static void FailCloneAfterTaskCreation(Task nt)
    {
        nt.K.Tasks!.Mu.Lock();
        try
        {
            nt.ExitTracerNotified = true;
            nt.ExitTracerAcked = true;
            nt.ExitParentNotified = true;
            nt.ExitParentAcked = true;
        }
        finally
        {
            nt.K.Tasks!.Mu.Unlock();
        }
        nt.RunState = RunExitMain.Instance;
    }

    internal void MaybeBeginVforkStop(Task child)
    {
        if (child.VforkParent != this)
        {
            return;
        }
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                if (child.VforkParent != this)
                {
                    return;
                }
                if (KilledLocked())
                {
                    child.VforkParent = null;
                    return;
                }
                BeginInternalStopLocked(VforkStop.Instance);
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    internal void UnstopVforkParent()
    {
        if (Volatile.Read(ref VforkParent) is null)
        {
            return;
        }
        Tg.Pidns.Owner.Mu.Lock();
        try
        {
            var p = VforkParent;
            if (p is not null)
            {
                VforkParent = null;
                lock (p.Tg.SignalHandlersField.Mu)
                {
                    if (p.Stop is VforkStop)
                    {
                        p.EndInternalStopLocked();
                    }
                }
            }
        }
        finally
        {
            Tg.Pidns.Owner.Mu.Unlock();
        }
    }

    /// <summary>Gives the task a private copy of its descriptor table (Go: UnshareFdTable).</summary>
    public void UnshareFdTable(int maxFd)
    {
        FDTable old;
        lock (Mu)
        {
            old = FdTable!;
            FdTable = old.Fork(this, maxFd);
        }
        old.DecRef(this);
    }

    /// <summary>Whether the root differs from the mount namespace root (Go: IsChrooted).</summary>
    public bool IsChrooted()
    {
        var realRoot = _mountNamespace!.Root(this);
        var root = FSContext().RootDirectory();
        try
        {
            return root != realRoot;
        }
        finally
        {
            realRoot.DecRef(this);
            root.DecRef(this);
        }
    }
}

/// <summary>Ends the PTRACE_EVENT stop of a clone (Go: runSyscallAfterPtraceEventClone).</summary>
internal sealed class RunSyscallAfterPtraceEventClone(Task? vforkChild, ThreadID vforkChildTID) : TaskRunState
{
    public static readonly RunSyscallAfterPtraceEventClone NoVfork = new(null, default);

    // The child's TID in the parent's PID namespace, kept since the child may
    // exit and release its TID before the stop ends.
    private readonly ThreadID _vforkChildTID = vforkChildTID;

    public override TaskRunState? Execute(Task t)
    {
        if (vforkChild is not null)
        {
            t.MaybeBeginVforkStop(vforkChild);
            return new RunSyscallAfterVforkStop(_vforkChildTID);
        }
        return RunSyscallExit.Instance;
    }
}

/// <summary>Reports PTRACE_EVENT_VFORK_DONE after a vfork stop (Go: runSyscallAfterVforkStop).</summary>
internal sealed class RunSyscallAfterVforkStop(ThreadID childTID) : TaskRunState
{
    public override TaskRunState? Execute(Task t)
    {
        t.PtraceVforkDone(childTID);
        return RunSyscallExit.Instance;
    }
}
