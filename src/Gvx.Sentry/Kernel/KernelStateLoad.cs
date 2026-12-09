// The load side of pkg/sentry/kernel's stateify code (kernel_state_autogen.go,
// the load* methods of kernel_state.go and pending_signals_state.go, and the
// afterLoad hooks of task.go, kernel_state.go, and timekeeper_state.go):
// the state model to live kernel objects.

using Gvx.Abi;
using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using Gvx.State;
using AuthNS = Gvx.Sentry.Kernel.Auth.UserNamespace;
using Credentials = Gvx.Sentry.Kernel.Auth.Credentials;
using L = Gvx.Sentry.StateModel.ModelLoader;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;
using MVfs = Gvx.Sentry.StateModel.Sentry.Vfs;
using CgroupNamespaceT = Gvx.Sentry.Kernel.CgroupNamespace;
using CgroupRegistryT = Gvx.Sentry.Kernel.CgroupRegistry;
using FDTableT = Gvx.Sentry.Kernel.FDTable;
using FSContextT = Gvx.Sentry.Kernel.FSContext;
using IPCNamespaceT = Gvx.Sentry.Kernel.IPCNamespace;
using KernelTGS = Gvx.Sentry.Kernel.TaskGoroutineState;
using LimitSetT = Gvx.Sentry.Limits.LimitSet;
using MountNamespaceT = Gvx.Sentry.Vfs.MountNamespace;
using PIDNamespaceT = Gvx.Sentry.Kernel.PIDNamespace;
using SessionT = Gvx.Sentry.Kernel.Session;
using SignalHandlersT = Gvx.Sentry.Kernel.SignalHandlers;
using TaskImageT = Gvx.Sentry.Kernel.TaskImage;
using TaskSetT = Gvx.Sentry.Kernel.TaskSet;
using ThreadGroupT = Gvx.Sentry.Kernel.ThreadGroup;
using TimekeeperT = Gvx.Sentry.Kernel.Timekeeper;
using UTSNamespaceT = Gvx.Sentry.Kernel.UTSNamespace;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>Fills this kernel from its model (Kernel.StateLoad).</summary>
    internal void FromModel(ModelLoader l, M.Kernel m, Ktime.ITimerScheduler? scheduler)
    {
        l.Add(m, this);
        l.Kernel = this;
        l.Add(m.vfs, _vfs);
        TimekeeperField = TimekeeperT.Load(l, m.timekeeper, scheduler);
        Tasks = TaskSetT.Load(l, m.tasks);
        _rootUserNamespace = AuthNS.Load(l, m.rootUserNamespace);
        _rootNetworkNamespace = Inet.Namespace.Load(l, m.rootNetworkNamespace);
        _applicationCores = m.applicationCores;
        if (m.useHostCores)
        {
            throw new StateException("host CPU numbers (UseHostCores) are not restored by the port");
        }
        _extraAuxv = m.extraAuxv.Array is null ? null : Array.ConvertAll(m.extraAuxv.Span.ToArray(), a => new Arch.AuxEntry(a.Key, new Addr(a.Value)));
        _vdso = Loader.VDSO.Load(l, m.vdso);
        _vdsoParams = VDSOParamPage.Load(l, m.vdsoParams);
        _rootUTSNamespace = UTSNamespaceT.Load(l, m.rootUTSNamespace);
        _rootIPCNamespace = IPCNamespaceT.Load(l, m.rootIPCNamespace);
        RootCgroupNamespaceField = CgroupNamespaceT.Load(l, m.rootCgroupNamespace);
        SignalUnkillable = (SignalUnkillablePolicy)m.signalUnkillable;
        _dumpGoroutinesSignal = new Signal(m.dumpGoroutinesSignal);
        Futexes = Futex.Manager.Load(l, m.futexes);
        _globalInit = ThreadGroupT.Load(l, m.globalInit);
        Syslog().RestoreMsg(m.syslog.msg);
        _runningTasks.Store(m.runningTasks.value);
        _cpuClockTickerRunning = m.cpuClockTickerRunning;
        CpuClock.Store(m.cpuClock.value);
        _userCPUClock.Store(m.userCPUClock.value);
        _userSysCPUClock.Store(m.userSysCPUClock.value);
        _uniqueID.Store(m.uniqueID.value);
        _bootID = m.bootID.IsEmpty ? null : L.Str(m.bootID);
        _nextInotifyCookie.Store(m.nextInotifyCookie.value);
        if (m.netlinkPorts is not null)
        {
            l.Add(m.netlinkPorts, _netlinkPorts);
            _netlinkPorts.FromModel(m.netlinkPorts);
        }
        if (m.danglingEndpoints.Length != 0)
        {
            // Go: loadDanglingEndpoints.
            l.Late(() =>
            {
                foreach (Tcpip.IEndpoint ep in global::Gvx.Sentry.Socket.Netstack.TcpipTcpLoad.Ifaces<Tcpip.IEndpoint>(l, m.danglingEndpoints))
                {
                    Tcpip.Tcpip.AddDanglingEndpoint(ep);
                }
            });
        }
        foreach ((MVfs.FileDescription fd, M.SocketRecord? rec) in m.sockets ?? [])
        {
            _sockets[Vfs.FileDescription.Load(l, fd)!] = SocketRecord.Load(l, rec)!;
        }
        _nextSocketRecord = m.nextSocketRecord;
        _vfs.FromModel(l, m.vfs);
        _hostMount = Mount.Load(l, m.hostMount);
        _pipeMount = Mount.Load(l, m.pipeMount);
        NsfsMount = Mount.Load(l, m.nsfsMount)!;
        _shmMount = Mount.Load(l, m.shmMount);
        _socketMount = Mount.Load(l, m.socketMount);
        SysVShmDevID = m.sysVShmDevID;
        if (m.ptraceExceptions is not null)
        {
            foreach ((M.Task tracee, M.Task? tracer) in m.ptraceExceptions)
            {
                PtraceExceptions[Task.Load(l, tracee)!] = Task.Load(l, tracer);
            }
        }
        YAMAPtraceScope.Store(m.YAMAPtraceScope.value);
        CgroupRegistryField = CgroupRegistryT.Load(l, m.cgroupRegistry);
        if (m.cgroupMountsMap is not null)
        {
            _cgroupMountsMap = [];
            foreach ((ByteString k, M.CgroupMount? v) in m.cgroupMountsMap)
            {
                _cgroupMountsMap[L.Str(k)] = CgroupMount.Load(l, v)!;
            }
        }
        if (m.userCountersMap is not null)
        {
            foreach ((uint uid, M.UserCounters? uc) in m.userCountersMap)
            {
                _userCountersMap[new Auth.KUID(uid)] = UserCounters.Load(l, uc)!;
            }
        }
        MaxFDLimit.Store(m.MaxFDLimit.value);
        lock (_containerNames)
        {
            _containerNames.Clear();
            if (m.containerNames is not null)
            {
                foreach ((ByteString k, ByteString v) in m.containerNames)
                {
                    _containerNames[L.Str(k)] = L.Str(v);
                }
            }
        }
        var envs = new Dictionary<string, string[]>(StringComparer.Ordinal);
        if (m.containerEnvs is not null)
        {
            foreach ((ByteString cid, GoSlice<ByteString> env) in m.containerEnvs)
            {
                envs[L.Str(cid)] = Array.ConvertAll(env.Span.ToArray(), L.Str);
            }
        }
        SetContainerEnvsForLoad(envs);
        if (m.additionalCheckpointState is { Count: > 0 })
        {
            throw new StateException("additional checkpoint state is not restored by the port");
        }
        SetCheckpointGenForLoad(new CheckpointGeneration(m.checkpointGen.Count, m.checkpointGen.Restore));
        if (m.SaveRestoreExecConfig is { } sre)
        {
            SaveRestoreExecConfig = new SaveRestoreExecConfig
            {
                Argv = Array.ConvertAll(sre.Argv.Span.ToArray(), L.Str),
                Timeout = sre.Timeout,
                LeaderTask = Task.Load(l, sre.LeaderTask),
            };
        }
        AllowSUID = m.AllowSUID;
        IOUringEnabled = m.IOUringEnabled;
        LandlockEnabled = m.LandlockEnabled;
        MaxKeySetSize.Store(m.MaxKeySetSize.value);
        HostNamePoller.FromModel(l, m.HostNamePoller);
        DomainNamePoller.FromModel(l, m.DomainNamePoller);
    }
}

public sealed partial class TaskSet
{
    private TaskSet(ModelLoader l)
    {
    }

    internal static TaskSet? Load(ModelLoader l, M.TaskSet? m) => l.Obj(m, _ => new TaskSet(l), (ts, m) => ts.Fill(l, m));

    private void Fill(ModelLoader l, M.TaskSet m)
    {
        Root = PIDNamespaceT.Load(l, m.Root)!;
        for (M.Session? s = m.sessions.head; s is not null; s = s.sessionEntry.next)
        {
            Session live = SessionT.Load(l, s)!;
            live.Entry = Sessions.AddLast(live);
        }
        LiveTasks = m.liveTasks;
        NoNewTasksIfZeroLive = m.noNewTasksIfZeroLive;
    }
}

public sealed partial class PIDNamespace
{
    private PIDNamespace(ModelLoader l)
    {
    }

    internal static PIDNamespace? Load(ModelLoader l, M.PIDNamespace? m) => l.Obj(m, _ => new PIDNamespace(l), (ns, m) => ns.Fill(l, m));

    private void Fill(ModelLoader l, M.PIDNamespace m)
    {
        Owner = TaskSetT.Load(l, m.owner)!;
        Parent = Load(l, m.parent);
        _userns = AuthNS.Load(l, m.userns)!;
        _id = m.id;
        Last = new ThreadID(m.last);
        NoInit = m.noInit;
        if (m.tasks is not null)
        {
            foreach ((int tid, M.Task? t) in m.tasks)
            {
                Tasks[new ThreadID(tid)] = Task.Load(l, t)!;
            }
        }
        if (m.tids is not null)
        {
            foreach ((M.Task t, int tid) in m.tids)
            {
                Tids[Task.Load(l, t)!] = new ThreadID(tid);
            }
        }
        if (m.tgids is not null)
        {
            foreach ((M.ThreadGroup tg, int id) in m.tgids)
            {
                Tgids[ThreadGroupT.Load(l, tg)!] = new ThreadID(id);
            }
        }
        if (m.sessions is not null)
        {
            foreach ((int id, M.Session? s) in m.sessions)
            {
                SessionsByID[new SessionID(id)] = SessionT.Load(l, s)!;
            }
        }
        if (m.sids is not null)
        {
            foreach ((M.Session s, int id) in m.sids)
            {
                Sids[SessionT.Load(l, s)!] = new SessionID(id);
            }
        }
        if (m.processGroups is not null)
        {
            foreach ((int id, M.ProcessGroup? pg) in m.processGroups)
            {
                ProcessGroups[new ProcessGroupID(id)] = ProcessGroup.Load(l, pg)!;
            }
        }
        if (m.pgids is not null)
        {
            foreach ((M.ProcessGroup pg, int id) in m.pgids)
            {
                Pgids[ProcessGroup.Load(l, pg)!] = new ProcessGroupID(id);
            }
        }
        Exiting = m.exiting;
        _inode = Fsimpl.Nsfs.Inode.Load(l, m.inode);
    }
}

public sealed partial class Session
{
    private Session(ModelLoader l)
    {
    }

    internal static Session? Load(ModelLoader l, M.Session? m) => l.Obj(m, _ => new Session(l), (s, m) => s.Fill(l, m));

    private void Fill(ModelLoader l, M.Session m)
    {
        _refs = m.SessionRefs.refCount.value;
        Leader = ThreadGroupT.Load(l, m.leader)!;
        Id = new SessionID(m.id);
        Foreground = ProcessGroup.Load(l, m.foreground);
        for (M.ProcessGroup? pg = m.processGroups.head; pg is not null; pg = pg.processGroupEntry.next)
        {
            ProcessGroup live = ProcessGroup.Load(l, pg)!;
            live.Entry = ProcessGroups.AddLast(live);
        }
    }
}

public sealed partial class ProcessGroup
{
    private ProcessGroup(ModelLoader l)
    {
    }

    internal static ProcessGroup? Load(ModelLoader l, M.ProcessGroup? m) => l.Obj(m, _ => new ProcessGroup(l), (pg, m) => pg.Fill(l, m));

    private void Fill(ModelLoader l, M.ProcessGroup m)
    {
        _refs = m.refs.refCount.value;
        OriginatorField = ThreadGroupT.Load(l, m.originator)!;
        Id = new ProcessGroupID(m.id);
        SessionField = SessionT.Load(l, m.session)!;
        Ancestors = m.ancestors;
    }
}

public sealed partial class ThreadGroup
{
    private ThreadGroup(ModelLoader l, M.ThreadGroup m)
    {
        Pidns = null!;
        SignalHandlersField = null!;
        // Objects that Go holds inline, which other objects may point to.
        l.Add(m.appCPUClock, AppCPUClock);
        l.Add(m.appSysCPUClock, AppSysCPUClock);
        l.Add(m.itimerRealListener, new ItimerRealListener(this));
        l.Add(m.itimerVirtListener, new ItimerVirtListener(this));
        l.Add(m.itimerProfListener, new ItimerProfListener(this));
        l.Add(m.rlimitCPUSoftListener, new RlimitCPUSoftListener(this));
        l.Add(m.rlimitCPUHardListener, new RlimitCPUHardListener(this));
    }

    internal static ThreadGroup? Load(ModelLoader l, M.ThreadGroup? m) => l.Obj(m, m => new ThreadGroup(l, m), (tg, m) => tg.Fill(l, m));

    private void Fill(ModelLoader l, M.ThreadGroup m)
    {
        M.ThreadGroupNode n = m.threadGroupNode;
        Pidns = PIDNamespaceT.Load(l, n.pidns)!;
        PidWithinNS.Store(n.pidWithinNS.value);
        LeaderLocked = Task.Load(l, n.leader);
        Execing = Task.Load(l, n.execing);
        for (M.Task? t = n.tasks.head; t is not null; t = t.taskNode.taskEntry.next)
        {
            Task live = Task.Load(l, t)!;
            live.TgEntry = Tasks.AddLast(live);
        }
        TasksCount = (int)n.tasksCount;
        LiveTasks = (int)n.liveTasks;
        ActiveTasks = (int)n.activeTasks;
        SignalHandlersField = SignalHandlersT.Load(l, m.signalHandlers)!;
        PendingSignals.FromModel(l, m.pendingSignals);
        GroupStopDequeued = m.groupStopDequeued;
        GroupStopSignal = new Signal(m.groupStopSignal);
        GroupStopPendingCount = (int)m.groupStopPendingCount;
        GroupStopComplete = m.groupStopComplete;
        GroupStopWaitable = m.groupStopWaitable;
        GroupContNotify = m.groupContNotify;
        GroupContInterrupted = m.groupContInterrupted;
        GroupContWaitable = m.groupContWaitable;
        SignalUnkillable.Store(L.B(m.signalUnkillable));
        Exiting = m.exiting;
        ExitStatusField = new WaitStatus(m.exitStatus);
        TerminationSignalField = new Signal(m.terminationSignal);
        ItimerRealTimer = Ktime.SampledTimer.Load(l, m.itimerRealTimer)!;
        ItimerVirtTimer = Ktime.SyntheticTimer.Load(l, m.itimerVirtTimer);
        ItimerProfTimer = Ktime.SyntheticTimer.Load(l, m.itimerProfTimer);
        RlimitCPUSoftTimer = Ktime.SyntheticTimer.Load(l, m.rlimitCPUSoftTimer);
        RlimitCPUHardTimer = Ktime.SyntheticTimer.Load(l, m.rlimitCPUHardTimer);
        if (m.timers is not null)
        {
            foreach ((int id, M.IntervalTimer? it) in m.timers)
            {
                Timers[id] = IntervalTimer.Load(l, it)!;
            }
        }
        NextTimerID = m.nextTimerID;
        AppCPUClockLast = Task.Load(l, m.appCPUClockLast);
        AppCPUClock.FromModel(l, m.appCPUClock);
        AppSysCPUClockLast = Task.Load(l, m.appSysCPUClockLast);
        AppSysCPUClock.FromModel(l, m.appSysCPUClock);
        YieldCount.Store(m.yieldCount.value);
        ChildCPUStats = m.childCPUStats.FromModel();
        IOUsageField.FromModel(l, m.ioUsage);
        MaxRSS = m.maxRSS;
        ChildMaxRSS = m.childMaxRSS;
        _limits = LimitSetT.Load(l, m.limits)!;
        ProcessGroupField = ProcessGroup.Load(l, m.processGroup);
        ExecedField = m.execed;
        OldRSeqCritical = OldRSeqCriticalRegion.FromModel(m.oldRSeqCritical);
        TtyField = Gvx.Sentry.Kernel.TTY.Load(l, m.tty);
        OomScoreAdj.Store(m.oomScoreAdj.value);
        IsChildSubreaperField = m.isChildSubreaper;
        HasChildSubreaper = m.hasChildSubreaper;
        ContainerInit = m.containerInit;
        ExecveCredsMutexLocked = m.execveCredsMutexLocked;
        if (m.execveCredsMutexWaiters is not null)
        {
            foreach (M.Task t in m.execveCredsMutexWaiters.Keys)
            {
                ExecveCredsMutexWaiters[Task.Load(l, t)!] = 0;
            }
        }
        SigsegvLockCount.Store(m.sigsegvLockCount.value);
        CoredumpFilter.Store(m.coredumpFilter.value);
    }
}

public sealed partial record class OldRSeqCriticalRegion
{
    internal static OldRSeqCriticalRegion FromModel(M.OldRSeqCriticalRegion? m) => m is null
        ? new OldRSeqCriticalRegion()
        : new OldRSeqCriticalRegion { CriticalSection = new AddrRange(new Addr(m.CriticalSection.Start), new Addr(m.CriticalSection.End)), Restart = new Addr(m.Restart) };
}

public sealed partial class Task
{
    private Task(ModelLoader l, M.Task m)
    {
        Tg = null!;
        K = null!;
        Image = null!;
        UserCountersField = null!;
        _containerID = "";
        _creds = null!;
        _fsContext = null!;
        l.Add(m.appCPUClock, AppCPUClock);
        l.Add(m.appSysCPUClock, AppSysCPUClock);
        _futexWaiter = Gvx.Sentry.Kernel.Futex.Waiter.NewWaiter();
    }

    internal static Task? Load(ModelLoader l, M.Task? m) => l.Obj(m, m => new Task(l, m), (t, m) => t.Fill(l, m));

    private void Fill(ModelLoader l, M.Task m)
    {
        // The signal queue links the entries of signalfds.
        Vfs.VfsObjectModels.LoadQueue(l, m.signalQueue, SignalQueue);
        Tg = ThreadGroupT.Load(l, m.taskNode.tg)!;
        ParentField = Load(l, m.taskNode.parent);
        if (m.taskNode.children is not null)
        {
            foreach (M.Task c in m.taskNode.children.Keys)
            {
                ChildrenLocked[Load(l, c)!] = 0;
            }
        }
        ChildPIDNamespace = PIDNamespaceT.Load(l, m.taskNode.childPIDNamespace);
        RunState = KernelLoadExtensions.RunStateFromModel(m.runState);
        if (m.taskWorkCount.value != 0 || m.taskWork.Length != 0)
        {
            throw new StateException("pending task work is not restored by the port");
        }
        HaveSyscallReturn = m.haveSyscallReturn;
        BypassSeccompRestartSyscall = m.bypassSeccompRestartSyscall;
        AppCPUClock.FromModel(l, m.appCPUClock);
        AppSysCPUClock.FromModel(l, m.appSysCPUClock);
        YieldCountField.Store(m.yieldCount.value);
        PendingSignalsField.FromModel(l, m.pendingSignals);
        SignalMaskField.Store(m.signalMask.value);
        RealSignalMask = new SignalSet(m.realSignalMask);
        HaveSavedSignalMask = m.haveSavedSignalMask;
        SavedSignalMask = new SignalSet(m.savedSignalMask);
        SignalStackField = new SignalStack { Addr = m.signalStack.Addr, Flags = m.signalStack.Flags, Size = m.signalStack.Size };
        GroupStopPending = m.groupStopPending;
        FreezeOrdered = m.freezeOrdered;
        HasFreezeCredit = m.hasFreezeCredit;
        FreezeCreditCgroup = KernelLoadExtensions.Cgroup2FromModel(l, m.freezeCreditCgroup);
        GroupStopAcknowledged = m.groupStopAcknowledged;
        TrapStopPending = m.trapStopPending;
        TrapNotifyPending = m.trapNotifyPending;
        Stop = KernelLoadExtensions.StopFromModel(m.stop);
        ExitStatusField = new WaitStatus(m.exitStatus);
        if (m.syscallRestartBlock is not null)
        {
            _syscallRestartBlock = Syscalls.Linux.Linux.RestartBlockFromModel(l, m.syscallRestartBlock)
                ?? throw new StateException($"syscall restart block {m.syscallRestartBlock.GetType().Name} is not restored by the port");
        }
        K = l.Kernel!;
        _containerID = L.Str(m.containerID);
        Image = TaskImageT.FromModel(l, m.image);
        _fsContext = FSContextT.Load(l, m.fsContext)!;
        FdTable = FDTableT.Load(l, m.fdTable);
        UserDumpable = m.userDumpable;
        VforkParent = Load(l, m.vforkParent);
        _exitState.Store(m.exitState.value);
        ExitTracerNotified = m.exitTracerNotified;
        ExitTracerAcked = m.exitTracerAcked;
        ExitParentNotified = m.exitParentNotified;
        ExitParentAcked = m.exitParentAcked;
        PtraceTracer = Load(l, m.ptraceTracer);
        PtracerCreds = Gvx.Sentry.Kernel.Auth.Credentials.Load(l, m.ptracerCreds);
        if (m.ptraceTracees is not null)
        {
            foreach (M.Task t in m.ptraceTracees.Keys)
            {
                PtraceTracees[Load(l, t)!] = 0;
            }
        }
        PtraceSeized = m.ptraceSeized;
        PtraceOpts = m.ptraceOpts.FromModel();
        PtraceSyscallModeField = (PtraceSyscallMode)m.ptraceSyscallMode;
        PtraceSinglestep = m.ptraceSinglestep;
        PtraceCode = m.ptraceCode;
        if (m.ptraceSiginfo is not null)
        {
            throw new StateException("ptrace signal information is not restored by the port");
        }
        PtraceEventMsg = m.ptraceEventMsg;
        PtraceYAMAExceptionAdded = m.ptraceYAMAExceptionAdded;
        IoUsage.FromModel(l, m.ioUsage);
        _creds = Gvx.Sentry.Kernel.Auth.Credentials.Load(l, m.creds.ptr)!;
        _noNewPrivs = m.noNewPrivs;
        _utsns = UTSNamespaceT.Load(l, m.utsns);
        _ipcns = IPCNamespaceT.Load(l, m.ipcns);
        _cgroupns = CgroupNamespaceT.Load(l, m.cgroupns);
        _mountNamespace = MountNamespaceT.Load(l, m.mountNamespace);
        _parentDeathSignal = new Signal(m.parentDeathSignal);
        // Go: loadSeccomp.
        _seccomp = l.Obj(m.seccomp, sm => new TaskSeccomp
        {
            Filters = Array.ConvertAll(sm.filters.Span.ToArray(), f => SyscallFilter.FromModel(l, f)),
            Cache = (uint[])sm.cache.Clone(),
            CacheAuditNumber = sm.cacheAuditNumber,
        }, static (_, _) => { });
        ClearTID = new Addr(m.cleartid);
        _allowedCPUMask = new Sched.CPUSet(m.allowedCPUMask.Span.ToArray());
        _cpu.Store(m.cpu.value);
        _scheduler = (uint)m.scheduler;
        _niceness = m.niceness;
        _ioprio = (int)m.ioprio;
        _numaPolicy = new NumaPolicy(m.numaPolicy);
        _numaNodeMask = m.numaNodeMask;
        _netns = Inet.Namespace.Load(l, m.netns);
        RseqCPU = m.rseqCPU;
        OldRSeqCPUAddr = new Addr(m.oldRSeqCPUAddr);
        RseqAddr = new Addr(m.rseqAddr);
        RseqSignature = m.rseqSignature;
        _robustList = new Addr(m.robustList);
        _startTime = Ktime.Time.FromNanoseconds(m.startTime.ns);
        if (m.kcov is not null)
        {
            throw new StateException("kcov is not restored by the port");
        }
        if (m.cgroups is null)
        {
            CgroupsField = null;
        }
        else
        {
            CgroupsField = [];
            foreach (M.Cgroup c in m.cgroups.Keys)
            {
                CgroupsField[new Cgroup(Fsimpl.Kernfs.Dentry.Load(l, c.Dentry)!, (ICgroupImpl)ModelLoad.Iface(l, c.CgroupImpl)!)] = 0;
            }
        }
        _cgroup2 = KernelLoadExtensions.Cgroup2FromModel(l, m.cgroup2);
        _memCgID.Store(m.memCgID.value);
        UserCountersField = UserCounters.Load(l, m.userCounters)!;
        _sessionKeyring = Auth.Key.Load(l, m.sessionKeyring);
        _personality.Store(m.personality.value);
        Origin = (TaskOrigin)m.Origin;
        _onDestroyAction = m.onDestroyAction is null ? null : new(ReferenceEqualityComparer.Instance);
        foreach (object a in m.onDestroyAction?.Keys ?? (IEnumerable<object>)[])
        {
            _onDestroyAction![(ITaskDestroyAction)ModelLoad.Iface(l, a)!] = 0;
        }
        ExecveCredsMutexOwner = ThreadGroupT.Load(l, m.execveCredsMutexOwner);
        Pid = PidStruct.Load(l, m.pid);
        l.AfterLoad(AfterLoad);
    }

    // Go: Task.afterLoad.
    private void AfterLoad()
    {
        SetGostate(KernelTGS.TaskGoroutineNonexistent);
        if (Stop is not null)
        {
            StopCount.Store(1);
        }
        RseqPreempted = true;
        P = K.Platform.NewContext(AsyncContext());
    }
}

public sealed partial class TaskImage
{
    internal static TaskImage FromModel(ModelLoader l, M.TaskImage m)
    {
        var img = new TaskImage
        {
            Name = L.Str(m.Name),
            Arch = Gvx.Sentry.Arch.Amd64.Context64.Load(l, m.Arch),
            MemoryManager = Mm.MemoryManager.Load(l, m.MemoryManager),
            Fu = Futex.Manager.Load(l, m.fu),
            NotDumpable = m.NotDumpable,
        };
        // Go: loadSt.
        img.St = SyscallTable.Lookup((Abi.OS)m.st.OS, new Gvx.Sentry.Arch.Arch((int)m.st.Arch))
            ?? throw new StateException($"syscall table for OS {m.st.OS} Arch {m.st.Arch} not found");
        return img;
    }
}

public sealed partial class SignalHandlers
{
    internal static SignalHandlers? Load(ModelLoader l, M.SignalHandlers? m) => l.Obj(m, _ => New(), (sh, m) => sh.Fill(m));

    private void Fill(M.SignalHandlers m)
    {
        if (m.actions is null)
        {
            return;
        }
        foreach ((long sig, StateModel.Abi.Linux.SigAction a) in m.actions)
        {
            Actions[sig] = new SigAction { Handler = a.Handler, Flags = a.Flags, Restorer = a.Restorer, Mask = a.Mask };
            Present |= 1UL << (int)(sig - 1);
        }
    }
}

public sealed partial class PendingSignals
{
    /// <summary>Loads the signals of the model (Go: loadSignals).</summary>
    internal void FromModel(ModelLoader l, M.PendingSignals m)
    {
        foreach (M.SavedPendingSignal sps in m.signals.Span)
        {
            StateModel.Abi.Linux.SignalInfo si = sps.si!;
            var info = new SignalInfo { Signo = si.Signo, Errno = si.Errno, Code = si.Code };
            si.Fields.CopyTo((Span<byte>)info.Fields);
            IntervalTimer? timer = IntervalTimer.Load(l, sps.timer);
            Enqueue(info, timer);
        }
    }
}

public sealed partial class UserCounters
{
    internal static UserCounters? Load(ModelLoader l, M.UserCounters? m) => l.Obj(m, _ => new UserCounters(), (uc, m) =>
    {
        uc.Uid = new Auth.KUID(m.uid);
        uc._rlimitNProc.Store(m.rlimitNProc.value);
    });
}

public sealed partial class UTSNamespace
{
    private UTSNamespace(ModelLoader l)
    {
        _hostName = "";
        _domainName = "";
    }

    internal static UTSNamespace? Load(ModelLoader l, M.UTSNamespace? m) => l.Obj(m, _ => new UTSNamespace(l), (ns, m) =>
    {
        ns._hostName = L.Str(m.hostName);
        ns._hostNameChanged = m.hostNameChanged;
        ns._domainName = L.Str(m.domainName);
        ns._domainNameChanged = m.domainNameChanged;
        ns._userns = AuthNS.Load(l, m.userns)!;
        ns._inode = Fsimpl.Nsfs.Inode.Load(l, m.inode);
    });
}

public sealed partial class IPCNamespace
{
    private IPCNamespace(ModelLoader l)
    {
    }

    internal static IPCNamespace? Load(ModelLoader l, M.IPCNamespace? m) => l.Obj(m, _ => new IPCNamespace(l), (ns, m) =>
    {
        ns._inode = Fsimpl.Nsfs.Inode.Load(l, m.inode);
        ns._userNS = AuthNS.Load(l, m.userNS)!;
        ns._queues = Msgqueue.Registry.Load(l, m.queues)!;
        ns._semaphores = Semaphore.Registry.Load(l, m.semaphores)!;
        ns._shms = Shm.Registry.Load(l, m.shms)!;
        ns._posixQueues = Mq.Registry.Load(l, m.posixQueues);
    });
}

public sealed partial class CgroupNamespace
{
    private CgroupNamespace(ModelLoader l)
    {
    }

    internal static CgroupNamespace? Load(ModelLoader l, M.CgroupNamespace? m) => l.Obj(m, _ => new CgroupNamespace(l), (ns, m) =>
    {
        ns._root = KernelLoadExtensions.Cgroup2FromModel(l, m.root)!;
        ns._userns = AuthNS.Load(l, m.userns)!;
        ns._inode = Fsimpl.Nsfs.Inode.Load(l, m.inode);
    });
}

public sealed partial class Timekeeper
{
    // Go: Timekeeper.afterLoad, with the clocks of the model.
    private Timekeeper(ModelLoader l, M.Timekeeper m, Ktime.ITimerScheduler? scheduler)
    {
        if (scheduler is not null)
        {
            TimerScheduler = scheduler;
        }
        _realtimeClock = new TimekeeperClock(this, Time.ClockID.Realtime);
        _monotonicClock = new TimekeeperClock(this, Time.ClockID.Monotonic);
        _boottimeClock = new TimekeeperClock(this, Time.ClockID.Boottime);
        if (m.realtimeClock is not null)
        {
            l.Add(m.realtimeClock, _realtimeClock);
        }
        if (m.monotonicClock is not null)
        {
            l.Add(m.monotonicClock, _monotonicClock);
        }
        if (m.boottimeClock is not null)
        {
            l.Add(m.boottimeClock, _boottimeClock);
        }
        _restored = true;
    }

    internal static Timekeeper? Load(ModelLoader l, M.Timekeeper? m, Ktime.ITimerScheduler? scheduler) =>
        l.Obj(m, m => new Timekeeper(l, m, scheduler), (tk, m) =>
        {
            tk._bootTime = Ktime.Time.FromNanoseconds(m.bootTime.ns);
            tk._boottimeOffset = m.boottimeOffset;
            tk._saveMonotonic = m.saveMonotonic;
            tk._saveRealtime = m.saveRealtime;
        });

    /// <summary>The clock of this Timekeeper that a timekeeperClock model names.</summary>
    internal static Ktime.IClock? ClockFromModel(ModelLoader l, M.TimekeeperClock m)
    {
        if (l.TryGet(m, out object live))
        {
            return (Ktime.IClock)live;
        }
        // A clock that the Timekeeper's model does not hold (MonotonicRaw).
        Timekeeper tk = Load(l, m.tk, null)!;
        return (Time.ClockID)m.c switch
        {
            Time.ClockID.Realtime => tk._realtimeClock,
            Time.ClockID.Monotonic => tk._monotonicClock,
            Time.ClockID.Boottime => tk._boottimeClock,
            _ => throw new StateException($"timekeeper clock {m.c} is not restored by the port"),
        };
    }
}

public sealed partial class VDSOParamPage
{
    internal static VDSOParamPage? Load(ModelLoader l, M.VDSOParamPage? m) =>
        l.Obj(m, m => new VDSOParamPage(Pgalloc.MemoryFile.FromContext(l.Ctx)!, new Memmap.FileRange(m.fr.Start, m.fr.End)), (p, m) =>
        {
            p._seq = m.seq;
            m.copyScratchBuffer.Span.CopyTo(p._copyScratchBuffer);
        });
}

public sealed partial class FDTable
{
    private FDTable(ModelLoader l)
    {
        _fdBitmap = new Bitmap(ushort.MaxValue);
    }

    internal static FDTable? Load(ModelLoader l, M.FDTable? m) => l.Obj(m, _ => new FDTable(l), (t, m) => t.Fill(l, m));

    private void Fill(ModelLoader l, M.FDTable m)
    {
        _refs.LoadRefs(this, m.FDTableRefs.refCount.value);
        _k = l.Kernel!;
        if (m.descriptorTable is null)
        {
            return;
        }
        // Go: loadDescriptorTable. The table's references are already
        // counted in the files.
        foreach ((int fd, M.Descriptor d) in m.descriptorTable)
        {
            if (fd < 0)
            {
                throw new StateException($"FD is not supposed to be negative. FD: {fd}");
            }
            FileDescription? file = FileDescription.Load(l, d.file);
            Swap(fd, file, new FDFlags { CloseOnExec = d.flags.CloseOnExec });
            _fdBitmap.Add((uint)fd);
        }
    }
}

public sealed partial class FSContext
{
    private FSContext(ModelLoader l)
    {
    }

    internal static FSContext? Load(ModelLoader l, M.FSContext? m) => l.Obj(m, _ => new FSContext(l), (f, m) =>
    {
        f._refs.LoadRefs(f, m.FSContextRefs.refCount.value);
        f.RootField = m.root.FromModel(l);
        f.CwdField = m.cwd.FromModel(l);
        f._umask = (uint)m.umask;
        f._preventSharing = m.preventSharing;
    });
}

public sealed partial class CgroupRegistry
{
    internal static CgroupRegistry? Load(ModelLoader l, M.CgroupRegistry? m) => l.Obj(m, _ => new CgroupRegistry(), (r, m) =>
    {
        r.V2fs = Vfs.Filesystem.Load(l, m.v2fs);
        r._lastHierarchyID.Store(m.lastHierarchyID.value);
        r._lastCgroupID.Store(m.lastCgroupID.value);
        // The port walks its maps in insertion order: keep Go's registration order.
        if (m.controllers is not null)
        {
            foreach (ByteString ty in m.controllers.Keys.OrderBy(k => L.Str(k), StringComparer.Ordinal))
            {
                r._controllers[L.Str(ty)] = (ICgroupController)ModelLoad.Iface(l, m.controllers[ty])!;
            }
        }
        var hs = new Dictionary<uint, CgroupHierarchy>();
        CgroupHierarchy H(M.Hierarchy hm)
        {
            if (!hs.TryGetValue(hm.id, out CgroupHierarchy? h))
            {
                h = new CgroupHierarchy { Id = hm.id, Name = L.Str(hm.name), Fs = Vfs.Filesystem.Load(l, hm.fs)! };
                if (hm.controllers is not null)
                {
                    foreach (ByteString ty in hm.controllers.Keys.OrderBy(k => L.Str(k), StringComparer.Ordinal))
                    {
                        h.Controllers[L.Str(ty)] = (ICgroupController)ModelLoad.Iface(l, hm.controllers[ty])!;
                    }
                }
                hs[hm.id] = h;
            }
            return h;
        }
        if (m.hierarchies is not null)
        {
            foreach (uint id in m.hierarchies.Keys.Order())
            {
                r._hierarchies[id] = H(m.hierarchies[id]);
            }
        }
        if (m.hierarchiesByName is not null)
        {
            foreach (ByteString name in m.hierarchiesByName.Keys.OrderBy(k => L.Str(k), StringComparer.Ordinal))
            {
                r._hierarchiesByName[L.Str(name)] = H(m.hierarchiesByName[name]);
            }
        }
        if (m.cgroups is not null)
        {
            foreach (uint id in m.cgroups.Keys.Order())
            {
                r._cgroups[id] = (ICgroupImpl)ModelLoad.Iface(l, m.cgroups[id])!;
            }
        }
    });
}

public sealed partial class SyslogMessages
{
    internal void RestoreMsg(GoSlice<byte> msg)
    {
        lock (_mu)
        {
            _msg = msg.Array is null ? null : msg.Span.ToArray();
        }
    }
}

public sealed partial class IntervalTimer
{
    private IntervalTimer(ModelLoader l, M.IntervalTimer m)
        : this(Ktime.KtimeLoad.ClockFromModel(l, m.clock), new TimerID(m.id), m.sigval)
    {
    }

    internal static IntervalTimer? Load(ModelLoader l, M.IntervalTimer? m) => l.Obj(m, m => new IntervalTimer(l, m), (it, m) =>
    {
        it._timer = KernelLoadExtensions.TimerFromModel(l, m.timer);
        it._target = Task.Load(l, m.target);
        it._signo = new Signal(m.signo);
        it._group = m.group;
        it._sigpending = m.sigpending;
        it._sigorphan = m.sigorphan;
        it._overrunCur = m.overrunCur;
        it._overrunLast = m.overrunLast;
    });
}

internal static class KernelLoadExtensions
{
    /// <summary>The task stop of a model: Go's group and frozen stops are typed nil pointers.</summary>
    internal static ITaskStop? StopFromModel(object? m) => m switch
    {
        null => null,
        GoNilPointer p when p.Type == M.GroupStop.StateType => GroupStop.Instance,
        GoNilPointer p when p.Type == M.FrozenStop.StateType => FrozenStop.Instance,
        _ => throw new StateException($"task stop {m} is not restored by the port"),
    };

    /// <summary>The ktime.Timer an interface model holds.</summary>
    internal static Ktime.ITimer? TimerFromModel(ModelLoader l, object? m) => m switch
    {
        null => null,
        StateModel.Sentry.Ktime.SampledTimer st => Ktime.SampledTimer.Load(l, st),
        StateModel.Sentry.Ktime.SyntheticTimer st => Ktime.SyntheticTimer.Load(l, st),
        _ => throw new StateException($"timer {m.GetType().FullName} is not restored by the port"),
    };

    /// <summary>The run state of a model: Go's run states are typed nil pointers or structs.</summary>
    internal static TaskRunState? RunStateFromModel(object? m) => m switch
    {
        null => null,
        GoNilPointer p when p.Type == M.RunApp.StateType => RunApp.Instance,
        GoNilPointer p when p.Type == M.RunExit.StateType => RunExit.Instance,
        GoNilPointer p when p.Type == M.RunExitMain.StateType => RunExitMain.Instance,
        GoNilPointer p when p.Type == M.RunExitNotify.StateType => RunExitNotify.Instance,
        GoNilPointer p when p.Type == M.RunInterrupt.StateType => RunInterrupt.Instance,
        GoNilPointer p when p.Type == M.RunInterruptAfterSignalDeliveryStop.StateType => RunInterruptAfterSignalDeliveryStop.Instance,
        GoNilPointer p when p.Type == M.RunSyscallAfterSyscallEnterStop.StateType => RunSyscallAfterSyscallEnterStop.Instance,
        GoNilPointer p when p.Type == M.RunSyscallAfterSysemuStop.StateType => RunSyscallAfterSysemuStop.Instance,
        GoNilPointer p when p.Type == M.RunSyscallReinvoke.StateType => RunSyscallReinvoke.Instance,
        GoNilPointer p when p.Type == M.RunSyscallExit.StateType => RunSyscallExit.Instance,
        GoNilPointer p when p.Type == M.RunSyscallAfterPtraceEventSeccomp.StateType => RunSyscallAfterPtraceEventSeccomp.Instance,
        _ => throw new StateException($"task run state {m} is not restored by the port"),
    };

    /// <summary>The cgroup2 node an interface model holds.</summary>
    internal static ICgroup2? Cgroup2FromModel(ModelLoader l, object? m) => m is null ? null : (ICgroup2)ModelLoad.Iface(l, m)!;

    internal static Usage.CPUStats FromModel(this StateModel.Sentry.Usage.CPUStats c) =>
        new() { UserTime = c.UserTime, SysTime = c.SysTime, VoluntarySwitches = c.VoluntarySwitches };

    internal static PtraceOptions FromModel(this M.PtraceOptions o) => new()
    {
        ExitKill = o.ExitKill,
        SysGood = o.SysGood,
        TraceClone = o.TraceClone,
        TraceExec = o.TraceExec,
        TraceExit = o.TraceExit,
        TraceFork = o.TraceFork,
        TraceSeccomp = o.TraceSeccomp,
        TraceVfork = o.TraceVfork,
        TraceVforkDone = o.TraceVforkDone,
    };

    internal static VirtualDentry FromModel(this MVfs.VirtualDentry vd, ModelLoader l) =>
        new VirtualDentry(Mount.Load(l, vd.mount), Vfs.Dentry.Load(l, vd.dentry));
}
