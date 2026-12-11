// The save side of pkg/sentry/kernel's stateify code
// (kernel_state_autogen.go and the beforeSave and save* methods of
// kernel.go, task.go, threads.go, sessions.go, timekeeper_state.go, and
// pending_signals_state.go): live kernel objects to the state model.

using Gvx.Abi;
using Gvx.Sentry.StateModel;
using Gvx.Sentry.Vfs;
using Gvx.State;
using M = Gvx.Sentry.StateModel.Sentry.Kernel;
using MCpuid = Gvx.Sentry.StateModel.Cpuid;
using MKtime = Gvx.Sentry.StateModel.Sentry.Ktime;
using MLinux = Gvx.Sentry.StateModel.Abi.Linux;
using MUsage = Gvx.Sentry.StateModel.Sentry.Usage;
using MVfs = Gvx.Sentry.StateModel.Sentry.Vfs;
using MWaiter = Gvx.Sentry.StateModel.Waiter;
using S = Gvx.Sentry.StateModel.ModelSaver;

namespace Gvx.Sentry.Kernel;

public sealed partial class Kernel
{
    /// <summary>The model of the kernel (Kernel.StateSave).</summary>
    internal M.Kernel ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Kernel m))
        {
            return m;
        }
        m = s.Add(this, new M.Kernel());
        s.Kernel = m;
        // The inline VirtualFilesystem is the model of the live one.
        s.Add(_vfs, m.vfs);
        m.featureSet = FeatureSetModel();
        m.timekeeper = TimekeeperField?.ToModel(s);
        m.tasks = Tasks?.ToModel(s);
        m.rootUserNamespace = _rootUserNamespace?.ToModel(s);
        m.rootNetworkNamespace = _rootNetworkNamespace?.ToModel(s);
        m.applicationCores = _applicationCores;
        m.extraAuxv = _extraAuxv is not { Length: > 0 } ? default : Array.ConvertAll(_extraAuxv, a => a.ToModel());
        m.vdso = _vdso?.ToModel(s);
        m.vdsoParams = _vdsoParams?.ToModel(s);
        m.rootUTSNamespace = _rootUTSNamespace?.ToModel(s);
        m.rootIPCNamespace = _rootIPCNamespace?.ToModel(s);
        m.rootCgroupNamespace = RootCgroupNamespaceField?.ToModel(s);
        m.signalUnkillable = (long)SignalUnkillable;
        m.dumpGoroutinesSignal = (long)_dumpGoroutinesSignal.Value;
        m.futexes = Futexes?.ToModel(s);
        m.globalInit = _globalInit?.ToModel(s);
        m.syslog = new M.Syslog { msg = Syslog().MsgForSave() };
        m.runningTasks = S.I64(_runningTasks.Load());
        m.cpuClockTickerRunning = _cpuClockTickerRunning;
        m.cpuClock = S.I64(CpuClock.Load());
        m.userCPUClock = S.I64(_userCPUClock.Load());
        m.userSysCPUClock = S.I64(_userSysCPUClock.Load());
        m.uniqueID = S.U64(_uniqueID.Load());
        m.bootID = S.S(_bootID);
        m.nextInotifyCookie = S.U32(_nextInotifyCookie.Load());
        m.netlinkPorts = _netlinkPorts.ToModel(s);
        // Go saves tcpip.GetDanglingEndpoints(), which is never nil.
        m.danglingEndpoints = global::Gvx.Sentry.Socket.Netstack.TcpipTcpSave.Dangling(
            s, (_rootNetworkNamespace?.Stack() as global::Gvx.Sentry.Socket.Netstack.Stack)?.TcpipStack);
        m.sockets = new Dictionary<MVfs.FileDescription, M.SocketRecord?>();
        foreach ((FileDescription fd, SocketRecord rec) in _sockets)
        {
            m.sockets[fd.ToModel(s)] = rec.ToModel(s);
        }
        m.nextSocketRecord = _nextSocketRecord;
        _vfs.FillModel(s, m.vfs);
        m.hostMount = _hostMount?.ToModel(s);
        m.pipeMount = _pipeMount?.ToModel(s);
        m.nsfsMount = NsfsMount?.ToModel(s);
        m.shmMount = _shmMount?.ToModel(s);
        m.socketMount = _socketMount?.ToModel(s);
        m.sysVShmDevID = SysVShmDevID;
        m.ptraceExceptions = new Dictionary<M.Task, M.Task?>();
        foreach ((Task tracee, Task? tracer) in PtraceExceptions)
        {
            m.ptraceExceptions[tracee.ToModel(s)] = tracer?.ToModel(s);
        }
        m.YAMAPtraceScope = S.I32(YAMAPtraceScope.Load());
        m.cgroupRegistry = CgroupRegistryField?.ToModel(s);
        if (_cgroupMountsMap is not null)
        {
            m.cgroupMountsMap = [];
            foreach ((string k, CgroupMount v) in _cgroupMountsMap)
            {
                m.cgroupMountsMap[S.S(k)] = v.ToModel(s);
            }
        }
        m.userCountersMap = [];
        foreach ((Auth.KUID uid, UserCounters uc) in _userCountersMap)
        {
            m.userCountersMap[uid.Value] = uc.ToModel(s);
        }
        m.MaxFDLimit.value = MaxFDLimit.Load();
        m.containerNames = [];
        foreach ((string k, string v) in _containerNames)
        {
            m.containerNames[S.S(k)] = S.S(v);
        }
        m.containerEnvs = [];
        foreach ((string cid, string[] env) in ContainerEnvsForSave())
        {
            m.containerEnvs[S.S(cid)] = Array.ConvertAll(env, S.S);
        }
        m.CheckpointWait = new M.CheckpointWaitable { k = m };
        if (AdditionalCheckpointStateCount() != 0)
        {
            // Go saves the values the cuda and TPU hooks store, which the
            // port never stores.
            throw new StateException("additional checkpoint state is not saved by the port");
        }
        m.additionalCheckpointState = AdditionalCheckpointStateModel(s, m);
        CheckpointGeneration gen = CheckpointGen();
        m.checkpointGen = new M.CheckpointGeneration { Count = gen.Count, Restore = gen.Restore };
        if (SaveRestoreExecConfig is { } sre)
        {
            m.SaveRestoreExecConfig = new M.SaveRestoreExecConfig
            {
                Argv = Array.ConvertAll(sre.Argv, S.S),
                Timeout = sre.Timeout,
                LeaderTask = sre.LeaderTask?.ToModel(s),
            };
        }
        m.AllowSUID = AllowSUID;
        m.IOUringEnabled = IOUringEnabled;
        m.LandlockEnabled = LandlockEnabled;
        m.MaxKeySetSize = S.I32(MaxKeySetSize.Load());
        m.HostNamePoller = HostNamePoller.ToModel(s);
        m.DomainNamePoller = DomainNamePoller.ToModel(s);
        // The port has no domain name poller; Go's starts at zero.
        return m;
    }

    /// <summary>The feature set (cpuid.FeatureSet with its saveFunction encoding).</summary>
    internal MCpuid.FeatureSet FeatureSetModel()
    {
        StateModelArch.Check();
#if GVX_ARM64
        var f = FeatureSetArm64.SaveState();
        return new MCpuid.FeatureSet
        {
            hwCap = new MCpuid.HwCap { hwCap1 = f.HwCap1, hwCap2 = f.HwCap2 },
            cpuFreqMHz = f.CpuFreqMHz,
            cpuImplHex = f.CpuImplHex,
            cpuArchDec = f.CpuArchDec,
            cpuVarHex = f.CpuVarHex,
            cpuPartHex = f.CpuPartHex,
            cpuRevDec = f.CpuRevDec,
        };
#else
        (byte[]? fn, ulong cap1, ulong cap2) = FeatureSetAmd64.SaveState();
        return new MCpuid.FeatureSet { Function = fn, hwCap = new MCpuid.HwCap { hwCap1 = cap1, hwCap2 = cap2 } };
#endif
    }
}

public sealed partial class TaskSet
{
    internal M.TaskSet ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.TaskSet m))
        {
            return m;
        }
        m = s.Add(this, new M.TaskSet());
        m.Root = Root.ToModel(s);
        m.sessions = new M.SessionList { head = Sessions.First?.Value.ToModel(s), tail = Sessions.Last?.Value.ToModel(s) };
        m.liveTasks = LiveTasks;
        m.noNewTasksIfZeroLive = NoNewTasksIfZeroLive;
        return m;
    }
}

public sealed partial class PIDNamespace
{
    internal M.PIDNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.PIDNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.PIDNamespace());
        m.owner = Owner.ToModel(s);
        m.parent = Parent?.ToModel(s);
        m.userns = _userns.ToModel(s);
        m.id = _id;
        m.last = Last.Value;
        m.noInit = NoInit;
        m.tasks = [];
        foreach ((ThreadID tid, Task t) in Tasks)
        {
            m.tasks[tid.Value] = t.ToModel(s);
        }
        m.tids = [];
        foreach ((Task t, ThreadID tid) in Tids)
        {
            m.tids[t.ToModel(s)] = tid.Value;
        }
        m.tgids = [];
        foreach ((ThreadGroup tg, ThreadID id) in Tgids)
        {
            m.tgids[tg.ToModel(s)] = id.Value;
        }
        m.sessions = [];
        foreach ((SessionID id, Session ss) in SessionsByID)
        {
            m.sessions[id.Value] = ss.ToModel(s);
        }
        m.sids = [];
        foreach ((Session ss, SessionID id) in Sids)
        {
            m.sids[ss.ToModel(s)] = id.Value;
        }
        m.processGroups = [];
        foreach ((ProcessGroupID id, ProcessGroup pg) in ProcessGroups)
        {
            m.processGroups[id.Value] = pg.ToModel(s);
        }
        m.pgids = [];
        foreach ((ProcessGroup pg, ProcessGroupID id) in Pgids)
        {
            m.pgids[pg.ToModel(s)] = id.Value;
        }
        m.exiting = Exiting;
        m.inode = _inode?.ToModel(s);
        return m;
    }
}

public sealed partial class Session
{
    internal M.Session ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Session m))
        {
            return m;
        }
        m = s.Add(this, new M.Session());
        m.SessionRefs = new M.SessionRefs { refCount = S.I64(Interlocked.Read(ref _refs)) };
        m.leader = Leader.ToModel(s);
        m.id = Id.Value;
        m.foreground = Foreground?.ToModel(s);
        m.processGroups = new M.ProcessGroupList { head = ProcessGroups.First?.Value.ToModel(s), tail = ProcessGroups.Last?.Value.ToModel(s) };
        m.sessionEntry = new M.SessionEntry { next = Entry?.Next?.Value.ToModel(s), prev = Entry?.Previous?.Value.ToModel(s) };
        return m;
    }
}

public sealed partial class ProcessGroup
{
    internal M.ProcessGroup ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ProcessGroup m))
        {
            return m;
        }
        m = s.Add(this, new M.ProcessGroup());
        m.refs = new M.ProcessGroupRefs { refCount = S.I64(Interlocked.Read(ref _refs)) };
        m.originator = OriginatorField.ToModel(s);
        m.id = Id.Value;
        m.session = SessionField.ToModel(s);
        m.ancestors = Ancestors;
        m.processGroupEntry = new M.ProcessGroupEntry { next = Entry?.Next?.Value.ToModel(s), prev = Entry?.Previous?.Value.ToModel(s) };
        return m;
    }
}

public sealed partial class ThreadGroup
{
    internal M.ThreadGroup ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.ThreadGroup m))
        {
            return m;
        }
        m = s.Add(this, new M.ThreadGroup());
        // Inline objects that Go pointers address.
        s.Add(AppCPUClock, m.appCPUClock);
        s.Add(AppSysCPUClock, m.appSysCPUClock);
        m.threadGroupNode = new M.ThreadGroupNode
        {
            pidns = Pidns.ToModel(s),
            pidWithinNS = S.I32(PidWithinNS.Load()),
            eventQueue = EventQueue.ToModel(),
            leader = LeaderLocked?.ToModel(s),
            execing = Execing?.ToModel(s),
            tasks = new M.TaskList { head = Tasks.First?.Value.ToModel(s), tail = Tasks.Last?.Value.ToModel(s) },
            tasksCount = TasksCount,
            liveTasks = LiveTasks,
            activeTasks = ActiveTasks,
        };
        m.signalHandlers = SignalHandlersField.ToModel(s);
        m.pendingSignals = PendingSignals.ToModel(s);
        m.groupStopDequeued = GroupStopDequeued;
        m.groupStopSignal = GroupStopSignal.Value;
        m.groupStopPendingCount = GroupStopPendingCount;
        m.groupStopComplete = GroupStopComplete;
        m.groupStopWaitable = GroupStopWaitable;
        m.groupContNotify = GroupContNotify;
        m.groupContInterrupted = GroupContInterrupted;
        m.groupContWaitable = GroupContWaitable;
        m.signalUnkillable = S.B(SignalUnkillable.Load());
        m.exiting = Exiting;
        m.exitStatus = ExitStatusField.Value;
        m.terminationSignal = TerminationSignalField.Value;
        m.itimerRealListener.tg = m;
        m.itimerVirtListener.tg = m;
        m.itimerProfListener.tg = m;
        m.rlimitCPUSoftListener.tg = m;
        m.rlimitCPUHardListener.tg = m;
        s.Add(ItimerRealTimer.Listener, m.itimerRealListener);
        s.Add(ItimerVirtTimer.Listener, m.itimerVirtListener);
        s.Add(ItimerProfTimer.Listener, m.itimerProfListener);
        s.Add(RlimitCPUSoftTimer.Listener, m.rlimitCPUSoftListener);
        s.Add(RlimitCPUHardTimer.Listener, m.rlimitCPUHardListener);
        m.itimerRealTimer = ItimerRealTimer.ToModel(s);
        m.itimerVirtTimer = ItimerVirtTimer.ToModel(s, m.itimerVirtTimer);
        m.itimerProfTimer = ItimerProfTimer.ToModel(s, m.itimerProfTimer);
        m.rlimitCPUSoftTimer = RlimitCPUSoftTimer.ToModel(s, m.rlimitCPUSoftTimer);
        m.rlimitCPUHardTimer = RlimitCPUHardTimer.ToModel(s, m.rlimitCPUHardTimer);
        m.timers = [];
        foreach ((int id, IntervalTimer it) in Timers)
        {
            m.timers[id] = it.ToModel(s);
        }
        m.nextTimerID = NextTimerID;
        m.appCPUClockLast = AppCPUClockLast?.ToModel(s);
        AppCPUClock.FillModel(s, m.appCPUClock);
        m.appSysCPUClockLast = AppSysCPUClockLast?.ToModel(s);
        AppSysCPUClock.FillModel(s, m.appSysCPUClock);
        m.yieldCount = S.U64(YieldCount.Load());
        m.childCPUStats = ChildCPUStats.ToModel();
        m.ioUsage = IOUsageField.ToModel(s);
        m.maxRSS = MaxRSS;
        m.childMaxRSS = ChildMaxRSS;
        m.limits = _limits.ToModel(s);
        m.processGroup = ProcessGroupField?.ToModel(s);
        m.execed = ExecedField;
        m.oldRSeqCritical = OldRSeqCritical.ToModel(s);
        m.tty = TtyField?.ToModel(s);
        m.oomScoreAdj = S.I32(OomScoreAdj.Load());
        m.isChildSubreaper = IsChildSubreaperField;
        m.hasChildSubreaper = HasChildSubreaper;
        m.containerInit = ContainerInit;
        m.execveCredsMutexLocked = ExecveCredsMutexLocked;
        m.execveCredsMutexWaiters = S.Set(ExecveCredsMutexWaiters.Keys, t => t.ToModel(s));
        m.sigsegvLockCount = S.I32(SigsegvLockCount.Load());
        m.coredumpFilter = S.U32(CoredumpFilter.Load());
        return m;
    }
}

public sealed partial record class OldRSeqCriticalRegion
{
    /// <summary>
    /// The model. Go allocates a region per thread group; the port shares
    /// the immutable record, so each thread group gets its own model.
    /// </summary>
    internal M.OldRSeqCriticalRegion ToModel(ModelSaver s)
    {
        var m = new M.OldRSeqCriticalRegion();
        m.CriticalSection = new StateModel.Hostarch.AddrRange { Start = CriticalSection.Start.Value, End = CriticalSection.End.Value };
        m.Restart = Restart.Value;
        return m;
    }
}

public sealed partial class Task
{
    internal M.Task ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Task m))
        {
            return m;
        }
        m = s.Add(this, new M.Task());
        s.Add(AppCPUClock, m.appCPUClock);
        s.Add(AppSysCPUClock, m.appSysCPUClock);
        m.taskNode = new M.TaskNode
        {
            tg = Tg.ToModel(s),
            taskEntry = new M.TaskEntry { next = TgEntry?.Next?.Value.ToModel(s), prev = TgEntry?.Previous?.Value.ToModel(s) },
            parent = ParentField?.ToModel(s),
            children = S.Set(ChildrenLocked.Keys, t => t.ToModel(s)),
            childPIDNamespace = ChildPIDNamespace?.ToModel(s),
        };
        m.runState = RunState?.ToModel(s);
        m.taskWorkCount = S.I32(_taskWorkCount.Load());
        if (_taskWork is { Count: > 0 })
        {
            throw new StateException("task work is pending; the port cannot save it");
        }
        m.haveSyscallReturn = HaveSyscallReturn;
        m.bypassSeccompRestartSyscall = BypassSeccompRestartSyscall;
        m.gostate = S.U64(_gostate.Load());
        AppCPUClock.FillModel(s, m.appCPUClock);
        AppSysCPUClock.FillModel(s, m.appSysCPUClock);
        m.yieldCount = S.U64(YieldCountField.Load());
        m.pendingSignals = PendingSignalsField.ToModel(s);
        m.signalMask = S.U64(SignalMaskField.Load());
        m.realSignalMask = RealSignalMask.Value;
        m.haveSavedSignalMask = HaveSavedSignalMask;
        m.savedSignalMask = SavedSignalMask.Value;
        m.signalStack = new MLinux.SignalStack { Addr = SignalStackField.Addr, Flags = SignalStackField.Flags, Size = SignalStackField.Size };
        m.signalQueue = KernelModelExtensions.ToModel(SignalQueue, s);
        m.groupStopPending = GroupStopPending;
        m.freezeOrdered = FreezeOrdered;
        m.hasFreezeCredit = HasFreezeCredit;
        m.freezeCreditCgroup = FreezeCreditCgroup?.ToModel(s);
        m.groupStopAcknowledged = GroupStopAcknowledged;
        m.trapStopPending = TrapStopPending;
        m.trapNotifyPending = TrapNotifyPending;
        m.stop = Stop?.ToModel(s);
        m.exitStatus = ExitStatusField.Value;
        m.syscallRestartBlock = _syscallRestartBlock?.ToModel(s, this);
        m.k = K.ToModel(s);
        m.containerID = S.S(_containerID);
        m.image = Image.ToModel(s);
        m.fsContext = _fsContext?.ToModel(s);
        m.fdTable = FdTable?.ToModel(s);
        m.userDumpable = UserDumpable;
        m.vforkParent = VforkParent?.ToModel(s);
        m.exitState = S.U32(_exitState.Load());
        m.exitTracerNotified = ExitTracerNotified;
        m.exitTracerAcked = ExitTracerAcked;
        m.exitParentNotified = ExitParentNotified;
        m.exitParentAcked = ExitParentAcked;
        m.ptraceTracer = PtraceTracer?.ToModel(s);
        m.ptracerCreds = PtracerCreds?.ToModel(s);
        m.ptraceTracees = S.Set(PtraceTracees.Keys, t => t.ToModel(s));
        m.ptraceSeized = PtraceSeized;
        m.ptraceOpts = PtraceOpts.ToModel();
        m.ptraceSyscallMode = (long)PtraceSyscallModeField;
        m.ptraceSinglestep = PtraceSinglestep;
        m.ptraceCode = PtraceCode;
        m.ptraceSiginfo = PtraceSiginfo is { } psi ? psi.ToModel(s) : null;
        m.ptraceEventMsg = PtraceEventMsg;
        m.ptraceYAMAExceptionAdded = PtraceYAMAExceptionAdded;
        m.ioUsage = IoUsage.ToModel(s);
        m.creds = new StateModel.Sentry.Kernel.Auth.AtomicPtrCredentials { ptr = _creds.ToModel(s) };
        m.noNewPrivs = _noNewPrivs;
        m.utsns = _utsns?.ToModel(s);
        m.ipcns = _ipcns?.ToModel(s);
        m.cgroupns = _cgroupns?.ToModel(s);
        m.mountNamespace = _mountNamespace?.ToModel(s);
        m.parentDeathSignal = _parentDeathSignal.Value;
        m.seccomp = _seccomp?.ToModel(s);
        m.cleartid = ClearTID.Value;
        m.allowedCPUMask = _allowedCPUMask.Bytes.ToArray();
        m.cpu = S.I32(_cpu.Load());
        m.scheduler = _scheduler;
        m.niceness = _niceness;
        m.ioprio = _ioprio;
        m.numaPolicy = (int)_numaPolicy;
        m.numaNodeMask = _numaNodeMask;
        m.netns = _netns?.ToModel(s);
        m.rseqCPU = RseqCPU;
        m.oldRSeqCPUAddr = OldRSeqCPUAddr.Value;
        m.rseqAddr = RseqAddr.Value;
        m.rseqSignature = RseqSignature;
        m.robustList = _robustList.Value;
        m.kcov = _kcov?.ToModel(s);
        m.startTime = new MKtime.Time { ns = _startTime.Nanoseconds() };
        m.cgroups = S.Set(CgroupsField?.Keys, c => c.ToModel(s));
        m.cgroup2 = _cgroup2?.ToModel(s);
        m.memCgID = S.U32(_memCgID.Load());
        m.userCounters = UserCountersField?.ToModel(s);
        m.sessionKeyring = _sessionKeyring?.ToModel(s);
        m.personality = S.U32(_personality.Load());
        m.Origin = (long)Origin;
        m.onDestroyAction = OnDestroyActionModel(s);
        m.execveCredsMutexOwner = ExecveCredsMutexOwner?.ToModel(s);
        m.pid = Pid?.ToModel(s);
        return m;
    }

    private Dictionary<object, GoEmpty>? OnDestroyActionModel(ModelSaver s)
    {
        if (_onDestroyAction is null)
        {
            return null;
        }
        var m = new Dictionary<object, GoEmpty>(ReferenceEqualityComparer.Instance);
        foreach (ITaskDestroyAction a in _onDestroyAction.Keys)
        {
            m[s.Iface(a)!] = default;
        }
        return m;
    }
}

public sealed partial class TaskImage
{
    internal M.TaskImage ToModel(ModelSaver s) => new()
    {
        Name = S.S(Name),
#if GVX_ARM64
        Arch = (Arch as Arch.Arm64.Context64 ?? StateModelArch.Mismatch<Arch.Arm64.Context64>(Arch))?.ToModel(s),
#else
        Arch = (Arch as Arch.Amd64.Context64 ?? StateModelArch.Mismatch<Arch.Amd64.Context64>(Arch))?.ToModel(s),
#endif
        MemoryManager = MemoryManager?.ToModel(s),
        fu = Fu?.ToModel(s),
        st = St is null ? default : new M.SyscallTableInfo { OS = (long)St.OS, Arch = St.Arch.Value },
        NotDumpable = NotDumpable,
    };
}

public sealed partial class SignalHandlers
{
    internal M.SignalHandlers ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.SignalHandlers m))
        {
            return m;
        }
        m = s.Add(this, new M.SignalHandlers());
        m.actions = [];
        for (int i = 0; i < Actions.Length - 1; i++)
        {
            if ((Present & (1UL << i)) != 0)
            {
                SigAction a = Actions[i + 1];
                m.actions[i + 1] = new MLinux.SigAction { Handler = a.Handler, Flags = a.Flags, Restorer = a.Restorer, Mask = a.Mask };
            }
        }
        return m;
    }
}

public sealed partial class PendingSignals
{
    /// <summary>The model (pendingSignals with its saveSignals encoding).</summary>
    internal M.PendingSignals ToModel(ModelSaver s)
    {
        var list = new List<M.SavedPendingSignal>();
        for (int i = 0; i < _signals.Length; i++)
        {
            for (PendingSignal? p = _signals[i].Head; p is not null; p = p.Next)
            {
                list.Add(new M.SavedPendingSignal { si = p.Info.ToModel(s), timer = (p.Timer as IntervalTimer)?.ToModel(s) });
            }
        }
        return new M.PendingSignals { signals = list.Count == 0 ? default : list.ToArray() };
    }
}

public sealed partial class UserCounters
{
    internal M.UserCounters ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.UserCounters m))
        {
            return m;
        }
        m = s.Add(this, new M.UserCounters());
        m.uid = Uid.Value;
        m.rlimitNProc = S.U64(_rlimitNProc.Load());
        return m;
    }
}

public sealed partial class UTSNamespace
{
    internal M.UTSNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.UTSNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.UTSNamespace());
        m.hostName = S.S(_hostName);
        m.hostNameChanged = _hostNameChanged;
        m.domainName = S.S(_domainName);
        m.domainNameChanged = _domainNameChanged;
        m.userns = _userns.ToModel(s);
        m.inode = _inode?.ToModel(s);
        return m;
    }
}

public sealed partial class IPCNamespace
{
    internal M.IPCNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.IPCNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.IPCNamespace());
        m.inode = _inode?.ToModel(s);
        m.userNS = _userNS.ToModel(s);
        m.queues = _queues.ToModel(s);
        m.semaphores = _semaphores.ToModel(s);
        m.shms = _shms.ToModel(s);
        m.posixQueues = _posixQueues?.ToModel(s);
        return m;
    }
}

public sealed partial class CgroupNamespace
{
    internal M.CgroupNamespace ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.CgroupNamespace m))
        {
            return m;
        }
        m = s.Add(this, new M.CgroupNamespace());
        m.root = _root.ToModel(s);
        m.userns = _userns.ToModel(s);
        m.inode = _inode?.ToModel(s);
        return m;
    }
}

public sealed partial class Timekeeper
{
    internal M.Timekeeper ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.Timekeeper m))
        {
            return m;
        }
        m = s.Add(this, new M.Timekeeper());
        m.realtimeClock = _realtimeClock.ToModel(s);
        m.monotonicClock = _monotonicClock.ToModel(s);
        m.boottimeClock = _boottimeClock.ToModel(s);
        m.bootTime = new MKtime.Time { ns = _bootTime.Nanoseconds() };
        m.boottimeOffset = _boottimeOffset;
        // beforeSave records the offset monotonic time and the realtime.
        if (_clocks is not null)
        {
            if (GetTime(Time.ClockID.Monotonic, out long mono) != Errors.Errno.NOERRNO
                || GetTime(Time.ClockID.Realtime, out long real) != Errors.Errno.NOERRNO)
            {
                throw new StateException("unable to read the time");
            }
            m.saveMonotonic = mono;
            m.saveRealtime = real;
        }
        return m;
    }

    private sealed partial class TimekeeperClock
    {
        internal M.TimekeeperClock ToModel(ModelSaver s)
        {
            if (s.TryGet(this, out M.TimekeeperClock m))
            {
                return m;
            }
            m = s.Add(this, new M.TimekeeperClock());
            m.tk = tk.ToModel(s);
            m.c = (int)c;
            return m;
        }
    }

    /// <summary>The model of a clock of this Timekeeper, or null if clock is not one.</summary>
    internal static M.TimekeeperClock? ClockModel(object clock, ModelSaver s) => (clock as TimekeeperClock)?.ToModel(s);
}

public sealed partial class VDSOParamPage
{
    internal M.VDSOParamPage ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.VDSOParamPage m))
        {
            return m;
        }
        m = s.Add(this, new M.VDSOParamPage());
        m.fr = new StateModel.Sentry.Memmap.FileRange { Start = _fr.Start, End = _fr.End };
        m.seq = _seq;
        m.copyScratchBuffer = (byte[])_copyScratchBuffer.Clone();
        return m;
    }
}

public sealed partial class FDTable
{
    internal M.FDTable ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FDTable m))
        {
            return m;
        }
        m = s.Add(this, new M.FDTable());
        m.FDTableRefs = new M.FDTableRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.k = _k.ToModel(s);
        m.descriptorTable = [];
        for (int i = 0; i < _slice.Length; i++)
        {
            Descriptor?[]? page = _slice[i];
            if (page is null)
            {
                continue;
            }
            for (int j = 0; j < page.Length; j++)
            {
                if (page[j] is { } d)
                {
                    m.descriptorTable[(i * page.Length) + j] = new M.Descriptor { file = d.File.ToModel(s), flags = new M.FDFlags { CloseOnExec = d.Flags.CloseOnExec } };
                }
            }
        }
        return m;
    }
}

public sealed partial class FSContext
{
    internal M.FSContext ToModel(ModelSaver s)
    {
        if (s.TryGet(this, out M.FSContext m))
        {
            return m;
        }
        m = s.Add(this, new M.FSContext());
        m.FSContextRefs = new M.FSContextRefs { refCount = S.I64(_refs.ReadRefs()) };
        m.root = RootField.ToModel(s);
        m.cwd = CwdField.ToModel(s);
        m.umask = _umask;
        m.preventSharing = _preventSharing;
        return m;
    }
}

/// <summary>
/// A waiter listener that holds its own entry (Go: a waiter.Entry field of
/// the listener, such as signalfd's). A queue save calls SaveEntryOwner
/// before it links the entry, so the entry's model exists.
/// </summary>
internal interface IWaiterEntryOwner
{
    void SaveEntryOwner(ModelSaver s);
}

internal static class KernelModelExtensions
{
    internal static MWaiter.Queue ToModel(this Waiter.Queue q)
    {
        if (!q.IsEmpty)
        {
            throw new StateException("a waiter queue has waiters; Go saves them, and the port cannot");
        }
        return new();
    }

    /// <summary>The model of a waiter queue that Go points to, shared by every pointer to q.</summary>
    internal static MWaiter.Queue ToModel(this Waiter.Queue q, ModelSaver s)
    {
        if (s.TryGet(q, out MWaiter.Queue m))
        {
            return m;
        }
        if (q.IsEmpty)
        {
            return s.Add(q, q.ToModel());
        }
        // The entries are the waiters of epoll interests, which Go holds inside
        // the interests, and entries whose owners saved them before the queue
        // (hostinet's persistent entries); the queue links them.
        m = s.Add(q, new MWaiter.Queue());
        MWaiter.Entry? prev = null;
        for (Waiter.Entry? e = q.Front(); e is not null; e = e.NextInQueue)
        {
            if (e.Listener is Vfs.EpollInterest epi)
            {
                epi.ToModel(s);
            }
            else if (e.Listener is IWaiterEntryOwner owner)
            {
                owner.SaveEntryOwner(s);
            }
            if (!s.TryGet(e, out MWaiter.Entry _))
            {
                throw new StateException("a waiter queue has waiters other than epoll interests; Go saves them, and the port cannot");
            }
            MWaiter.Entry em = s.TryGet(e, out MWaiter.Entry x) ? x : throw new StateException("an epoll waiter has no model");
            em.waiterEntry = new MWaiter.WaiterEntry { prev = prev };
            if (prev is null)
            {
                m.list.head = em;
            }
            else
            {
                prev.waiterEntry.next = em;
            }
            prev = em;
        }
        m.list.tail = prev;
        return m;
    }

    internal static MUsage.CPUStats ToModel(this Usage.CPUStats c) =>
        new() { UserTime = c.UserTime, SysTime = c.SysTime, VoluntarySwitches = c.VoluntarySwitches };

    internal static M.PtraceOptions ToModel(this PtraceOptions o) => new()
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
}
