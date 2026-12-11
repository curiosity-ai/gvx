// Port of pkg/sentry/kernel/task.go, task_context.go, task_identity.go
// (credential accessors), task_image.go, task_futex.go, task_net.go,
// task_usermem.go (byte copies), uts_namespace.go and ipc_namespace.go task
// accessors, and the task half of threads.go.
//
// A task goroutine is a dedicated thread. Go's interruptChan, a channel of
// capacity 1, is a Notification.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using Gvx.Usermem;
using Gvx.Waiter;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using AuthContextID = Gvx.Sentry.Kernel.Auth.ContextID;
using FutexManager = Gvx.Sentry.Kernel.Futex.Manager;
using FutexKey = Gvx.Sentry.Kernel.Futex.Key;
using FutexWaiter = Gvx.Sentry.Kernel.Futex.Waiter;
using IFutexTarget = Gvx.Sentry.Kernel.Futex.ITarget;
using InetContextID = Gvx.Sentry.Inet.ContextID;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using IoUsage = Gvx.Sentry.Usage.IO;
using IpcContextID = Gvx.Sentry.Kernel.Ipc.ContextID;
using KtimeContextID = Gvx.Sentry.Ktime.ContextID;
using LinuxContextID = Gvx.Abi.LinuxContextID;
using PgallocContextID = Gvx.Sentry.Pgalloc.ContextID;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using PlatformContextID = Gvx.Sentry.Platform.ContextID;
using ShmContextID = Gvx.Sentry.Kernel.Shm.ContextID;
using UniqueIdContextID = Gvx.Sentry.UniqueId.ContextID;
using UnimplContextID = Gvx.Sentry.Unimpl.ContextID;

namespace Gvx.Sentry.Kernel;

/// <summary>A thread (Go: kernel.Task). Task is also the context of code that runs on its goroutine.</summary>
public sealed partial class Task : IFutexTarget, IContext
{
    // taskNode.
    internal ThreadGroup Tg;
    internal Task? ParentField;
    internal readonly Dictionary<Task, byte> ChildrenLocked = new(ReferenceEqualityComparer.Instance);
    internal PIDNamespace? ChildPIDNamespace;
    internal LinkedListNode<Task>? TgEntry;

    // The managed thread ID of the task goroutine, or 0.
    private int _goid;

    internal TaskRunState? RunState;

    private AtomicInt32 _taskWorkCount;
    private readonly Lock _taskWorkMu = new();
    private List<ITaskWorker>? _taskWork;

    internal bool HaveSyscallReturn;
    internal bool BypassSeccompRestartSyscall;

    // Go's interruptChan.
    private readonly Notification _interruptChan = new();

    private AtomicUint64 _gostate;

    internal readonly SyntheticClock AppCPUClock = new();
    internal readonly SyntheticClock AppSysCPUClock = new();
    internal AtomicUint64 YieldCountField;

    internal readonly PendingSignals PendingSignalsField = new();
    internal AtomicUint64 SignalMaskField;
    internal SignalSet RealSignalMask;
    internal bool HaveSavedSignalMask;
    internal SignalSet SavedSignalMask;
    internal SignalStack SignalStackField;
    internal readonly Waiter.Queue SignalQueue = new();

    internal bool GroupStopPending;
    internal bool FreezeOrdered;
    internal bool GroupStopAcknowledged;
    internal bool TrapStopPending;
    internal bool TrapNotifyPending;

    internal ITaskStop? Stop;
    internal AtomicInt32 StopCount;
    internal readonly GoCond EndStopCond = new();

    internal WaitStatus ExitStatusField;
    private ISyscallRestartBlock? _syscallRestartBlock;

    internal PlatformContext P = null!;
    internal Kernel K;
    private string _containerID;

    /// <summary>Protects the fields Go documents as "mu".</summary>
    internal readonly Lock Mu = new();

    internal TaskImage Image;
    private FSContext _fsContext;
    internal FDTable? FdTable;
    internal bool UserDumpable;
    internal Task? VforkParent;
    private AtomicUint32 _exitState;
    internal bool ExitTracerNotified;
    internal bool ExitTracerAcked;
    internal bool ExitParentNotified;
    internal bool ExitParentAcked;

    internal readonly WaitGroup GoroutineStopped = new();

    // ptrace state; ptrace itself is stage 2, so a task never has a tracer.
    internal Task? PtraceTracer;
    internal readonly Dictionary<Task, byte> PtraceTracees = new(ReferenceEqualityComparer.Instance);
    internal bool PtraceSeized;
    internal bool PtraceSinglestep;
    internal int PtraceCode;

    internal readonly IoUsage IoUsage = new();
    private Credentials _creds;
    private bool _noNewPrivs;
    private UTSNamespace? _utsns;
    private IPCNamespace? _ipcns;
    private MountNamespace? _mountNamespace;
    private Signal _parentDeathSignal;
    internal Addr ClearTID;
    private CPUSet _allowedCPUMask;
    private AtomicInt32 _cpu;
    private long _niceness;
    private InetNamespace? _netns;
    internal int RseqCPU;
    private readonly byte[] _copyScratchBuffer = new byte[CopyScratchBufferLen];

    private Notification _blockingTimerChan = null!;
    private SampledTimer _blockingTimer = null!;
    private Ktime.ChannelNotifier _blockingTimerListener = null!;

    private readonly FutexWaiter _futexWaiter;
    private Addr _robustList;
    private Ktime.Time _startTime;
    internal UserCounters UserCountersField;
    private AtomicUint32 _personality;

    /// <summary>Where the task came from.</summary>
    public TaskOrigin Origin;

    private Dictionary<ITaskDestroyAction, byte>? _onDestroyAction = new(ReferenceEqualityComparer.Instance);
    internal ThreadGroup? ExecveCredsMutexOwner;

    // The length of the copy scratch buffer: sizeof(struct stat).
    private const int CopyScratchBufferLen = 144;

    internal Task(TaskConfig cfg)
    {
        Tg = cfg.ThreadGroup;
        ParentField = cfg.Parent;
        RunState = RunApp.Instance;
        SignalMaskField = new AtomicUint64(cfg.SignalMask.Value);
        SignalStackField = new SignalStack { Flags = (uint)Linux.SS_DISABLE };
        Image = cfg.TaskImage.Clone();
        FdTable = cfg.FDTable;
        K = cfg.Kernel;
        _allowedCPUMask = cfg.AllowedCPUMask.Copy();
        _niceness = cfg.Niceness;
        _utsns = cfg.UTSNamespace;
        _ipcns = cfg.IPCNamespace;
        _mountNamespace = cfg.MountNamespace;
        RseqCPU = -1;
        RseqAddr = cfg.RSeqAddr;
        if (cfg.MakePIDFD)
        {
            Pid = new PidStruct(this);
        }
        RseqSignature = cfg.RSeqSignature;
        _futexWaiter = Gvx.Sentry.Kernel.Futex.Waiter.NewWaiter();
        _containerID = cfg.ContainerID;
        UserCountersField = cfg.UserCounters;
        _personality = new AtomicUint32(cfg.Personality);
        Origin = cfg.Origin;
        _sessionKeyring = cfg.SessionKeyring;
        _noNewPrivs = cfg.NoNewPrivs;
        _netns = cfg.NetworkNamespace;
        Volatile.Write(ref _creds!, cfg.Credentials);
        _fsContext = cfg.FSContext;
    }

    /// <summary>The kernel.</summary>
    public Kernel Kernel() => K;

    /// <summary>The futex waiter of the task.</summary>
    public FutexWaiter FutexWaiter() => _futexWaiter;

    /// <summary>A scratch buffer for small copies; larger sizes allocate (Go: CopyScratchBuffer).</summary>
    public Span<byte> CopyScratchBuffer(int size) => size > CopyScratchBufferLen ? new byte[size] : _copyScratchBuffer.AsSpan(0, size);

    /// <summary>Sets the clear_child_tid address.</summary>
    public void SetClearTID(Addr addr) => ClearTID = addr;

    /// <summary>Sets the restart block of restart_syscall(2).</summary>
    public void SetSyscallRestartBlock(ISyscallRestartBlock r) => _syscallRestartBlock = r;

    /// <summary>Returns and clears the restart block.</summary>
    public ISyscallRestartBlock? SyscallRestartBlock()
    {
        var r = _syscallRestartBlock;
        _syscallRestartBlock = null;
        return r;
    }

    /// <summary>The task image.</summary>
    public TaskImage TaskImage() => Image;

    /// <summary>The filesystem context.</summary>
    public FSContext FSContext() => Volatile.Read(ref _fsContext);

    internal void SetFSContext(FSContext f) => Volatile.Write(ref _fsContext, f);

    /// <summary>The file descriptor table.</summary>
    public FDTable? FDTable() => FdTable;

    /// <summary>Returns the file of fd with a reference, or null (Go: GetFile).</summary>
    public FileDescription? GetFile(int fd) => FdTable!.Get(fd, out _);

    /// <summary>Installs files at the lowest free descriptors at or above fd (Go: NewFDs).</summary>
    public Errno NewFDs(int fd, FileDescription[] files, FDFlags flags, out int[]? fds) => FdTable!.NewFDs(this, fd, files, flags, out fds);

    /// <summary>Installs file at the lowest free descriptor at or above minFD (Go: NewFDFrom).</summary>
    public Errno NewFDFrom(int minFD, FileDescription file, FDFlags flags, out int fd) => FdTable!.NewFD(this, minFD, file, flags, out fd);

    /// <summary>Installs file at fd (Go: NewFDAt).</summary>
    public Errno NewFDAt(int fd, FileDescription file, FDFlags flags, out FileDescription? old) => FdTable!.NewFDAt(this, fd, file, flags, out old);

    /// <summary>The mount namespace.</summary>
    public MountNamespace? MountNamespace()
    {
        lock (Mu)
        {
            return _mountNamespace;
        }
    }

    /// <summary>The container ID.</summary>
    public string ContainerID() => _containerID;

    /// <summary>Sets the container ID after restore.</summary>
    public void RestoreContainerID(string cid) => _containerID = cid;

    /// <summary>The personality flags.</summary>
    public uint Personality() => _personality.Load();

    /// <summary>Swaps the personality flags.</summary>
    public uint SetPersonality(uint p) => _personality.Swap(p);

    /// <summary>The OOM score adjustment.</summary>
    public int OOMScoreAdj() => Tg.OomScoreAdj.Load();

    /// <summary>Sets the OOM score adjustment.</summary>
    public Errno SetOOMScoreAdj(int adj)
    {
        if (adj > 1000 || adj < -1000)
        {
            return Errno.EINVAL;
        }
        Tg.OomScoreAdj.Store(adj);
        return Errno.NOERRNO;
    }

    // threads.go task accessors.

    /// <summary>The thread group.</summary>
    public ThreadGroup ThreadGroup() => Tg;

    /// <summary>The PID namespace of the thread group.</summary>
    public PIDNamespace PIDNamespace() => Tg.Pidns;

    /// <summary>The TaskSet.</summary>
    public TaskSet TaskSet() => Tg.Pidns.Owner;

    /// <summary>The timekeeper.</summary>
    public Timekeeper Timekeeper() => K.TimekeeperField!;

    /// <summary>The parent, or null (Go: Parent).</summary>
    public Task? Parent()
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            return ParentField;
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    /// <summary>The TID in the task's own PID namespace (Go: ThreadID).</summary>
    public ThreadID ThreadID() => Tg.Pidns.IDOfTask(this);

    /// <summary>The TGID in the root PID namespace (Go: TGIDInRoot).</summary>
    public ThreadID TGIDInRoot() => Tg.Pidns.Owner.Root.IDOfThreadGroup(Tg);

    /// <summary>A copy of the children set (Go: Children).</summary>
    public List<Task> Children()
    {
        Tg.Pidns.Owner.Mu.RLock();
        try
        {
            return [.. ChildrenLocked.Keys];
        }
        finally
        {
            Tg.Pidns.Owner.Mu.RUnlock();
        }
    }

    // task_identity.go.

    /// <summary>The credentials.</summary>
    public Credentials Credentials() => Volatile.Read(ref _creds);

    internal void StoreCredentials(Credentials c) => Volatile.Write(ref _creds, c);

    /// <summary>The user namespace of the credentials.</summary>
    public UserNamespace UserNamespace() => Credentials().UserNamespace;

    /// <summary>Whether the task has cp in ns.</summary>
    public bool HasCapabilityIn(Capability cp, UserNamespace ns) => Credentials().HasCapabilityIn(cp, ns);

    /// <summary>Whether the task has cp in its own namespace.</summary>
    public bool HasSelfCapability(Capability cp) => Credentials().HasSelfCapability(cp);

    /// <summary>Whether the task has cp in the root namespace.</summary>
    public bool HasRootCapability(Capability cp) => Credentials().HasCapabilityIn(cp, K.RootUserNamespace()!);

    /// <summary>Sets no_new_privs.</summary>
    public void SetNoNewPrivs()
    {
        lock (Mu)
        {
            _noNewPrivs = true;
        }
    }

    /// <summary>The no_new_privs flag.</summary>
    public bool GetNoNewPrivs()
    {
        lock (Mu)
        {
            return _noNewPrivs;
        }
    }

    // uts and ipc namespaces.

    /// <summary>The UTS namespace.</summary>
    public UTSNamespace? UTSNamespace()
    {
        lock (Mu)
        {
            return _utsns;
        }
    }

    /// <summary>The IPC namespace.</summary>
    public IPCNamespace? IPCNamespace()
    {
        lock (Mu)
        {
            return _ipcns;
        }
    }

    /// <summary>The network namespace.</summary>
    public InetNamespace? NetworkNamespace()
    {
        lock (Mu)
        {
            return _netns;
        }
    }

    // task_sched.go.

    /// <summary>A copy of the allowed CPU mask.</summary>
    public CPUSet CPUMask()
    {
        lock (Mu)
        {
            return _allowedCPUMask.Copy();
        }
    }

    /// <summary>The CPU the task runs on (Go: CPU).</summary>
    public int CPU()
    {
        if (K.Platform.HasCPUNumbers())
        {
            return P.LastCPUNumber();
        }
        return _cpu.Load();
    }

    internal static int AssignCPU(CPUSet allowed, ThreadID tid)
    {
        long n = tid.Value % (long)allowed.NumCPUs();
        int cpu = 0;
        allowed.ForEachCPU(c =>
        {
            if (n == 0)
            {
                cpu = (int)c;
            }
            n--;
        });
        return cpu;
    }

    internal void InitCPU(int cpu) => _cpu.Store(cpu);

    /// <summary>The nice value.</summary>
    public long Niceness()
    {
        lock (Mu)
        {
            return _niceness;
        }
    }

    /// <summary>Sets the nice value, clamped to [-20, 19].</summary>
    public void SetNiceness(long n)
    {
        n = Math.Clamp(n, -20, 19);
        lock (Mu)
        {
            _niceness = n;
        }
    }

    /// <summary>The task start time.</summary>
    public Ktime.Time StartTime()
    {
        lock (Mu)
        {
            return _startTime;
        }
    }

    internal void SetStartTimeLocked(Ktime.Time t) => _startTime = t;

    /// <summary>The resource limits of the thread group.</summary>
    public LimitSet Limits() => Tg.Limits();

    /// <summary>The image name.</summary>
    public string Name()
    {
        lock (Mu)
        {
            return Image.Name;
        }
    }

    /// <summary>Sets the image name.</summary>
    public void SetName(string name)
    {
        lock (Mu)
        {
            Image.Name = name;
        }
    }

    /// <summary>The parent death signal.</summary>
    public Signal ParentDeathSignal()
    {
        lock (Mu)
        {
            return _parentDeathSignal;
        }
    }

    /// <summary>Sets the parent death signal.</summary>
    public void SetParentDeathSignal(Signal sig)
    {
        lock (Mu)
        {
            _parentDeathSignal = sig;
        }
    }

    /// <summary>The CPU usage of the task (Go: CPUStats).</summary>
    public Usage.CPUStats CPUStats()
    {
        long appNS = AppCPUClock.Now().Nanoseconds();
        long appSysNS = AppSysCPUClock.Now().Nanoseconds();
        return new Usage.CPUStats
        {
            UserTime = appNS,
            SysTime = Math.Max(appSysNS - appNS, 0),
            VoluntarySwitches = YieldCountField.Load(),
        };
    }

    // task_image.go.

    /// <summary>The architecture context.</summary>
    public IArchContext Arch() => Image.Arch!;

    /// <summary>The memory manager, or null after exit.</summary>
    public MemoryManager? MemoryManager() => Image.MemoryManager;

    /// <summary>The syscall table.</summary>
    public SyscallTable? SyscallTable() => Image.St;

    /// <summary>A stack over the task's memory at its stack pointer (Go: Stack).</summary>
    public Stack Stack() => new(Arch(), MemoryManager()!, new Addr(Arch().Stack()));

    // task_futex.go.

    /// <summary>The futex manager.</summary>
    public FutexManager? Futex() => Image.Fu;

    public Errno SwapUint32(Addr addr, uint value, out uint old) =>
        MemoryManager()!.SwapUint32(this, addr, value, default, out old);

    public Errno CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) =>
        MemoryManager()!.CompareAndSwapUint32(this, addr, old, value, default, out prev);

    public Errno LoadUint32(Addr addr, out uint value) =>
        MemoryManager()!.LoadUint32(this, addr, default, out value);

    public Errno GetSharedKey(Addr addr, out FutexKey key) =>
        MemoryManager()!.GetSharedFutexKey(this, addr, out key);

    /// <summary>The robust futex list head.</summary>
    public Addr GetRobustList()
    {
        lock (Mu)
        {
            return _robustList;
        }
    }

    /// <summary>Sets the robust futex list head.</summary>
    public void SetRobustList(Addr addr)
    {
        lock (Mu)
        {
            _robustList = addr;
        }
    }

    internal void ExitRobustList()
    {
        Addr addr;
        lock (Mu)
        {
            addr = _robustList;
            _robustList = default;
        }
        if (addr.Value == 0)
        {
            return;
        }
        Span<byte> head = stackalloc byte[24];
        if (CopyInBytes(addr, head, out _) != Errno.NOERRNO)
        {
            return;
        }
        ulong list = BitConverter.ToUInt64(head);
        ulong futexOffset = BitConverter.ToUInt64(head[8..]);
        ulong listOpPending = BitConverter.ToUInt64(head[16..]);
        ulong next = list;
        int done = 0;
        Addr pendingLockAddr = default;
        if (listOpPending != 0)
        {
            pendingLockAddr = new Addr(listOpPending + futexOffset);
        }
        Span<byte> word = stackalloc byte[8];
        while (next != addr.Value)
        {
            var thisLockAddr = new Addr(next + futexOffset);
            var nextErr = CopyInBytes(new Addr(next), word, out _);
            if (nextErr == Errno.NOERRNO)
            {
                next = BitConverter.ToUInt64(word);
            }
            if (thisLockAddr != pendingLockAddr)
            {
                WakeRobustListOne(thisLockAddr);
            }
            if (nextErr != Errno.NOERRNO)
            {
                break;
            }
            done++;
            if (done >= Linux.ROBUST_LIST_LIMIT)
            {
                break;
            }
        }
        if (pendingLockAddr.Value != 0)
        {
            WakeRobustListOne(pendingLockAddr);
        }
    }

    private void WakeRobustListOne(Addr addr)
    {
        bool pi = (addr.Value & 1) == 1;
        addr = new Addr(addr.Value & ~1UL);
        if (LoadUint32(addr, out uint f) != Errno.NOERRNO)
        {
            return;
        }
        uint tid = (uint)ThreadID().Value;
        while (true)
        {
            if ((f & Linux.FUTEX_TID_MASK) != tid)
            {
                return;
            }
            uint newF = (f & Linux.FUTEX_WAITERS) | Linux.FUTEX_OWNER_DIED;
            if (CompareAndSwapUint32(addr, f, newF, out uint curF) != Errno.NOERRNO)
            {
                return;
            }
            if (curF != f)
            {
                f = curF;
                continue;
            }
            if ((f & Linux.FUTEX_WAITERS) != 0)
            {
                bool priv = (f & Linux.FUTEX_PRIVATE_FLAG) != 0;
                if (pi)
                {
                    Futex()!.UnlockPI(this, addr, tid, priv);
                    return;
                }
                Futex()!.Wake(this, addr, priv, Linux.FUTEX_BITSET_MATCH_ANY, 1, out _);
            }
            return;
        }
    }

    // task_usermem.go.

    /// <summary>Copies from task memory (Go: CopyInBytes).</summary>
    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n) =>
        MemoryManager()!.CopyIn(this, addr, dst, default, out n);

    /// <summary>Copies to task memory (Go: CopyOutBytes).</summary>
    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n) =>
        MemoryManager()!.CopyOut(this, addr, src, default, out n);

    // task_context.go.

    /// <summary>Looks up a context value on the task goroutine (Go: Value).</summary>
    public object? Value(object key) => ContextValue(key, true);

    internal object? ContextValue(object key, bool isTaskGoroutine)
    {
        switch (key)
        {
            case ContextID id:
                switch (id)
                {
                    case ContextID.CtxCanTrace:
                        return (Func<Task, bool, bool>)CanTrace;
                    case ContextID.CtxKernel:
                        return K;
                    case ContextID.CtxPIDNamespace:
                        return Tg.Pidns;
                    case ContextID.CtxUTSNamespace:
                        return LockedValue(isTaskGoroutine, () =>
                        {
                            _utsns!.IncRef();
                            return _utsns;
                        });
                    case ContextID.CtxTask:
                        return this;
                    default:
                        return null;
                }
            case IpcContextID.CtxIPCNamespace:
                return LockedValue(isTaskGoroutine, () =>
                {
                    _ipcns!.IncRef();
                    return _ipcns;
                });
            case AuthContextID.CtxCredentials:
                return Credentials();
            case AuthContextID.CtxThreadGroupID:
                return Tg.ID().Value;
            case VfsContextID.CtxRoot:
                return LockedValue(isTaskGoroutine, () => FSContext().RootDirectory());
            case VfsContextID.CtxWorkingDirectory:
                return LockedValue(isTaskGoroutine, () => FSContext().WorkingDirectory());
            case VfsContextID.CtxMountNamespace:
                return LockedValue(isTaskGoroutine, () =>
                {
                    _mountNamespace!.IncRef();
                    return _mountNamespace;
                });
            case InetContextID.CtxStack:
                return _netns?.Stack();
            case KtimeContextID.CtxRealtimeClock:
                return K.RealtimeClock();
            case PgallocContextID.CtxMemoryCgroupID:
                return BoxMemCgID(_memCgID.Load());
            case PgallocContextID.CtxMemoryFile:
                return K.MemoryFile();
            case PlatformContextID.CtxPlatform:
                return K.Platform;
            case ShmContextID.CtxDeviceID:
                return K.SysVShmDevID;
            case UniqueIdContextID.CtxGlobalUniqueID:
                return K.UniqueID();
            case UniqueIdContextID.CtxGlobalUniqueIDProvider:
                return K;
            case UniqueIdContextID.CtxInotifyCookie:
                return K.GenerateInotifyCookie();
            case UnimplContextID.CtxEvents:
                return K;
            case LinuxContextID.CtxSignalNoInfoFunc:
                return (Func<Signal, Errno>)(sig =>
                {
                    var info = Signals.SignalInfoNoInfo(sig, this, this);
                    return SendSignal(info);
                });
        }
        if (ReferenceEquals(key, Gvx.Sentry.Limits.Limits.CtxLimits))
        {
            return Tg.Limits();
        }
        if (ReferenceEquals(key, Gvx.Cpuid.Amd64.Cpuid.CtxFeatureSet))
        {
            return K.FeatureSetAmd64;
        }
        if (ReferenceEquals(key, Gvx.Cpuid.Arm64.Cpuid.CtxFeatureSet))
        {
            return K.FeatureSetArm64;
        }
        return null;
    }

    private object? LockedValue(bool isTaskGoroutine, Func<object?> f)
    {
        if (isTaskGoroutine)
        {
            return f();
        }
        lock (Mu)
        {
            return f();
        }
    }

    /// <summary>A context for use outside the task goroutine (Go: AsyncContext).</summary>
    public IContext AsyncContext() => new TaskAsyncContext(this);

    private sealed class TaskAsyncContext(Task t) : NoTask, IContext
    {
        public object? Value(object key) => t.ContextValue(key, false);
    }

    /// <summary>
    /// Runs cb asynchronously with an async context of the task (Go:
    /// QueueAIO, aio.go). Go starts a goroutine; the port queues the callback
    /// to the thread pool. Kernel exit waits for it.
    /// </summary>
    public void QueueAIO(Action<IContext> cb)
    {
        var ctx = AsyncContext();
        var wg = K.Tasks!.AioGoroutines;
        wg.Add(1);
        ThreadPool.UnsafeQueueUserWorkItem(static s =>
        {
            try
            {
                s.cb(s.ctx);
            }
            finally
            {
                s.wg.Done();
            }
        }, (cb, ctx, wg), preferLocal: false);
    }

    /// <summary>Runs f with Mu held (Go: WithMuLocked).</summary>
    public void WithMuLocked(Action<Task> f)
    {
        lock (Mu)
        {
            f(this);
        }
    }

    internal void ClearNamespacesForExit(out MountNamespace? mntns, out UTSNamespace? utsns, out IPCNamespace? ipcns, out InetNamespace? netns, out PIDNamespace? childPIDNS)
    {
        lock (Mu)
        {
            mntns = _mountNamespace;
            _mountNamespace = null;
            utsns = _utsns;
            _utsns = null;
            ipcns = _ipcns;
            _ipcns = null;
            netns = _netns;
            _netns = null;
            childPIDNS = ChildPIDNamespace;
            ChildPIDNamespace = null;
        }
    }

    internal void ExecOnDestroyActions()
    {
        Dictionary<ITaskDestroyAction, byte>? actions;
        lock (Mu)
        {
            actions = _onDestroyAction;
            _onDestroyAction = null;
        }
        if (actions is null || actions.Count == 0)
        {
            return;
        }
        var ctx = K.SupervisorContext();
        K.Tasks!.AioGoroutines.Add(1);
        ThreadPool.UnsafeQueueUserWorkItem(_ =>
        {
            try
            {
                foreach (var act in actions.Keys)
                {
                    act.TaskDestroyAction(ctx);
                }
            }
            finally
            {
                K.Tasks!.AioGoroutines.Done();
            }
        }, null);
    }

    /// <summary>Registers an action for task destruction; false if the task is already destroyed.</summary>
    public bool RegisterOnDestroyAction(ITaskDestroyAction act)
    {
        lock (Mu)
        {
            if (_onDestroyAction is null)
            {
                return false;
            }
            _onDestroyAction[act] = 0;
            return true;
        }
    }

    /// <summary>Removes a destroy action.</summary>
    public void UnregisterOnDestroyAction(ITaskDestroyAction act)
    {
        lock (Mu)
        {
            _onDestroyAction?.Remove(act);
        }
    }

    internal void InitBlockingTimer()
    {
        _blockingTimerChan = new Notification();
        _blockingTimerListener = new Ktime.ChannelNotifier(_blockingTimerChan);
        _blockingTimer = new SampledTimer(K.MonotonicClock(), _blockingTimerListener, K.TimekeeperField!.TimerScheduler);
    }

    internal void DestroyBlockingTimer() => _blockingTimer.Destroy();

    internal int Goid
    {
        get => Volatile.Read(ref _goid);
        set => Volatile.Write(ref _goid, value);
    }

    /// <summary>The managed thread ID of the task goroutine, or 0 (Go: GoroutineID).</summary>
    public long GoroutineID() => Goid;

    internal void AssertTaskGoroutine()
    {
        int got = Environment.CurrentManagedThreadId;
        if (got != Goid)
        {
            throw new InvalidOperationException($"running on thread {got} (task goroutine for kernel.Task is {Goid})");
        }
    }
}
