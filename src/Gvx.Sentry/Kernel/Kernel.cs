// Port of pkg/sentry/kernel/kernel.go (initialization, process creation,
// start, kill, pause, and external signals), context.go, signal.go
// (sendExternalSignal), thread_group.go (NewThreadGroup), the CPU clock
// ticker of task_sched.go, and pauseTimeLocked and resumeTimeLocked.
//
// Save and restore, sockets records, syslog, the netlink port manager,
// dev gofers, and TTYs are not ported yet.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Sched;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using Gvx.Refs;
using Gvx.Sync;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;
using AuthContextID = Gvx.Sentry.Kernel.Auth.ContextID;
using Amd64FeatureSet = Gvx.Cpuid.Amd64.FeatureSet;
using Arm64FeatureSet = Gvx.Cpuid.Arm64.FeatureSet;
using AuxEntry = Gvx.Sentry.Arch.AuxEntry;
using FutexManager = Gvx.Sentry.Kernel.Futex.Manager;
using InetContextID = Gvx.Sentry.Inet.ContextID;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using IpcContextID = Gvx.Sentry.Kernel.Ipc.ContextID;
using IPlatform = Gvx.Sentry.Platform.IPlatform;
using KtimeContextID = Gvx.Sentry.Ktime.ContextID;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using LoadArgs = Gvx.Sentry.Loader.LoadArgs;
using MqfsPkg = Gvx.Sentry.Fsimpl.Mqfs.Mqfs;
using NsfsPkg = Gvx.Sentry.Fsimpl.Nsfs.Nsfs;
using PgallocContextID = Gvx.Sentry.Pgalloc.ContextID;
using PipefsPkg = Gvx.Sentry.Fsimpl.Pipefs.Pipefs;
using PlatformContextID = Gvx.Sentry.Platform.ContextID;
using SockfsPkg = Gvx.Sentry.Fsimpl.Sockfs.Sockfs;
using TmpfsFilesystemOpts = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemOpts;
using TmpfsFilesystemType = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType;
using UniqueIdContextID = Gvx.Sentry.UniqueId.ContextID;
using UnimplContextID = Gvx.Sentry.Unimpl.ContextID;
using TimerFileDescription = Gvx.Sentry.Fsimpl.Timerfd.TimerFileDescription;
using VDSO = Gvx.Sentry.Loader.VDSO;

namespace Gvx.Sentry.Kernel;

/// <summary>The arguments of Kernel.Init (Go: InitKernelArgs).</summary>
public sealed class InitKernelArgs
{
    /// <summary>The amd64 CPU features of the sandbox; used when the host is amd64.</summary>
    public Amd64FeatureSet FeatureSetAmd64;

    /// <summary>The arm64 CPU features of the sandbox; used when the host is arm64.</summary>
    public Arm64FeatureSet FeatureSetArm64;

    public Timekeeper? Timekeeper;
    public UserNamespace? RootUserNamespace;
    public InetNamespace? RootNetworkNamespace;
    public ulong ApplicationCores;
    public AuxEntry[]? ExtraAuxv;
    public VDSO? Vdso;
    public VDSOParamPage? VdsoParams;
    public UTSNamespace? RootUTSNamespace;
    public IPCNamespace? RootIPCNamespace;
    public PIDNamespace? RootPIDNamespace;
    public int MaxFDLimit;
    public SignalUnkillablePolicy SignalUnkillable;
    public Signal DumpGoroutinesSignal;

    /// <summary>
    /// Creates the cgroup2fs singleton (Go: Cgroup2FSInit). Go requires it;
    /// when null, Init uses cgroup2fs.NewFilesystem.
    /// </summary>
    public Cgroup2FSInitFunc? Cgroup2FSInit;
}

/// <summary>Creates the cgroup2fs singleton of k (Go: InitKernelArgs.Cgroup2FSInit).</summary>
public delegate Errno Cgroup2FSInitFunc(IContext ctx, Kernel k, VirtualFilesystem vfsObj, out Gvx.Sentry.Vfs.Filesystem? fs);

/// <summary>The arguments of Kernel.CreateProcess (Go: CreateProcessArgs).</summary>
public sealed class CreateProcessArgs
{
    public string Filename = "";
    public FileDescription? File;
    public string[] Argv = [];
    public string[] Envv = [];
    public string WorkingDirectory = "";
    public Credentials Credentials = null!;
    public bool NoNewPrivs;
    public FDTable FDTable = null!;
    public uint Umask;
    public LimitSet Limits = null!;
    public ulong MaxSymlinkTraversals;
    public UTSNamespace UTSNamespace = null!;
    public IPCNamespace IPCNamespace = null!;
    public PIDNamespace PIDNamespace = null!;
    public MountNamespace? MountNamespace;
    public string ContainerID = "";
    public TaskOrigin Origin;

    /// <summary>The cgroups the process starts in (Go: InitialCgroups).</summary>
    public Dictionary<Cgroup, byte>? InitialCgroups;

    /// <summary>The cgroup2 node the process starts in; the root if null (Go: InitialCgroupV2).</summary>
    public ICgroup2? InitialCgroupV2;

    /// <summary>The cgroup namespace; the root namespace if null (Go: CgroupNamespace).</summary>
    public CgroupNamespace? CgroupNamespace;

    /// <summary>The optional controlling TTY of the process (Go: TTY).</summary>
    public TTY? TTY;

    /// <summary>Returns a copy whose fields share references with this one (Go: struct copy).</summary>
    public CreateProcessArgs Clone() => (CreateProcessArgs)MemberwiseClone();

    /// <summary>Returns a context for operations that create this process (Go: NewContext).</summary>
    public IContext NewContext(Kernel k) => k.NewCreateProcessContext(this);
}

/// <summary>The sandbox kernel (Go: kernel.Kernel).</summary>
public sealed partial class Kernel : INamespaceInodeGetter
{
    private readonly Lock _extMu = new();
    private bool _started;

    /// <summary>The platform.</summary>
    public IPlatform Platform { get; }

    private MemoryFile? _mf;

    /// <summary>The amd64 features (Go: featureSet on amd64 hosts).</summary>
    public Amd64FeatureSet FeatureSetAmd64 { get; private set; }

    /// <summary>The arm64 features (Go: featureSet on arm64 hosts).</summary>
    public Arm64FeatureSet FeatureSetArm64 { get; private set; }

    internal Timekeeper? TimekeeperField;
    internal TaskSet? Tasks;
    private UserNamespace? _rootUserNamespace;
    private InetNamespace? _rootNetworkNamespace;
    private ulong _applicationCores;
    private AuxEntry[]? _extraAuxv;
    private VDSO? _vdso;
    private VDSOParamPage? _vdsoParams;
    private UTSNamespace? _rootUTSNamespace;
    private IPCNamespace? _rootIPCNamespace;
    internal SignalUnkillablePolicy SignalUnkillable;
    private Signal _dumpGoroutinesSignal;
    internal FutexManager? Futexes;
    private ThreadGroup? _globalInit;

    private readonly object _runningTasksMu = new();
    private AtomicInt64 _runningTasks;
    internal AtomicInt64 BlockedTasks;
    private bool _cpuClockTickerRunning;
    internal AtomicInt64 CpuClock;
    private AtomicInt64 _userCPUClock;
    private AtomicInt64 _userSysCPUClock;

    // The CPU clock ticker is event driven: _cpuClockTickKicker plays Go's
    // cpuClockTickTimer, and each wakeup runs one iteration of Go's ticker
    // loop. A wakeup while the ticker is stopped leaves a value in Go's timer
    // channel; _cpuClockTickFired and _cpuClockTickFiredAt record it, under
    // _runningTasksMu. _cpuClockTickMu serializes iterations.
    private ITimerKicker? _cpuClockTickKicker;
    private bool _cpuClockTickFired;
    private long _cpuClockTickFiredAt;
    private readonly Lock _cpuClockTickMu = new();
    private readonly List<Task> _tickAllTasks = [];
    private Task?[] _tickIncTasks = [];

    private AtomicUint64 _uniqueID;
    private AtomicUint32 _nextInotifyCookie;

    private readonly VirtualFilesystem _vfs = new();
    private Mount? _pipeMount;
    internal Mount NsfsMount = null!;
    private Mount? _shmMount;
    private Mount? _socketMount;
    internal uint SysVShmDevID;

    private readonly Lock _userCountersMapMu = new();
    private readonly Dictionary<KUID, UserCounters> _userCountersMap = [];

    /// <summary>The largest file descriptor plus one (Go: MaxFDLimit).</summary>
    public AtomicInt32 MaxFDLimit;

    /// <summary>Whether execve honors set-user-ID bits.</summary>
    public bool AllowSUID;

    /// <summary>The NVIDIA driver version configured for this sandbox (Go: NvidiaDriverVersion).</summary>
    public Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverVersion NvidiaDriverVersion;

    /// <summary>Whether the io_uring syscalls are available (Go: IOUringEnabled).</summary>
    public bool IOUringEnabled;

    /// <summary>Whether the Landlock syscalls are available (Go: LandlockEnabled).</summary>
    public bool LandlockEnabled;

    /// <summary>Returns a kernel over p; call Init before use.</summary>
    public Kernel(IPlatform p) => Platform = p;

    /// <summary>Initializes the kernel (Go: Init). Returns an error message, or null.</summary>
    public string? Init(InitKernelArgs args)
    {
        if (args.Timekeeper is null)
        {
            return "args.Timekeeper is nil";
        }
        if (!args.Timekeeper.HasClocks)
        {
            return "must call Timekeeper.SetClocks() before Kernel.Init()";
        }
        if (args.RootUserNamespace is null)
        {
            return "args.RootUserNamespace is nil";
        }
        if (args.ApplicationCores == 0)
        {
            return "args.ApplicationCores is 0";
        }
        FeatureSetAmd64 = args.FeatureSetAmd64;
        FeatureSetArm64 = args.FeatureSetArm64;
        SignalUnkillable = args.SignalUnkillable;
        _dumpGoroutinesSignal = args.DumpGoroutinesSignal;
        TimekeeperField = args.Timekeeper;
        Tasks = new TaskSet(args.RootPIDNamespace!);
        _rootUserNamespace = args.RootUserNamespace;
        _rootUTSNamespace = args.RootUTSNamespace;
        _rootIPCNamespace = args.RootIPCNamespace;
        _rootNetworkNamespace = args.RootNetworkNamespace ?? InetNamespace.NewRootNamespace(null, null, args.RootUserNamespace);
        _applicationCores = args.ApplicationCores;
        if (Platform.HasCPUNumbers())
        {
            ulong numCPUs = (ulong)Platform.NumCPUs();
            if (_applicationCores < numCPUs)
            {
                _applicationCores = numCPUs;
            }
        }
        _extraAuxv = args.ExtraAuxv;
        _vdso = args.Vdso;
        _vdsoParams = args.VdsoParams;
        Futexes = FutexManager.NewManager();
        MaxFDLimit.Store(args.MaxFDLimit == 0 ? KernelConsts.MaxFdLimit : args.MaxFDLimit);
        var ctx = SupervisorContext();
        var err = _vfs.Init(ctx);
        if (err != Errno.NOERRNO)
        {
            return $"failed to initialize VFS: {err}";
        }
        err = _rootIPCNamespace!.InitPosixQueues(ctx, _vfs, AuthPkgHelpers.CredentialsFromContext(ctx));
        if (err != Errno.NOERRNO)
        {
            return $"failed to create mqfs filesystem: {err}";
        }
        err = PipefsPkg.NewFilesystem(_vfs, out var pipeFilesystem);
        if (err != Errno.NOERRNO)
        {
            return $"failed to create pipefs filesystem: {err}";
        }
        _pipeMount = _vfs.NewDisconnectedMount(pipeFilesystem!, null, new MountOptions { Internal = true });
        pipeFilesystem!.DecRef(ctx);
        err = NsfsPkg.NewFilesystem(_vfs, out var nsfsFilesystem);
        if (err != Errno.NOERRNO)
        {
            return $"failed to create nsfs filesystem: {err}";
        }
        NsfsMount = _vfs.NewDisconnectedMount(nsfsFilesystem!, null, new MountOptions { Internal = true });
        nsfsFilesystem!.DecRef(ctx);
        _rootUserNamespace.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, new UserNamespaceAdapter(_rootUserNamespace)));
        _rootNetworkNamespace.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, _rootNetworkNamespace));
        _rootIPCNamespace.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, _rootIPCNamespace));
        _rootUTSNamespace!.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, _rootUTSNamespace));
        args.RootPIDNamespace!.InitInode(ctx, this);
        var tmpfsOpts = new GetFilesystemOptions
        {
            InternalData = new TmpfsFilesystemOpts { DisableDefaultSizeLimit = true },
            InternalMount = true,
        };
        err = new TmpfsFilesystemType().GetFilesystem(ctx, _vfs, Credentials.NewRootCredentials(_rootUserNamespace), "", tmpfsOpts, out var tmpfsFilesystem, out var tmpfsRoot);
        if (err != Errno.NOERRNO)
        {
            return $"failed to create tmpfs filesystem: {err}";
        }
        _shmMount = _vfs.NewDisconnectedMount(tmpfsFilesystem!, tmpfsRoot, new MountOptions { Internal = true });
        tmpfsFilesystem!.DecRef(ctx);
        tmpfsRoot!.DecRef(ctx);
        err = SockfsPkg.NewFilesystem(_vfs, out var socketFilesystem);
        if (err != Errno.NOERRNO)
        {
            return $"failed to create sockfs filesystem: {err}";
        }
        _socketMount = _vfs.NewDisconnectedMount(socketFilesystem!, null, new MountOptions { Internal = true });
        socketFilesystem!.DecRef(ctx);
        err = _vfs.GetAnonBlockDevMinor(out uint sysVShmDevMinor);
        if (err != Errno.NOERRNO)
        {
            return $"failed to get device number for SysV shm: {err}";
        }
        SysVShmDevID = Linux.MakeDeviceID(Linux.UNNAMED_MAJOR, sysVShmDevMinor);

        CgroupRegistryField = new CgroupRegistry();
        Cgroup2FSInitFunc init = args.Cgroup2FSInit ?? Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.NewFilesystem;
        err = init(ctx, this, _vfs, out var cfs);
        if (err != Errno.NOERRNO)
        {
            return $"failed to initialize cgroup2fs: {err.Message()}";
        }
        CgroupRegistryField.V2fs = cfs;
        // The root cgroup namespace is rooted at the root of the cgroup2fs
        // singleton, so it must be created after it.
        RootCgroupNamespaceField = new CgroupNamespace(Cgroup2FS().RootCgroup(), _rootUserNamespace);
        RootCgroupNamespaceField.SetInode(NsfsPkg.NewInode(ctx, NsfsMount, RootCgroupNamespaceField));
        return null;
    }

    /// <summary>Returns a fresh unique ID (Go: UniqueID).</summary>
    public ulong UniqueID()
    {
        ulong id = _uniqueID.Add(1);
        if (id == 0)
        {
            throw new InvalidOperationException("unique identifier generator wrapped around");
        }
        return id;
    }

    /// <summary>Returns an inotify cookie (Go: GenerateInotifyCookie).</summary>
    public uint GenerateInotifyCookie() => _nextInotifyCookie.Add(1);

    /// <summary>Returns an empty descriptor table (Go: NewFDTable).</summary>
    public FDTable NewFDTable() => new(this);

    /// <summary>Returns a new thread group (Go: NewThreadGroup).</summary>
    public ThreadGroup NewThreadGroup(PIDNamespace pidns, SignalHandlers sh, Signal terminationSignal, LimitSet limits)
    {
        pidns.IncRef();
        return new ThreadGroup(this, pidns, sh, terminationSignal, limits);
    }

    /// <summary>The counters of a user (Go: GetUserCounters).</summary>
    public UserCounters GetUserCounters(KUID uid)
    {
        lock (_userCountersMapMu)
        {
            if (!_userCountersMap.TryGetValue(uid, out var uc))
            {
                uc = new UserCounters { Uid = uid };
                _userCountersMap[uid] = uc;
            }
            return uc;
        }
    }

    internal void SetHWCaps(ref LoadArgs args)
    {
        if (Arch.Arch.Host == Arch.Arch.ARM64)
        {
            args.AllowedHWCap1 = FeatureSetArm64.AllowedHWCap1();
            args.AllowedHWCap2 = FeatureSetArm64.AllowedHWCap2();
        }
        else
        {
            args.AllowedHWCap1 = FeatureSetAmd64.AllowedHWCap1();
            args.AllowedHWCap2 = FeatureSetAmd64.AllowedHWCap2();
        }
    }

    /// <summary>Creates a process; it does not run until Start or StartProcess (Go: CreateProcess).</summary>
    public string? CreateProcess(CreateProcessArgs args, out ThreadGroup? tgOut, out ThreadID tgid)
    {
        tgOut = null;
        tgid = default;
        lock (_extMu)
        {
            var ctx = new CreateProcessContext(this, args);
            var mntns = args.MountNamespace;
            if (mntns is null)
            {
                mntns = GlobalInitMountNamespaceLocked();
                if (mntns is null)
                {
                    return "mount namespace is nil";
                }
                mntns.IncRef();
            }
            var root = mntns.Root(ctx);
            bool releaseMntns = true;
            FSContext? fsContext = null;
            try
            {
                var wd = root;
                bool wdRef = false;
                if (args.WorkingDirectory != "")
                {
                    var pop = new PathOperation
                    {
                        Root = root,
                        Start = wd,
                        Path = Gvx.Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(args.WorkingDirectory)),
                        FollowFinalSymlink = true,
                    };
                    var gerr = _vfs.GetDentryAt(ctx, args.Credentials, ref pop, new GetDentryOptions(), out wd);
                    if (gerr != Errno.NOERRNO)
                    {
                        return $"failed to find initial working directory \"{args.WorkingDirectory}\": {gerr.Message()}";
                    }
                    wdRef = true;
                }
                try
                {
                    fsContext = FSContext.New(root, wd, args.Umask);
                    var tg = NewThreadGroup(args.PIDNamespace, SignalHandlers.New(), new Signal(Linux.SIGCHLD), args.Limits);
                    tg.ContainerInit = args.Origin != TaskOrigin.OriginExec;
                    bool releaseTg = true;
                    try
                    {
                        if (args.Filename != "")
                        {
                            args.File = null;
                        }
                        else if (args.File is not null)
                        {
                            args.Filename = args.File.MappedName(ctx);
                        }
                        else
                        {
                            if (args.Argv.Length == 0)
                            {
                                return "no filename or command provided";
                            }
                            if (!args.Argv[0].StartsWith('/'))
                            {
                                return $"'{args.Argv[0]}' is not an absolute path";
                            }
                            args.Filename = args.Argv[0];
                        }
                        var loadArgs = new LoadArgs
                        {
                            Root = root,
                            WorkingDir = wd,
                            RemainingTraversals = new System.Runtime.CompilerServices.StrongBox<ulong>(args.MaxSymlinkTraversals),
                            ResolveFinal = true,
                            Filename = ByteString.FromString(args.Filename),
                            File = args.File,
                            CloseOnExec = false,
                            Argv = Array.ConvertAll(args.Argv, ByteString.FromString),
                            Envv = Array.ConvertAll(args.Envv, ByteString.FromString),
                            NoNewPrivs = args.NoNewPrivs,
                            StopPrivGain = false,
                            AllowSUID = AllowSUID,
                        };
                        SetHWCaps(ref loadArgs);
                        var se = LoadTaskImage(ctx, loadArgs, out var image, out var newCreds, out _);
                        if (se is not null)
                        {
                            return se.ToString();
                        }
                        args.FDTable.IncRef();
                        var config = new TaskConfig
                        {
                            Kernel = this,
                            ThreadGroup = tg,
                            TaskImage = image!,
                            FSContext = fsContext,
                            FDTable = args.FDTable,
                            Credentials = newCreds!,
                            NoNewPrivs = args.NoNewPrivs,
                            NetworkNamespace = RootNetworkNamespace(),
                            AllowedCPUMask = CPUSet.NewFull(_applicationCores),
                            UTSNamespace = args.UTSNamespace,
                            IPCNamespace = args.IPCNamespace,
                            MountNamespace = mntns,
                            ContainerID = args.ContainerID,
                            UserCounters = GetUserCounters(args.Credentials.RealKUID),
                            Origin = args.Origin,
                            Personality = (uint)Linux.PER_LINUX,
                            CgroupNamespace = args.CgroupNamespace ?? RootCgroupNamespaceField,
                            InitialCgroups = args.InitialCgroups,
                            InitialCgroupV2 = args.InitialCgroupV2,
                        };
                        config.UTSNamespace.IncRef();
                        config.IPCNamespace.IncRef();
                        config.CgroupNamespace!.IncRef();
                        config.NetworkNamespace!.IncRef();
                        config.Credentials.UserNamespace.IncRef();
                        releaseMntns = false;
                        var fsc = fsContext;
                        fsContext = null;
                        var nerr = Tasks!.NewTask(ctx, config, out _);
                        if (nerr != Errno.NOERRNO)
                        {
                            return nerr.Message();
                        }
                        releaseTg = false;
                        if (args.TTY is not null)
                        {
                            var terr = tg.SetControllingTTY(ctx, args.TTY, false, true);
                            if (terr != Errno.NOERRNO)
                            {
                                return $"setting controlling tty: {terr.Message()}";
                            }
                        }
                        if (args.Origin != TaskOrigin.OriginExec)
                        {
                            _containerEnvs[args.ContainerID] = [.. args.Envv];
                        }
                        tgid = Tasks.Root.IDOfThreadGroup(tg);
                        if (_globalInit is null && !Tasks.Root.NoInit)
                        {
                            _globalInit = tg;
                        }
                        tgOut = tg;
                        return null;
                    }
                    finally
                    {
                        if (releaseTg)
                        {
                            tg.Release(ctx);
                        }
                    }
                }
                finally
                {
                    if (wdRef)
                    {
                        wd.DecRef(ctx);
                    }
                }
            }
            finally
            {
                root.DecRef(ctx);
                if (releaseMntns)
                {
                    fsContext?.DecRef(ctx);
                    mntns.DecRef(ctx);
                }
            }
        }
    }

    /// <summary>Starts the leader of tg (Go: StartProcess).</summary>
    public void StartProcess(ThreadGroup tg)
    {
        var t = tg.Leader()!;
        t.Start(Tasks!.Root.IDOfTask(t));
    }

    /// <summary>Starts every task (Go: Start). Returns an error message, or null.</summary>
    public string? Start()
    {
        lock (_extMu)
        {
            if (_started)
            {
                return "kernel already started";
            }
            _started = true;
            _tickIncTasks = new Task?[Math.Max(_applicationCores, 1)];
            _cpuClockTickKicker = TimekeeperField!.TimerScheduler.NewKicker(new CpuClockTickTarget(this));
            _cpuClockTickKicker.Reset(Linux.ClockTick);
            lock (_runningTasksMu)
            {
                _cpuClockTickerRunning = true;
            }
            // If the kernel was restored, timers were paused when it was
            // saved; otherwise this does nothing.
            ResumeTimeLocked(SupervisorContext());
            var ts = Tasks!.Root.TasksList();
            foreach (var t in ts)
            {
                t.Start(t.ThreadID());
            }
            return null;
        }
    }

    internal void IncRunningTasks()
    {
        while (true)
        {
            long tasks = _runningTasks.Load();
            if (tasks != 0)
            {
                if (!_runningTasks.CompareAndSwap(tasks, tasks + 1))
                {
                    continue;
                }
                return;
            }
            lock (_runningTasksMu)
            {
                tasks = _runningTasks.Load();
                if (tasks != 0)
                {
                    if (!_runningTasks.CompareAndSwap(tasks, tasks + 1))
                    {
                        continue;
                    }
                    return;
                }
                if (!_cpuClockTickerRunning)
                {
                    if (_cpuClockTickFired)
                    {
                        // Consume the wakeup and rearm the timer for what
                        // remains of the current tick, so that periodic
                        // workloads see the same tick phase as without the
                        // ticker sleeping.
                        _cpuClockTickFired = false;
                        long missedNS = MonotonicNanoseconds() - _cpuClockTickFiredAt;
                        long thisTickNS = missedNS % Linux.ClockTick;
                        _cpuClockTickKicker!.Reset(Linux.ClockTick - thisTickNS);
                        // Account the resumption to this tick, not to the end
                        // of the previous one.
                        CpuClock.Add(1);
                    }
                    _cpuClockTickerRunning = true;
                    Monitor.PulseAll(_runningTasksMu);
                }
                // Wake anything parked while the kernel was idle (Go: close(k.taskActivityCh)).
                SignalTaskActivityLocked();
                TimekeeperField!.AddRef();
                _runningTasks.Store(1);
                return;
            }
        }
    }

    internal void DecRunningTasks()
    {
        long tasks = _runningTasks.Add(-1);
        if (tasks < 0)
        {
            throw new InvalidOperationException($"Invalid running count {tasks}");
        }
        if (tasks == 0)
        {
            TimekeeperField!.Release();
        }
    }

    /// <summary>The number of running tasks.</summary>
    public long RunningTasks() => _runningTasks.Load();

    private long MonotonicNanoseconds() => TimekeeperField!.MonotonicClock.Now().Nanoseconds();

    private sealed class CpuClockTickTarget(Kernel k) : ITimerTickTarget
    {
        public void Tick() => k.CpuClockTick();
    }

    // One iteration of Go's runCPUClockTicker loop, run when the tick timer
    // fires.
    private void CpuClockTick()
    {
        lock (_cpuClockTickMu)
        {
            lock (_runningTasksMu)
            {
                if (!_cpuClockTickerRunning)
                {
                    // Nobody receives from the timer channel; the value waits
                    // for IncRunningTasks.
                    _cpuClockTickFired = true;
                    _cpuClockTickFiredAt = MonotonicNanoseconds();
                    return;
                }
            }
            _cpuClockTickKicker!.Reset(Linux.ClockTick);
            CpuClockTickLocked();
            // Stop CPU clocks while nothing is running.
            if (_runningTasks.Load() == 0)
            {
                lock (_runningTasksMu)
                {
                    if (_runningTasks.Load() == 0)
                    {
                        _cpuClockTickerRunning = false;
                        Monitor.PulseAll(_runningTasksMu);
                    }
                }
            }
        }
    }

    private void CpuClockTickLocked()
    {
        var allTasks = _tickAllTasks;
        var incTasks = _tickIncTasks;
        long concurrencyCount = Platform.ConcurrencyCount();
        // Advance the kernel CPU clock.
        CpuClock.Add(Linux.ClockTick);
        // Account a full tick to up to applicationCores running tasks, chosen
        // with reservoir sampling.
        allTasks.Clear();
        allTasks.AddRange(Tasks!.Root.TasksList());
        int runningTasks = 0;
        int runningAppTasks = 0;
        foreach (var t in allTasks)
        {
            var state = t.TaskGoroutineState();
            if (state == TaskGoroutineState.TaskGoroutineRunningApp)
            {
                runningAppTasks++;
            }
            else if (state != TaskGoroutineState.TaskGoroutineRunningSys)
            {
                continue;
            }
            if (runningTasks < incTasks.Length)
            {
                incTasks[runningTasks++] = t;
                continue;
            }
            runningTasks++;
            int i = Random.Shared.Next(runningTasks);
            if (i < incTasks.Length)
            {
                incTasks[i] = t;
            }
        }
        bool preempt = runningAppTasks > concurrencyCount;
        int numIncTasks = Math.Min(runningTasks, incTasks.Length);
        // Shuffle, so that every task of a group is equally likely to be the
        // group's last CPU clock task when a group CPU timer fires.
        Random.Shared.Shuffle(incTasks.AsSpan(0, numIncTasks));
        long userTickInc = 0, userSysTickInc = 0;
        for (int i = 0; i < numIncTasks; i++)
        {
            var t = incTasks[i]!;
            switch (t.TaskGoroutineState())
            {
                case TaskGoroutineState.TaskGoroutineRunningApp:
                    t.AppCPUClock.Add(Linux.ClockTick);
                    Volatile.Write(ref t.Tg.AppCPUClockLast, t);
                    t.Tg.AppCPUClock.Add(Linux.ClockTick);
                    userTickInc++;
                    if (preempt)
                    {
                        t.P.Preempt();
                    }
                    goto case TaskGoroutineState.TaskGoroutineRunningSys;
                case TaskGoroutineState.TaskGoroutineRunningSys:
                    t.AppSysCPUClock.Add(Linux.ClockTick);
                    Volatile.Write(ref t.Tg.AppSysCPUClockLast, t);
                    t.Tg.AppSysCPUClock.Add(Linux.ClockTick);
                    userSysTickInc++;
                    break;
            }
        }
        if (CpuBandwidthLimited())
        {
            AccountCPUBandwidth(allTasks);
        }
        if (userTickInc != 0)
        {
            _userCPUClock.Add(userTickInc * Linux.ClockTick);
        }
        if (userSysTickInc != 0)
        {
            _userSysCPUClock.Add(userSysTickInc * Linux.ClockTick);
        }
        allTasks.Clear();
        Array.Clear(incTasks, 0, numIncTasks);
    }

    /// <summary>
    /// Pauses all timers and Timekeeper updates (Go: pauseTimeLocked).
    /// Precondition: every task goroutine is stopped.
    /// </summary>
    internal void PauseTimeLocked(IContext ctx)
    {
        // With every task goroutine stopped, the CPU clock ticker stops at
        // its next iteration; Go wakes it for that iteration.
        lock (_runningTasksMu)
        {
            while (_cpuClockTickerRunning)
            {
                if (_runningTasks.Load() == 0)
                {
                    _cpuClockTickerRunning = false;
                    Monitor.PulseAll(_runningTasksMu);
                    break;
                }
                Monitor.Wait(_runningTasksMu);
            }
        }
        // Nothing else touches the task and descriptor tables now. ThreadGroup
        // timers send signals, which take the TaskSet mutex, so it is not held.
        foreach (var t in Tasks!.Root.Tids.Keys.ToArray())
        {
            if (t == t.Tg.LeaderLocked)
            {
                t.Tg.ItimerRealTimer.Pause();
                foreach (var it in t.Tg.Timers.Values)
                {
                    it.PauseTimer();
                }
            }
            // Shared tables are visited repeatedly; Pause is idempotent.
            t.FdTable?.ForEach(ctx, (_, fd, _) =>
            {
                if (fd.Impl() is TimerFileDescription tfd)
                {
                    tfd.PauseTimer();
                }
                return true;
            });
        }
        TimekeeperField!.Pause();
    }

    /// <summary>
    /// Resumes all timers and Timekeeper updates paused by PauseTimeLocked
    /// (Go: resumeTimeLocked). Precondition: every task goroutine is stopped.
    /// </summary>
    internal void ResumeTimeLocked(IContext ctx)
    {
        // The CPU clock ticker resumes as task goroutines resume.
        TimekeeperField!.Resume(_vdsoParams!);
        foreach (var t in Tasks!.Root.Tids.Keys.ToArray())
        {
            if (t == t.Tg.LeaderLocked)
            {
                t.Tg.ItimerRealTimer.Resume();
                foreach (var it in t.Tg.Timers.Values)
                {
                    it.ResumeTimer();
                }
            }
            t.FdTable?.ForEach(ctx, (_, fd, _) =>
            {
                if (fd.Impl() is TimerFileDescription tfd)
                {
                    tfd.ResumeTimer();
                }
                return true;
            });
        }
    }

    /// <summary>Blocks until every task has exited (Go: WaitExited).</summary>
    public void WaitExited()
    {
        Tasks!.Mu.Lock();
        try
        {
            Tasks.NoNewTasksIfZeroLive = true;
            while (Tasks.LiveTasks != 0)
            {
                Tasks.ZeroLiveTasksCond.Wait(ref Tasks.Mu);
            }
        }
        finally
        {
            Tasks.Mu.Unlock();
        }
    }

    /// <summary>Kills every task (Go: Kill).</summary>
    public void Kill(WaitStatus ws)
    {
        lock (_extMu)
        {
            Tasks!.Kill(ws);
        }
    }

    /// <summary>Stops every task (Go: Pause).</summary>
    public void Pause()
    {
        lock (_extMu)
        {
            Tasks!.BeginExternalStop();
        }
        Tasks!.RunningGoroutines.Wait();
        Tasks.AioGoroutines.Wait();
    }

    /// <summary>Resumes every task (Go: Unpause).</summary>
    public void Unpause()
    {
        lock (_extMu)
        {
            Tasks!.EndExternalStop();
        }
    }

    /// <summary>Delivers a signal from outside the sandbox (Go: SendExternalSignal).</summary>
    public void SendExternalSignal(in SignalInfo info, string context)
    {
        lock (_extMu)
        {
            SendExternalSignalLocked(info, context);
        }
    }

    internal void SendExternalSignalLocked(in SignalInfo info, string context)
    {
        var sig = new Signal(info.Signo);
        if (sig.Value == Linux.SIGURG || sig.Value == Linux.SIGCHLD)
        {
            return;
        }
        if (sig == KernelConsts.SignalPanic)
        {
            throw new InvalidOperationException("Signal-induced panic");
        }
        if (_dumpGoroutinesSignal.Value > 0 && sig == _dumpGoroutinesSignal)
        {
            return;
        }
        if (_globalInit is null)
        {
            Log.Warningf($"Dropping external signal {info.Signo}: sandbox has no init process");
            return;
        }
        _globalInit.SendForcedSignal(info);
    }

    /// <summary>Sends a forced signal to tg (Go: SendExternalSignalThreadGroup).</summary>
    public Errno SendExternalSignalThreadGroup(ThreadGroup tg, in SignalInfo info)
    {
        lock (_extMu)
        {
            return tg.SendForcedSignal(info);
        }
    }

    // Accessors.

    public Timekeeper? Timekeeper() => TimekeeperField;

    public TaskSet? TaskSet() => Tasks;

    public UserNamespace? RootUserNamespace() => _rootUserNamespace;

    public UTSNamespace? RootUTSNamespace() => _rootUTSNamespace;

    public IPCNamespace? RootIPCNamespace() => _rootIPCNamespace;

    public PIDNamespace RootPIDNamespace() => Tasks!.Root;

    public InetNamespace? RootNetworkNamespace() => _rootNetworkNamespace;

    // The global init thread group without extMu, as Go's exit path reads
    // k.globalInit under the task set lock.
    internal ThreadGroup? GlobalInitUnlocked => Volatile.Read(ref _globalInit);

    /// <summary>The global init thread group (Go: GlobalInit).</summary>
    public ThreadGroup? GlobalInit()
    {
        lock (_extMu)
        {
            return _globalInit;
        }
    }

    /// <summary>
    /// The mount namespace of the global init task, or null if there is no
    /// global init or it has exited (Go: GlobalInitMountNamespace). The
    /// caller borrows the reference.
    /// </summary>
    public MountNamespace? GlobalInitMountNamespace()
    {
        lock (_extMu)
        {
            return GlobalInitMountNamespaceLocked();
        }
    }

    private MountNamespace? GlobalInitMountNamespaceLocked() => _globalInit?.Leader()?.MountNamespace();

    public ulong ApplicationCores() => _applicationCores;

    public ISampledClock RealtimeClock() => TimekeeperField!.RealtimeClock;

    public ISampledClock MonotonicClock() => TimekeeperField!.MonotonicClock;

    public ISampledClock BoottimeClock() => TimekeeperField!.BoottimeClock;

    public ISampledClock MonotonicRawClock() => TimekeeperField!.MonotonicRawClock ?? TimekeeperField.MonotonicClock;

    /// <summary>The CPU clock (Go: CPUClockNow).</summary>
    public Ktime.Time CPUClockNow() => Ktime.Time.FromNanoseconds(CpuClock.Load());

    public void SetMemoryFile(MemoryFile mf) => _mf = mf;

    public MemoryFile? MemoryFile() => _mf;

    public VirtualFilesystem VFS() => _vfs;

    public Mount? PipeMount() => _pipeMount;

    public Mount? ShmMount() => _shmMount;

    public Mount? SocketMount() => _socketMount;

    /// <summary>A context for code that runs outside any task (Go: SupervisorContext).</summary>
    public IContext SupervisorContext() => new SupervisorContextImpl(this);

    /// <summary>A new nsfs inode for ns (Go: GetNamespaceInode).</summary>
    public ITryRefCounter GetNamespaceInode(IContext ctx, INamespace ns) => NsfsPkg.NewInode(ctx, NsfsMount, ns);

    /// <summary>The task in ctx, or null (Go: TaskFromContext).</summary>
    public static Task? TaskFromContext(IContext ctx) => ctx.Value(s_ctxTask) as Task;

    /// <summary>The kernel in ctx, or null (Go: KernelFromContext).</summary>
    public static Kernel? KernelFromContext(IContext ctx) => ctx.Value(s_ctxKernel) as Kernel;

    /// <summary>The PID namespace in ctx, or null (Go: PIDNamespaceFromContext).</summary>
    public static PIDNamespace? PIDNamespaceFromContext(IContext ctx) => ctx.Value(s_ctxPIDNamespace) as PIDNamespace;

    // Go stores small integers in interfaces without allocating; share one box.
    internal static readonly object BoxedZeroCgroupID = 0u;

    private static readonly object s_ctxTask = ContextID.CtxTask;
    private static readonly object s_ctxKernel = ContextID.CtxKernel;
    private static readonly object s_ctxPIDNamespace = ContextID.CtxPIDNamespace;

    private sealed class SupervisorContextImpl(Kernel k) : NoTask, IContext
    {
        public object? Value(object key)
        {
            switch (key)
            {
                case ContextID.CtxCanTrace:
                    return (Func<Task, bool, bool>)((_, _) => true);
                case ContextID.CtxKernel:
                    return k;
                case ContextID.CtxPIDNamespace:
                    return k.Tasks!.Root;
                case ContextID.CtxUTSNamespace:
                    k._rootUTSNamespace!.IncRef();
                    return k._rootUTSNamespace;
                case IpcContextID.CtxIPCNamespace:
                    k._rootIPCNamespace!.IncRef();
                    return k._rootIPCNamespace;
                case AuthContextID.CtxCredentials:
                    return Credentials.NewRootCredentials(k._rootUserNamespace!);
                case VfsContextID.CtxRoot:
                    {
                        var mntns = k.GlobalInit()?.Leader()?.MountNamespace();
                        return mntns is null ? default(VirtualDentry) : mntns.Root(this);
                    }
                case VfsContextID.CtxMountNamespace:
                    {
                        var mntns = k.GlobalInit()?.Leader()?.MountNamespace();
                        mntns?.IncRef();
                        return mntns;
                    }
                case InetContextID.CtxStack:
                    return k.RootNetworkNamespace()?.Stack();
                case KtimeContextID.CtxRealtimeClock:
                    return k.RealtimeClock();
                case PgallocContextID.CtxMemoryFile:
                    return k._mf;
                case PlatformContextID.CtxPlatform:
                    return k.Platform;
                case UniqueIdContextID.CtxGlobalUniqueID:
                    return k.UniqueID();
                case UniqueIdContextID.CtxGlobalUniqueIDProvider:
                    return k;
                case UniqueIdContextID.CtxInotifyCookie:
                    return k.GenerateInotifyCookie();
                case UnimplContextID.CtxEvents:
                    return k;
            }
            if (ReferenceEquals(key, LimitsPkg.CtxLimits))
            {
                return new LimitSet();
            }
            if (ReferenceEquals(key, Gvx.Cpuid.Amd64.Cpuid.CtxFeatureSet))
            {
                return k.FeatureSetAmd64;
            }
            if (ReferenceEquals(key, Gvx.Cpuid.Arm64.Cpuid.CtxFeatureSet))
            {
                return k.FeatureSetArm64;
            }
            return null;
        }
    }

    internal IContext NewCreateProcessContext(CreateProcessArgs args) => new CreateProcessContext(this, args);

    private sealed class CreateProcessContext(Kernel k, CreateProcessArgs args) : NoTask, IContext
    {
        // The ID of the initial memory cgroup, or 0 (Go: getMemoryCgroupID).
        private uint MemoryCgroupID()
        {
            if (args.InitialCgroups is not null)
            {
                foreach (Cgroup cg in args.InitialCgroups.Keys)
                {
                    foreach (ICgroupController ctl in cg.Controllers())
                    {
                        if (ctl.Type() == CgroupControllerType.Memory)
                        {
                            return cg.ID();
                        }
                    }
                }
            }
            return 0;
        }

        public object? Value(object key)
        {
            switch (key)
            {
                case ContextID.CtxKernel:
                    return k;
                case ContextID.CtxPIDNamespace:
                    return args.PIDNamespace;
                case ContextID.CtxCgroupNamespace:
                    return args.CgroupNamespace;
                case ContextID.CtxUTSNamespace:
                    args.UTSNamespace.IncRef();
                    return args.UTSNamespace;
                case IpcContextID.CtxIPCNamespace:
                    args.IPCNamespace.IncRef();
                    return args.IPCNamespace;
                case AuthContextID.CtxCredentials:
                    return args.Credentials;
                case VfsContextID.CtxRoot:
                    return args.MountNamespace is null ? null : args.MountNamespace.Root(this);
                case VfsContextID.CtxMountNamespace:
                    args.MountNamespace?.IncRef();
                    return args.MountNamespace;
                case InetContextID.CtxStack:
                    return k.RootNetworkNamespace()?.Stack();
                case KtimeContextID.CtxRealtimeClock:
                    return k.RealtimeClock();
                case PgallocContextID.CtxMemoryCgroupID:
                    return Task.BoxMemCgID(MemoryCgroupID());
                case PgallocContextID.CtxMemoryFile:
                    return k._mf;
                case PlatformContextID.CtxPlatform:
                    return k.Platform;
                case UniqueIdContextID.CtxGlobalUniqueID:
                    return k.UniqueID();
                case UniqueIdContextID.CtxGlobalUniqueIDProvider:
                    return k;
                case UniqueIdContextID.CtxInotifyCookie:
                    return k.GenerateInotifyCookie();
                case UnimplContextID.CtxEvents:
                    return k;
            }
            if (ReferenceEquals(key, LimitsPkg.CtxLimits))
            {
                return args.Limits;
            }
            return null;
        }
    }
}

public sealed partial class TaskSet
{
    /// <summary>Stops every task (Go: BeginExternalStop).</summary>
    public void BeginExternalStop()
    {
        Mu.Lock();
        try
        {
            StopCount++;
            if (StopCount <= 0)
            {
                throw new InvalidOperationException($"Invalid stopCount: {StopCount}");
            }
            foreach (var t in Root.Tids.Keys)
            {
                lock (t.Tg.SignalHandlersField.Mu)
                {
                    t.BeginStopLocked();
                }
                t.Interrupt();
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>Resumes every task (Go: EndExternalStop).</summary>
    public void EndExternalStop()
    {
        Mu.Lock();
        try
        {
            StopCount--;
            if (StopCount < 0)
            {
                throw new InvalidOperationException($"Invalid stopCount: {StopCount}");
            }
            foreach (var t in Root.Tids.Keys)
            {
                lock (t.Tg.SignalHandlersField.Mu)
                {
                    t.EndStopLocked();
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }
}
