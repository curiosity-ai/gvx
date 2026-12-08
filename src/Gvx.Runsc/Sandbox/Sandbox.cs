// Port of runsc/sandbox/sandbox.go (state, helpers, and control calls) and
// runsc/sandbox/cpulimits.go: the host-side handle of a sandbox process.

using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cgroup;
using Gvx.Runsc.Gvisorbinaries;
using Gvx.Specs;
using Gvx.Time;
using Gvx.Urpc;
using MetricProto = Gvx.Metric.Proto;
using SidecarBinary = Gvx.Runsc.Gvisorbinaries.Binary;
using UrpcClient = Gvx.Urpc.Client;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Sandbox;

/// <summary>A process id that encodes as a JSON integer (Go: sandbox.Pid).</summary>
public sealed class Pid
{
    private long _val;

    /// <summary>Stores pid.</summary>
    public void Store(long pid) => Volatile.Write(ref _val, pid);

    /// <summary>Loads the pid.</summary>
    public long Load() => Volatile.Read(ref _val);
}

/// <summary>The CPU limits of a sandbox's cgroup in each phase of its life (Go: sandbox.CPULimits).</summary>
[GoName("sandbox.CPULimits")]
public sealed class CPULimits : GoStruct
{
    /// <summary>The limit while the application runs.</summary>
    [Json("app")] public LinuxCPU App = new();

    /// <summary>The limit while the sandbox is created.</summary>
    [Json("creation")] public LinuxCPU Creation = new();

    /// <summary>The limit during other lifecycle operations.</summary>
    [Json("lifecycle")] public LinuxCPU Lifecycle = new();

    /// <summary>Whether the sandbox will be restored from a checkpoint.</summary>
    [Json("willRestore", true)] public bool WillRestore;

    /// <summary>
    /// Builds the limits from the policies and the container's resources,
    /// or returns null when no phase changes the application limit.
    /// </summary>
    public static CPULimits? New(SandboxCPUPolicy creation, SandboxCPUPolicy lifecycle, LinuxResources? res)
    {
        if ((!creation.Enabled() && !lifecycle.Enabled()) || res is null)
        {
            return null;
        }
        long quota = 0;
        ulong period = Cgroup.Cgroup.DefaultCPUPeriod;
        if (res.CPU is not null)
        {
            if (res.CPU.Quota is { } q)
            {
                quota = q;
            }
            if (res.CPU.Period is { } p && p != 0)
            {
                period = p;
            }
        }
        if (res.Unified is not null && res.Unified.TryGetValue("cpu.max", out string? cpuMax))
        {
            long unifiedQuota, unifiedPeriod;
            try
            {
                (unifiedQuota, unifiedPeriod) = Cgroup.Cgroup.ParseCPUMax(cpuMax);
            }
            catch (Exception e) when (e is RunscException or FormatException or GoNumError)
            {
                Log.Warningf($"PERF: [Lifecycle CPU] Not applying --sandbox-creation-cpu-policy={creation} and --sandbox-lifecycle-cpu-policy={lifecycle}: cannot parse unified cpu.max: {e.Message}");
                return null;
            }
            (quota, period) = (unifiedQuota, (ulong)unifiedPeriod);
        }
        if (quota <= 0)
        {
            return null;
        }
        long creationQuota = creation.Quota(quota, period);
        long lifecycleQuota = lifecycle.Quota(quota, period);
        if (creationQuota == quota && lifecycleQuota == quota)
        {
            return null;
        }
        return new CPULimits
        {
            App = new LinuxCPU { Quota = quota, Period = period },
            Creation = new LinuxCPU { Quota = creationQuota, Period = period },
            Lifecycle = new LinuxCPU { Quota = lifecycleQuota, Period = period },
        };
    }

    /// <summary>A copy of res with the creation CPU limit and without the unified cpu.max.</summary>
    public LinuxResources CreationResources(LinuxResources res)
    {
        LinuxCPU cpu = res.CPU is null ? new LinuxCPU() : res.CPU.Copy<LinuxCPU>();
        (cpu.Quota, cpu.Period) = (Creation.Quota, Creation.Period);
        LinuxResources creationRes = res.Copy<LinuxResources>();
        creationRes.CPU = cpu;
        if (res.Unified is not null && res.Unified.ContainsKey("cpu.max"))
        {
            creationRes.Unified = new Dictionary<string, string>(res.Unified);
            creationRes.Unified.Remove("cpu.max");
        }
        return creationRes;
    }

    internal long LifecycleCPUNum(long cgCPUNum)
    {
        long quota = Lifecycle.Quota!.Value;
        ulong period = Lifecycle.Period!.Value;
        if (quota < 0)
        {
            return cgCPUNum;
        }
        return Math.Min(cgCPUNum, (long)Math.Ceiling((double)quota / period));
    }

    internal LinuxCPU Limit(CpuPhase p) => p switch
    {
        CpuPhase.App => App,
        CpuPhase.Creation => Creation,
        CpuPhase.Lifecycle => Lifecycle,
        _ => throw new InvalidOperationException($"invalid CPU phase {(long)p}"),
    };
}

/// <summary>A phase whose CPU limit applies (Go: cpuPhase).</summary>
internal enum CpuPhase
{
    App,
    Creation,
    Lifecycle,
}

/// <summary>Whether the checkpoint pages file is read with O_DIRECT (Go: sandbox.DirectIO).</summary>
public enum DirectIO : long
{
    /// <summary>O_DIRECT for GPU restores where the filesystem supports it.</summary>
    Auto,

    /// <summary>Always O_DIRECT.</summary>
    On,

    /// <summary>Never O_DIRECT.</summary>
    Off,
}

/// <summary>The flag value of a DirectIO.</summary>
public sealed class DirectIOValue : Flag.IGetter, Flag.IZeroString
{
    /// <summary>The String of the zero DirectIO, Auto, for flag defaults.</summary>
    public string ZeroString() => "auto";

    public DirectIO Value { get; set; }

    public Exception? Set(string v)
    {
        switch (v)
        {
            case "auto": Value = DirectIO.Auto; return null;
            case "on": Value = DirectIO.On; return null;
            case "off": Value = DirectIO.Off; return null;
            default: return new RunscException($"invalid direct I/O mode {GoText.Quote(v)}");
        }
    }

    public object? Get() => Value;

    public string String() => Sandbox.DirectIOString(Value);
}

/// <summary>The configuration of a new sandbox (Go: sandbox.Args).</summary>
public sealed class Args
{
    public string ID { get; set; } = "";

    public Spec? Spec { get; set; }

    public string NvidiaDriverVersion { get; set; } = "";

    public string BundleDir { get; set; } = "";

    public string ConsoleSocket { get; set; } = "";

    public string UserLog { get; set; } = "";

    public List<FileStream?> IOFiles { get; set; } = [];

    public FileStream? DevIOFile { get; set; }

    public List<FileStream?> GoferFilestoreFiles { get; set; } = [];

    public Specutils.GoferMountConfFlags GoferMountConfs { get; set; } = [];

    public PodMountHints? MountHints { get; set; }

    public FileStream? SpecFile { get; set; }

    public FileStream? MountsFile { get; set; }

    public ICgroup? Cgroup { get; set; }

    public CPULimits? CPULimits { get; set; }

    public FileStream? CloneIntoCgroupFD { get; set; }

    public bool Attached { get; set; }

    public List<FileStream?> SinkFiles { get; set; } = [];

    public Dictionary<int, FileStream> PassFiles { get; set; } = [];

    public FileStream? ExecFile { get; set; }

    public List<string> FSRestoreImagePaths { get; set; } = [];

    public bool FSRestoreDirect { get; set; }

    public bool NoRootContainer { get; set; }
}

/// <summary>Wraps a sandbox process (Go: sandbox.Sandbox).</summary>
public sealed partial class Sandbox
{
    private const string PodNameAnnotation = "io.kubernetes.cri.sandbox-name";
    private const string NamespaceAnnotation = "io.kubernetes.cri.sandbox-namespace";

    /// <summary>The sandbox id, by convention the id of its first container.</summary>
    public string ID { get; set; } = "";

    /// <summary>The Kubernetes pod name, if any.</summary>
    public string PodName { get; set; } = "";

    /// <summary>The Kubernetes namespace of the pod, if any.</summary>
    public string Namespace { get; set; } = "";

    /// <summary>The pid of the sandbox process; 0 if it is not running.</summary>
    public Pid Pid { get; } = new();

    /// <summary>The ProcessIdentity of the sandbox process; 0 if unknown.</summary>
    public ulong PidIdentity { get; set; }

    /// <summary>The pid of the netgofer.</summary>
    public Pid NetgoferPid { get; } = new();

    /// <summary>The user id the sandbox runs as in the parent namespace.</summary>
    public long UID { get; set; }

    /// <summary>The group id the sandbox runs as in the parent namespace.</summary>
    public long GID { get; set; }

    /// <summary>The cgroup the sandbox is part of.</summary>
    public CgroupJSON CgroupJSON { get; set; } = new();

    /// <summary>The CPU limits of the cgroup, if set.</summary>
    public CPULimits? CPULimits { get; set; }

    /// <summary>Set from creation until the first subcontainer starts in a sandbox without a root container.</summary>
    public bool Creating { get; set; }

    /// <summary>oom_score_adj when the sandbox started.</summary>
    public long OriginalOOMScoreAdj { get; set; }

    /// <summary>The metrics registered before untrusted code runs.</summary>
    public MetricProto.MetricRegistration? RegisteredMetrics { get; set; }

    /// <summary>Static metadata exported with metrics.</summary>
    public Dictionary<string, string>? MetricMetadata { get; set; }

    /// <summary>The metric server address.</summary>
    public string MetricServerAddress { get; set; } = "";

    /// <summary>The control socket path. Read it through GetControlSocketPath.</summary>
    public string ControlSocketPath { get; set; } = "";

    /// <summary>Mount hints for the whole pod.</summary>
    public PodMountHints? MountHints { get; set; }

    /// <summary>Whether filesystem restore files were donated at creation.</summary>
    public bool FSRestore { get; set; }

    /// <summary>When the sandbox started.</summary>
    public GoTime StartTime { get; set; }

    /// <summary>Whether the sandbox booted without a root container.</summary>
    public bool NoRootContainer { get; set; }

    /// <summary>Whether the sandbox has been checkpointed.</summary>
    public bool Checkpointed { get; set; }

    /// <summary>Whether the sandbox has been restored.</summary>
    public bool Restored { get; set; }

    private readonly Lock _savingsMu = new();
    private long _cpuTimeSaved;
    private long _wallTimeSaved;

    /// <summary>CPU time saved by restoring, in nanoseconds.</summary>
    public long CPUTimeSaved
    {
        get
        {
            lock (_savingsMu)
            {
                return _cpuTimeSaved;
            }
        }
        set
        {
            lock (_savingsMu)
            {
                _cpuTimeSaved = value;
            }
        }
    }

    /// <summary>Wall time saved by restoring, in nanoseconds.</summary>
    public long WallTimeSaved
    {
        get
        {
            lock (_savingsMu)
            {
                return _wallTimeSaved;
            }
        }
        set
        {
            lock (_savingsMu)
            {
                _wallTimeSaved = value;
            }
        }
    }

    // Not saved: the runtime root of this invocation, whether this process
    // started the sandbox, and the netgofer and exit status bookkeeping.
    private string _rootDir = "";
    private bool _child;
    private readonly Lock _netgoferMu = new();
    private bool _netgoferIsChild;
    private ManualResetEventSlim? _netgoferStopped;
    private readonly Lock _statusMu = new();
    private int _status;

    /// <summary>The pid of the sandbox process.</summary>
    public long Getpid() => Pid.Load();

    /// <summary>Sets the runtime root directory of this invocation.</summary>
    public void SetRootDir(string rootDir) => _rootDir = rootDir;

    /// <summary>Reports whether cid is the root container.</summary>
    public bool IsRootContainer(string cid) => ID == cid;

    /// <summary>The CPU and wall time saved by restoring, in nanoseconds.</summary>
    public (long Cpu, long Wall) TimeSaved()
    {
        lock (_savingsMu)
        {
            return (_cpuTimeSaved, _wallTimeSaved);
        }
    }

    /// <summary>The name of the control socket of sandbox id.</summary>
    public static string ControlSocketName(string id) => $"runsc-{id}.sock";

    /// <summary>The control socket path, or "" if none exists.</summary>
    public string GetControlSocketPath()
    {
        int r = Posix.Access(GoOs.CString(ControlSocketPath), 0);
        if (r == 0)
        {
            return ControlSocketPath;
        }
        Log.Infof($"Failed to stat Sandbox.ControlSocketPath={GoText.Quote(ControlSocketPath)}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        // RootDir may have changed since the sandbox started.
        if (_rootDir.Length != 0)
        {
            string path = GoPath.Join(_rootDir, ControlSocketName(ID));
            if (Posix.Access(GoOs.CString(path), 0) == 0)
            {
                Log.Infof($"Found a control socket in RootDir={GoText.Quote(_rootDir)}");
                return path;
            }
        }
        return "";
    }

    /// <summary>
    /// Creates the control socket of sandbox id in the first usable directory
    /// of rootDir, /var/run, /run, and /tmp. Returns the path and descriptor.
    /// </summary>
    internal static (string Path, int Fd) CreateControlSocket(string rootDir, string id)
    {
        string name = ControlSocketName(id);
        // Absolute paths resolve from anywhere.
        foreach (string dir in (ReadOnlySpan<string>)[rootDir, "/var/run", "/run", "/tmp"])
        {
            string path = GoPath.Join(dir, name);
            Log.Debugf($"Attempting to create socket file {GoText.Quote(path)}");
            Errno e = Gvx.Unet.ServerSocket.BindAndListen(path, false, out Gvx.Unet.ServerSocket? s);
            if (e == Errno.NOERRNO)
            {
                Log.Debugf($"Using socket file {GoText.Quote(path)}");
                Errno re = s!.Release(out int fd);
                if (re != Errno.NOERRNO)
                {
                    throw new RunscException(re.HostMessage());
                }
                return (path, fd);
            }
            Log.Debugf($"Failed to create socket file {GoText.Quote(path)}: {e.HostMessage()}");
        }
        throw new RunscException("unable to find location to write socket file");
    }

    /// <summary>Connects to the sandbox's control server. The client refuses to send directories.</summary>
    internal UrpcClient SandboxConnect() => SandboxConnect(checkFiles: true);

    /// <summary>Connects to the sandbox's control server; checkFiles refuses to send directories.</summary>
    internal UrpcClient SandboxConnect(bool checkFiles)
    {
        Log.Debugf($"Connecting to sandbox {GoText.Quote(ID)}");
        string path = GetControlSocketPath();
        if (path.Length == 0)
        {
            throw new RunscException($"no control socket found for sandbox {GoText.Quote(ID)}");
        }
        int sockFD = -1;
        try
        {
            if (path.Length >= 108)
            {
                // A path of UNIX_PATH_MAX bytes or more cannot be connected
                // to, so refer to an O_PATH descriptor through /proc.
                sockFD = Posix.Open(GoOs.CString(path), Gvx.Abi.Linux.O_PATH | Gvx.Abi.Linux.O_CLOEXEC, 0);
                if (sockFD < 0)
                {
                    throw new RunscException($"failed to open socket at {GoText.Quote(path)}");
                }
                path = GoPath.Join("/proc/self/fd", sockFD.ToString(CultureInfo.InvariantCulture));
            }
            Errno e = Gvx.Control.Client.Client.ConnectTo(path, out UrpcClient? conn);
            if (e != Errno.NOERRNO)
            {
                throw ConnError(Gvx.Unet.Unet.Message(e));
            }
            return checkFiles ? new UrpcClient(conn!.Socket) { CheckFiles = CheckNotDirectories } : conn!;
        }
        finally
        {
            if (sockFD >= 0)
            {
                Posix.Close(sockFD);
            }
        }
    }

    private RunscException ConnError(string err) => new($"connecting to control server at PID {Pid.Load()}: {err}");

    /// <summary>Calls method on the control server.</summary>
    internal void Call<TArg, TResult>(string method, TArg arg, ref TResult result, System.Text.Json.Serialization.Metadata.JsonTypeInfo<TArg> argInfo, System.Text.Json.Serialization.Metadata.JsonTypeInfo<TResult> resultInfo)
    {
        UrpcClient conn = SandboxConnect();
        try
        {
            conn.Call(method, arg, ref result, argInfo, resultInfo);
        }
        catch (UrpcException e)
        {
            throw new RunscException(e.Message, e);
        }
        finally
        {
            conn.Close();
        }
    }

    private void CallNoResult<TArg>(string method, TArg arg, System.Text.Json.Serialization.Metadata.JsonTypeInfo<TArg> argInfo)
    {
        Empty? result = null;
        Call(method, arg, ref result, argInfo, SentryapiJson.Default.Empty!);
    }

    /// <summary>Throws if a file to send is a directory (Go: checkNotDirectories).</summary>
    internal static void CheckNotDirectories(Microsoft.Win32.SafeHandles.SafeFileHandle[] files) =>
        CheckNotDirectories([.. files.Where(f => f is not null).Select(f => (f, FdName(f)))]);

    /// <summary>
    /// Throws if a file to send is a directory (Go: checkNotDirectories).
    /// Names are the names Go's os.File would carry.
    /// </summary>
    internal static void CheckNotDirectories(IReadOnlyList<(Microsoft.Win32.SafeHandles.SafeFileHandle File, string Name)> files)
    {
        Span<byte> st = stackalloc byte[256];
        foreach ((Microsoft.Win32.SafeHandles.SafeFileHandle f, string name) in files)
        {
            int fd = (int)f.DangerousGetHandle();
            int r = Posix.Fstatat(fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */);
            if (r < 0)
            {
                throw new RunscException($"checking file {GoText.Quote(name)} (FD {fd}) before passing it to the sandbox: stat {name}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            uint mode = System.Runtime.InteropServices.MemoryMarshal.Read<uint>(st[(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64 ? 24 : 16)..]);
            if ((mode & 0xf000) == 0x4000)
            {
                throw new RunscException($"cannot pass directory {GoText.Quote(name)} (FD {fd}) to the sandbox");
            }
        }
    }

    /// <summary>Pauses the sandbox.</summary>
    public void Pause(string cid)
    {
        Log.Debugf($"Pause sandbox {GoText.Quote(ID)}");
        try
        {
            CallNoResult<Empty?>(Sentryapi.ContMgrPause, null, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"pausing container {GoText.Quote(cid)}: {e.Message}", e);
        }
    }

    /// <summary>Resumes the sandbox.</summary>
    public void Resume(string cid)
    {
        Log.Debugf($"Resume sandbox {GoText.Quote(ID)}");
        try
        {
            CallNoResult<Empty?>(Sentryapi.ContMgrResume, null, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"resuming container {GoText.Quote(cid)}: {e.Message}", e);
        }
    }

    /// <summary>Signals a container. With all and SIGKILL, waits for every process to exit.</summary>
    public void SignalContainer(string cid, int sig, bool all)
    {
        Log.Debugf($"Signal sandbox {GoText.Quote(ID)}");
        if (sig == 9 && IsRootContainer(cid))
        {
            // This stops the application.
            try
            {
                SwitchCPULimit(CpuPhase.App, CpuPhase.Lifecycle);
            }
            catch (RunscException e)
            {
                Log.Warningf($"PERF: [Lifecycle CPU] Sandbox teardown after SIGKILL of the root container will run under the application CPU limit: {e.Message}. This slows down gVisor teardown.");
            }
        }
        var args = new SignalArgs { CID = cid, Signo = sig, Mode = all ? SignalDeliveryMode.DeliverToAllProcesses : SignalDeliveryMode.DeliverToProcess };
        try
        {
            CallNoResult(Sentryapi.ContMgrSignal, args, SentryapiJson.Default.SignalArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"signaling container {GoText.Quote(cid)}: {e.Message}", e);
        }
    }

    /// <summary>Signals a process of a container, or its foreground process group.</summary>
    public void SignalProcess(string cid, int pid, int sig, bool fgProcess)
    {
        Log.Debugf($"Signal sandbox {GoText.Quote(ID)}");
        var args = new SignalArgs { CID = cid, Signo = sig, PID = pid, Mode = fgProcess ? SignalDeliveryMode.DeliverToForegroundProcessGroup : SignalDeliveryMode.DeliverToProcess };
        try
        {
            CallNoResult(Sentryapi.ContMgrSignal, args, SentryapiJson.Default.SignalArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"signaling container {GoText.Quote(cid)} PID {pid}: {e.Message}", e);
        }
    }

    /// <summary>Signals every process in a process group.</summary>
    public void SignalProcessGroup(string cid, int pgid, int sig)
    {
        Log.Debugf($"Signal sandbox {GoText.Quote(ID)} process group {pgid}");
        var args = new SignalArgs { CID = cid, Signo = sig, PID = pgid, Mode = SignalDeliveryMode.DeliverToProcessGroup };
        try
        {
            CallNoResult(Sentryapi.ContMgrSignal, args, SentryapiJson.Default.SignalArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"signaling container {GoText.Quote(cid)} PGID {pgid}: {e.Message}", e);
        }
    }

    /// <summary>Waits for process pid of the container and returns its wait status.</summary>
    public uint WaitPID(string cid, int pid)
    {
        Log.Debugf($"Waiting for PID {pid} in sandbox {GoText.Quote(ID)}");
        uint ws = 0;
        try
        {
            Call(Sentryapi.ContMgrWaitPID, new WaitPIDArgs { PID = pid, CID = cid }, ref ws, SentryapiJson.Default.WaitPIDArgs, SentryapiJson.Default.UInt32);
        }
        catch (RunscException e)
        {
            throw new RunscException($"waiting on PID {pid} in sandbox {GoText.Quote(ID)}: {e.Message}", e);
        }
        return ws;
    }

    /// <summary>The runtime state of container cid.</summary>
    public ContainerRuntimeState ContainerRuntimeState(string cid)
    {
        Log.Debugf($"ContainerRuntimeState, sandbox: {GoText.Quote(ID)}, cid: {GoText.Quote(cid)}");
        long state = 0;
        try
        {
            Call(Sentryapi.ContMgrContainerRuntimeState, cid, ref state, SentryapiJson.Default.String, SentryapiJson.Default.Int64);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting container state (CID: {GoText.Quote(cid)}): {e.Message}", e);
        }
        Log.Debugf($"ContainerRuntimeState, sandbox: {GoText.Quote(ID)}, cid: {GoText.Quote(cid)}, state: {state}");
        return (ContainerRuntimeState)state;
    }

    /// <summary>Waits for the kernel to be checkpointed.</summary>
    public void WaitCheckpoint()
    {
        Log.Debugf($"Waiting for checkpoint to complete in sandbox {GoText.Quote(ID)}");
        CallNoResult<Empty?>(Sentryapi.ContMgrWaitCheckpoint, null, SentryapiJson.Default.Empty!);
    }

    /// <summary>Waits for the kernel to be restored.</summary>
    public void WaitRestore()
    {
        Log.Debugf($"Waiting for restore to complete in sandbox {GoText.Quote(ID)}");
        CallNoResult<Empty?>(Sentryapi.ContMgrWaitRestore, null, SentryapiJson.Default.Empty!);
    }

    /// <summary>
    /// Waits for the container's root process and returns its wait status.
    /// For the root container it falls back to the sandbox process status.
    /// </summary>
    public uint Wait(string cid)
    {
        Log.Debugf($"Waiting for container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}");
        UrpcClient? conn = null;
        try
        {
            conn = SandboxConnect();
        }
        catch (RunscException e)
        {
            // There is nothing to wait for on a subcontainer of an exited sandbox.
            if (!IsRootContainer(cid))
            {
                throw;
            }
            Log.Warningf($"Wait on container {GoText.Quote(cid)} failed: {e.Message}. Will try waiting on the sandbox process instead.");
        }
        if (conn is not null)
        {
            uint ws = 0;
            Exception? err = null;
            try
            {
                string arg = cid;
                conn.Call(Sentryapi.ContMgrWait, arg, ref ws, SentryapiJson.Default.String, SentryapiJson.Default.UInt32);
            }
            catch (UrpcException e)
            {
                err = e;
            }
            finally
            {
                conn.Close();
            }
            if (err is null)
            {
                if (IsRootContainer(cid))
                {
                    try
                    {
                        SwitchCPULimit(CpuPhase.App, CpuPhase.Lifecycle);
                    }
                    catch (RunscException e)
                    {
                        Log.Warningf($"PERF: [Lifecycle CPU] Sandbox teardown after root container exit will run under the application CPU limit: {e.Message}. This slows down gVisor teardown.");
                    }
                    WaitForStopped();
                }
                return ws;
            }
            if (!IsRootContainer(cid))
            {
                throw new RunscException(err.Message, err);
            }
            Log.Warningf($"Wait RPC to container {GoText.Quote(cid)} failed: {err.Message}. Will try waiting on the sandbox process instead.");
        }
        // The sandbox status is usually the container's.
        WaitForStopped();
        if (!_child)
        {
            if (NoRootContainer && IsRootContainer(cid))
            {
                return 0;
            }
            throw new RunscException("sandbox no longer running and its exit status is unavailable");
        }
        lock (_statusMu)
        {
            return (uint)_status;
        }
    }

    /// <summary>Reports whether the sandbox process is running.</summary>
    public bool IsRunning() => SU.IsProcessRunning(Pid.Load(), PidIdentity);

    // waitForStopped waits for the sandbox process to exit, reaping it when
    // this process started it.
    private void WaitForStopped()
    {
        const long waitTimeout = 2 * Duration.MinuteNs;
        if (_child)
        {
            lock (_statusMu)
            {
                long pid = Pid.Load();
                if (pid == 0)
                {
                    return;
                }
                // A child: wait on it and collect its zombie.
                long r;
                int status;
                do
                {
                    r = Posix.Wait4((int)pid, out status, 0);
                }
                while (r == -(long)Errno.EINTR);
                if (r < 0)
                {
                    throw new RunscException($"error waiting the sandbox process: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
                }
                _status = status;
                Pid.Store(0);
                return;
            }
        }
        long p = Pid.Load();
        if (p == 0)
        {
            return;
        }
        SU.WaitForNonChildExit(p, PidIdentity, waitTimeout);
    }

    /// <summary>Destroys the sandbox: removes the control socket and kills the process. Idempotent.</summary>
    internal void DestroyCore()
    {
        Log.Debugf($"Destroying sandbox {GoText.Quote(ID)}");
        string controlSocketPath = GetControlSocketPath();
        if (controlSocketPath.Length > 0)
        {
            int r = Posix.Unlinkat(Gvx.Abi.Linux.AT_FDCWD, GoOs.CString(controlSocketPath), 0);
            if (r < 0)
            {
                Log.Warningf($"failed to delete control socket file {GoText.Quote(controlSocketPath)}: remove {controlSocketPath}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
        }
        long pid = Pid.Load();
        if (pid != 0)
        {
            if (IsRunning())
            {
                try
                {
                    SwitchCPULimit(CpuPhase.App, CpuPhase.Lifecycle);
                }
                catch (RunscException e)
                {
                    Log.Warningf($"PERF: [Lifecycle CPU] Sandbox destruction will run under the application CPU limit: {e.Message}. This slows down gVisor teardown.");
                }
            }
            Log.Debugf($"Killing sandbox {GoText.Quote(ID)}");
            try
            {
                SU.KillProcess(pid, PidIdentity);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"killing sandbox {GoText.Quote(ID)}: {e.Message}", e);
            }
            try
            {
                WaitForStopped();
            }
            catch (RunscException e)
            {
                throw new RunscException($"waiting sandbox {GoText.Quote(ID)} stop: {e.Message}", e);
            }
        }
        StopNetgofer();
    }

    /// <summary>Destroys a container of the sandbox; the root container destroys the sandbox.</summary>
    public void DestroyContainer(string cid)
    {
        try
        {
            DestroyContainerCore(cid);
        }
        catch (RunscException) when (!IsRunning())
        {
            // The sandbox is gone, and its containers with it.
        }
    }

    private void DestroyContainerCore(string cid)
    {
        if (IsRootContainer(cid))
        {
            Log.Debugf($"Destroying root container by destroying sandbox, cid: {cid}");
            DestroyCore();
            return;
        }
        Log.Debugf($"Destroying container, cid: {cid}, sandbox: {ID}");
        try
        {
            CallNoResult(Sentryapi.ContMgrDestroySubcontainer, cid, SentryapiJson.Default.String);
        }
        catch (RunscException e)
        {
            throw new RunscException($"destroying container {GoText.Quote(cid)}: {e.Message}", e);
        }
    }

    /// <summary>Reports whether pid runs the netgofer of sandbox sandboxID.</summary>
    internal static bool IsNetgoferProcess(long pid, string sandboxID)
    {
        if (pid <= 0 || sandboxID.Length == 0)
        {
            return false;
        }
        byte[] cmdline;
        try
        {
            cmdline = GoOs.ReadFile($"/proc/{pid}/cmdline");
        }
        catch (GoPathError)
        {
            return false;
        }
        string[] args = Encoding.UTF8.GetString(cmdline).TrimEnd('\0').Split('\0');
        if (args.Length == 0 || args[0] != "runsc-netgofer")
        {
            return false;
        }
        // startProxy appends the sandbox id as the last argument.
        return args[^1] == sandboxID;
    }

    private const long NetgoferGracePeriod = 100 * Duration.MillisecondNs;
    private const long NetgoferKillTimeout = 5 * Duration.SecondNs;

    /// <summary>Stops the netgofer process that runs alongside the sandbox.</summary>
    public void StopNetgofer()
    {
        long netgoferPid;
        bool isChild;
        ManualResetEventSlim? stopped;
        lock (_netgoferMu)
        {
            netgoferPid = NetgoferPid.Load();
            if (netgoferPid == 0)
            {
                return;
            }
            isChild = _netgoferIsChild;
            stopped = _netgoferStopped;
        }
        if (isChild && stopped is not null)
        {
            // Give it a moment to exit after the sandbox closes its socket.
            if (stopped.Wait(TimeSpan.FromTicks(NetgoferGracePeriod / 100)))
            {
                return;
            }
            lock (_netgoferMu)
            {
                if (NetgoferPid.Load() == netgoferPid)
                {
                    Log.Debugf($"Killing netgofer {GoText.Quote(ID)} PID {netgoferPid}");
                    Posix.Kill((int)netgoferPid, 9);
                }
            }
            if (!stopped.Wait(TimeSpan.FromTicks(NetgoferKillTimeout / 100)))
            {
                Log.Warningf($"Timed out waiting for netgofer {GoText.Quote(ID)} PID {netgoferPid} to be reaped");
            }
            return;
        }
        if (!IsNetgoferProcess(netgoferPid, ID))
        {
            lock (_netgoferMu)
            {
                if (NetgoferPid.Load() == netgoferPid)
                {
                    NetgoferPid.Store(0);
                }
            }
            return;
        }
        try
        {
            SU.WaitForNonChildExit(netgoferPid, 0, NetgoferGracePeriod);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            if (IsNetgoferProcess(netgoferPid, ID))
            {
                Log.Debugf($"Killing netgofer {GoText.Quote(ID)} PID {netgoferPid}");
                Posix.Kill((int)netgoferPid, 9);
                try
                {
                    SU.WaitForNonChildExit(netgoferPid, 0, NetgoferKillTimeout);
                }
                catch (Exception e2) when (e2 is IOException or RunscException)
                {
                    Log.Warningf($"Timed out waiting for netgofer {GoText.Quote(ID)} PID {netgoferPid} to exit: {e2.Message}");
                }
            }
        }
        lock (_netgoferMu)
        {
            if (NetgoferPid.Load() == netgoferPid)
            {
                NetgoferPid.Store(0);
            }
        }
    }

    // ------------------------------------------------------------ cpulimits

    private void SwitchCPULimit(CpuPhase from, CpuPhase to)
    {
        if (CPULimits is null)
        {
            return;
        }
        LinuxCPU cpu = CPULimits.Limit(to);
        if (CPULimits.Limit(from).Quota == cpu.Quota)
        {
            return;
        }
        try
        {
            CgroupJSON.Cgroup!.Update(new LinuxResources { CPU = cpu });
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"cannot apply {PhaseString(to)} CPU limit: {e.Message}", e);
        }
        Log.Infof($"[Lifecycle CPU] Applied {PhaseString(to)} CPU limit: quota={cpu.Quota} period={cpu.Period}");
    }

    internal static string PhaseString(CpuPhase p) => p switch
    {
        CpuPhase.App => "application",
        CpuPhase.Creation => "creation",
        CpuPhase.Lifecycle => "lifecycle",
        _ => throw new InvalidOperationException($"invalid CPU phase {(long)p}"),
    };

    private void ApplyAppCPULimit(CpuPhase from)
    {
        try
        {
            SwitchCPULimit(from, CpuPhase.App);
        }
        catch (RunscException e)
        {
            throw DestroyOverCPULimit(e);
        }
    }

    /// <summary>Applies the application CPU limit after a lifecycle operation.</summary>
    public void RestoreAppCPULimit() => SwitchCPULimit(CpuPhase.Lifecycle, CpuPhase.App);

    /// <summary>Destroys the sandbox because it cannot stay within its CPU limit, and returns the error to report.</summary>
    public RunscException DestroyOverCPULimit(Exception err)
    {
        Log.Warningf($"[Lifecycle CPU] Destroying sandbox {GoText.Quote(ID)}: cannot keep it within its CPU limit: {err.Message}");
        try
        {
            DestroyCore();
        }
        catch (RunscException destroyErr)
        {
            return new RunscException($"{err.Message}; cannot stop the sandbox: {destroyErr.Message}", err);
        }
        return new RunscException($"{err.Message}; stopped the sandbox", err);
    }

    /// <summary>Ends the creation phase of a sandbox without a root container.</summary>
    public void MarkCreated()
    {
        if (!Creating)
        {
            return;
        }
        Creating = false;
        SwitchCPULimit(CpuPhase.Creation, CpuPhase.App);
    }

    // -------------------------------------------------------------- helpers

    /// <summary>Go's String of a DirectIO; panics (throws) for other values.</summary>
    public static string DirectIOString(DirectIO d) => d switch
    {
        DirectIO.Auto => "auto",
        DirectIO.On => "on",
        DirectIO.Off => "off",
        _ => throw new InvalidOperationException($"invalid direct I/O mode {(long)d}"),
    };

    /// <summary>The environment of the sandbox process.</summary>
    internal static List<string> SandboxProcessEnv(Config conf, bool sentryUsesCgo) =>
        SandboxProcessEnv(conf, sentryUsesCgo, GoOs.Environ(), Environment.GetEnvironmentVariable("TMPDIR") ?? "");

    internal static List<string> SandboxProcessEnv(Config conf, bool sentryUsesCgo, List<string> environ, string tmpDir)
    {
        List<string> env;
        if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            // --TESTONLY-unsafe-nonroot keeps the environment.
            env = environ;
        }
        else
        {
            // The sandbox uses os.TempDir for its chroot, so TMPDIR must
            // match this process.
            env = [];
            if (tmpDir.Length != 0)
            {
                env.Add("TMPDIR=" + tmpDir);
            }
        }
        env = Gvisorbinaries.Gvisorbinaries.WithEnforceRelease(env);
        if (sentryUsesCgo)
        {
            // Stub-process platforms unmap the glibc rseq area.
            env.Add("GLIBC_TUNABLES=glibc.pthread.rseq=0");
        }
        return env;
    }

    /// <summary>The GODEBUG settings of the sandbox process.</summary>
    internal static List<string> SentryGODEBUG(Config conf)
    {
        // The sentry sets GOMAXPROCS itself, so the runtime need not hold
        // its cgroup's CPU limit file open.
        List<string> godebug = ["containermaxprocs=0"];
        if (conf.Platform is "kvm" or "slimvm")
        {
            godebug.Add("asyncpreemptoff=1");
        }
        if (conf.Network == NetworkType.Plugin)
        {
            godebug.Add("cgocheck=0");
        }
        // Heap samples cost unwinds and buckets that are never freed, and
        // only --profile can collect them.
        if (!conf.ProfileEnable)
        {
            godebug.Add("memprofilerate=0");
        }
        else if (conf.ProfileHeapRate != 0)
        {
            godebug.Add("memprofilerate=" + conf.ProfileHeapRate.ToString(CultureInfo.InvariantCulture));
        }
        return godebug;
    }

    /// <summary>The descriptor at which the prewarmer inherits the sentry binary (SENTRY_EXE_FD).</summary>
    internal const int SentryExeFD = 3;

    /// <summary>The sentry binary to boot.</summary>
    internal static SidecarBinary SentryBinary(Config conf) =>
        conf.Network == NetworkType.Plugin ? Gvisorbinaries.Gvisorbinaries.GvisorSentryPluginStack : Gvisorbinaries.Gvisorbinaries.GvisorSentry;

    private static long CgroupCPUNum(ICgroup cg)
    {
        try
        {
            return cg.NumCPU();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            Log.Warningf($"Failed to get cpu count from cgroups: {e.Message}. Falling back to runtime.NumCPU()");
            return Environment.ProcessorCount;
        }
    }

    /// <summary>
    /// The number of CPUs for a process in cg, bounded by its cpuset and,
    /// with cpuNumFromQuota, its quota (limits, if set, hold the application limit).
    /// </summary>
    public static long CalculateCPUNum(ICgroup? cg, CPULimits? limits, bool cpuNumFromQuota)
    {
        long cgCPUNum = Environment.ProcessorCount;
        if (cg is not null)
        {
            try
            {
                cgCPUNum = cg.NumCPU();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
            }
        }
        if (!cpuNumFromQuota)
        {
            return cgCPUNum;
        }
        return CalculateCPUNum(cg, cgCPUNum, limits, true).CpuNum;
    }

    internal static (long CpuNum, long Quota, long Period) CalculateCPUNum(ICgroup? cg, long cgCPUNum, CPULimits? limits, bool cpuNumFromQuota)
    {
        long cpuNum = cgCPUNum;
        long cpuQuota = 0, cpuPeriod = 0;
        if (limits is not null)
        {
            if (limits.App.Quota is { } q)
            {
                cpuQuota = q;
            }
            if (limits.App.Period is { } p && p <= long.MaxValue)
            {
                cpuPeriod = (long)p;
            }
            else if (cpuQuota > 0)
            {
                cpuPeriod = (long)Cgroup.Cgroup.DefaultCPUPeriod;
            }
        }
        else if (cg is not null)
        {
            try
            {
                cpuQuota = cg.CPUQuota();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"getting raw cpu quota from cgroups: {e.Message}", e);
            }
            try
            {
                cpuPeriod = cg.CPUPeriod();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"getting raw cpu period from cgroups: {e.Message}", e);
            }
        }
        if (cpuNumFromQuota && cpuQuota > 0 && cpuPeriod > 0)
        {
            // Fewer than two CPUs can make applications drop their locks.
            const long minCPUs = 2;
            double quota = (double)cpuQuota / cpuPeriod;
            long n = (long)Math.Ceiling(quota);
            if (n > 0)
            {
                n = Math.Max(n, minCPUs);
                if (n < cpuNum)
                {
                    // Only lower the cpu number.
                    cpuNum = n;
                }
            }
        }
        return (cpuNum, cpuQuota, cpuPeriod);
    }

    internal static bool RootMappedInContainer(List<LinuxIDMapping>? idMap) => idMap?.Any(m => m.ContainerID == 0) ?? false;

    /// <summary>The user and group ids the sandbox runs as inside a rootless user namespace.</summary>
    public static (uint Uid, uint Gid) SandboxUserGroupIDs(Spec spec)
    {
        uint uid = 0, gid = 0;
        if (spec.Process is null)
        {
            return (uid, gid);
        }
        if (!RootMappedInContainer(spec.Linux!.UIDMappings))
        {
            uid = spec.Process.User.UID;
        }
        if (!RootMappedInContainer(spec.Linux.GIDMappings))
        {
            gid = spec.Process.User.GID;
        }
        return (uid, gid);
    }

    /// <summary>The open flags of the rootfs upper layer tar file.</summary>
    internal static int RootfsUpperTarFlags(string p) =>
        SU.IsProcFDPath(p) ? Gvx.Abi.Linux.O_RDONLY : Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_NOFOLLOW;

    /// <summary>Records a netgofer started by this process; stopped is set once it is reaped.</summary>
    internal void SetNetgoferChild(long pid, ManualResetEventSlim stopped)
    {
        lock (_netgoferMu)
        {
            NetgoferPid.Store(pid);
            _netgoferIsChild = true;
            _netgoferStopped = stopped;
        }
    }

    /// <summary>Records the start of a child sandbox process.</summary>
    internal void SetChild(long pid)
    {
        Pid.Store(pid);
        _child = true;
    }
}
