// Port of pkg/gvx/sandbox.go: the Sandbox type, New, Run, Close, the
// platform opening of the host OS, the lockdown options, and the accessors;
// plus enginefault.go and the event hub of control_server.go.
//
// Linux only. Checkpoint.cs and Restore.cs hold checkpoints and restore.
// ServeMounts with the local rpcfs client is not ported; a Config that needs
// it fails with GvxUnportedException. The control server is in
// Control*.cs.

using System.Threading.Channels;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Platform.Systrap;
using Gvx.Sentry.Fsimpl.Hostfs;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;
using HostMount = Gvx.Hostlockdown.HostMount;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using LockdownOptions = Gvx.Hostlockdown.Options;
using LockdownStatus = Gvx.Hostlockdown.Status;
using NetStack = Gvx.Tcpip.Stack.Stack;
using PlatformOptions = Gvx.Sentry.Platform.Options;
using TuningKeys = Gvx.Tuning.Tuning;
using WatchdogT = Gvx.Sentry.Watchdog;
using X86 = Gvx.Cpuid.Amd64.Cpuid;
using Amd64FeatureSet = Gvx.Cpuid.Amd64.FeatureSet;

namespace Gvx.Sdk;

/// <summary>A feature of pkg/gvx that the C# port does not have yet.</summary>
public sealed class GvxUnportedException(string feature)
    : GvxException($"gvx: {feature} is not ported to C#")
{
}

/// <summary>One host port or Unix socket that forwards into the guest (Go: PublishedPort).</summary>
public sealed record PublishedPort
{
    public ushort GuestPort { get; init; }

    /// <summary>"tcp", "udp", or "unix".</summary>
    public string Protocol { get; init; } = "";

    public string HostAddr { get; init; } = "";

    public ushort HostPort { get; init; }

    public string HostSocket { get; init; } = "";

    public string GuestSocket { get; init; } = "";
}

/// <summary>Which resource limits of Config.Resources the sandbox enforces (Go: LimitReport).</summary>
public readonly record struct LimitReport(bool Memory, bool CPUCount, bool CPUTime);

/// <summary>
/// Coordinates the execution backend, the OCI EROFS layers, hostfs and tmpfs
/// mounts, Netstack, and host process self-lockdown (Go: Sandbox).
/// </summary>
public sealed partial class Sandbox : IDisposable
{
    private readonly Lock _mu = new();
    private Config _cfg;
    private IPlatform? _plat;
    private string _platName = "";
    private Exception? _fallbackFrom;
    private Amd64FeatureSet _featureSet;
    private MemoryFile? _memFile;
    private Gvx.Sentry.Time.IClocks? _bootClocks;
    private MemoryFile? _runMemFile;
    private Gvx.Oci.ResolvedImage? _resolvedImg;
    private List<FileStream> _layerHandles = [];
    private List<string> _layerDigests = [];
    private ulong _layerBytes;
    private Workspace? _workspace;
    private List<Workspace> _workspaces = [];
    private HostIdentity? _hostIdent;
    private bool _rootUpperExisting;
    private List<Gvx.Sentry.Fsimpl.Ext4lite.Volume> _volumes = [];
    private Gvx.Sentry.Fsimpl.Ext4lite.Volume? _rootVolume;
    private bool _hasEphemeralVolume;

    // Checkpoints refuse sandboxes with ephemeral volumes (Go: hasEphemeralVolume).
    internal bool HasEphemeralVolume => _hasEphemeralVolume;
    private List<CappedVolumeBinding> _cappedVolumes = [];
    private List<SandboxMount> _mounts = [];
    private NetStack? _netStack;
    private NatForwarder? _natForwarder;
    private WireGuardEndpoint? _wgEndpoint;
    private ushort _wgPeerPort;
    private PortForwarder? _portForwarder;
    private BandwidthShaper? _bandwidth;
    private NATPolicy? _natPolicy;
    private PacketLink? _packetLink;
    private string _guestResolvConf = "";
    private LockdownStatus _lockdown = new();
    private List<byte[]>? _hostCARoots;
    private List<PortForward> _forwards = [];

    // Lock order: _opMu, then _mountOpMu or _ckptMu, then _resourceMu, then _mu, then _execMu.
    private Gvx.Sync.RWMutex _opMu;
    private readonly Lock _ckptMu = new();
    private readonly TaskCompletionSource _kernelReady = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource _runDone = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private bool _runStarted;
    private KernelT? _activeKernel;
    private KernelT? _runningKernel;
    private WatchdogT? _activeWatchdog;
    private System.Threading.Tasks.Task? _kernelStartDone;
    private readonly List<ISaveQuiescer> _stdioQuiescers = [];
    private Action? _detachDebugLog;
    private Gvx.Time.GoTime _startedAt;
    private bool _kernelExited;
    private readonly Lock _mountOpMu = new();
    private readonly Lock _resourceMu = new();
    private EventHub? _events;
    private bool _userPaused;
    private bool _userPauseQuiesced;
    private long _liveMemoryBytes;
    private ulong _liveMemoryLimit;
    private long _liveMemoryIntNS;
    private readonly Gvx.Sync.Notification _liveMemoryWake = new();
    private string _initWorkDir = "";
    private string _initHomeDir = "";
    private bool _closing;
    private bool _closed;
    private TaskCompletionSource? _closeDone;
    private Exception? _closeErr;

    private Sandbox(Config cfg)
    {
        _cfg = cfg;
    }

    // Go: initControlState.
    private void InitControlState()
    {
        _startedAt = Gvx.Time.GoTime.Now();
        _events = new EventHub();
        Volatile.Write(ref _liveMemoryBytes, _cfg.Resources.MemoryBytes);
        try
        {
            _initWorkDir = Gvx.GoPath.Clean(Directory.GetCurrentDirectory());
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        if (HostFiles.UserHomeDir(out _) is { } home)
        {
            _initHomeDir = Gvx.GoPath.Clean(home);
        }
        InitCheckpointDir();
    }

    /// <summary>
    /// Initializes a Sandbox (Go: New). It opens the execution platform, the
    /// EROFS layer handles, every bind mount, the network sockets, and the
    /// kernel MemoryFile, then locks down the host process unless
    /// Config.DisableHostLockdown is set. It throws with Go's error text.
    /// </summary>
    public static Sandbox New(CancellationToken ct, Config cfg)
    {
        GvxSdk.InitRuntimeGlobals();
        cfg = cfg.Clone();
        Sandbox? sb = null;
        try
        {
            cfg.Normalize();
            if (cfg.ServeMounts is { Count: > 0 })
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: ServeMounts is supported only with Restore", GvxErrors.ErrInvalidConfig);
            }
            GvxSdk.ValidateConfigExtensions(cfg, false);
            GvxSdk.ApplyHostMemoryDefaults();
        }
        catch
        {
            CloseOwnedHandles(cfg);
            throw;
        }

        sb = new Sandbox(cfg)
        {
            _detachDebugLog = GvxSdk.AttachDebugLogSink(cfg.DebugLog),
        };
        sb.InitControlState();
        try
        {
            sb.CaptureHostIdentity();
            if (cfg.HostCACerts)
            {
                try
                {
                    sb._hostCARoots = Gvx.Hostcerts.Hostcerts.Collect(cfg.Warnings is null ? null : new StreamWriter(cfg.Warnings) { AutoFlush = true });
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw GvxErrors.Errorf($"gvx: read the host root certificates: {e.Message}", e);
                }
            }

            bool allowUnconfined = cfg.AllowUnconfinedSystrap || Environment.GetEnvironmentVariable("GVX_ALLOW_NO_HYPERVISOR") == "1";
            OpenedPlatform opened = OpenPlatform(cfg.Platform, !cfg.DisableHostLockdown, allowUnconfined);
            sb._plat = (IPlatform)opened.Plat!;
            sb._platName = opened.Name;
            sb._fallbackFrom = opened.FallbackFrom;
            // Go reads /proc/sys/vm/mmap_min_addr in a package initializer;
            // read it now, because the lockdown denies the open later.
            _ = sb._plat.MinUserAddress();
            sb._featureSet = GvxSdk.RestrictToCPUProfile(X86.HostFeatureSet(), cfg.CPUProfile);
            sb._bootClocks = sb.NewBootClocks();
            sb.OpenExtensions(ct);

            sb.InitOCILayers(ct);
            sb.OpenMounts();
            sb.InitHttpProxy();
            sb.InitNetstack();

            sb._memFile = GvxSdk.CreateKernelMemoryFile(0, sb._platName == "systrap");
            sb.AttachChunkMemory();

            if (cfg.CheckpointDir.Length != 0)
            {
                sb._ckptFiles = CheckpointBundleFiles.Open(cfg.CheckpointDir);
            }

            if (!cfg.DisableHostLockdown)
            {
                try
                {
                    sb._lockdown = sb.ApplyHostLockdown();
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw GvxErrors.Errorf($"gvx: apply host lockdown: {e.Message}", e);
                }
                GvxSdk.RecordProcessExtensionLockdown(sb._extRecvMsgFDs);
                InstallHostLockdownBridges();
                if (OperatingSystem.IsWindows() && sb._plat is Gvx.Sentry.Platform.Systrap.Windows.WinPlatform wp)
                {
                    wp.SetThreadInit(BindThreadError);
                }
            }
            return sb;
        }
        catch (Exception e)
        {
            Exception? closeErr = sb.Close();
            if (closeErr is not null)
            {
                throw GvxErrors.Errorf(e.Message + "\n" + closeErr.Message, e, closeErr);
            }
            throw;
        }
    }

    // Closes the listeners and the link connection that New owns when New
    // fails before the Sandbox exists.
    private static void CloseOwnedHandles(Config cfg)
    {
        cfg.ControlListener?.Close();
        if (!ReferenceEquals(cfg.CheckpointListener, cfg.ControlListener))
        {
            cfg.CheckpointListener?.Close();
        }
        cfg.LinkConn?.Dispose();
    }

    // Go: initOCILayers. The layer handles stay open for the life of the sandbox.
    private void InitOCILayers(CancellationToken ct)
    {
        PreparedLayers prep = GvxSdk.InitOCILayers(_cfg, ct);
        _layerHandles = [.. prep.Handles];
        prep.Handles.Clear();
        _layerDigests = [.. prep.Digests];
        _layerBytes = prep.Bytes;
        _resolvedImg = prep.Image;
        prep.Image = null;
    }

    /// <summary>
    /// Opens the requested backend (Go: openPlatform). PlatformAuto prefers
    /// the hardware hypervisor of the host OS on Windows and macOS and uses
    /// systrap on Linux. The lockdown argument binds Windows vCPU threads to
    /// the restricted token.
    /// </summary>
    internal static OpenedPlatform OpenPlatform(string requested, bool lockdown, bool allowUnconfinedSystrap) =>
        OpenPlatform(HostFiles.Goos, requested, lockdown, allowUnconfinedSystrap, BackendHost.Real);

    /// <summary>openPlatform for goos over the backends of host (tests: golden gvxhost).</summary>
    internal static OpenedPlatform OpenPlatform(string goos, string requested, bool lockdown, bool allowUnconfinedSystrap, IBackendHost host)
    {
        Opener hardware = goos switch
        {
            "windows" => (out object? p, out string n) => OpenWHPX(host, lockdown, out p, out n),
            "darwin" => (out object? p, out string n) => OpenHVF(host, out p, out n),
            _ => (out object? p, out string n) => NoHardware(goos, out p, out n),
        };
        switch (requested)
        {
            case PlatformType.WHPX:
                return Single((out object? p, out string n) => OpenWHPX(host, lockdown, out p, out n));
            case PlatformType.HVF:
                return Single((out object? p, out string n) => OpenHVF(host, out p, out n));
            case PlatformType.Systrap:
                {
                    Exception? err = host.OpenSystrap(out object? p, out string name);
                    if (err is not null)
                    {
                        string hint = host.Hint(goos, err);
                        if (hint.Length != 0)
                        {
                            throw GvxErrors.Errorf($"{err.Message} ({hint})", err);
                        }
                        throw err is GvxException ? err : GvxErrors.Errorf(err.Message, err);
                    }
                    return new OpenedPlatform(p, name, null);
                }
            case PlatformType.KVM:
                return Single((out object? p, out string n) => host.OpenKVM(lockdown, out p, out n));
            case PlatformType.Auto:
                return GvxSdk.OpenPlatformAuto(goos, hardware, host.OpenSystrap, allowUnconfinedSystrap, host.Hint);
            default:
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: unknown platform {GoText.Quote(requested)}", GvxErrors.ErrInvalidConfig);
        }
    }

    /// <summary>
    /// Routes Windows hostfs opens through the file broker of the lockdown and
    /// binds the restricted token on threads that open host paths (Go:
    /// lockdown_bridge_windows.go); no effect elsewhere
    /// (lockdown_bridge_other.go).
    /// </summary>
    private static void InstallHostLockdownBridges()
    {
        if (OperatingSystem.IsWindows())
        {
            InstallHostLockdownBridges(WindowsBridgeHost.Instance);
        }
    }

    /// <summary>installHostLockdownBridges of lockdown_bridge_windows.go over host.</summary>
    internal static void InstallHostLockdownBridges(IBridgeHost host)
    {
        if (host.ActiveWindowsFileBroker() is { } b)
        {
            host.InstallWindowsFileBroker(b);
        }
        host.RegisterThreadBinder();
    }

    // hostlockdown.BindThread as an error-returning thread init.
    internal static Exception? BindThreadError()
    {
        try
        {
            HostlockdownPkg.BindThread();
            return null;
        }
        catch (Gvx.Hostlockdown.LockdownException e)
        {
            return e;
        }
    }

    // Go: the single helper of openPlatform.
    private static OpenedPlatform Single(Opener o)
    {
        Exception? err = o(out object? p, out string name);
        if (err is not null)
        {
            throw err is GvxException ? err : GvxErrors.Errorf(err.Message, err);
        }
        return new OpenedPlatform(p, name, null);
    }

    /// <summary>
    /// Opens the Windows Hypervisor Platform backend (Go: openWHPX). With
    /// lockdown on, every vCPU thread binds the restricted token of the host
    /// lockdown before it runs guest code.
    /// </summary>
    private static Exception? OpenWHPX(IBackendHost host, bool lockdown, out object? plat, out string name)
    {
        plat = null;
        name = "";
        Exception? err = host.NewWHPX(lockdown, out object? p);
        if (err is not null)
        {
            return GvxErrors.Errorf($"gvx: open {BackendHost.WHPXName} backend: {err.Message}", err);
        }
        plat = p;
        name = BackendHost.WHPXName;
        return null;
    }

    // Go: openHVF.
    private static Exception? OpenHVF(IBackendHost host, out object? plat, out string name)
    {
        plat = null;
        name = "";
        Exception? err = host.NewHVF(out object? p);
        if (err is not null)
        {
            return GvxErrors.Errorf($"gvx: open {BackendHost.HVFName} backend: {err.Message}", err);
        }
        plat = p;
        name = BackendHost.HVFName;
        return null;
    }

    private static Exception? NoHardware(string goos, out object? plat, out string name)
    {
        plat = null;
        name = "";
        return GvxErrors.Errorf($"{GvxErrors.ErrPlatformUnavailable.Message}: no hypervisor backend for {goos}", GvxErrors.ErrPlatformUnavailable);
    }

    /// <summary>
    /// Maps the network mode to the host lockdown profile (Go: lockdownOptions).
    /// NAT needs arbitrary outbound dials; the none mode gets no outbound access.
    /// </summary>
    internal LockdownOptions LockdownOptions(Action? installSyscallFilter)
    {
        string ttyPath = "";
        if (_cfg.TTY || GvxSdk.IsHostTerminal(_cfg.Stdin))
        {
            ttyPath = GvxSdk.HostTerminalPath(_cfg.Stdin, _cfg.Stdout);
        }
        long prebound = 0;
        if (_portForwarder is not null)
        {
            foreach (PortForwardRule r in _portForwarder.BoundRules())
            {
                if (r.Proto is "tcp" or "unix")
                {
                    prebound++;
                }
            }
        }
        bool allowLoopback = false;
        List<string>? allowedBindAddrs = null;
        long dynamicListeners = 0;
        if (_cfg.NetworkMode == NetworkMode.NAT)
        {
            var addrs = new List<string>();
            foreach (string ip in _cfg.DynamicPortAddrs ?? [])
            {
                if (!addrs.Contains(ip))
                {
                    addrs.Add(ip);
                }
            }
            if (_cfg.AutoPublishPorts && _cfg.AutoPublishAddr.Length != 0 && !addrs.Contains(_cfg.AutoPublishAddr))
            {
                addrs.Add(_cfg.AutoPublishAddr);
            }
            if (_cfg.AutoPublishPorts || _cfg.DynamicPorts || addrs.Count > 0)
            {
                allowLoopback = _cfg.AutoPublishPorts || _cfg.DynamicPorts;
                allowedBindAddrs = addrs;
                dynamicListeners = _cfg.Tuning.Int(TuningKeys.ForwardMaxDynamicPorts);
            }
        }
        if (ControlListenerOf() is not null)
        {
            prebound++;
        }
        return new LockdownOptions
        {
            CPUQuotaMillis = _cfg.Resources.CPUMillis,
            Mounts = HostMounts(),
            AllowOutboundNet = _cfg.NetworkMode == NetworkMode.NAT,
            PrewarmNetwork = _cfg.NetworkMode == NetworkMode.Link,
            AllowBindAttach = _cfg.AllowBindAttach,
            TTYPath = ttyPath,
            InstallSyscallFilter = installSyscallFilter,
            PreboundListeners = prebound,
            AllowLoopbackBind = allowLoopback,
            AllowedBindAddrs = allowedBindAddrs,
            DynamicListeners = dynamicListeners,
            OutboundUDPPorts = _cfg.NetworkMode == NetworkMode.WireGuard && _wgPeerPort != 0 ? [_wgPeerPort] : null,
        };
    }

    /// <summary>The active platform backend name (Go: PlatformName).</summary>
    public string PlatformName() => _platName;

    /// <summary>
    /// Why PlatformAuto chose systrap instead of the hardware hypervisor, or
    /// an empty string (Go: FallbackReason).
    /// </summary>
    public string FallbackReason()
    {
        if (_fallbackFrom is null)
        {
            return "";
        }
        string reason = _fallbackFrom.Message;
        string hint = GvxSdk.PlatformFailureHint(HostFiles.Goos, _fallbackFrom);
        if (hint.Length != 0)
        {
            reason += "; " + hint;
        }
        return reason;
    }

    /// <summary>The syscall isolation boundary of the Sandbox (Go: SecurityPosture).</summary>
    public SecurityPosture SecurityPosture() => GvxSdk.SecurityPostureFor(HostFiles.Goos, _platName);

    /// <summary>The host containment that New enforced (Go: LockdownStatus).</summary>
    public LockdownStatus LockdownStatus() => _lockdown;

    /// <summary>The Netstack instance of the Sandbox (Go: Stack).</summary>
    public NetStack? Stack() => _netStack;

    /// <summary>The workspace of the mount at /workspace, or null (Go: Workspace).</summary>
    public Workspace? Workspace() => _workspace;

    /// <summary>The pre-opened read-only EROFS handles (Go: LayerHandles).</summary>
    public IReadOnlyList<FileStream> LayerHandles() => _layerHandles;

    /// <summary>The bound port forwards in rule order (Go: PublishedPorts).</summary>
    public List<PublishedPort> PublishedPorts()
    {
        var out_ = new List<PublishedPort>();
        if (_portForwarder is null)
        {
            return out_;
        }
        foreach (PortForwardRule r in _portForwarder.BoundRules())
        {
            out_.Add(new PublishedPort
            {
                GuestPort = r.GuestPort,
                Protocol = r.Proto,
                HostAddr = r.HostIP,
                HostPort = r.HostPort,
                HostSocket = r.HostSocket,
                GuestSocket = r.GuestSocket,
            });
        }
        return out_;
    }

    /// <summary>
    /// Config.PortForwards followed by a forward to a free 127.0.0.1 port for
    /// each image port that PublishAll adds (Go: effectivePortForwards).
    /// </summary>
    internal List<PortForward> EffectivePortForwards()
    {
        var out_ = new List<PortForward>(_cfg.PortForwards ?? []);
        if (!_cfg.PublishAll || _resolvedImg is null || _cfg.NetworkMode != NetworkMode.NAT)
        {
            return out_;
        }
        var forwarded = new HashSet<string>(StringComparer.Ordinal);
        foreach (PortForward f in out_)
        {
            if (f.GuestSocket.Length != 0)
            {
                continue;
            }
            forwarded.Add($"{f.GuestPort}/{f.Protocol}");
        }
        foreach (var p in _resolvedImg.Config.ExposedPortList())
        {
            if (!forwarded.Contains($"{p.Port}/{p.Protocol}"))
            {
                out_.Add(new PortForward { GuestPort = p.Port, Protocol = p.Protocol, BindAddress = "127.0.0.1" });
            }
        }
        return out_;
    }

    /// <summary>How the sandbox enforces Config.Resources (Go: Limits).</summary>
    public LimitReport Limits() => new(
        _cfg.Resources.MemoryBytes > 0,
        _cfg.Resources.CPUMillis > 0,
        _cfg.Resources.CPUMillis > 0 || _lockdown.CPUQuotaEnforced);

    /// <summary>The bound host port of the idx-th PortForward rule (Go: BoundPort).</summary>
    public long BoundPort(long idx)
    {
        if (_portForwarder is null)
        {
            return 0;
        }
        PortForwardRule[] rules = _portForwarder.BoundRules();
        if (idx < 0 || idx >= rules.Length)
        {
            return 0;
        }
        return rules[idx].HostPort;
    }

    /// <summary>Runs the guest and waits for it (Go: Wait).</summary>
    public (int Code, Exception? Err) Wait(CancellationToken ct) => Run(ct);

    /// <summary>
    /// Executes the configured command inside the Sentry kernel and returns
    /// its Linux exit code (Go: Run). Err is set where Go returns an error.
    /// </summary>
    public (int Code, Exception? Err) Run(CancellationToken ct)
    {
        lock (_mu)
        {
            if (_closing || _closed)
            {
                return (1, GvxSdk.ErrSandboxClosing);
            }
            if (_runStarted)
            {
                return (1, GvxSdk.ErrRunConsumed);
            }
            _runStarted = true;
        }
        _portForwarder?.Start(_netStack!);
        bool restored;
        lock (_mu)
        {
            restored = _restoredKernel is not null;
        }
        if (restored)
        {
            return RunRestoredKernel(ct);
        }
        return RunWithKernel(ct, _cfg.Argv ?? []);
    }

    /// <summary>Calls Close (IDisposable).</summary>
    public void Dispose() => Close();

    /// <summary>
    /// Releases every host handle that the Sandbox owns: port forwarders,
    /// Netstack, the mounts, the EROFS layers, the platform, and the memory
    /// files (Go: Close). It returns the joined errors, or null.
    /// </summary>
    public Exception? Close()
    {
        TaskCompletionSource? wait = null;
        bool withExtensions = false;
        lock (_mu)
        {
            if (_closed || _closing)
            {
                wait = _closeDone;
            }
            else
            {
                _closing = true;
                withExtensions = _boundExts.Count > 0;
                // With extensions, a kernel that does not stop leaves the
                // Sandbox open for another Close (closeWithExtensions).
                _closed = !withExtensions;
                _closeDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }
        if (wait is not null)
        {
            wait.Task.Wait();
            lock (_mu)
            {
                return _closeErr;
            }
        }
        if (withExtensions)
        {
            return CloseWithExtensions();
        }
        var errs = new List<Exception>();
        try
        {
            if (_netStack is not null)
            {
                // Stack.Close leaves the link endpoints open. Close the links
                // that the guest created, in every network mode.
                Gvx.Sentry.Socket.Netstack.Stack.RemoveRegisteredLinks(_netStack);
            }
            CloseControlEndpoints();
            CloseNetworking(errs);
            ReleaseHostResources(errs);
        }
        finally
        {
            TaskCompletionSource done;
            lock (_mu)
            {
                _closeErr = GvxErrors.Join([.. errs]);
                _closing = false;
                done = _closeDone!;
            }
            done.TrySetResult();
        }
        lock (_mu)
        {
            return _closeErr;
        }
    }

    // The control server, the Unix forwards, and the control listeners
    // (Go: closeControlEndpoints, which the plain Close inlines).
    private void CloseControlEndpoints()
    {
        Server? srv;
        lock (_mu)
        {
            srv = _controlSrv;
            _controlSrv = null;
        }
        try
        {
            srv?.Close();
        }
        catch (Gvx.Runsc.RunscException)
        {
        }
        CloseRPCMounts();
        CloseUnixForwards();
        if (_cfg.ControlListener is { } cl)
        {
            cl.Close();
            if (ReferenceEquals(_cfg.CheckpointListener, cl))
            {
                _cfg.CheckpointListener = null;
            }
            _cfg.ControlListener = null;
        }
        _cfg.CheckpointListener?.Close();
        _cfg.CheckpointListener = null;
    }

    // The NAT policy, bandwidth shaper, forwarders, packet link, and netstack.
    private void CloseNetworking(List<Exception> errs)
    {
        _natPolicy?.Close();
        _proxyCA?.Dispose();
        BandwidthShaper? bw = _bandwidth;
        PortForwarder? pf = _portForwarder;
        _portForwarder = null;
        bw?.Close();
        if (pf?.Close() is { } pfErr)
        {
            errs.Add(GvxErrors.Of(pfErr));
        }

        if (_natForwarder is not null)
        {
            if (_natForwarder.Close() is { } nerr)
            {
                errs.Add(GvxErrors.Of(nerr));
            }
            _natForwarder = null;
        }

        if (_wgEndpoint is not null)
        {
            if (_wgEndpoint.Close() is { } werr)
            {
                errs.Add(GvxErrors.Of(werr));
            }
            _wgEndpoint = null;
            _netStack = null;
        }

        if (_packetLink is not null)
        {
            PacketLink pl = _packetLink;
            _packetLink = null;
            if (ReferenceEquals(_netStack, pl.Stack()))
            {
                _netStack = null;
            }
            pl.Close();
        }

        if (_netStack is not null)
        {
            _netStack.Close();
            _netStack = null;
        }
    }

    // The platform, mounts, layer handles, image, memory files, and log sink.
    private void ReleaseHostResources(List<Exception> errs)
    {
        // The shared Linux systrap platform lives for the process, as in Go.
        _plat = null;

        if (CloseMounts() is { } merr)
        {
            errs.Add(merr);
        }

        foreach (FileStream hh in _layerHandles)
        {
            hh.Dispose();
        }
        _layerHandles = [];
        _layerDigests = [];

        _resolvedImg?.Dispose();
        _resolvedImg = null;

        _memFile?.Destroy();
        _memFile = null;
        _runMemFile?.Destroy();
        _runMemFile = null;

        _detachDebugLog?.Invoke();
        _detachDebugLog = null;

        if (_restoredKernel is { } rk)
        {
            rk.Timekeeper()?.Destroy();
            _restoredKernel = null;
        }
        try
        {
            _ckptFiles?.Dispose();
        }
        catch (IOException e)
        {
            errs.Add(GvxErrors.Errorf($"gvx: close checkpoint files: {e.Message}", e));
        }
        _ckptFiles = null;
    }

    /// <summary>
    /// The three-outcome teardown of a Sandbox with bound extensions (Go:
    /// closeWithExtensions). A kernel that does not stop in time closes the
    /// extensions with guestUnmapped false and keeps the Sandbox open for a
    /// retried Close; otherwise the extensions close with guestUnmapped true
    /// after the importer drops its claims, then the helpers are reaped.
    /// </summary>
    private Exception? CloseWithExtensions()
    {
        TaskCompletionSource done;
        Exception? stopErr = StopKernelForExtensionClose(ExtStopTimeout);
        if (stopErr is not null)
        {
            Exception? extErr = CloseBoundExtensions(false);
            CloseControlEndpoints();
            Exception? all = GvxErrors.Join([.. new[] { stopErr, extErr }.Where(e => e is not null)!]);
            lock (_mu)
            {
                _closing = false;
                _closeErr = all;
                done = _closeDone!;
            }
            done.TrySetResult();
            return all;
        }
        var errs = new List<Exception>();
        AbortExtensions();
        CloseControlEndpoints();
        if (_netStack is not null)
        {
            Gvx.Sentry.Socket.Netstack.Stack.RemoveRegisteredLinks(_netStack);
        }
        CloseNetworking(errs);
        _plat = null;
        _shmImporter?.ReleaseAll();
        if (CloseBoundExtensions(true) is { } extErr2)
        {
            errs.Add(extErr2);
        }
        if (CloseExtensionHelpers() is { } helperErr)
        {
            errs.Add(helperErr);
        }
        ReleaseHostResources(errs);
        Exception? err;
        lock (_mu)
        {
            _closed = true;
            _closing = false;
            _closeErr = GvxErrors.Join([.. errs]);
            err = _closeErr;
            done = _closeDone!;
        }
        done.TrySetResult();
        return err;
    }

    // Go: emitEvent.
    internal void EmitEvent(string typ, string action, Dictionary<string, string>? attrs) =>
        _events?.Publish(new SandboxEvent
        {
            Timestamp = Gvx.Time.GoTime.Now().UTC(),
            Type = typ,
            Action = action,
            Attributes = attrs,
        });

    /// <summary>Subscribes to the lifecycle events of the sandbox (Go: eventHub.subscribe).</summary>
    internal (ChannelReader<SandboxEvent> Events, Action Cancel) SubscribeEvents() => _events!.Subscribe();
}

/// <summary>Fans out sandbox lifecycle events to subscribers (Go: eventHub).</summary>
internal sealed class EventHub
{
    private readonly Lock _mu = new();
    private ulong _nextID;
    private readonly Dictionary<ulong, System.Threading.Channels.Channel<SandboxEvent>> _subs = [];

    // Go: publish. A full subscriber drops the event.
    public void Publish(SandboxEvent ev)
    {
        lock (_mu)
        {
            foreach (System.Threading.Channels.Channel<SandboxEvent> ch in _subs.Values)
            {
                ch.Writer.TryWrite(ev);
            }
        }
    }

    // Go: subscribe.
    public (ChannelReader<SandboxEvent>, Action) Subscribe()
    {
        var ch = System.Threading.Channels.Channel.CreateBounded<SandboxEvent>(new BoundedChannelOptions(128) { FullMode = BoundedChannelFullMode.DropWrite });
        ulong id;
        lock (_mu)
        {
            id = ++_nextID;
            _subs[id] = ch;
        }
        return (ch.Reader, () =>
        {
            lock (_mu)
            {
                _subs.Remove(id);
            }
        });
    }
}

public static partial class GvxSdk
{
    /// <summary>ErrEngineFault: the execution engine failed under the guest.</summary>
    public static readonly GvxSentinel ErrEngineFault = new("gvx: the execution engine stopped the guest");

    /// <summary>ErrSandboxClosing: the sandbox is closing.</summary>
    public static readonly GvxSentinel ErrSandboxClosing = new("gvx: sandbox is closing");

    /// <summary>ErrLockdownActive: the host lockdown is already active in this process.</summary>
    public static readonly GvxSentinel ErrLockdownActive = new("gvx: host lockdown already active in this process");

    /// <summary>errRunConsumed: a second Run call.</summary>
    internal static readonly GvxSentinel ErrRunConsumed = new("gvx: Sandbox.Run already ran and consumed the kernel memory file");

    /// <summary>engineFaultError: wraps the cause of an engine fault in ErrEngineFault.</summary>
    internal static Exception EngineFaultError(string cause) =>
        GvxErrors.Errorf($"{ErrEngineFault.Message}: {cause} (set GVX_DEBUG_LOG=1 for the log of the kernel)", ErrEngineFault);
}
