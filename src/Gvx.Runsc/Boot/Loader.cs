// Port of runsc/boot/loader.go: the Loader creates the platform, memory
// file, kernel, network stack, and control server, and runs the root
// container and subcontainers.
//
// Restore, filesystem checkpoints, autosave, nvproxy and tpuproxy checkpoints, the
// plugin and host network stacks, and strace are not ported; the paths
// that need them fail with a clear error. See docs/port/divergences.md.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using Gvx.Tcpip;
using Gvx.Timing;
using Amd64Cpuid = Gvx.Cpuid.Amd64.Cpuid;
using Arm64Cpuid = Gvx.Cpuid.Arm64.Cpuid;
using ConfigSignalUnkillablePolicy = Gvx.Runsc.SignalUnkillablePolicy;
using ExecProcessMap = System.Collections.Generic.Dictionary<Gvx.Runsc.Boot.ExecID, Gvx.Runsc.Boot.ExecProcess>;
using FilterPkg = Gvx.Runsc.Boot.Filter.Filter;
using FilterOptions = Gvx.Runsc.Boot.Filter.Config.Options;
using HostFD = Gvx.Fd.FD;
using HostFSAccess = Gvx.Runsc.Boot.Filter.Config.HostFSAccess;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using HostTTY = Gvx.Sentry.Fsimpl.Host.TTYFileDescription;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using IPlatform = Gvx.Sentry.Platform.IPlatform;
using KernelSignalUnkillablePolicy = Gvx.Sentry.Kernel.SignalUnkillablePolicy;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using PlatformOptions = Gvx.Sentry.Platform.Options;
using PlatformPkg = Gvx.Sentry.Platform.Platform;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using TimingTimer = Gvx.Timing.Timer;
using UsagePkg = Gvx.Sentry.Usage.Usage;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;

using Gvx.Runsc.Boot.Filter.Config;
using Linux = Gvx.Abi.Linux;
using KCgroup = Gvx.Sentry.Kernel.Cgroup;

namespace Gvx.Runsc.Boot;

/// <summary>The state of one container in the sandbox (Go: containerInfo).</summary>
internal sealed class ContainerInfo
{
    public string Cid = "";
    public string ContainerName = "";
    public Config Conf = null!;

    /// <summary>The base configuration of the container.</summary>
    public Spec Spec = null!;

    /// <summary>The arguments of the container's init task.</summary>
    public CreateProcessArgs ProcArgs = new();

    /// <summary>The startup timeline of the init task (Go: procArgs.StartupTimeline).</summary>
    public Timeline? StartupTimeline;

    /// <summary>stdin, stdout, and stderr.</summary>
    public List<HostFD> StdioFDs = [];

    /// <summary>User-supplied host to guest descriptor mappings.</summary>
    public List<FDMappingFD> PassFDs = [];

    /// <summary>The host descriptor of the executable, or null.</summary>
    public HostFD? ExecFD;

    /// <summary>The descriptors that attach the sandbox to the gofers: rootfs first.</summary>
    public List<HostFD> GoferFDs = [];

    /// <summary>The descriptor of the dev gofer, or null.</summary>
    public HostFD? DevGoferFD;

    /// <summary>Files that back the tmpfs or overlay of some gofer mounts.</summary>
    public List<HostFD> GoferFilestoreFDs = [];

    /// <summary>How the gofer mounts are configured: rootfs first, then the spec's bind mounts in order.</summary>
    public List<GoferMountConf> GoferMountConfs = [];

    /// <summary>The number of CPU cores reported to applications.</summary>
    public long ApplicationCores;

    /// <summary>The tar file with the rootfs upper layer, or null.</summary>
    public HostFD? RootfsUpperTarFD;

    /// <summary>Information on the host NVIDIA GPU driver.</summary>
    public Gvx.Sentry.Devices.Nvproxy.Nvconf.HostSettings? NvidiaHostSettings;

    /// <summary>Information on registered nvproxy devices, or null.</summary>
    public Gvx.Sentry.Devices.Nvproxy.DeviceInfo? NvproxyDevInfo;
}

/// <summary>A guest descriptor number and the host descriptor behind it (Go: fdMapping).</summary>
internal sealed class FDMappingFD(int guest, HostFD host)
{
    public readonly int Guest = guest;
    public readonly HostFD Host = host;
}

/// <summary>The lifecycle state of the Loader (Go: loaderState).</summary>
internal enum LoaderState
{
    /// <summary>The Loader has been created, but not started yet.</summary>
    Created,

    /// <summary>The root container is running; others may not have started.</summary>
    Started,

    /// <summary>The Loader is restoring containers, but has not started.</summary>
    RestoringUnstarted,

    /// <summary>The containers run while restore continues in the background.</summary>
    RestoringStarted,

    /// <summary>The restore failed.</summary>
    RestoreFailed,

    /// <summary>The restore is complete.</summary>
    Restored,
}

internal static class LoaderStateExtensions
{
    /// <summary>The name of the state (Go: loaderState.String).</summary>
    public static string String(this LoaderState s) => s switch
    {
        LoaderState.Created => "created",
        LoaderState.Started => "started",
        LoaderState.RestoringUnstarted => "restoringUnstarted",
        LoaderState.RestoringStarted => "restoringStarted",
        LoaderState.RestoreFailed => "restoreFailed",
        LoaderState.Restored => "restored",
        _ => $"unknown({(long)s})",
    };
}

/// <summary>Identifies a process in a container (Go: execID).</summary>
internal readonly record struct ExecID(string Cid, int Pid);

/// <summary>The thread group and host TTY of a process (Go: execProcess).</summary>
internal sealed class ExecProcess
{
    /// <summary>The thread group; null until the container starts.</summary>
    public ThreadGroup? Tg;

    /// <summary>The TTY the process is attached to, or null.</summary>
    public HostTTY? Tty;

    /// <summary>The PID namespace path in the spec.</summary>
    public string PidnsPath = "";

    /// <summary>The PID namespace that PidnsPath refers to; it holds a reference.</summary>
    public PIDNamespace? Pidns;

    /// <summary>The cgroup namespace path in the spec.</summary>
    public string CgroupnsPath = "";

    /// <summary>The TTY given at subcontainer create, kept until start.</summary>
    public HostFD? HostTTY;

    /// <summary>Drops the PID namespace reference, if any (Go: releasePIDNamespace).</summary>
    public void ReleasePIDNamespace(IContext ctx)
    {
        if (Pidns is not null)
        {
            Pidns.DecRef(ctx);
            Pidns = null;
        }
    }
}

/// <summary>Host transparent hugepage settings (Go: HostTHP).</summary>
public sealed class HostTHP
{
    /// <summary>The option selected in /sys/kernel/mm/transparent_hugepage/shmem_enabled.</summary>
    public string ShmemEnabled { get; set; } = "";

    /// <summary>The option selected in /sys/kernel/mm/transparent_hugepage/defrag.</summary>
    public string Defrag { get; set; } = "";
}

/// <summary>The arguments of Loader.New (Go: boot.Args).</summary>
public sealed class LoaderArgs
{
    /// <summary>The sandbox ID.</summary>
    public string ID { get; set; } = "";

    /// <summary>The sandbox specification.</summary>
    public Spec Spec { get; set; } = null!;

    /// <summary>The system configuration.</summary>
    public Config Conf { get; set; } = null!;

    /// <summary>The descriptor of the urpc controller; the Loader owns it.</summary>
    public int ControllerFD { get; set; } = -1;

    /// <summary>The donated pin ring, or -1.</summary>
    public int PinRingFD { get; set; } = -1;

    /// <summary>A /dev/cpu_dma_latency descriptor, or -1.</summary>
    public int CPUDMALatencyFD { get; set; } = -1;

    /// <summary>The platform device, or null.</summary>
    public HostFD? Device { get; set; }

    /// <summary>The gofer connections: rootfs first.</summary>
    public int[] GoferFDs { get; set; } = [];

    /// <summary>The dev gofer connection, or -1.</summary>
    public int DevGoferFD { get; set; } = -1;

    /// <summary>stdin, stdout, and stderr of the application.</summary>
    public int[] StdioFDs { get; set; } = [];

    /// <summary>User-supplied host to guest descriptor mappings.</summary>
    public FDMapping[] PassFDs { get; set; } = [];

    /// <summary>The host descriptor of the executable, or -1.</summary>
    public int ExecFD { get; set; } = -1;

    /// <summary>A directory descriptor of /proc/self/fd, required with directfs, or -1.</summary>
    public int ProcSelfFD { get; set; } = -1;

    /// <summary>Files that back the tmpfs or overlay of some gofer mounts.</summary>
    public int[] GoferFilestoreFDs { get; set; } = [];

    /// <summary>How the gofer mounts are configured: rootfs first.</summary>
    public List<GoferMountConf> GoferMountConfs { get; set; } = [];

    /// <summary>The number of CPUs to create inside the sandbox; 0 means the host's.</summary>
    public long NumCPU { get; set; }

    /// <summary>The number of CPUs checkpoint and restore may use.</summary>
    public long LifecycleNumCPU { get; set; }

    /// <summary>The raw host CFS quota and period that sandbox cgroupfs reflects.</summary>
    public long CPUQuota { get; set; }

    /// <summary>The raw host CFS period.</summary>
    public long CPUPeriod { get; set; }

    /// <summary>The total memory to report to the container.</summary>
    public ulong TotalMem { get; set; }

    /// <summary>The total memory of host /proc/meminfo.</summary>
    public ulong TotalHostMem { get; set; }

    /// <summary>The descriptor to write user logs to.</summary>
    public int UserLogFD { get; set; }

    /// <summary>The value of /sys/devices/virtual/dmi/id/product_name.</summary>
    public string ProductName { get; set; } = "";

    /// <summary>The NVIDIA driver ABI version to use for nvproxy.</summary>
    public Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverVersion NvidiaDriverVersion { get; set; }

    /// <summary>The host NVIDIA driver settings.</summary>
    public Gvx.Sentry.Devices.Nvproxy.Nvconf.HostSettings NvidiaHostSettings { get; set; } = new();

    /// <summary>The --pod-init-config descriptor, or -1.</summary>
    public int PodInitConfigFD { get; set; } = -1;

    /// <summary>The host sysfs snapshot of the RDMA device topology, or null.</summary>
    public Gvx.Rdma.Snapshot? RDMASysfs { get; set; }

    /// <summary>The descriptors of the seccheck sinks of the pod init config.</summary>
    public int[] SinkFDs { get; set; } = [];

    /// <summary>The profiles to enable.</summary>
    public Profile.Opts ProfileOpts { get; set; } = new();

    /// <summary>Host transparent hugepage settings.</summary>
    public HostTHP HostTHP { get; set; } = new();

    /// <summary>Descriptors for user-triggered checkpoints.</summary>
    public HostFD[] SaveFDs { get; set; } = [];

    /// <summary>Whether SaveFDs is one socket to a checkpoint gofer.</summary>
    public bool SaveCheckpointGofer { get; set; }

    /// <summary>Descriptors for filesystem checkpoint restore.</summary>
    public HostFD[] FSRestoreFDs { get; set; } = [];

    /// <summary>Whether FSRestoreFDs is one socket to a checkpoint gofer.</summary>
    public bool FSRestoreCheckpointGofer { get; set; }

    /// <summary>Descriptors for user-triggered filesystem checkpoints.</summary>
    public HostFD[] FSSaveFDs { get; set; } = [];

    /// <summary>Whether FSSaveFDs is one socket to a checkpoint gofer.</summary>
    public bool FSSaveCheckpointGofer { get; set; }

    /// <summary>The tar file with the rootfs upper layer, or -1.</summary>
    public int RootfsUpperTarFD { get; set; } = -1;

    /// <summary>Boots without a root container; Spec then has neither Process nor Root.</summary>
    public bool NoRootContainer { get; set; }

    /// <summary>Tracks overall sandbox startup. The Loader does not own it.</summary>
    public TimingTimer? StartupTimer { get; set; }
}

/// <summary>Keeps the state needed to start the kernel and run containers (Go: boot.Loader).</summary>
public sealed partial class Loader : Gvx.Sentry.Inet.INetworkArgs
{
    // Go: startingStdioFD. It must be above the highest FD number that
    // donation can assign at boot.
    internal const int StartingStdioFD = 253;

    // Go: containerSpecsKey.
    internal const string ContainerSpecsKey = "container_specs";

    // Go: unnamedContainerPrefix.
    internal const string UnnamedContainerPrefix = "__no_name_";

    // Go: startupHeapReleaseIdleDelay.
    private const long StartupHeapReleaseIdleDelay = 250 * 1_000_000;

    internal KernelT K = null!;
    private Controller _ctrl = null!;

    // The host sysfs snapshot of the RDMA device topology, or null (Go:
    // rdmaSysfs).
    internal Gvx.Rdma.Snapshot? RdmaSysfs;
    internal ContainerInfo Root = new();
    private Gvx.Sentry.Watchdog _watchdog = null!;
    private Action? _stopSignalForwarding;
    private readonly Action _stopProfiling;
    private readonly TimingTimer? _startupTimer;

    /// <summary>Called right before the seccomp filters are installed, with the /proc/self/fd descriptor or -1.</summary>
    public Action<int>? PreSeccompCallback { get; set; }

    /// <summary>Called once Run has started the sandbox, before the controller learns the result.</summary>
    public Action? PostStartCallback { get; set; }

    private int _procSelfFD;
    internal readonly string SandboxID;
    private readonly NoRootContainer _noRootContainer;
    internal PodMountHints? MountHints;
    internal readonly string ProductName;
    internal readonly long CpuQuota;
    internal readonly long CpuPeriod;
    internal readonly LifecycleCPUs LifecycleCPUs = new();
    internal readonly HostTHP HostTHP;
    private int _startupHeapReleasePending;

    // Go: saveMu, which serializes saves. Lock order: _saveMu before Mu.
    private readonly Lock _saveMu = new();

    /// <summary>Guards the fields below (Go: mu).</summary>
    internal readonly Lock Mu = new();
    internal LoaderState State;
    internal readonly Dictionary<string, Gvx.Sentry.Vfs.Mount> SharedMounts = new(StringComparer.Ordinal);
    internal Gvx.Sentry.Vfs.Mount? Cgroup2Mount;
    internal readonly ExecProcessMap Processes = [];
    internal readonly Dictionary<string, string> ContainerIDs = new(StringComparer.Ordinal);
    internal readonly Dictionary<string, Spec> ContainerSpecs = new(StringComparer.Ordinal);
    private long _nextUnnamed;
    internal readonly HashSet<string> FailedToStart = new(StringComparer.Ordinal);
    internal HostFSAccess HostFS;
    private readonly List<Portforward.Proxy> _portForwardProxies = [];
    private Exception? _restoreErr;
    private Savings _savings = new();
    internal CreateLinksAndRoutesArgs? NetworkArgs;
    internal readonly Gvx.PinRing PinRing = new();

    internal Loader(LoaderArgs args, Action stopProfiling)
    {
        SandboxID = args.ID;
        RdmaSysfs = args.RDMASysfs;
        _noRootContainer = new NoRootContainer(args.NoRootContainer);
        _stopProfiling = stopProfiling;
        _startupTimer = args.StartupTimer;
        ProductName = args.ProductName;
        CpuQuota = args.CPUQuota;
        CpuPeriod = args.CPUPeriod;
        HostTHP = args.HostTHP;
        Processes[new ExecID(args.ID, 0)] = new ExecProcess();
    }

    /// <summary>The kernel (Go: l.k).</summary>
    public KernelT Kernel => K;

    /// <summary>The control server (Go: l.ctrl.srv).</summary>
    public Gvx.Control.Server ControlServer => _ctrl.Srv;

    /// <summary>
    /// Initializes a new kernel loader configured by the spec (Go: New).
    /// Throws with Go's error text.
    /// </summary>
    public static Loader New(LoaderArgs args)
    {
        Action stopProfilingRuntime = Profile.Profile.Start(args.ProfileOpts);
        Gvx.State.State.EnableGraphEngine(args.Conf.StateEngine == StateEnginePolicy.Graph);

        // Initialize the rand package now to make sure /dev/urandom is pre-opened
        // on kernels that do not support getrandom(2).
        try
        {
            Gvx.Rand.Init();
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new InvalidOperationException($"setting up rand: {e.Message}", e);
        }
        args.StartupTimer.Reached("RNG initialized");
        try
        {
            UsagePkg.Init();
        }
        catch (IOException e)
        {
            throw new InvalidOperationException($"setting up memory usage: {e.Message}", e);
        }
        args.StartupTimer.Reached("memory usage initialized");

        if (SpecUtil.NVProxyEnabled(args.Spec, args.Conf))
        {
            Gvx.Sentry.Devices.Nvproxy.Nvproxy.Init();
            args.StartupTimer.Reached("nvproxy initialized");
        }
        if (SpecUtil.RDMAEnabled(args.Spec, args.Conf))
        {
            Gvx.Sentry.Devices.Rdmaproxy.Cxproxy.Cxproxy.Init();
            Gvx.Sentry.Devices.Rdmaproxy.Efaproxy.Efaproxy.Init();
            Gvx.Sentry.Devices.Rdmaproxy.Genericproxy.Genericproxy.Init();
            Gvx.Sentry.Kernel.Version.UseRDMARelease();
            args.StartupTimer.Reached("RDMA proxy initialized");
        }

        // Publish the RDMA sysfs snapshot to the NETLINK_RDMA nldev shim
        // before any application socket can exist; without one the protocol
        // fails as on a host without RDMA.
        if (args.RDMASysfs is not null)
        {
            Gvx.Sentry.Socket.Netlink.Rdma.Rdma.Init(args.RDMASysfs);
        }

        var l = new Loader(args, stopProfilingRuntime);
        long numCPU = args.NumCPU == 0 ? Environment.ProcessorCount : args.NumCPU;
        Gomaxprocs.Gomaxprocs.SetBase(numCPU);
        l.LifecycleCPUs.Init(args.LifecycleNumCPU, numCPU);
        Log.Infof($"CPUs: {numCPU}, lifecycle CPUs: {l.LifecycleCPUs.Num}");
        if (args.FSRestoreFDs.Length != 0 || args.RootfsUpperTarFD >= 0)
        {
            l.LifecycleCPUs.HoldForRestore();
        }
        args.StartupTimer.Reached("GOMAXPROCS set");

        l.FsSaveFDs = args.FSSaveFDs.Length == 0 ? null : [.. args.FSSaveFDs];
        l.FsSaveCheckpointGofer = args.FSSaveCheckpointGofer;

        // Start filesystem checkpoint restore as soon as possible to
        // maximize parallel loading.
        if (args.FSRestoreFDs.Length != 0)
        {
            List<FsRestoreOpts> fsrOpts;
            try
            {
                fsrOpts = MakeFSRestoreOpts(args, numCPU);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to set up filesystem checkpoint restore: {e.Message}", e);
            }
            l.FsRestore = FsRestore.Start(fsrOpts);
        }

        string containerName = l.RegisterContainer(args.Spec, args.ID);
        l.Root = new ContainerInfo
        {
            Cid = args.ID,
            ContainerName = containerName,
            Conf = args.Conf,
            Spec = args.Spec,
            GoferMountConfs = args.GoferMountConfs,
            ApplicationCores = numCPU,
            NvidiaHostSettings = args.NvidiaHostSettings,
        };

        // Make host FDs stable between invocations. Host FDs must map to the
        // exact same number when the sandbox is restored.
        int newfd = StartingStdioFD;
        var remapStart = Gvx.Time.GoTime.Now();
        foreach (int stdioFD in args.StdioFDs)
        {
            // Check that newfd is unused to avoid clobbering over it.
            int r = Gvx.Interop.Posix.Fcntl(newfd, LinuxAbiConsts.F_GETFD, 0);
            if (r >= 0 || r != -(int)Errno.EBADF)
            {
                if (r < 0)
                {
                    throw new InvalidOperationException($"error checking for FD ({newfd}) conflict: {Gvx.Host.HostErrno.FromResult(r).Message()}");
                }
                throw new InvalidOperationException($"unable to remap stdios, FD {newfd} is already in use");
            }
            if (Dup3(stdioFD, newfd) is { } derr)
            {
                throw new InvalidOperationException($"dup3 of stdios failed: {derr.Message()}");
            }
            l.Root.StdioFDs.Add(HostFD.New(newfd));
            Gvx.Interop.Posix.Close(stdioFD);
            newfd++;
        }
        // Load-bearing log message, as in Go.
        Log.Infof($"Remapped stdio FDs to [{StartingStdioFD}, {newfd - 1}] in {Gvx.Time.GoTime.Now().Sub(remapStart) / 1000}us");
        foreach (int goferFD in args.GoferFDs)
        {
            l.Root.GoferFDs.Add(HostFD.New(goferFD));
        }
        foreach (int filestoreFD in args.GoferFilestoreFDs)
        {
            l.Root.GoferFilestoreFDs.Add(HostFD.New(filestoreFD));
        }
        if (args.DevGoferFD >= 0)
        {
            l.Root.DevGoferFD = HostFD.New(args.DevGoferFD);
        }
        if (args.ExecFD >= 0)
        {
            l.Root.ExecFD = HostFD.New(args.ExecFD);
        }
        if (args.Conf.DirectFS)
        {
            if (args.ProcSelfFD < 0)
            {
                throw new InvalidOperationException("directfs requires ProcSelfFD");
            }
            Gvx.Sentry.Fsimpl.Gofer.Gofer.SetProcSelfFD(args.ProcSelfFD);
        }
        l._procSelfFD = args.ProcSelfFD;
        foreach (FDMapping customFD in args.PassFDs)
        {
            l.Root.PassFDs.Add(new FDMappingFD((int)customFD.Guest, HostFD.New(customFD.Host)));
        }
        args.StartupTimer.Reached("donated FDs ingested");

        if (args.RootfsUpperTarFD >= 0)
        {
            if (l.FsRestore is not null)
            {
                throw new InvalidOperationException("rootfs upper tar file is mutually exclusive with filesystem checkpoint restore");
            }
            l.Root.RootfsUpperTarFD = HostFD.New(args.RootfsUpperTarFD);
        }

        // Create kernel and platform.
        l.PinRing.FD = args.PinRingFD;
        if (args.CPUDMALatencyFD >= 0)
        {
            if (l.PinRing.Exists())
            {
                l.PinRing.Add(args.CPUDMALatencyFD);
            }
            else
            {
                Log.Infof($"PERF: No pin ring to hold /dev/cpu_dma_latency; not capping host CPU idle states");
            }
            Gvx.Interop.Posix.Close(args.CPUDMALatencyFD);
        }
        IPlatform p = CreatePlatform(args.Conf, numCPU, args.Device, args.ID, args.StartupTimer, l.PinRing, 0);
        args.StartupTimer.Reached("platform created");
        l.K = new KernelT(p)
        {
            NvidiaDriverVersion = args.NvidiaDriverVersion,
            AllowSUID = args.Conf.AllowSUID,
            IOUringEnabled = args.Conf.IOUring,
            LandlockEnabled = args.Conf.Landlock == LandlockMode.Enabled,
        };

        // Create memory file.
        MemoryFile mf = CreateMemoryFile(args.Conf.AppHugePages, args.HostTHP);
        l.K.SetMemoryFile(mf);
        args.StartupTimer.Reached("memory file created");

        // Create VDSO.
        if (Gvx.Sentry.Loader.Vdso.PrepareVDSO(mf, out var vdso) is var verr && verr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"creating vdso: {verr.Message()}");
        }
        args.StartupTimer.Reached("VDSO prepared");

        // Create timekeeper.
        var tk = new Timekeeper();
        var parameters = new VDSOParamPage(mf, vdso!.ParamsFileRange());
        tk.SetClocks(new Gvx.Sentry.Time.CalibratedClocks(ShouldEnableClockMonotonicRaw(args.Spec, args.Conf)), parameters);
        args.StartupTimer.Reached("timekeeper configured");

        if (StraceBoot.EnableStrace(args.Conf) is { } straceErr)
        {
            throw new InvalidOperationException($"enabling strace: {straceErr}");
        }

        UserNamespace rootUserNs = UserNamespace.NewRootUserNamespace();
        Credentials? creds = null;
        if (!args.NoRootContainer)
        {
            creds = GetRootCredentials(args.Spec, args.Conf, rootUserNs) ?? throw new InvalidOperationException("getting root credentials");
        }
        // Create root network namespace/stack.
        InetNamespace netns;
        try
        {
            netns = NewRootNetworkNamespace(args.Conf, rootUserNs, l.K, tk);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"creating network: {e.Message}", e);
        }
        args.StartupTimer.Reached("network stack created");

        if (args.TotalHostMem > 0)
        {
            // tmpfs needs to know the amount of total physical RAM to calculate size limits.
            Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs.SetTotalHostMem(args.TotalHostMem);
        }
        if (args.TotalMem > 0)
        {
            // Adjust the total memory returned by the Sentry so that applications that
            // use /proc/meminfo can make allocations based on this limit.
            UsagePkg.MinimumTotalMemoryBytes = args.TotalMem;
            UsagePkg.MaximumTotalMemoryBytes = args.TotalMem;
            Log.Infof($"Setting total memory to {((double)args.TotalMem / (1L << 30)).ToString("F2", System.Globalization.CultureInfo.InvariantCulture)} GB");
        }

        InitKernelArgs kargs = KernelInitArgs(args, numCPU, tk, rootUserNs, netns, vdso, parameters);
        if (l.K.Init(kargs) is { } ierr)
        {
            throw new InvalidOperationException($"initializing kernel: {ierr}");
        }
        args.StartupTimer.Reached("kernel initialized");

        try
        {
            RegisterFilesystems(l.K, l.Root, l.RdmaSysfs);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"registering filesystems: {e.Message}", e);
        }
        args.StartupTimer.Reached("filesystems registered");

        // Turn on packet logging if enabled.
        if (args.Conf.LogPackets)
        {
            Log.Infof($"Packet logging enabled");
            Volatile.Write(ref Gvx.Tcpip.Link.Sniffer.Sniffer.LogPackets, 1u);
        }
        else
        {
            Log.Infof($"Packet logging disabled");
            Volatile.Write(ref Gvx.Tcpip.Link.Sniffer.Sniffer.LogPackets, 0u);
        }

        // Create a watchdog.
        var dogOpts = Gvx.Sentry.Watchdog.DefaultOpts;
        try
        {
            dogOpts.TaskTimeoutAction = Gvx.Sentry.Watchdog.ParseAction(args.Conf.WatchdogAction);
        }
        catch (ArgumentException e)
        {
            throw new InvalidOperationException($"setting watchdog action: {e.Message}", e);
        }
        l._watchdog = Gvx.Sentry.Watchdog.New(l.K, dogOpts);

        // Populate the default limit set: it needs getrlimit(2), which the
        // seccomp filters later deny.
        try
        {
            BootLimits.Get();
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"getting default limits: {e.Message}", e);
        }

        if (!args.NoRootContainer)
        {
            try
            {
                l.Root.ProcArgs = CreateProcessArgsFor(args.ID, args.Spec, args.Conf, creds!, l.K, l.K.RootPIDNamespace());
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"creating init process for root container: {e.Message}", e);
            }
        }
        else
        {
            l.K.RootPIDNamespace().ReserveInitTID();
        }
        args.StartupTimer.Reached("process args created");

        try
        {
            Compat.InitCompatLogs(args.UserLogFD);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"initializing compat logs: {e.Message}", e);
        }
        args.StartupTimer.Reached("compat logs initialized");

        try
        {
            l.MountHints = PodMountHints.NewPodMountHints(args.Spec);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or ArgumentException)
        {
            throw new InvalidOperationException($"creating pod mount hints: {e.Message}", e);
        }
        args.StartupTimer.Reached("mount hints parsed");

        // Set up host mount that will be used for imported fds.
        if (HostPkg.NewFilesystem(l.K.VFS(), out var hostFilesystem) is var herr && herr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to create hostfs filesystem: {herr.Message()}");
        }
        try
        {
            l.K.SetHostMount(l.K.VFS().NewDisconnectedMount(hostFilesystem!, null, new MountOptions { Internal = true }));
        }
        finally
        {
            hostFilesystem!.DecRef(l.K.SupervisorContext());
        }
        args.StartupTimer.Reached("host FS mount created");

        if (args.PodInitConfigFD >= 0)
        {
            try
            {
                BootSeccheck.SetupSeccheck(args.PodInitConfigFD, args.SinkFDs);
            }
            catch (Exception e) when (e is InvalidOperationException or IOException )
            {
                Log.Warningf($"unable to configure event session: {e.Message}");
            }
        }

        l.K.RegisterContainerName(args.ID, l.Root.ContainerName);
        l._saveFDs = args.SaveFDs;
        l._saveCheckpointGofer = args.SaveCheckpointGofer;
        l.K.SetSaver(l);

        // We don't care about child signals; some platforms can generate a
        // tremendous number of useless ones (I'm looking at you, ptrace).
        if (Gvx.Sighandling.Sighandling.IgnoreChildStop() is var serr && serr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"ignore child stop signals failed: {serr.Message()}");
        }

        if (args.Conf.TestOnlyAutosaveImagePath.Length != 0)
        {
            l.EnableAutosave(args.Conf.TestOnlyAutosaveResume, l._saveFDs);
        }

        // Create the control server using the provided FD. This must be done
        // after the kernel is initialized: the controller configures its
        // network stack.
        try
        {
            l._ctrl = Controller.New(args.ControllerFD, l);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException)
        {
            throw new InvalidOperationException($"creating control server: {e.Message}", e);
        }
        return l;
    }

    // dup3(oldfd, newfd, O_CLOEXEC) as dup2 and FD_CLOEXEC.
    private static Errno? Dup3(int oldfd, int newfd)
    {
        int r = Gvx.Interop.Posix.Dup2(oldfd, newfd);
        if (r < 0)
        {
            return Gvx.Host.HostErrno.FromResult(r);
        }
        r = Gvx.Interop.Posix.Fcntl(newfd, LinuxAbiConsts.F_SETFD, LinuxAbiConsts.FD_CLOEXEC);
        return r < 0 ? Gvx.Host.HostErrno.FromResult(r) : null;
    }

    /// <summary>
    /// The arguments of Kernel.Init for the sandbox (Go: the InitKernelArgs
    /// literal in New). Throws with Go's error text for a bad annotation or
    /// fs.nr_open sysctl.
    /// </summary>
    internal static InitKernelArgs KernelInitArgs(LoaderArgs args, long numCPU, Timekeeper tk, UserNamespace rootUserNs, InetNamespace netns, Gvx.Sentry.Loader.VDSO vdso, VDSOParamPage parameters)
    {
        var kargs = new InitKernelArgs
        {
            Timekeeper = tk,
            RootUserNamespace = rootUserNs,
            RootNetworkNamespace = netns,
            ApplicationCores = (ulong)numCPU,
            Vdso = vdso,
            VdsoParams = parameters,
            RootUTSNamespace = new UTSNamespace(args.Spec.Hostname, args.Spec.Domainname, rootUserNs),
            RootIPCNamespace = new IPCNamespace(rootUserNs),
            RootPIDNamespace = PIDNamespace.NewRoot(rootUserNs),
            MaxFDLimit = MaxFDLimit(args.Spec),
            Cgroup2FSInit = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.NewFilesystem,
            SignalUnkillable = SignalUnkillablePolicyOf(args.Conf.SignalUnkillablePolicy),
            DumpGoroutinesSignal = new Signal((int)args.Conf.DumpGoroutinesSignal),
        };
        if (Gvx.Sentry.Arch.Arch.Host == Gvx.Sentry.Arch.Arch.ARM64)
        {
            var cpufs = Arm64Cpuid.HostFeatureSet();
            if (CPUFeaturesAnnotation(args.Spec) is { } value)
            {
                var allowed = new HashSet<Gvx.Cpuid.Arm64.Feature>();
                foreach (string str in value.Split(','))
                {
                    if (str.Length == 0)
                    {
                        continue;
                    }
                    if (!Arm64Cpuid.FeatureFromString(str, out var f))
                    {
                        throw new InvalidOperationException($"annotation {SpecUtil.AnnotationCPUFeatures} contains unknown feature {str}");
                    }
                    allowed.Add(f);
                }
                cpufs = cpufs.Intersect(allowed, out Exception? err);
                if (err is not null)
                {
                    throw new InvalidOperationException(err.Message, err);
                }
            }
            if (args.Conf.Platform == "systrap")
            {
                cpufs = cpufs.UnsetFSGSBASE();
            }
            kargs.FeatureSetArm64 = cpufs.Fixed();
        }
        else
        {
            var cpufs = Amd64Cpuid.HostFeatureSet();
            if (CPUFeaturesAnnotation(args.Spec) is { } value)
            {
                var allowed = new HashSet<Gvx.Cpuid.Amd64.Feature>();
                foreach (string str in value.Split(','))
                {
                    if (str.Length == 0)
                    {
                        continue; // Ignore an empty feature name rather than return an error.
                    }
                    if (!Amd64Cpuid.FeatureFromString(str, out var f))
                    {
                        throw new InvalidOperationException($"annotation {SpecUtil.AnnotationCPUFeatures} contains unknown feature {str}");
                    }
                    allowed.Add(f);
                }
                cpufs = cpufs.Intersect(allowed, out Exception? err);
                if (err is not null)
                {
                    throw new InvalidOperationException(err.Message, err);
                }
            }
            // Systrap uses the GS base register for syscall patching, and must be
            // informed via arch_prctl(SET_GS) to give control of it back to the guest.
            if (args.Conf.Platform == "systrap")
            {
                cpufs = cpufs.UnsetFSGSBASE();
            }
            kargs.FeatureSetAmd64 = cpufs.Fixed();
        }
        return kargs;
    }

    private static string? CPUFeaturesAnnotation(Spec spec) =>
        spec.Annotations is not null && spec.Annotations.TryGetValue(SpecUtil.AnnotationCPUFeatures, out string? v) ? v : null;

    // Go: the fs.nr_open sysctl handling in New.
    internal static int MaxFDLimit(Spec spec)
    {
        int maxFDLimit = KernelConsts.MaxFdLimit;
        if (spec.Linux?.Sysctl is { } sysctl && sysctl.TryGetValue("fs.nr_open", out string? val))
        {
            if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(val), 10, 64, out long nrOpen, out string? perr))
            {
                throw new InvalidOperationException($"setting fs.nr_open={val}: {perr!.Replace("ParseInt", "Atoi", StringComparison.Ordinal)}");
            }
            if (nrOpen <= 0 || nrOpen > KernelConsts.MaxFdLimit)
            {
                throw new InvalidOperationException($"setting fs.nr_open={val}");
            }
            maxFDLimit = (int)nrOpen;
        }
        return maxFDLimit;
    }

    /// <summary>
    /// Returns the credentials of the container's user, or null if the
    /// capabilities are invalid (Go: getRootCredentials).
    /// </summary>
    internal static Credentials? GetRootCredentials(Spec spec, Config conf, UserNamespace? userNs)
    {
        TaskCapabilities caps;
        try
        {
            caps = SpecUtil.Capabilities(conf.EnableRaw, spec.Process!.Capabilities);
        }
        catch (RunscException)
        {
            return null;
        }
        var extraKGIDs = new List<KGID>(spec.Process.User.AdditionalGids?.Count ?? 0);
        foreach (uint gid in spec.Process.User.AdditionalGids ?? [])
        {
            extraKGIDs.Add(new KGID(gid));
        }
        userNs ??= UserNamespace.NewRootUserNamespace();
        return Credentials.NewUserCredentials(
            new KUID(spec.Process.User.UID),
            new KGID(spec.Process.User.GID),
            extraKGIDs.ToArray(),
            caps,
            userNs);
    }

    /// <summary>
    /// Reports whether CLOCK_MONOTONIC_RAW tracks the host's clock rather than
    /// aliasing CLOCK_MONOTONIC (Go: shouldEnableClockMonotonicRaw). Only
    /// nvproxy profiling needs it.
    /// </summary>
    internal static bool ShouldEnableClockMonotonicRaw(Spec spec, Config conf)
    {
        if (!SpecUtil.NVProxyEnabled(spec, conf))
        {
            return false;
        }
        try
        {
            var caps = SpecUtil.NVProxyDriverCapsAllowed(conf);
            return (caps.Value & Gvx.Sentry.Devices.Nvproxy.Nvconf.DriverCaps.CapProfiling.Value) != 0;
        }
        catch (Exception e) when (e is InvalidOperationException or ArgumentException or RunscException)
        {
            return false;
        }
    }

    /// <summary>Starts serving control RPCs, including backlogged ones (Go: StartControlServer).</summary>
    public void StartControlServer()
    {
        _ctrl.Srv.StartServing();
        _startupTimer.Reached("control server started");
    }

    /// <summary>
    /// Configures the root network stack from the network arguments (Go:
    /// ConfigureNetwork). Callers hold Mu.
    /// </summary>
    Errno Gvx.Sentry.Inet.INetworkArgs.ConfigureNetwork(Gvx.Sentry.Inet.IStack s)
    {
        try
        {
            ConfigureNetwork(s);
            return Errno.NOERRNO;
        }
        catch (InvalidOperationException e)
        {
            Log.Warningf($"configuring network: {e.Message}");
            return Errno.EINVAL;
        }
    }

    // The host network configuration that a restore reads before its
    // seccomp filters go in, for ConfigureNetwork to hand to the restored
    // host stack (Go: hostinetPortRange, hostinetNetDevFile, and
    // hostinetNetSNMPFile).
    internal (ushort Start, ushort End)? HostinetPortRange;
    internal Microsoft.Win32.SafeHandles.SafeFileHandle? HostinetNetDevFile;
    internal Microsoft.Win32.SafeHandles.SafeFileHandle? HostinetNetSNMPFile;

    // Go: os.Open of a host file whose failure a restore only logs.
    internal static Microsoft.Win32.SafeHandles.SafeFileHandle? OpenHostProcFile(string path)
    {
        try
        {
            return File.OpenHandle(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Warningf($"Failed to open {path} during restore: {e.Message}");
            return null;
        }
    }

    internal void ConfigureNetwork(Gvx.Sentry.Inet.IStack s)
    {
        if (s is Gvx.Sentry.Socket.Hostinet.Stack h)
        {
            if (HostinetPortRange is { } ports)
            {
                h.SetHostConfig(HostinetNetDevFile, HostinetNetSNMPFile, ports);
                HostinetNetDevFile = null;
                HostinetNetSNMPFile = null;
                HostinetPortRange = null;
            }
            return;
        }
        if (s is NetstackStack eps0)
        {
            // A stack restored from a checkpoint has the setting it was saved with.
            SetTCPDelayedACK(eps0.TcpipStack, Root.Conf.TCPDelayedACK);
        }
        if (NetworkArgs is null)
        {
            return;
        }
        CreateLinksAndRoutesArgs networkArgs = NetworkArgs;
        try
        {
            if (s is not NetstackStack eps)
            {
                return;
            }
            if (Gvx.Tcpip.Nftables.Nft.IsNFTablesEnabled() && eps.TcpipStack.NFTables() is null)
            {
                eps.TcpipStack.SetNFTables(Gvx.Tcpip.Nftables.NFTables.NewNFTables(eps.TcpipStack, eps.TcpipStack.Clock(), eps.TcpipStack.SecureRNG()));
            }
            new Network { Stack = eps.TcpipStack, Kernel = K }.CreateLinksAndRoutes(networkArgs);
        }
        finally
        {
            // Close the FDs after they are used to configure the stack.
            networkArgs.Close();
            networkArgs.Files = null;
        }
    }

    /// <summary>
    /// Creates the arguments of the init process of a container (Go:
    /// createProcessArgs). Throws with Go's error text.
    /// </summary>
    internal static CreateProcessArgs CreateProcessArgsFor(string id, Spec spec, Config conf, Credentials creds, KernelT k, PIDNamespace pidns)
    {
        // Create initial limits.
        LimitSet ls;
        try
        {
            ls = BootLimits.CreateLimitSet(spec, SpecUtil.TPUProxyEnabled(spec, conf));
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"creating limits: {e.Message}", e);
        }
        List<string> env;
        try
        {
            env = SpecUtil.ResolveEnvs(spec.Process!.Env);
        }
        catch (RunscException e)
        {
            throw new InvalidOperationException($"resolving env: {e.Message}", e);
        }
        string wd = spec.Process.Cwd;
        if (wd.Length == 0)
        {
            wd = "/";
        }
        uint umask = 0x12; // 0022
        if (spec.Process.User.Umask is { } u)
        {
            umask = u & 0x1FF; // 0777
        }
        return new CreateProcessArgs
        {
            Argv = [.. spec.Process.Args ?? []],
            Envv = [.. env],
            WorkingDirectory = wd,
            Credentials = creds,
            NoNewPrivs = spec.Process.NoNewPrivileges,
            Umask = umask,
            Limits = ls,
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = k.RootUTSNamespace()!,
            IPCNamespace = k.RootIPCNamespace()!,
            ContainerID = id,
            PIDNamespace = pidns,
        };
    }

    /// <summary>
    /// Cleans up all resources used by the loader (Go: Destroy). It blocks
    /// until open control connections close.
    /// </summary>
    public void Destroy()
    {
        _noRootContainer.Stop();
        _stopSignalForwarding?.Invoke();
        _watchdog.Stop();
        IContext ctx = K.SupervisorContext();
        lock (Mu)
        {
            foreach (Gvx.Sentry.Vfs.Mount m in SharedMounts.Values)
            {
                m.DecRef(ctx);
            }
            // Release PID namespaces held by containers that were never destroyed individually.
            foreach (ExecProcess ep in Processes.Values)
            {
                ep.ReleasePIDNamespace(ctx);
            }
            if (Cgroup2Mount is not null)
            {
                Cgroup2Mount.DecRef(ctx);
                Cgroup2Mount = null;
            }
        }
        // Wake up all filesystem checkpoint waiters before the controller
        // stops, since its stop waits for every pending RPC.
        K.SignalAllFSSaveWaiters(new InvalidOperationException("Loader destroyed"));

        // Stop the control server. This indirectly stops long-running control operations.
        _ctrl.Stop();
        // Release all kernel resources. Kernel.Release is not ported; killing
        // the tasks lets the kernel be collected.
        foreach (HostFD f in Root.StdioFDs)
        {
            f.Close();
        }
        foreach (FDMappingFD f in Root.PassFDs)
        {
            f.Host.Close();
        }
        foreach (HostFD f in Root.GoferFDs)
        {
            f.Close();
        }
        foreach (HostFD f in Root.GoferFilestoreFDs)
        {
            f.Close();
        }
        Root.DevGoferFD?.Close();
        _stopProfiling();
    }

    /// <summary>Creates the platform named in the configuration (Go: createPlatform).</summary>
    internal static IPlatform CreatePlatform(Config conf, long numCPU, HostFD? deviceFile, string sandboxID, TimingTimer? startupTimer, Gvx.PinRing? pinRing, ulong tscOffset)
    {
        string platformName = conf.Platform;
        if (PlatformPkg.Lookup(conf.Platform, out var ctor) is { } lerr)
        {
            throw new InvalidOperationException($"invalid platform {conf.Platform}: {lerr.Message}");
        }
        Log.Infof($"Platform: {platformName}");
        Exception? err = ctor!.New(new PlatformOptions
        {
            DeviceFile = deviceFile,
            DisableSyscallPatching = platformName == "systrap" && conf.SystrapDisableSyscallPatching,
            DisableFastPath = platformName == "systrap" && conf.SystrapDisableFastPath,
            ApplicationCores = numCPU,
            UseCPUNums = platformName == "kvm" && conf.UseCPUNums,
            TSCOffset = tscOffset,
            SandboxID = sandboxID,
            StartupTimer = startupTimer,
            PinRing = pinRing,
        }, out IPlatform? plat);
        if (err is not null)
        {
            throw new InvalidOperationException($"creating platform: {err.Message}", err);
        }
        // Sentry timekeeping must run in the same TSC domain as the guest.
        long offset = plat is Gvx.Sentry.Platform.ITSCAdjustablePlatform top ? (long)top.TSCOffset() : 0;
        if (Gvx.Sentry.Time.TimeKeeping.SetTSCOffset(offset) is var terr && terr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"platform {GoText.Quote(platformName)}: {terr.Message()}");
        }
        return plat!;
    }

    /// <summary>Creates the main memory file of the sandbox (Go: createMemoryFile).</summary>
    internal static MemoryFile CreateMemoryFile(bool appHugePages, HostTHP hostTHP)
    {
        const string memfileName = "runsc-memory";
        if (Gvx.Memutil.Memutil.CreateMemFD(memfileName, 0, out long memfd) is var merr && merr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"error creating memfd: {merr.Message()}");
        }
        var mfopts = new MemoryFileOpts();
        if (appHugePages)
        {
            switch (hostTHP.ShmemEnabled)
            {
                case "":
                    Log.Infof($"PERF: Disabling application huge pages: host shmem_enabled is unknown");
                    break;
                case "never" or "deny":
                    Log.Infof($"PERF: Disabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}");
                    break;
                case "advise":
                    switch (hostTHP.Defrag)
                    {
                        case "":
                            Log.Infof($"PERF: Disabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}, host defrag is unknown");
                            break;
                        case "always" or "defer" or "never":
                            Log.Infof($"Enabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}, host defrag is {GoText.Quote(hostTHP.Defrag)}");
                            mfopts.ExpectHugepages = true;
                            mfopts.AdviseHugepage = true;
                            break;
                        case "defer+madvise" or "madvise":
                            Log.Infof($"PERF: Disabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}, host defrag is {GoText.Quote(hostTHP.Defrag)}");
                            break;
                        default:
                            Log.Warningf($"PERF: Disabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}, host defrag is unknown value {GoText.Quote(hostTHP.Defrag)}");
                            break;
                    }
                    break;
                case "always" or "within_size":
                    Log.Infof($"Enabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}");
                    // memfds default to huge pages, so ask for small pages explicitly.
                    mfopts.ExpectHugepages = true;
                    mfopts.AdviseNoHugepage = true;
                    break;
                case "force":
                    Log.Infof($"Enabling application huge pages: host shmem_enabled is {GoText.Quote(hostTHP.ShmemEnabled)}");
                    // The kernel ignores MADV_NOHUGEPAGE, so don't bother.
                    mfopts.ExpectHugepages = true;
                    break;
                default:
                    Log.Warningf($"PERF: Disabling application huge pages: host shmem_enabled is unknown value {GoText.Quote(hostTHP.ShmemEnabled)}");
                    break;
            }
        }
        if (MemoryFile.NewMemoryFile(memfd, mfopts, out MemoryFile? mf) is var err && err != Errno.NOERRNO)
        {
            Gvx.Interop.Posix.Close((int)memfd);
            throw new InvalidOperationException($"error creating pgalloc.MemoryFile: {err.Message()}");
        }
        return mf!;
    }

    // Go: signalUnkillablePolicy.
    internal static KernelSignalUnkillablePolicy SignalUnkillablePolicyOf(ConfigSignalUnkillablePolicy p) => p switch
    {
        ConfigSignalUnkillablePolicy.Linux => KernelSignalUnkillablePolicy.SignalUnkillableLinux,
        _ => KernelSignalUnkillablePolicy.SignalUnkillableNone,
    };

    /// <summary>Linux constants the loader needs that the generated ABI spells differently.</summary>
    private static class LinuxAbiConsts
    {
        public const int F_GETFD = 1;
        public const int F_SETFD = 2;
        public const int FD_CLOEXEC = 1;
    }
}

/// <summary>The state of a sandbox without a root container (Go: noRootContainer).</summary>
internal sealed class NoRootContainer(bool enabled)
{
    public readonly bool Enabled = enabled;
    private readonly ManualResetEventSlim _exit = new();

    /// <summary>Releases WaitExit. It is idempotent.</summary>
    public void Stop() => _exit.Set();

    /// <summary>Blocks until Stop is called. Tasks can still be running.</summary>
    public void WaitExit() => _exit.Wait();
}
