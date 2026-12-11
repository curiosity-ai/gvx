// Port of runsc/config/config.go, flags.go, flags_graveyard.go,
// config_bundles.go, and cgo_enabled.go: the runsc Config, its flags, flag
// encoding, overrides, bundles, and validation.

using System.Collections.Concurrent;
using System.Globalization;
using Gvx.Refs;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using Duration = Gvx.Time.Duration;
using GvxLog = Gvx.Log;

namespace Gvx.Runsc;

/// <summary>
/// Configuration that is not part of the runtime spec (Go config.Config).
/// Flag fields are set from command-line flags and can travel to another
/// process with <see cref="ToFlags"/>.
/// </summary>
public sealed partial class Config
{
    /// <summary>RootDir is the runtime root directory.</summary>
    public string RootDir = "";

    /// <summary>Traceback changes the Go runtime's traceback level.</summary>
    public string Traceback = "";

    /// <summary>Debug indicates that debug logging should be enabled.</summary>
    public bool Debug;

    /// <summary>LogFilename is the filename to log to, if not empty.</summary>
    public string LogFilename = "";

    /// <summary>LogFormat is the log format.</summary>
    public string LogFormat = "";

    /// <summary>DebugLog is the path to log debug information to, if not empty. If specified together with `DebugToUserLog`, debug logs are emitted to both.</summary>
    public string DebugLog = "";

    /// <summary>DebugToUserLog indicates that Sentry debug logs should be emitted to user-visible logs. If specified together with `DebugLog`, debug logs are emitted to both.</summary>
    public bool DebugToUserLog;

    /// <summary>DebugCommand is a comma-separated list of commands to be debugged if --debug-log is also set. Empty means debug all. "!" negates the expression. E.g. "create,start" or "!boot,events".</summary>
    public string DebugCommand = "";

    /// <summary>PanicLog is the path to log GO's runtime messages, if not empty.</summary>
    public string PanicLog = "";

    /// <summary>CoverageReport is the path to write Go coverage information, if not empty.</summary>
    public string CoverageReport = "";

    /// <summary>DebugLogFormat is the log format for debug.</summary>
    public string DebugLogFormat = "";

    /// <summary>FileAccess indicates how the root filesystem is accessed.</summary>
    public FileAccessType FileAccess;

    /// <summary>FileAccessMounts indicates how non-root volumes are accessed.</summary>
    public FileAccessType FileAccessMounts;

    /// <summary>Overlay is whether to wrap all mounts in an overlay. The upper tmpfs layer will be backed by application memory.</summary>
    public bool Overlay;

    /// <summary>Overlay2 holds configuration about wrapping mounts in overlayfs. DO NOT call it directly, use GetOverlay2() instead.</summary>
    public Overlay2 Overlay2;

    /// <summary>TarTimestampResolution is the resolution of modification times in tar archives of overlay upper layers and filesystem checkpoints.</summary>
    public TarTimestampResolution TarTimestampResolution;

    /// <summary>FSGoferHostUDS is deprecated: use host-uds=all.</summary>
    public bool FSGoferHostUDS;

    /// <summary>HostUDS controls permission to access host Unix-domain sockets. DO NOT call it directly, use GetHostUDS() instead.</summary>
    public HostUDS HostUDS;

    /// <summary>HostFifo controls permission to access host FIFO (or named pipes).</summary>
    public HostFifo HostFifo;

    /// <summary>CharacterDevicePolicy controls how character device files on gofer mounts (the rootfs and bind mounts) are handled.</summary>
    public CharacterDevicePolicy CharacterDevicePolicy;

    /// <summary>InodeNumbers controls how inode numbers of files on gofer mounts are assigned.</summary>
    public InodeNumbers InodeNumbers;

    /// <summary>HostSettings controls how host settings are handled.</summary>
    public HostSettingsPolicy HostSettings;

    /// <summary>Network indicates what type of network to use.</summary>
    public NetworkType Network;

    /// <summary>GoferNetworkNamespace controls the network namespace used by gofer processes. The default is the shared empty "null" network namespace.</summary>
    public GoferNetworkNamespace GoferNetworkNamespace;

    /// <summary>EnableRaw indicates whether raw sockets should be enabled. Raw sockets are disabled by stripping CAP_NET_RAW from the list of capabilities.</summary>
    public bool EnableRaw;

    /// <summary>AllowPacketEndpointWrite enables write operations on packet endpoints.</summary>
    public bool AllowPacketEndpointWrite;

    /// <summary>AllowLiveTCPMigration allows TCP connection state to be migrated.</summary>
    public bool AllowLiveTCPMigration;

    /// <summary>SignalUnkillablePolicy controls protection of PID namespace init processes from signals under Linux SIGNAL_UNKILLABLE semantics (see SignalUnkillablePolicy).</summary>
    public SignalUnkillablePolicy SignalUnkillablePolicy;

    /// <summary>HostGSO indicates that host segmentation offload is enabled.</summary>
    public bool HostGSO;

    /// <summary>GVisorGSO indicates that gVisor segmentation offload is enabled. The flag retains its old name of "software" GSO for API consistency.</summary>
    public bool GVisorGSO;

    /// <summary>GVisorGRO enables gVisor's generic receive offload.</summary>
    public bool GVisorGRO;

    /// <summary>TCPDelayedACK controls whether netstack TCP delays ACKs.</summary>
    public TCPDelayedACK TCPDelayedACK;

    /// <summary>TXChecksumOffload indicates that TX Checksum Offload is enabled.</summary>
    public bool TXChecksumOffload;

    /// <summary>RXChecksumOffload indicates that RX Checksum Offload is enabled.</summary>
    public bool RXChecksumOffload;

    /// <summary>QDisc indicates the type of queuening discipline to use by default for non-loopback interfaces.</summary>
    public QueueingDiscipline QDisc;

    /// <summary>TBFRate is the egress rate limit in bytes/sec when QDisc=tbf.</summary>
    public ulong TBFRate;

    /// <summary>TBFBurst is the bucket depth in bytes when QDisc=tbf.</summary>
    public ulong TBFBurst;

    /// <summary>LogPackets indicates that all network packets should be logged.</summary>
    public bool LogPackets;

    /// <summary>PCAP is a file to which network packets should be logged in PCAP format.</summary>
    public string PCAP = "";

    /// <summary>Netgofer controls whether and how netgofer is used for networking via UDS. Note: It is experimental and currently only proxies outbound TCP and UDP traffic. Active connections cannot be preserved across save/restore.</summary>
    public NetgoferMode Netgofer;

    /// <summary>NetworkProxyPath, if set, is the path of an external UDS that the sentry attaches its primary network interface to instead of creating an AF_PACKET socket.</summary>
    public string NetworkProxyPath = "";

    /// <summary>Platform is the platform to run on.</summary>
    public string Platform = "";

    /// <summary>PlatformDevicePath is the raw value of --platform_device_path: either a single device file path, which applies to any platform, or comma-separated platform=path pairs, which apply only to the named platforms. Use PlatformDeviceFor to read it. If unset, a sane platform-specific default will be used.</summary>
    public string PlatformDevicePath = "";

    /// <summary>MetricServer, if set, indicates that metrics should be exported on this address. This may either be 1) "addr:port" to export metrics on a specific network interface address, 2) ":port" for exporting metrics on all addresses, or 3) an absolute path to a Unix Domain Socket. The substring "%RUNTIME_ROOT%" will be replaced by the root directory. This flag must be specified *both* as part of the `runsc metric-server` arguments (so that the metric server knows which address to bind to), and as part of the `runsc create` arguments (as an indication that the container being created wishes that its metrics should be exported). The value of this flag must also match across the two command lines.</summary>
    public string MetricServer = "";

    /// <summary>SidecarReleaseEnforcementPolicy controls when spawned sidecar binaries must match `runsc`'s build label.</summary>
    public SidecarReleasePolicy SidecarReleaseEnforcementPolicy;

    /// <summary>SandboxCreationCPUPolicy is the CPU limit of the sandbox cgroup while a new sandbox is created and started.</summary>
    public SandboxCPUPolicy SandboxCreationCPUPolicy;

    /// <summary>SandboxLifecycleCPUPolicy is the CPU limit of the sandbox cgroup during checkpoint, restore, and teardown.</summary>
    public SandboxCPUPolicy SandboxLifecycleCPUPolicy;

    /// <summary>FinalMetricsLog is the file to which all metric data should be written upon sandbox termination.</summary>
    public string FinalMetricsLog = "";

    /// <summary>BootTimesLog is the file to which the startup timeline of the sandbox (see timing.Timer.Export) is written, as JSON, when the sandbox starts.</summary>
    public string BootTimesLog = "";

    /// <summary>ProfilingMetrics is a comma separated list of metric names which are going to be written to the ProfilingMetricsLog file from within the sentry in CSV format. ProfilingMetrics will be snapshotted at a rate specified by ProfilingMetricsRate. Requires ProfilingMetricsLog to be set.</summary>
    public string ProfilingMetrics = "";

    /// <summary>ProfilingMetricsLog is the file name to use for ProfilingMetrics output.</summary>
    public string ProfilingMetricsLog = "";

    /// <summary>ProfilingMetricsRate is the target rate (in microseconds) at which profiling metrics will be snapshotted.</summary>
    public long ProfilingMetricsRate;

    /// <summary>Strace indicates that strace should be enabled.</summary>
    public bool Strace;

    /// <summary>StraceSyscalls is the set of syscalls to trace (comma-separated values). If StraceEnable is true and this string is empty, then all syscalls will be traced.</summary>
    public string StraceSyscalls = "";

    /// <summary>StraceLogSize is the max size of data blobs to display.</summary>
    public ulong StraceLogSize;

    /// <summary>StraceEvent indicates sending strace to events if true. Strace is sent to log if false.</summary>
    public bool StraceEvent;

    /// <summary>DisableSeccomp indicates whether seccomp syscall filters should be disabled. Pardon the double negation, but default to enabled is important.</summary>
    public bool DisableSeccomp;

    /// <summary>EnableCoreTags indicates whether the Sentry process and children will be run in a core tagged process. This isolates the sentry from sharing physical cores with other core tagged processes. This is useful as a mitigation for hyperthreading side channel based attacks. Requires host linux kernel &gt;= 5.14.</summary>
    public bool EnableCoreTags;

    /// <summary>WatchdogAction sets what action the watchdog takes when triggered.</summary>
    public string WatchdogAction = "";

    /// <summary>PanicSignal registers signal handling that panics. Usually set to SIGUSR2(12) to troubleshoot hangs. -1 disables it.</summary>
    public long PanicSignal;

    /// <summary>DumpGoroutinesSignal registers signal handling that dumps all goroutine stacks without exiting. -1 disables it.</summary>
    public long DumpGoroutinesSignal;

    /// <summary>ProfileEnable is set to prepare the sandbox to be profiled.</summary>
    public bool ProfileEnable;

    /// <summary>ProfileBlock collects a block profile to the passed file for the duration of the container execution. Requires ProfileEnabled.</summary>
    public string ProfileBlock = "";

    /// <summary>ProfileCPU collects a CPU profile to the passed file for the duration of the container execution. Requires ProfileEnabled.</summary>
    public string ProfileCPU = "";

    /// <summary>ProfileGCInterval forces a garbage-collection cycle at regular intervals. Useful for benchmark runs where the GC threshold may not be reached but for which it is useful to have GC (and the effects of GC) show up in the traces, while keeping the profile short. Requires `ProfileEnable`, and triggered when any other type of time-based profiling is enabled. If zero, GC happens per the Go runtime's default behavior.</summary>
    public long ProfileGCInterval;

    /// <summary>ProfileHeap collects a heap profile to the passed file for the duration of the container execution. Requires ProfileEnabled.</summary>
    public string ProfileHeap = "";

    /// <summary>ProfileHeapRate sets the Sentry's heap sampling interval in bytes. Zero keeps the Go runtime default. Requires ProfileEnable when nonzero.</summary>
    public long ProfileHeapRate;

    /// <summary>ProfileMutex collects a mutex profile to the passed file for the duration of the container execution. Requires ProfileEnabled.</summary>
    public string ProfileMutex = "";

    /// <summary>TraceFile collects a Go runtime execution trace to the passed file for the duration of the container execution.</summary>
    public string TraceFile = "";

    /// <summary>NumNetworkChannels controls the number of AF_PACKET sockets that map to the same underlying network device. This allows netstack to better scale for high throughput use cases.</summary>
    public long NumNetworkChannels;

    /// <summary>NetworkProcessorsPerChannel controls the number of goroutines used to handle packets on a single network channel. A higher number can help handle many simultaneous connections. If this is 0, runsc will divide GOMAXPROCS evenly among each network channel.</summary>
    public long NetworkProcessorsPerChannel;

    /// <summary>Rootless allows the sandbox to be started with a user that is not root. Defense in depth measures are weaker in rootless mode. Specifically, the sandbox and Gofer process run as root inside a user namespace with root mapped to the caller's user. When using rootless, the container root path should not have a symlink.</summary>
    public bool Rootless;

    /// <summary>AlsoLogToStderr allows to send log messages to stderr.</summary>
    public bool AlsoLogToStderr;

    /// <summary>ReferenceLeakMode sets reference leak check mode</summary>
    public LeakMode ReferenceLeak;

    /// <summary>CPUNumFromQuota sets CPU number count to available CPU quota, using least integer value greater than or equal to quota.  E.g. 0.2 CPU quota will result in 1, and 1.9 in 2.</summary>
    public bool CPUNumFromQuota;

    /// <summary>Allows overriding of flags in OCI annotations.</summary>
    public bool AllowFlagOverride;

    /// <summary>Enables seccomp inside the sandbox.</summary>
    public bool OCISeccomp;

    /// <summary>Don't configure cgroups.</summary>
    public bool IgnoreCgroups;

    /// <summary>InSandboxCgroup indicates the cgroup setup inside the sandbox.</summary>
    public InSandboxCgroupType InSandboxCgroup;

    /// <summary>Use systemd to configure cgroups.</summary>
    public bool SystemdCgroup;

    /// <summary>PodInitConfig is the path to configuration file with additional steps to take during pod creation.</summary>
    public string PodInitConfig = "";

    /// <summary>XDP controls Whether and how to use XDP.</summary>
    public XDP XDP;

    /// <summary>AFXDPUseNeedWakeup determines whether XDP_USE_NEED_WAKEUP is set when using AF_XDP sockets.</summary>
    public bool AFXDPUseNeedWakeup;

    /// <summary>FDLimit specifies a limit on the number of host file descriptors that can be open simultaneously by the sentry and gofer. It applies separately to each.</summary>
    public long FDLimit;

    /// <summary>DCache sets the global dirent cache size. If negative, per-mount caches are used.</summary>
    public long DCache;

    /// <summary>IOUring enables support for the IO_URING API calls to perform asynchronous I/O operations.</summary>
    public bool IOUring;

    /// <summary>Landlock controls whether the Landlock syscalls are available. See LandlockMode.</summary>
    public LandlockMode Landlock;

    /// <summary>DirectFS sets up the sandbox to directly access/mutate the filesystem from the sentry. Sentry runs with escalated privileges. Gofer process still exists, but is mostly idle. Not supported in rootless mode.</summary>
    public bool DirectFS;

    /// <summary>AppHugePages enables support for application huge pages.</summary>
    public bool AppHugePages;

    /// <summary>NVProxy enables support for Nvidia GPUs.</summary>
    public bool NVProxy;

    /// <summary>NVProxyDocker is deprecated. Please use nvidia-container-runtime or `docker run --gpus` directly. For backward compatibility, this has the effect of injecting nvidia-container-runtime-hook as a prestart hook.</summary>
    public bool NVProxyDocker;

    /// <summary>NVProxyDriverVersion is the version of the NVIDIA driver ABI to use. If empty, it is autodetected from the installed NVIDIA driver. It can also be set to the special value "latest" to force the use of the latest supported NVIDIA driver ABI.</summary>
    public string NVProxyDriverVersion = "";

    /// <summary>NVProxyAllowUnsupportedCapabilities is a comma-separated list of driver capabilities that are allowed to be requested by the container.</summary>
    public string NVProxyAllowedDriverCapabilities = "";

    /// <summary>NVProxyAllowUnsupportedDriver allows nvproxy to be initialized with an unsupported driver version.</summary>
    public bool NVProxyAllowUnsupportedDriver;

    /// <summary>TPUProxy enables support for TPUs.</summary>
    public bool TPUProxy;

    /// <summary>RDMAProxy enables RDMA support for containers with /dev/infiniband/uverbs* devices. It currently gates only the RDMA device sysfs topology; the verbs device proxy that makes it usable is still in development.</summary>
    public bool RDMAProxy;

    /// <summary>TestOnlyAllowRunAsCurrentUserWithoutChroot should only be used in tests. It allows runsc to start the sandbox process as the current user, and without chrooting the sandbox process. This can be necessary in test environments that have limited capabilities. When disabling chroot, the container root path should not have a symlink.</summary>
    public bool TestOnlyAllowRunAsCurrentUserWithoutChroot;

    /// <summary>TestOnlyTestNameEnv should only be used in tests. It looks up for the test name in the container environment variables and adds it to the debug log file name. This is done to help identify the log with the test when multiple tests are run in parallel, since there is no way to pass parameters to the runtime from docker.</summary>
    public string TestOnlyTestNameEnv = "";

    /// <summary>TestOnlyAFSSyscallPanic should only be used in tests. It enables the alternate behaviour for afs_syscall to trigger a Go-runtime panic upon being called. This is useful for tests exercising gVisor panic-reporting.</summary>
    public bool TestOnlyAFSSyscallPanic;

    /// <summary>ReproduceNAT, when true, tells runsc to scrape the host network namespace's NAT iptables and reproduce it inside the sandbox.</summary>
    public bool ReproduceNAT;

    /// <summary>ReproduceNftables attempts to scrape nftables routing rules if present, and reproduce them in the sandbox.</summary>
    public bool ReproduceNftables;

    /// <summary>Indicates whether open network connections and open unix domain sockets should be disconnected upon save."</summary>
    public bool NetDisconnectOk;

    /// <summary>TestOnlyAutosaveImagePath if not empty enables auto save for syscall tests and stores the directory path to the saved state file.</summary>
    public string TestOnlyAutosaveImagePath = "";

    /// <summary>TestOnlyAutosaveResume indicates save resume for syscall tests.</summary>
    public bool TestOnlyAutosaveResume;

    /// <summary>RestoreSpecValidation indicates the level of spec validation to be performed during restore.</summary>
    public RestoreSpecValidationPolicy RestoreSpecValidation;

    /// <summary>GVisorMarkerFile enables the /proc/gvisor/kernel_is_gvisor marker file.</summary>
    public bool GVisorMarkerFile;

    /// <summary>OverrideProcs is a comma-separated list of proc files to override with stubs.</summary>
    public string OverrideProcs = "";

    /// <summary>SystrapDisableSyscallPatching disables syscall patching in Systrap.</summary>
    public bool SystrapDisableSyscallPatching;

    /// <summary>SystrapDisableFastPath disables the Systrap fast path entirely.</summary>
    public bool SystrapDisableFastPath;

    /// <summary>Nftables enables support for nftables to be used instead of iptables.</summary>
    public bool Nftables;

    /// <summary>AllowSUID causes ID elevation to be allowed when execving into executables with the SUID/SGID bits set.</summary>
    public bool AllowSUID;

    /// <summary>UseCPUNums causes the sentry to use KVM CPU numbers as CPU numbers in the sentry. This is necessary to support features like rseq.</summary>
    public bool UseCPUNums;

    /// <summary>PauseExternalNetworking indicates whether external networking should be disabled on sandbox start. This is only supported with sandbox networking and can be unpaused manually.</summary>
    public bool PauseExternalNetworking;

    /// <summary>AllowConnectedOnSave allows network connections to stay established on save.</summary>
    public bool AllowConnectedOnSave;

    /// <summary>StateEngine selects the state serialization engine used when saving checkpoints.</summary>
    public StateEnginePolicy StateEngine;

    /// <summary>AllowRootfsTarAnnotation indicates whether the rootfs tar annotation should be allowed.</summary>
    public bool AllowRootfsTarAnnotation;

    /// <summary>ControlRPCStopTimeout is the grace period given to in-flight RPCs on the sandbox control (urpc) socket when the sandbox is shutting down. New RPCs are rejected immediately, but ongoing RPCs are allowed to run to completion. After the timeout elapses, idle client connections are closed and connections still processing an RPC are marked to be closed once their current RPC finishes. Setting this to 0 closes idle clients immediately.</summary>
    public long ControlRPCStopTimeout;

    /// <summary>SharedRootDir is the directory used for state shared across sandboxes regardless of their runtime root directory (e.g. the null gofer network namespace bind mount). If empty, RootDir is used. Access to SharedRootDir grants the ability to identify sandboxes, but not to control them.</summary>
    public string SharedRootDir = "";

    // The flag fields in Go struct order.
    private static readonly FieldFlag[] s_fields =
    [
            new("root", "RootDir", c => c.RootDir, (c, v) => c.RootDir = (string)v!),
            new("traceback", "Traceback", c => c.Traceback, (c, v) => c.Traceback = (string)v!),
            new("debug", "Debug", c => c.Debug ? "true" : "false", (c, v) => c.Debug = (bool)v!),
            new("log", "LogFilename", c => c.LogFilename, (c, v) => c.LogFilename = (string)v!),
            new("log-format", "LogFormat", c => c.LogFormat, (c, v) => c.LogFormat = (string)v!),
            new("debug-log", "DebugLog", c => c.DebugLog, (c, v) => c.DebugLog = (string)v!),
            new("debug-to-user-log", "DebugToUserLog", c => c.DebugToUserLog ? "true" : "false", (c, v) => c.DebugToUserLog = (bool)v!),
            new("debug-command", "DebugCommand", c => c.DebugCommand, (c, v) => c.DebugCommand = (string)v!),
            new("panic-log", "PanicLog", c => c.PanicLog, (c, v) => c.PanicLog = (string)v!),
            new("coverage-report", "CoverageReport", c => c.CoverageReport, (c, v) => c.CoverageReport = (string)v!),
            new("debug-log-format", "DebugLogFormat", c => c.DebugLogFormat, (c, v) => c.DebugLogFormat = (string)v!),
            new("file-access", "FileAccess", c => c.FileAccess.String(), (c, v) => c.FileAccess = (FileAccessType)v!),
            new("file-access-mounts", "FileAccessMounts", c => c.FileAccessMounts.String(), (c, v) => c.FileAccessMounts = (FileAccessType)v!),
            new("overlay", "Overlay", c => c.Overlay ? "true" : "false", (c, v) => c.Overlay = (bool)v!),
            new("overlay2", "Overlay2", c => c.Overlay2.String(), (c, v) => c.Overlay2 = (Overlay2)v!),
            new("tar-timestamp-resolution", "TarTimestampResolution", c => c.TarTimestampResolution.String(), (c, v) => c.TarTimestampResolution = (TarTimestampResolution)v!),
            new("fsgofer-host-uds", "FSGoferHostUDS", c => c.FSGoferHostUDS ? "true" : "false", (c, v) => c.FSGoferHostUDS = (bool)v!),
            new("host-uds", "HostUDS", c => c.HostUDS.String(), (c, v) => c.HostUDS = (HostUDS)v!),
            new("host-fifo", "HostFifo", c => c.HostFifo.String(), (c, v) => c.HostFifo = (HostFifo)v!),
            new("character-device-policy", "CharacterDevicePolicy", c => c.CharacterDevicePolicy.String(), (c, v) => c.CharacterDevicePolicy = (CharacterDevicePolicy)v!),
            new("inode-numbers", "InodeNumbers", c => c.InodeNumbers.String(), (c, v) => c.InodeNumbers = (InodeNumbers)v!),
            new("host-settings", "HostSettings", c => c.HostSettings.String(), (c, v) => c.HostSettings = (HostSettingsPolicy)v!),
            new("network", "Network", c => c.Network.String(), (c, v) => c.Network = (NetworkType)v!),
            new("gofer-network-namespace", "GoferNetworkNamespace", c => c.GoferNetworkNamespace.String(), (c, v) => c.GoferNetworkNamespace = (GoferNetworkNamespace)v!),
            new("net-raw", "EnableRaw", c => c.EnableRaw ? "true" : "false", (c, v) => c.EnableRaw = (bool)v!),
            new("allow-packet-socket-write", "AllowPacketEndpointWrite", c => c.AllowPacketEndpointWrite ? "true" : "false", (c, v) => c.AllowPacketEndpointWrite = (bool)v!),
            new("allow-live-tcp-migration", "AllowLiveTCPMigration", c => c.AllowLiveTCPMigration ? "true" : "false", (c, v) => c.AllowLiveTCPMigration = (bool)v!),
            new("signal-unkillable-policy", "SignalUnkillablePolicy", c => c.SignalUnkillablePolicy.String(), (c, v) => c.SignalUnkillablePolicy = (SignalUnkillablePolicy)v!),
            new("gso", "HostGSO", c => c.HostGSO ? "true" : "false", (c, v) => c.HostGSO = (bool)v!),
            new("software-gso", "GVisorGSO", c => c.GVisorGSO ? "true" : "false", (c, v) => c.GVisorGSO = (bool)v!),
            new("gvisor-gro", "GVisorGRO", c => c.GVisorGRO ? "true" : "false", (c, v) => c.GVisorGRO = (bool)v!),
            new("tcp-delayed-ack", "TCPDelayedACK", c => c.TCPDelayedACK.String(), (c, v) => c.TCPDelayedACK = (TCPDelayedACK)v!),
            new("tx-checksum-offload", "TXChecksumOffload", c => c.TXChecksumOffload ? "true" : "false", (c, v) => c.TXChecksumOffload = (bool)v!),
            new("rx-checksum-offload", "RXChecksumOffload", c => c.RXChecksumOffload ? "true" : "false", (c, v) => c.RXChecksumOffload = (bool)v!),
            new("qdisc", "QDisc", c => c.QDisc.String(), (c, v) => c.QDisc = (QueueingDiscipline)v!),
            new("qdisc-tbf-rate", "TBFRate", c => c.TBFRate.ToString(CultureInfo.InvariantCulture), (c, v) => c.TBFRate = (ulong)v!),
            new("qdisc-tbf-burst", "TBFBurst", c => c.TBFBurst.ToString(CultureInfo.InvariantCulture), (c, v) => c.TBFBurst = (ulong)v!),
            new("log-packets", "LogPackets", c => c.LogPackets ? "true" : "false", (c, v) => c.LogPackets = (bool)v!),
            new("pcap-log", "PCAP", c => c.PCAP, (c, v) => c.PCAP = (string)v!),
            new("netgofer", "Netgofer", c => c.Netgofer.String(), (c, v) => c.Netgofer = (NetgoferMode)v!),
            new("network-proxy-path", "NetworkProxyPath", c => c.NetworkProxyPath, (c, v) => c.NetworkProxyPath = (string)v!),
            new("platform", "Platform", c => c.Platform, (c, v) => c.Platform = (string)v!),
            new("platform_device_path", "PlatformDevicePath", c => c.PlatformDevicePath, (c, v) => c.PlatformDevicePath = (string)v!),
            new("metric-server", "MetricServer", c => c.MetricServer, (c, v) => c.MetricServer = (string)v!),
            new("sidecar-release-enforcement-policy", "SidecarReleaseEnforcementPolicy", c => c.SidecarReleaseEnforcementPolicy.String(), (c, v) => c.SidecarReleaseEnforcementPolicy = (SidecarReleasePolicy)v!),
            new("sandbox-creation-cpu-policy", "SandboxCreationCPUPolicy", c => c.SandboxCreationCPUPolicy.String(), (c, v) => c.SandboxCreationCPUPolicy = (SandboxCPUPolicy)v!),
            new("sandbox-lifecycle-cpu-policy", "SandboxLifecycleCPUPolicy", c => c.SandboxLifecycleCPUPolicy.String(), (c, v) => c.SandboxLifecycleCPUPolicy = (SandboxCPUPolicy)v!),
            new("final-metrics-log", "FinalMetricsLog", c => c.FinalMetricsLog, (c, v) => c.FinalMetricsLog = (string)v!),
            new("boot-times-log", "BootTimesLog", c => c.BootTimesLog, (c, v) => c.BootTimesLog = (string)v!),
            new("profiling-metrics", "ProfilingMetrics", c => c.ProfilingMetrics, (c, v) => c.ProfilingMetrics = (string)v!),
            new("profiling-metrics-log", "ProfilingMetricsLog", c => c.ProfilingMetricsLog, (c, v) => c.ProfilingMetricsLog = (string)v!),
            new("profiling-metrics-rate-us", "ProfilingMetricsRate", c => c.ProfilingMetricsRate.ToString(CultureInfo.InvariantCulture), (c, v) => c.ProfilingMetricsRate = (long)v!),
            new("strace", "Strace", c => c.Strace ? "true" : "false", (c, v) => c.Strace = (bool)v!),
            new("strace-syscalls", "StraceSyscalls", c => c.StraceSyscalls, (c, v) => c.StraceSyscalls = (string)v!),
            new("strace-log-size", "StraceLogSize", c => c.StraceLogSize.ToString(CultureInfo.InvariantCulture), (c, v) => c.StraceLogSize = (ulong)v!),
            new("strace-event", "StraceEvent", c => c.StraceEvent ? "true" : "false", (c, v) => c.StraceEvent = (bool)v!),
            new("enable-core-tags", "EnableCoreTags", c => c.EnableCoreTags ? "true" : "false", (c, v) => c.EnableCoreTags = (bool)v!),
            new("watchdog-action", "WatchdogAction", c => c.WatchdogAction, (c, v) => c.WatchdogAction = (string)v!),
            new("panic-signal", "PanicSignal", c => c.PanicSignal.ToString(CultureInfo.InvariantCulture), (c, v) => c.PanicSignal = (long)v!),
            new("dump-goroutines-signal", "DumpGoroutinesSignal", c => c.DumpGoroutinesSignal.ToString(CultureInfo.InvariantCulture), (c, v) => c.DumpGoroutinesSignal = (long)v!),
            new("profile", "ProfileEnable", c => c.ProfileEnable ? "true" : "false", (c, v) => c.ProfileEnable = (bool)v!),
            new("profile-block", "ProfileBlock", c => c.ProfileBlock, (c, v) => c.ProfileBlock = (string)v!),
            new("profile-cpu", "ProfileCPU", c => c.ProfileCPU, (c, v) => c.ProfileCPU = (string)v!),
            new("profile-gc-interval", "ProfileGCInterval", c => new Duration(c.ProfileGCInterval).ToString(), (c, v) => c.ProfileGCInterval = (long)v!),
            new("profile-heap", "ProfileHeap", c => c.ProfileHeap, (c, v) => c.ProfileHeap = (string)v!),
            new("profile-heap-rate", "ProfileHeapRate", c => c.ProfileHeapRate.ToString(CultureInfo.InvariantCulture), (c, v) => c.ProfileHeapRate = (long)v!),
            new("profile-mutex", "ProfileMutex", c => c.ProfileMutex, (c, v) => c.ProfileMutex = (string)v!),
            new("trace", "TraceFile", c => c.TraceFile, (c, v) => c.TraceFile = (string)v!),
            new("num-network-channels", "NumNetworkChannels", c => c.NumNetworkChannels.ToString(CultureInfo.InvariantCulture), (c, v) => c.NumNetworkChannels = (long)v!),
            new("network-processors-per-channel", "NetworkProcessorsPerChannel", c => c.NetworkProcessorsPerChannel.ToString(CultureInfo.InvariantCulture), (c, v) => c.NetworkProcessorsPerChannel = (long)v!),
            new("rootless", "Rootless", c => c.Rootless ? "true" : "false", (c, v) => c.Rootless = (bool)v!),
            new("alsologtostderr", "AlsoLogToStderr", c => c.AlsoLogToStderr ? "true" : "false", (c, v) => c.AlsoLogToStderr = (bool)v!),
            new("ref-leak-mode", "ReferenceLeak", c => c.ReferenceLeak.String(), (c, v) => c.ReferenceLeak = (LeakMode)v!),
            new("cpu-num-from-quota", "CPUNumFromQuota", c => c.CPUNumFromQuota ? "true" : "false", (c, v) => c.CPUNumFromQuota = (bool)v!),
            new("allow-flag-override", "AllowFlagOverride", c => c.AllowFlagOverride ? "true" : "false", (c, v) => c.AllowFlagOverride = (bool)v!),
            new("oci-seccomp", "OCISeccomp", c => c.OCISeccomp ? "true" : "false", (c, v) => c.OCISeccomp = (bool)v!),
            new("ignore-cgroups", "IgnoreCgroups", c => c.IgnoreCgroups ? "true" : "false", (c, v) => c.IgnoreCgroups = (bool)v!),
            new("in-sandbox-cgroup", "InSandboxCgroup", c => c.InSandboxCgroup.String(), (c, v) => c.InSandboxCgroup = (InSandboxCgroupType)v!),
            new("systemd-cgroup", "SystemdCgroup", c => c.SystemdCgroup ? "true" : "false", (c, v) => c.SystemdCgroup = (bool)v!),
            new("pod-init-config", "PodInitConfig", c => c.PodInitConfig, (c, v) => c.PodInitConfig = (string)v!),
            new("EXPERIMENTAL-xdp", "XDP", c => c.XDP.String(), (c, v) => c.XDP = (XDP)v!),
            new("EXPERIMENTAL-xdp-need-wakeup", "AFXDPUseNeedWakeup", c => c.AFXDPUseNeedWakeup ? "true" : "false", (c, v) => c.AFXDPUseNeedWakeup = (bool)v!),
            new("fdlimit", "FDLimit", c => c.FDLimit.ToString(CultureInfo.InvariantCulture), (c, v) => c.FDLimit = (long)v!),
            new("dcache", "DCache", c => c.DCache.ToString(CultureInfo.InvariantCulture), (c, v) => c.DCache = (long)v!),
            new("iouring", "IOUring", c => c.IOUring ? "true" : "false", (c, v) => c.IOUring = (bool)v!),
            new("landlock", "Landlock", c => c.Landlock.String(), (c, v) => c.Landlock = (LandlockMode)v!),
            new("directfs", "DirectFS", c => c.DirectFS ? "true" : "false", (c, v) => c.DirectFS = (bool)v!),
            new("app-huge-pages", "AppHugePages", c => c.AppHugePages ? "true" : "false", (c, v) => c.AppHugePages = (bool)v!),
            new("nvproxy", "NVProxy", c => c.NVProxy ? "true" : "false", (c, v) => c.NVProxy = (bool)v!),
            new("nvproxy-docker", "NVProxyDocker", c => c.NVProxyDocker ? "true" : "false", (c, v) => c.NVProxyDocker = (bool)v!),
            new("nvproxy-driver-version", "NVProxyDriverVersion", c => c.NVProxyDriverVersion, (c, v) => c.NVProxyDriverVersion = (string)v!),
            new("nvproxy-allowed-driver-capabilities", "NVProxyAllowedDriverCapabilities", c => c.NVProxyAllowedDriverCapabilities, (c, v) => c.NVProxyAllowedDriverCapabilities = (string)v!),
            new("nvproxy-allow-unsupported-driver", "NVProxyAllowUnsupportedDriver", c => c.NVProxyAllowUnsupportedDriver ? "true" : "false", (c, v) => c.NVProxyAllowUnsupportedDriver = (bool)v!),
            new("tpuproxy", "TPUProxy", c => c.TPUProxy ? "true" : "false", (c, v) => c.TPUProxy = (bool)v!),
            new("rdmaproxy", "RDMAProxy", c => c.RDMAProxy ? "true" : "false", (c, v) => c.RDMAProxy = (bool)v!),
            new("TESTONLY-unsafe-nonroot", "TestOnlyAllowRunAsCurrentUserWithoutChroot", c => c.TestOnlyAllowRunAsCurrentUserWithoutChroot ? "true" : "false", (c, v) => c.TestOnlyAllowRunAsCurrentUserWithoutChroot = (bool)v!),
            new("TESTONLY-test-name-env", "TestOnlyTestNameEnv", c => c.TestOnlyTestNameEnv, (c, v) => c.TestOnlyTestNameEnv = (string)v!),
            new("TESTONLY-afs-syscall-panic", "TestOnlyAFSSyscallPanic", c => c.TestOnlyAFSSyscallPanic ? "true" : "false", (c, v) => c.TestOnlyAFSSyscallPanic = (bool)v!),
            new("reproduce-nat", "ReproduceNAT", c => c.ReproduceNAT ? "true" : "false", (c, v) => c.ReproduceNAT = (bool)v!),
            new("reproduce-nftables", "ReproduceNftables", c => c.ReproduceNftables ? "true" : "false", (c, v) => c.ReproduceNftables = (bool)v!),
            new("net-disconnect-ok", "NetDisconnectOk", c => c.NetDisconnectOk ? "true" : "false", (c, v) => c.NetDisconnectOk = (bool)v!),
            new("TESTONLY-autosave-image-path", "TestOnlyAutosaveImagePath", c => c.TestOnlyAutosaveImagePath, (c, v) => c.TestOnlyAutosaveImagePath = (string)v!),
            new("TESTONLY-autosave-resume", "TestOnlyAutosaveResume", c => c.TestOnlyAutosaveResume ? "true" : "false", (c, v) => c.TestOnlyAutosaveResume = (bool)v!),
            new("restore-spec-validation", "RestoreSpecValidation", c => c.RestoreSpecValidation.String(), (c, v) => c.RestoreSpecValidation = (RestoreSpecValidationPolicy)v!),
            new("gvisor-marker-file", "GVisorMarkerFile", c => c.GVisorMarkerFile ? "true" : "false", (c, v) => c.GVisorMarkerFile = (bool)v!),
            new("override-procs", "OverrideProcs", c => c.OverrideProcs, (c, v) => c.OverrideProcs = (string)v!),
            new("systrap-disable-syscall-patching", "SystrapDisableSyscallPatching", c => c.SystrapDisableSyscallPatching ? "true" : "false", (c, v) => c.SystrapDisableSyscallPatching = (bool)v!),
            new("systrap-disable-fast-path", "SystrapDisableFastPath", c => c.SystrapDisableFastPath ? "true" : "false", (c, v) => c.SystrapDisableFastPath = (bool)v!),
            new("TESTONLY-nftables", "Nftables", c => c.Nftables ? "true" : "false", (c, v) => c.Nftables = (bool)v!),
            new("allow-suid", "AllowSUID", c => c.AllowSUID ? "true" : "false", (c, v) => c.AllowSUID = (bool)v!),
            new("kvm-use-cpu-nums", "UseCPUNums", c => c.UseCPUNums ? "true" : "false", (c, v) => c.UseCPUNums = (bool)v!),
            new("pause-external-networking", "PauseExternalNetworking", c => c.PauseExternalNetworking ? "true" : "false", (c, v) => c.PauseExternalNetworking = (bool)v!),
            new("allow-connected-on-save", "AllowConnectedOnSave", c => c.AllowConnectedOnSave ? "true" : "false", (c, v) => c.AllowConnectedOnSave = (bool)v!),
            new("state-engine", "StateEngine", c => c.StateEngine.String(), (c, v) => c.StateEngine = (StateEnginePolicy)v!),
            new("allow-rootfs-tar-annotation", "AllowRootfsTarAnnotation", c => c.AllowRootfsTarAnnotation ? "true" : "false", (c, v) => c.AllowRootfsTarAnnotation = (bool)v!),
            new("control-rpc-stop-timeout", "ControlRPCStopTimeout", c => new Duration(c.ControlRPCStopTimeout).ToString(), (c, v) => c.ControlRPCStopTimeout = (long)v!),
            new("shared-root", "SharedRootDir", c => c.SharedRootDir, (c, v) => c.SharedRootDir = (string)v!),
    ];

    /// <summary>Registers the flags that populate a Config.</summary>
    public static void RegisterFlags(FlagSet flagSet)
    {
        // Although these flags are not part of the OCI spec, they are used by
        // Docker, and thus should not be changed.
        flagSet.String("root", "", "root directory for storage of container state, defaults are $" + XdgRuntimeDirEnvVar + "/runsc, " + DefaultRootDirPath + ".");
        flagSet.String("log", "", "file path where internal debug information is written, default is stdout.");
        flagSet.String("log-format", "text", "log format: text (default), json, or json-k8s.");
        flagSet.Bool(FlagNameDebug, false, "enable debug logging.");
        flagSet.Bool("systemd-cgroup", false, "EXPERIMENTAL. Use systemd for cgroups.");

        // These flags are unique to runsc, and are used to configure parts of the
        // system that are not covered by the runtime spec.

        // Debugging flags.
        flagSet.String("debug-log", "", "additional location for logs. If it ends with '/', log files are created inside the directory with default names. The following variables are available: %TIMESTAMP%, %COMMAND%.");
        flagSet.String(FlagNameDebugCommand, "", @"comma-separated list of commands to be debugged if --debug-log is also set. Empty means debug all. ""!"" negates the expression. E.g. ""create,start"" or ""!boot,events""");
        flagSet.String("panic-log", "", "file path where panic reports and other Go's runtime messages are written.");
        flagSet.String("coverage-report", "", "file path where Go coverage reports are written. Reports will only be generated if runsc is built with --collect_code_coverage and --instrumentation_filter Bazel flags.");
        flagSet.Bool("log-packets", false, "enable network packet logging.");
        flagSet.String("pcap-log", "", "location of PCAP log file.");
        flagSet.String("debug-log-format", "text", "log format: text (default), json, or json-k8s.");
        flagSet.Bool(FlagNameDebugToUserLog, false, "also emit Sentry logs to user-visible logs");
        // Only register -alsologtostderr flag if it is not already defined on this flagSet.
        if (flagSet.Lookup("alsologtostderr") is null)
        {
            flagSet.Bool("alsologtostderr", false, "send log messages to stderr.");
        }
        flagSet.Bool(FlagNameAllowFlagOverride, false, "allow OCI annotations (dev.gvisor.flag.<name>) to override flags for debugging.");
        flagSet.String("traceback", "system", "golang runtime's traceback level");

        // Metrics flags.
        flagSet.String("metric-server", "", "if set, export metrics on this address. This may either be 1) 'addr:port' to export metrics on a specific network interface address, 2) ':port' for exporting metrics on all interfaces, or 3) an absolute path to a Unix Domain Socket. The substring '%RUNTIME_ROOT%' will be replaced by the root directory. This flag must be specified in both `runsc metric-server` and `runsc create`, and their values must match.");
        flagSet.String("final-metrics-log", "", "if set, write all metric data to this file upon sandbox termination");
        flagSet.String("boot-times-log", "", "if set, write the startup timeline of the sandbox to this file as JSON when the sandbox starts");
        flagSet.String("profiling-metrics", "", "comma separated list of metric names which are going to be written to the profiling-metrics-log file from within the sentry in CSV format. profiling-metrics will be snapshotted at a rate specified by profiling-metrics-rate-us. Requires profiling-metrics-log to be set. (DO NOT USE IN PRODUCTION).");
        flagSet.String("profiling-metrics-log", "", "file name to use for profiling-metrics output; use the special value '-' to write to the user-visible logs. (DO NOT USE IN PRODUCTION)");
        flagSet.Int("profiling-metrics-rate-us", 1000, "the target rate (in microseconds) at which profiling metrics will be snapshotted.");

        // Debugging flags: strace related
        flagSet.Bool(FlagNameStrace, false, "enable strace.");
        flagSet.String(FlagNameStraceSyscalls, "", "comma-separated list of syscalls to trace. If --strace is true and this list is empty, then all syscalls will be traced.");
        flagSet.Uint(FlagNameStraceLogSize, 1024, "default size (in bytes) to log data argument blobs.");
        flagSet.Bool("strace-event", false, "send strace to event.");

        // Flags that control sandbox runtime behavior.
        flagSet.String("platform", "systrap", "specifies which platform to use: systrap (default), ptrace, kvm, auto. auto picks the best platform usable on the host.");
        flagSet.String("platform_device_path", "", "path to a platform-specific device file (e.g. /dev/kvm for KVM platform), or comma-separated platform=path pairs (e.g. kvm=/dev/kvm2) that apply only to the named platforms. If unset, will use a sane platform-specific default. --platform=auto accepts only platform=path pairs.");
        flagSet.String("watchdog-action", "log", "sets what action the watchdog takes when triggered: log (default), panic.");
        flagSet.Int("panic-signal", -1, "register signal handling that panics. Usually set to SIGUSR2(12) to troubleshoot hangs. -1 disables it.");
        flagSet.Int("dump-goroutines-signal", -1, "register signal handling that dumps all goroutine stacks. -1 disables it.");
        flagSet.Bool("profile", false, "prepares the sandbox to use Golang profiler. Note that enabling profiler loosens the seccomp protection added to the sandbox (DO NOT USE IN PRODUCTION).");
        flagSet.String("profile-block", "", "collects a block profile to this file path for the duration of the container execution. Requires -profile=true.");
        flagSet.String("profile-cpu", "", "collects a CPU profile to this file path for the duration of the container execution. Requires -profile=true.");
        flagSet.Duration("profile-gc-interval", 0, "forces a garbage collection cycle every this duration while another type of time-based profiling is enabled. Requires -profile=true.");
        flagSet.String("profile-heap", "", "collects a heap profile to this file path for the duration of the container execution. Requires -profile=true.");
        flagSet.Int("profile-heap-rate", 0, "sets the Sentry heap sampling interval in bytes; 0 keeps the Go runtime default, 1 records every allocation. Requires -profile=true.");
        flagSet.String("profile-mutex", "", "collects a mutex profile to this file path for the duration of the container execution. Requires -profile=true.");
        flagSet.String("trace", "", "collects a Go runtime execution trace to this file path for the duration of the container execution.");
        flagSet.Bool("rootless", false, "it allows the sandbox to be started with a user that is not root. Sandbox and Gofer processes may run with same privileges as current user.");
        flagSet.Var(Val(LeakMode.NoLeakChecking, ConfigText.Set, static x => x.String()), "ref-leak-mode", "sets reference leak check mode: disabled (default), log-names, log-traces.");
        flagSet.Bool("cpu-num-from-quota", true, "set cpu number to cpu quota (least integer greater or equal to quota value, but not less than 2)");
        flagSet.Bool(FlagNameOCISeccomp, true, "Enables loading OCI seccomp filters inside the sandbox.");
        flagSet.Bool("enable-core-tags", false, "enables core tagging. Requires host linux kernel >= 5.14.");
        flagSet.Var(Val(SignalUnkillablePolicy.None, ConfigText.Set, static x => x.String()), "signal-unkillable-policy", "controls protection of PID namespace init processes from signals under Linux SIGNAL_UNKILLABLE semantics: none (default) or linux.");
        flagSet.String("pod-init-config", "", "path to configuration file with additional steps to take during pod creation.");
        flagSet.Var(Val(HostSettingsPolicy.Check, ConfigText.Set, static x => x.String()), "host-settings", "how to handle non-optimal host kernel settings: check (default, advisory-only), ignore (do not check), adjust (best-effort auto-adjustment), or enforce (auto-adjustment must succeed).");
        flagSet.Var(Val(SidecarReleasePolicy.IfReleaseBuild, ConfigText.Set, static x => x.String()), "sidecar-release-enforcement-policy", "when spawned sidecar binaries must match runsc's release: NEVER, ALWAYS, or IF_RELEASE_BUILD. May be overridden by setting GVISOR_ENFORCE_RELEASE=SKIP as env var.");
        flagSet.Var(Val(SandboxCPUPolicy.DefaultCreation, ConfigText.Set, static x => x.String()), "sandbox-creation-cpu-policy", "CPU limit applied during sandbox creation and initialization, until the application starts. Takes the same values, and applies under the same conditions, as --sandbox-lifecycle-cpu-policy. Note that pre-cgroup-setup sandbox creation steps are not CPU-limited regardless of this flag's value. If you need to limit end-to-end sandbox creation, run gVisor in a CPU-limited cgroup.");
        flagSet.Var(Val(SandboxCPUPolicy.DefaultLifecycle, ConfigText.Set, static x => x.String()), "sandbox-lifecycle-cpu-policy", "CPU limit of non-creation sandbox lifecycle operations: checkpoint, restore, and teardown (while the application is not running). Values: 'uncapped', '<N>m' (thousandths of a CPU, e.g. 2500m), '<N>x' (multiple of the OCI spec limit, e.g. 3.5x), or 'max(<value>,...)' for the largest of several values. 1x naturally means the OCI-spec-provided limit, and the limit never goes below it. Only applies when the OCI spec sets a CPU quota (`linux.resources.cpu.quota`, or `cpu.max` in `linux.resources.unified`), and only when `runsc` creates the sandbox cgroup itself; never to pods or pre-existing cgroups.");
        flagSet.Var(Val(RestoreSpecValidationPolicy.Enforce, ConfigText.Set, static x => x.String()), "restore-spec-validation", "how to handle spec validation during restore.");
        flagSet.Bool("systrap-disable-syscall-patching", false, "disables syscall patching when using the Systrap platform. May be necessary to use in case the workload uses the GS register, or uses ptrace within gVisor. Has significant performance implications and is only recommended when the sandbox is known to run otherwise-incompatible workloads. Only relevant for x86.");
        flagSet.Bool("systrap-disable-fast-path", false, "unconditionally disables the Systrap fast path.");
        flagSet.Bool("allow-suid", false, "allows ID elevation when executing binaries with the SUID/SGID bits set. The OCI --no-new-privileges flag continues to prevent ID elevation even when this flag is true.");
        flagSet.Bool("kvm-use-cpu-nums", false, "on KVM use vCPU numbers as CPU numbers in the sentry. This is necessary to support features like rseq.");
        flagSet.Bool("allow-rootfs-tar-annotation", false, "allows the rootfs tar annotation to be set.");
        flagSet.Duration("control-rpc-stop-timeout", 15_000_000_000L, "grace period given to in-flight RPCs on the sandbox control socket when the sandbox is shutting down. Once this timeout elapses, client connections are closed, and connections still processing an RPC are closed when their current RPC finishes. Set to 0 to close idle clients immediately.");
        flagSet.String("shared-root", "", "directory for storage of state shared across sandboxes on the system. Defaults to the value of --root. Point this at a shared system-wide directory if --root is not reused across sandboxes. Access to --shared-root allows identification of running sandboxes, but not control over them.");

        // Flags that control sandbox runtime behavior: MM related.
        flagSet.Bool("app-huge-pages", true, "enable use of huge pages for application memory; requires /sys/kernel/mm/transparent_hugepage/shmem_enabled = advise");

        // Flags that control sandbox runtime behavior: FS related.
        flagSet.Var(Val(FileAccessType.Exclusive, ConfigText.Set, static x => x.String()), "file-access", "specifies which filesystem validation to use for the root mount: exclusive (default), shared.");
        flagSet.Var(Val(FileAccessType.Shared, ConfigText.Set, static x => x.String()), "file-access-mounts", "specifies which filesystem validation to use for volumes other than the root mount: shared (default), exclusive.");
        flagSet.Bool("overlay", false, "DEPRECATED: use --overlay2=all:memory to achieve the same effect");
        flagSet.Var(Val(Overlay2.Default, ConfigText.Set, static x => x.String()), FlagNameOverlay2, "wrap mounts with overlayfs. Format is\n* 'none' to turn overlay mode off\n* {mount}:{medium}[,size={size}], where\n    'mount' can be 'root' or 'all'\n    'medium' can be 'memory', 'self' or 'dir=/abs/dir/path' in which filestore will be created\n    'size' optional parameter overrides default overlay upper layer size\n");
        flagSet.Var(Val(TarTimestampResolution.Seconds, ConfigText.Set, static x => x.String()), "tar-timestamp-resolution", "resolution of modification times in tar archives of overlay upper layers and filesystem checkpoints. 'nanoseconds' adds about 1 KiB per tar entry. Values: seconds|nanoseconds, default: seconds");
        flagSet.Var(Val(HostUDS.None, ConfigText.Set, static x => x.String()), FlagNameHostUDS, "controls permission to access host Unix-domain sockets. Values: none|open|create|all, default: none");
        flagSet.Var(Val(HostFifo.None, ConfigText.Set, static x => x.String()), "host-fifo", "controls permission to access host FIFOs (or named pipes). Values: none|open, default: none");
        flagSet.Var(Val(CharacterDevicePolicy.EmulatedOnly, ConfigText.Set, static x => x.String()), "character-device-policy", "controls how character device files on gofer mounts (rootfs and bind mounts) are handled. 'emulated-only' serves devices implemented by the sentry and fails opens of other devices with ENXIO (default and more secure); 'prefer-emulated' serves sentry-implemented devices from the sentry and opens the rest through the host; 'passthrough' opens all of them through the host. Values: emulated-only|prefer-emulated|passthrough, default: emulated-only");
        flagSet.Var(Val(InodeNumbers.Passthrough, ConfigText.Set, static x => x.String()), "inode-numbers", "controls inode numbers on gofer mounts: 'passthrough' reports host inode numbers; 'virtual' assigns sandbox-private sequential numbers, which costs memory per file seen and a stat(2) per getdents(2) entry. Values: passthrough|virtual, default: passthrough");
        flagSet.Bool("gvisor-marker-file", false, "enable the presence of the /proc/gvisor/kernel_is_gvisor file that can be used by applications to detect that gVisor is in use");
        flagSet.String("override-procs", "", "comma-separated list of proc files to override with stubs (e.g. kallsyms)");

        flagSet.Bool("ignore-cgroups", false, "don't configure cgroups.");
        flagSet.Var(Val(InSandboxCgroupType.V1, ConfigText.Set, static x => x.String()), FlagNameInSandboxCgroup, "cgroup setup to use inside the sandbox: v1 (default), v2.");
        flagSet.Int("fdlimit", -1, "Specifies a limit on the number of host file descriptors that can be open. Applies separately to the sentry and gofer. Note: each file in the sandbox holds more than one host FD open.");
        flagSet.Int("dcache", -1, "Set the global dentry cache size. This acts as a coarse-grained control on the number of host FDs simultaneously open by the sentry. If negative, per-mount caches are used.");
        flagSet.Bool("iouring", false, "TEST ONLY; Enables io_uring syscalls in the sentry. Support is experimental and very limited.");
        flagSet.Var(Val(LandlockMode.Disabled, ConfigText.Set, static x => x.String()), "landlock", "TEST ONLY; controls the Landlock syscalls: disabled (default) or enabled. With enabled, a task restricted by Landlock fails the filesystem operations that are not checked against its Landlock domain yet.");
        flagSet.Bool("directfs", true, "directly access the container filesystems from the sentry. Sentry runs with higher privileges.");
        flagSet.Bool("TESTONLY-nftables", false, "TEST ONLY; Enables nftables support in the sentry.");

        // Flags that control sandbox runtime behavior: network related.
        flagSet.Var(Val(NetworkType.Sandbox, ConfigText.Set, static x => x.String()), "network", "specifies which network to use: sandbox (default), host, none. Using network inside the sandbox is more secure because it's isolated from the host network.");
        flagSet.String(FlagNameNetworkProxyPath, "", "EXPERIMENTAL. Path of an external SOCK_SEQPACKET Unix domain socket to attach the sandbox's primary network interface to, instead of an AF_PACKET socket.");
        flagSet.Var(Val(NetgoferMode.Off, ConfigText.Set, static x => x.String()), FlagNameNetgofer, "EXPERIMENTAL. Mode for using netgofer (off|proxy|proxy-loopback, default: off).");
        flagSet.Var(Val(GoferNetworkNamespace.Null, ConfigText.Set, static x => x.String()), "gofer-network-namespace", "network namespace for gofers: null (default; an empty namespace shared by all gofers using the same --shared-root, which defaults to --root), new (a new empty namespace per gofer), host (the current namespace), or an absolute path to an existing namespace.");
        flagSet.Bool("net-raw", false, "enable raw sockets. When false, raw sockets are disabled by removing CAP_NET_RAW from containers (`runsc exec` will still be able to utilize raw sockets). Raw sockets allow malicious containers to craft packets and potentially attack the network.");
        flagSet.Bool("allow-packet-socket-write", false, "allow writes on AF_PACKET sockets. When false, writes on AF_PACKET sockets will fail. When turned on, untrusted workloads may potentially attack the network because of the ability to craft arbitrary packets.");
        flagSet.Bool("allow-live-tcp-migration", true, "allow TCP connection state to be migrated. If false, connected TCP endpoints will be terminated during save/restore.");
        flagSet.Bool("gso", true, "enable host segmentation offload if it is supported by a network device.");
        flagSet.Bool("software-gso", true, "enable gVisor segmentation offload when host offload can't be enabled.");
        flagSet.Bool("gvisor-gro", false, "enable gVisor generic receive offload");
        flagSet.Var(Val(TCPDelayedACK.Enabled, ConfigText.Set, static x => x.String()), "tcp-delayed-ack", "controls whether netstack TCP delays ACKs so that responses can carry them, like Linux. Values: enabled|disabled, default: enabled");
        flagSet.Bool("tx-checksum-offload", false, "enable TX checksum offload.");
        flagSet.Bool("rx-checksum-offload", true, "enable RX checksum offload.");
        flagSet.Var(Val(QueueingDiscipline.FIFO, ConfigText.Set, static x => x.String()), FlagNameQDisc, "specifies which queueing discipline to apply by default to the non loopback nics used by the sandbox.");
        flagSet.Uint64(FlagNameQDiscTBFRate, DefaultQDiscTBFRate, "egress rate limit in bytes/sec when --qdisc=tbf.");
        flagSet.Uint64(FlagNameQDiscTBFBurst, DefaultQDiscTBFBurst, "bucket depth in bytes when --qdisc=tbf.");
        flagSet.Int("num-network-channels", 1, "number of underlying channels(FDs) to use for network link endpoints.");
        flagSet.Int("network-processors-per-channel", 0, "number of goroutines in each channel for processng inbound packets. If 0, the link endpoint will divide GOMAXPROCS evenly among the number of channels specified by num-network-channels.");
        flagSet.Var(Val(default(XDP), ConfigText.Set, static x => x.String()), "EXPERIMENTAL-xdp", @"whether and how to use XDP. Can be one of: ""off"" (default), ""ns"", ""redirect:<device name>"", or ""tunnel:<device name>""");
        // TODO(b/240191988): Figure out whether this helps and remove it as a flag.
        flagSet.Bool("EXPERIMENTAL-xdp-need-wakeup", true, "EXPERIMENTAL. Use XDP_USE_NEED_WAKEUP with XDP sockets.");
        flagSet.Bool("reproduce-nat", false, "Scrape the host netns NAT table and reproduce it in the sandbox.");
        flagSet.Bool(FlagNameReproduceNFTables, false, "Attempt to scrape and reproduce nftable rules inside the sandbox. Overrides reproduce-nat when true.");
        flagSet.Bool(FlagNameNetDisconnectOK, true, "Indicates whether open network connections and open unix domain sockets should be disconnected upon save.");
        flagSet.Bool(FlagNamePauseExternalNetworking, false, "Start the sandbox with external networking disabled. Only supported when using the sandbox network type. The network can be unpaused manually after the sandbox is running.");
        flagSet.Bool(FlagNameAllowConnectedOnSave, false, "Allow network connections to stay established on save.");
        flagSet.Var(Val(StateEnginePolicy.Graph, ConfigText.Set, static x => x.String()), "state-engine", "selects the state serialization engine used when saving checkpoints: graph (default) or wire.");

        // Flags that control sandbox runtime behavior: accelerator related.
        flagSet.Bool("nvproxy", false, "LEGACY: enable support for Nvidia GPUs. GPU support gets automatically enabled if Nvidia devices are present in the OCI spec.");
        flagSet.Bool("nvproxy-docker", false, "LEGACY: Injects nvidia-container-runtime-hook as a prestart hook. Try to use nvidia-container-runtime or `docker run --gpus` instead. Or manually add nvidia-container-runtime-hook as a prestart hook and set up NVIDIA_VISIBLE_DEVICES container environment variable.");
        flagSet.String("nvproxy-driver-version", "", "NVIDIA driver ABI version to use. If empty, autodetect installed driver version. The special value 'latest' may also be used to use the latest ABI.");
        flagSet.Bool("nvproxy-allow-unsupported-driver", false, "allow nvproxy to be initialized with an unsupported driver version.");
        flagSet.String("nvproxy-allowed-driver-capabilities", "utility,compute", "Comma separated list of NVIDIA driver capabilities that are allowed to be requested by the container. If 'all' is specified here, it is resolved to all driver capabilities supported in nvproxy. If 'all' is requested by the container, it is resolved to this list.");
        flagSet.Bool("rdmaproxy", false, "WIP: enable RDMA support for containers with /dev/infiniband/uverbs* devices.");
        flagSet.Bool("tpuproxy", false, "LEGACY: enable support for TPU devices. TPU support gets automatically enabled if TPU devices are present in the OCI spec.");

        // Test flags, not to be used outside tests, ever.
        flagSet.Bool("TESTONLY-unsafe-nonroot", false, "TEST ONLY; do not ever use! This skips many security measures that isolate the host from the sandbox.");
        flagSet.String("TESTONLY-test-name-env", "", "TEST ONLY; do not ever use! Used for automated tests to improve logging.");
        flagSet.Bool("TESTONLY-afs-syscall-panic", false, "TEST ONLY; do not ever use! Used for tests exercising gVisor panic reporting.");
        flagSet.String("TESTONLY-autosave-image-path", "", "TEST ONLY; enable auto save for syscall tests and set path for state file.");
        flagSet.Bool("TESTONLY-autosave-resume", false, "TEST ONLY; enable auto save and resume for syscall tests and set path for state file.");

        RegisterDeprecatedFlags(flagSet);
    }

    // Go: explicitlySet. Null when the Config was not built from a FlagSet.
    private HashSet<string>? _explicitlySet;

    // Go: cliStateEngine.
    private StateEnginePolicy? _cliStateEngine;

    /// <summary>The --platform value that selects the best platform usable on the host.</summary>
    public const string PlatformAuto = "auto";

    /// <summary>CgoEnabled reports whether cgo is enabled; the port has no cgo.</summary>
    public const bool CgoEnabled = false;

    private const string FlagNameDebug = "debug";
    private const string FlagNameDebugCommand = "debug-command";
    private const string FlagNameDebugToUserLog = "debug-to-user-log";
    private const string FlagNameStrace = "strace";
    private const string FlagNameStraceSyscalls = "strace-syscalls";
    private const string FlagNameStraceLogSize = "strace-log-size";
    private const string FlagNameHostUDS = "host-uds";
    private const string FlagNameNetDisconnectOK = "net-disconnect-ok";
    private const string FlagNameReproduceNFTables = "reproduce-nftables";
    private const string FlagNameOCISeccomp = "oci-seccomp";
    private const string FlagNameOverlay2 = "overlay2";
    private const string FlagNameAllowFlagOverride = "allow-flag-override";
    private const string FlagNamePauseExternalNetworking = "pause-external-networking";
    private const string FlagNameAllowConnectedOnSave = "allow-connected-on-save";
    private const string FlagNameQDisc = "qdisc";
    private const string FlagNameQDiscTBFRate = "qdisc-tbf-rate";
    private const string FlagNameQDiscTBFBurst = "qdisc-tbf-burst";
    private const string FlagNameInSandboxCgroup = "in-sandbox-cgroup";
    private const string FlagNameNetworkProxyPath = "network-proxy-path";
    private const string FlagNameNetgofer = "netgofer";

    private const ulong MaxQDiscTBFBurst = (1UL << 32) - 1;
    private const ulong DefaultQDiscTBFRate = 0;
    private const ulong DefaultQDiscTBFBurst = 0;
    private const string DefaultRootDirPath = "/var/run/runsc";
    private const string XdgRuntimeDirEnvVar = "XDG_RUNTIME_DIR";

    /// <summary>Reports whether the primary sandbox interface uses a Unix socket instead of AF_PACKET.</summary>
    public bool UseNetworkProxy() => Netgofer.Enabled() || NetworkProxyPath.Length != 0;

    // Go: platformDevicePaths. Any is set by the single-path form, ByPlatform
    // by the platform=path form.
    private readonly record struct PlatformDevicePaths(string Any, Dictionary<string, string>? ByPlatform);

    // Go: parsePlatformDevicePaths. Returns null or Go's error text.
    private static string? ParsePlatformDevicePaths(string v, out PlatformDevicePaths paths)
    {
        paths = new PlatformDevicePaths("", null);
        if (!v.Contains('='))
        {
            paths = new PlatformDevicePaths(v, null);
            return null;
        }
        var byPlatform = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string pair in v.Split(','))
        {
            int eq = pair.IndexOf('=');
            string name = eq < 0 ? pair : pair[..eq];
            string path = eq < 0 ? "" : pair[(eq + 1)..];
            if (eq < 0 || name.Length == 0 || path.Length == 0)
            {
                return $"expected format is --platform_device_path={{path}} or --platform_device_path={{platform}}={{path}}[,{{platform}}={{path}}...], got {GoText.Quote(v)}";
            }
            if (byPlatform.ContainsKey(name))
            {
                return $"--platform_device_path={GoText.Quote(v)} names platform {GoText.Quote(name)} more than once";
            }
            byPlatform[name] = path;
        }
        paths = new PlatformDevicePaths("", byPlatform);
        return null;
    }

    /// <summary>
    /// The device file path that --platform_device_path assigns to platform,
    /// or "" when it assigns none. Malformed values count as unset.
    /// </summary>
    public string PlatformDeviceFor(string platform)
    {
        if (ParsePlatformDevicePaths(PlatformDevicePath, out PlatformDevicePaths paths) is not null)
        {
            return "";
        }
        if (paths.ByPlatform is { } m && m.TryGetValue(platform, out string? path))
        {
            return path;
        }
        return paths.Any;
    }

    /// <summary>
    /// Checks that the Config is consistent. Throws <see cref="ConfigException"/>
    /// with Go's message otherwise. Override and ApplyBundles do not validate.
    /// </summary>
    public void Validate()
    {
        if (ValidateError() is { } err)
        {
            throw new ConfigException(err);
        }
    }

    private string? ValidateError()
    {
        if (ParsePlatformDevicePaths(PlatformDevicePath, out PlatformDevicePaths paths) is { } perr)
        {
            return perr;
        }
        if (Platform == PlatformAuto && paths.Any.Length != 0)
        {
            return $"--platform={PlatformAuto} accepts only --platform_device_path={{platform}}={{path}}[,{{platform}}={{path}}...], got {GoText.Quote(PlatformDevicePath)}";
        }
        if (Overlay && Overlay2.Enabled())
        {
            return "overlay flag has been replaced with overlay2 flag";
        }
        if (FileAccess == FileAccessType.Shared && GetOverlay2().Enabled())
        {
            return "overlay flag is incompatible with shared file access for rootfs";
        }
        if (NumNetworkChannels <= 0)
        {
            return $"num_network_channels must be > 0, got: {NumNetworkChannels.ToString(CultureInfo.InvariantCulture)}";
        }
        if (PauseExternalNetworking && Network != NetworkType.Sandbox)
        {
            return "pause-external-networking flag is only supported with sandbox networking";
        }
        if (RDMAProxy && UseNetworkProxy())
        {
            return "rdmaproxy flag is incompatible with netgofer and network-proxy-path flags";
        }
        if (NetworkProxyPath.Length != 0)
        {
            if (!GoPath.IsAbs(NetworkProxyPath))
            {
                return $"network-proxy-path must be an absolute path, got {GoText.Quote(NetworkProxyPath)}";
            }
            if (Network != NetworkType.Sandbox)
            {
                return "network-proxy-path flag is only supported with sandbox networking";
            }
            if (XDP.Mode != XDPMode.Off)
            {
                return "network-proxy-path flag is incompatible with XDP";
            }
        }
        if (Netgofer.Enabled())
        {
            if (NetworkProxyPath.Length != 0)
            {
                return "netgofer and network-proxy-path flags cannot both be set";
            }
            if (Network != NetworkType.Sandbox)
            {
                return "netgofer flag is only supported with sandbox networking";
            }
            if (XDP.Mode != XDPMode.Off)
            {
                return "netgofer flag is incompatible with XDP";
            }
        }
        if (TBFBurst > MaxQDiscTBFBurst)
        {
            return $"qdisc-tbf-burst must be <= {MaxQDiscTBFBurst.ToString(CultureInfo.InvariantCulture)}, got: {TBFBurst.ToString(CultureInfo.InvariantCulture)}";
        }
        if (QDisc == QueueingDiscipline.TBF)
        {
            if (TBFRate == 0)
            {
                return "qdisc=tbf requires setting qdisc-tbf-rate";
            }
            if (TBFBurst == 0)
            {
                return "qdisc=tbf requires setting qdisc-tbf-burst";
            }
        }
        if (ProfileBlock.Length != 0 && !ProfileEnable)
        {
            return "profile-block flag requires enabling profiling with profile flag";
        }
        if (ProfileCPU.Length != 0 && !ProfileEnable)
        {
            return "profile-cpu flag requires enabling profiling with profile flag";
        }
        if (ProfileHeapRate < 0)
        {
            return "profile-heap-rate must be >= 0";
        }
        if (ProfileHeapRate != 0 && !ProfileEnable)
        {
            return "profile-heap-rate flag requires enabling profiling with profile flag";
        }
        if (ProfileHeap.Length != 0 && !ProfileEnable)
        {
            return "profile-heap flag requires enabling profiling with profile flag";
        }
        if (ProfileMutex.Length != 0 && !ProfileEnable)
        {
            return "profile-mutex flag requires enabling profiling with profile flag";
        }
        if (FSGoferHostUDS && HostUDS != HostUDS.None)
        {
            return "fsgofer-host-uds has been replaced with host-uds flag";
        }
        if (ProfilingMetrics.Length > 0 && ProfilingMetricsLog.Length == 0)
        {
            return "profiling-metrics flag requires defining a profiling-metrics-log for output";
        }
        DriverCaps allowedCaps;
        try
        {
            allowedCaps = Nvconf.DriverCapsFromString(NVProxyAllowedDriverCapabilities, out _);
        }
        catch (FormatException e)
        {
            return $"--nvproxy-allowed-driver-capabilities={GoText.Quote(NVProxyAllowedDriverCapabilities)}: {e.Message}";
        }
        var unsupported = new DriverCaps((ushort)(allowedCaps.Value & ~DriverCaps.SupportedDriverCaps.Value));
        if (unsupported.Value != 0)
        {
            return $"--nvproxy-allowed-driver-capabilities={GoText.Quote(NVProxyAllowedDriverCapabilities)}: unsupported capabilities: {unsupported}";
        }
        return null;
    }

    /// <summary>Logs important aspects of the configuration (Go Config.Log).</summary>
    public void Log()
    {
        GvxLog.Infof($"Platform: {Platform}");
        GvxLog.Infof($"RootDir: {RootDir}");
        GvxLog.Infof($"FileAccess: {FileAccess.String()} / Directfs: {(DirectFS ? "true" : "false")} / Overlay: {GetOverlay2().String()}");
        GvxLog.Infof($"Network: {Network.String()}");
        GvxLog.Infof($"UseCPUNums: {(UseCPUNums ? "true" : "false")}");
        if (Debug || Strace)
        {
            GvxLog.Infof($"Debug: {(Debug ? "true" : "false")}. Strace: {(Strace ? "true" : "false")}, max size: {StraceLogSize}, syscalls: {StraceSyscalls}");
        }
        if (!AllowSUID)
        {
            GvxLog.Warningf($"--allow-suid is disabled, SUID/SGID bits on executables will be ignored.");
        }
        if (Debug)
        {
            // Go walks every struct field with reflection; the port walks the
            // flag fields, plus the one exported field without a flag.
            foreach (FieldFlag f in s_fields)
            {
                string val = f.Get(this);
                GvxLog.Debugf($"Config.{f.Field} (--{f.Name}): {(val.Length == 0 ? "(empty)" : val)}");
            }
            GvxLog.Debugf($"Config.DisableSeccomp: {(DisableSeccomp ? "true" : "false")}");
        }
    }

    /// <summary>The directory for state shared across sandboxes: SharedRootDir, or RootDir.</summary>
    public string SharedRoot() => SharedRootDir.Length != 0 ? SharedRootDir : RootDir;

    /// <summary>The allowed host UDS access, with the deprecated --fsgofer-host-uds applied.</summary>
    public HostUDS GetHostUDS()
    {
        if (FSGoferHostUDS)
        {
            if (HostUDS != HostUDS.None)
            {
                throw new InvalidOperationException("HostUDS cannot be set when --fsgofer-host-uds=true");
            }
            return HostUDS.Open;
        }
        return HostUDS;
    }

    /// <summary>The overlay configuration, with the deprecated --overlay applied.</summary>
    public Overlay2 GetOverlay2()
    {
        if (Overlay)
        {
            if (Overlay2.Enabled())
            {
                throw new InvalidOperationException("Overlay2 cannot be set when --overlay=true");
            }
            return Overlay2.AllMemory;
        }
        return Overlay2;
    }

    /// <summary>The keys of <see cref="MetricMetadata"/>.</summary>
    public static readonly string[] MetricMetadataKeys =
        ["version", "platform", "network", "numcores", "coretags", "overlay", "fsmode", "cpuarch", "go", "experiment"];

    /// <summary>
    /// Labels for metrics about this sandbox. "go" holds the .NET runtime
    /// description, since the port has no Go runtime.
    /// </summary>
    public Dictionary<string, string> MetricMetadata() => new(StringComparer.Ordinal)
    {
        ["version"] = Version.Version.Get(),
        ["platform"] = Platform,
        ["network"] = Network.String(),
        ["numcores"] = Environment.ProcessorCount.ToString(CultureInfo.InvariantCulture),
        ["coretags"] = EnableCoreTags ? "true" : "false",
        ["overlay"] = Overlay2.String(),
        ["fsmode"] = DirectFS ? "directfs" : "goferfs",
        ["cpuarch"] = GoArch(),
        ["go"] = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
        ["experiment"] = "",
    };

    private static string GoArch() => System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture switch
    {
        System.Runtime.InteropServices.Architecture.X64 => "amd64",
        System.Runtime.InteropServices.Architecture.Arm64 => "arm64",
        System.Runtime.InteropServices.Architecture.X86 => "386",
        System.Runtime.InteropServices.Architecture.Arm => "arm",
        var a => a.ToString().ToLowerInvariant(),
    };

    // ------------------------------------------------------------- flags.go

    // A flag field: its flag name, Go field name, getVal, and a setter from
    // the flag's Get value.
    private readonly record struct FieldFlag(string Name, string Field, Func<Config, string> Get, Action<Config, object?> Set);

    private static readonly Dictionary<string, FieldFlag> s_fieldsByName = BuildIndex();

    private static Dictionary<string, FieldFlag> BuildIndex()
    {
        var d = new Dictionary<string, FieldFlag>(StringComparer.Ordinal);
        foreach (FieldFlag f in s_fields)
        {
            d.Add(f.Name, f);
        }
        return d;
    }

    private static ConfigValue<T> Val<T>(T value, ConfigValue<T>.Setter set, Func<T, string> str) => new(value, set, str);

    /// <summary>The flags that can annotations set without --allow-flag-override, with their checks.</summary>
    private static readonly Dictionary<string, Func<Config, string, string, string?>?> s_overrideAllowlist = new(StringComparer.Ordinal)
    {
        [FlagNameDebug] = null,
        [FlagNameDebugCommand] = null,
        [FlagNameDebugToUserLog] = null,
        [FlagNameStrace] = null,
        [FlagNameStraceSyscalls] = null,
        [FlagNameStraceLogSize] = null,
        [FlagNameHostUDS] = null,
        [FlagNameNetDisconnectOK] = null,
        [FlagNameReproduceNFTables] = null,
        [FlagNameOverlay2] = CheckOverlay2,
        [FlagNameOCISeccomp] = CheckOciSeccomp,
        [FlagNamePauseExternalNetworking] = null,
        [FlagNameAllowConnectedOnSave] = null,
        [FlagNameQDisc] = CheckQDisc,
        [FlagNameQDiscTBFRate] = CheckQDiscTBFRate,
        [FlagNameQDiscTBFBurst] = CheckQDiscTBFBurst,
        [FlagNameInSandboxCgroup] = null,
    };

    // Go: checkOverlay2. Only the memory and self media are allowed.
    private static string? CheckOverlay2(Config c, string name, string value)
    {
        if (Overlay2.TryParse(value, out Overlay2 o) is { } err)
        {
            return "invalid overlay2 annotation: " + err;
        }
        if (o.MediumValue == OverlayMedium.NoOverlay || o.MediumValue == OverlayMedium.Memory || o.MediumValue == OverlayMedium.Self)
        {
            return null;
        }
        return $"{GoText.Quote(value)} overlay medium requires flag {GoText.Quote(FlagNameAllowFlagOverride)} to be enabled";
    }

    // Go: checkOciSeccomp. Seccomp can be enabled but not disabled.
    private static string? CheckOciSeccomp(Config c, string name, string value)
    {
        bool? enable = value switch
        {
            "1" or "t" or "T" or "TRUE" or "true" or "True" => true,
            "0" or "f" or "F" or "FALSE" or "false" or "False" => false,
            _ => null,
        };
        if (enable is null)
        {
            return $"strconv.ParseBool: parsing {GoText.Quote(value)}: invalid syntax";
        }
        if (!enable.Value)
        {
            return $"disabling {GoText.Quote(name)} requires flag {GoText.Quote(FlagNameAllowFlagOverride)} to be enabled";
        }
        return null;
    }

    // Go: checkQDisc. Annotations can only select TBF.
    private static string? CheckQDisc(Config c, string name, string value)
    {
        QueueingDiscipline q = default;
        if (ConfigText.Set(value, ref q) is { } err)
        {
            return err;
        }
        if (q != QueueingDiscipline.TBF)
        {
            return $"setting {name}={GoText.Quote(value)} requires flag {GoText.Quote(FlagNameAllowFlagOverride)} to be enabled";
        }
        return null;
    }

    // Go: checkQDiscTBFRate. Annotations can only lower a configured rate.
    private static string? CheckQDiscTBFRate(Config c, string name, string value)
    {
        if (!GoText.TryParseUint(value, 0, 64, out ulong v, out string? err))
        {
            return $"invalid {name} annotation {GoText.Quote(value)}: {err}";
        }
        if (c.TBFRate != 0 && v > c.TBFRate)
        {
            return $"{name}={v.ToString(CultureInfo.InvariantCulture)} exceeds runtime-configured rate {c.TBFRate.ToString(CultureInfo.InvariantCulture)}; raising the limit requires flag {GoText.Quote(FlagNameAllowFlagOverride)} to be enabled";
        }
        return null;
    }

    // Go: checkQDiscTBFBurst. Annotations can only lower a configured burst.
    private static string? CheckQDiscTBFBurst(Config c, string name, string value)
    {
        if (!GoText.TryParseUint(value, 0, 64, out ulong v, out string? err))
        {
            return $"invalid {name} annotation {GoText.Quote(value)}: {err}";
        }
        if (c.TBFBurst != 0 && v > c.TBFBurst)
        {
            return $"{name}={v.ToString(CultureInfo.InvariantCulture)} exceeds runtime-configured burst {c.TBFBurst.ToString(CultureInfo.InvariantCulture)}; raising the limit requires flag {GoText.Quote(FlagNameAllowFlagOverride)} to be enabled";
        }
        return null;
    }

    // Go: isFlagExplicitlySet.
    private static bool IsFlagExplicitlySet(FlagSet flagSet, string name)
    {
        bool explicitSet = false;
        flagSet.Visit(fl => explicitSet = explicitSet || fl.Name == name);
        return explicitSet;
    }

    /// <summary>The runtime root directory when --root is unset or empty.</summary>
    public static string DefaultRootDir()
    {
        string? runtimeDir = Environment.GetEnvironmentVariable(XdgRuntimeDirEnvVar);
        return string.IsNullOrEmpty(runtimeDir) ? DefaultRootDirPath : GoPath.Join(runtimeDir, "runsc");
    }

    /// <summary>
    /// Builds a Config from parsed flags and validates it. Throws
    /// <see cref="ConfigException"/> with Go's message when it is invalid.
    /// </summary>
    public static Config NewFromFlags(FlagSet flagSet)
    {
        var explicitSet = new HashSet<string>(StringComparer.Ordinal);
        flagSet.Visit(fl => explicitSet.Add(fl.Name));
        var conf = new Config { _explicitlySet = new HashSet<string>(StringComparer.Ordinal) };
        foreach (FieldFlag f in s_fields)
        {
            Flag fl = flagSet.Lookup(f.Name) ?? throw new InvalidOperationException($"Flag {GoText.Quote(f.Name)} not found");
            f.Set(conf, Flag.Get(fl.Value));
            if (explicitSet.Contains(f.Name))
            {
                conf._explicitlySet.Add(f.Name);
            }
        }
        if (conf._explicitlySet.Contains("state-engine"))
        {
            conf._cliStateEngine = conf.StateEngine;
        }
        if (conf.RootDir.Length == 0)
        {
            conf.RootDir = DefaultRootDir();
        }
        conf.Validate();
        return conf;
    }

    /// <summary>
    /// The flags that recreate this Config, as "--name=value". Go returns
    /// them in map order; the port returns them in field order.
    /// </summary>
    public string[] ToFlags()
    {
        var flagSet = new FlagSet("tmp", ErrorHandling.ContinueOnError);
        RegisterFlags(flagSet);
        var rv = new List<string>();
        foreach ((string name, string val) in KeyVals(flagSet, onlyIfSet: false))
        {
            rv.Add("--" + name + "=" + val);
        }
        return [.. rv];
    }

    private List<(string Name, string Val)> KeyVals(FlagSet flagSet, bool onlyIfSet)
    {
        var keyVals = new List<(string, string)>();
        foreach (FieldFlag f in s_fields)
        {
            string val = f.Get(this);
            Flag fl = flagSet.Lookup(f.Name) ?? throw new InvalidOperationException($"Flag {GoText.Quote(f.Name)} not found");
            if (val == fl.DefValue || onlyIfSet)
            {
                if (_explicitlySet is null || !_explicitlySet.Contains(f.Name))
                {
                    continue;
                }
            }
            keyVals.Add((fl.Name, val));
        }
        return keyVals;
    }

    /// <summary>
    /// Sets the flag name to value, in both flagSet and this Config. Unless
    /// force is set, the flag must be safe to override. It does not validate.
    /// Throws <see cref="ConfigException"/> with Go's message.
    /// </summary>
    public void Override(FlagSet flagSet, string name, string value, bool force)
    {
        if (!s_fieldsByName.TryGetValue(name, out FieldFlag f))
        {
            throw new ConfigException($"flag {GoText.Quote(name)} not found. Cannot set it to {GoText.Quote(value)}");
        }
        Flag fl = flagSet.Lookup(name) ?? throw new InvalidOperationException($"Flag {GoText.Quote(name)} not found");
        if (!force && IsOverrideAllowed(name, value) is { } err)
        {
            throw new ConfigException($"error setting flag {name}={GoText.Quote(value)}: {err}");
        }
        if (fl.Value.Set(value) is { } setErr)
        {
            throw new ConfigException($"error setting flag {name}={GoText.Quote(value)}: {setErr.Message}");
        }
        f.Set(this, Flag.Get(fl.Value));
    }

    private string? IsOverrideAllowed(string name, string value)
    {
        if (AllowFlagOverride)
        {
            return null;
        }
        if (s_overrideAllowlist.TryGetValue(name, out Func<Config, string, string, string?>? check))
        {
            return check?.Invoke(this, name, value);
        }
        return "flag override disabled, use --allow-flag-override to enable it";
    }

    /// <summary>
    /// Applies the named bundles, overriding earlier values. Throws
    /// <see cref="ConfigException"/> for an unknown bundle or conflicting
    /// bundles. It does not validate.
    /// </summary>
    public void ApplyBundles(FlagSet flagSet, params string[] bundleNames)
    {
        // Go iterates maps here; the port keeps insertion order.
        var flagToValueToBundleName = new Dictionary<string, Dictionary<string, string>>(StringComparer.Ordinal);
        foreach (string bundleName in bundleNames)
        {
            if (!Bundles.TryGetValue(bundleName, out Bundle? b))
            {
                throw new ConfigException($"no such bundle: {GoText.Quote(bundleName)}");
            }
            foreach ((string flagName, string val) in b)
            {
                if (!flagToValueToBundleName.TryGetValue(flagName, out Dictionary<string, string>? valueToBundleName))
                {
                    valueToBundleName = new Dictionary<string, string>(StringComparer.Ordinal);
                    flagToValueToBundleName[flagName] = valueToBundleName;
                }
                valueToBundleName[val] = bundleName;
            }
        }
        foreach ((string flagName, Dictionary<string, string> valueToBundleName) in flagToValueToBundleName)
        {
            if (valueToBundleName.Count == 1)
            {
                continue;
            }
            var bundleNameToValue = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach ((string val, string bundleName) in valueToBundleName)
            {
                bundleNameToValue[bundleName] = val;
            }
            var sb = new System.Text.StringBuilder();
            bool first = true;
            foreach (string bundleName in bundleNames)
            {
                if (bundleNameToValue.TryGetValue(bundleName, out string? val))
                {
                    if (!first)
                    {
                        sb.Append(", ");
                    }
                    sb.Append($"bundle {GoText.Quote(bundleName)} sets --{flagName}={GoText.Quote(val)}");
                    first = false;
                }
            }
            throw new ConfigException($"flag --{flagName} is specified by multiple bundles: {sb}");
        }
        foreach ((string flagName, Dictionary<string, string> valueToBundleName) in flagToValueToBundleName)
        {
            Flag fl = flagSet.Lookup(flagName) ?? throw new ConfigException($"flag --{flagName} not found");
            string prevValue = fl.Value.String();
            foreach ((string val, string bundleName) in valueToBundleName)
            {
                if (prevValue == val)
                {
                    continue;
                }
                if (IsFlagExplicitlySet(flagSet, flagName))
                {
                    GvxLog.Infof($"Flag --{flagName} has explicitly-set value {GoText.Quote(prevValue)}, but bundle {bundleName} takes precedence and is overriding its value to --{flagName}={GoText.Quote(val)}.");
                }
                else
                {
                    GvxLog.Infof($"Overriding flag --{flagName}={GoText.Quote(val)} from applying bundle {bundleName}.");
                }
                Override(flagSet, flagName, val, force: true);
            }
        }
    }

    /// <summary>Each flag field as "name=value" with Go's getVal rules, in field order.</summary>
    internal List<string> Dump()
    {
        var out_ = new List<string>(s_fields.Length);
        foreach (FieldFlag f in s_fields)
        {
            out_.Add(f.Name + "=" + f.Get(this));
        }
        return out_;
    }

    /// <summary>Reports whether the flag was set on the command line this Config came from.</summary>
    public bool IsFlagExplicitlySet(string name) => _explicitlySet is not null && _explicitlySet.Contains(name);

    /// <summary>
    /// The --state-engine policy passed on the command line this Config came
    /// from, unaffected by later overrides.
    /// </summary>
    public (StateEnginePolicy Policy, bool Ok) CLIStateEngine() =>
        _cliStateEngine is { } p ? (p, true) : (default, false);

    /// <summary>Reports whether annotations can set the flag without --allow-flag-override.</summary>
    public static bool IsFlagSafeToOverride(string name) => s_overrideAllowlist.ContainsKey(name);

    /// <summary>Reports whether ver names a release build.</summary>
    public static bool IsReleaseVersion(string ver) => ConfigText.ReleaseVersionRE().IsMatch(ver);

    // --------------------------------------------------- config_bundles.go

    /// <summary>
    /// The named bundles of flag values. Pod annotations turn them on. They
    /// rank below flag annotations and above command-line flags.
    /// </summary>
    public static readonly IReadOnlyDictionary<string, Bundle> Bundles = new Dictionary<string, Bundle>(StringComparer.Ordinal)
    {
        ["experimental-high-performance"] = new Bundle
        {
            ["directfs"] = "true",
            ["overlay2"] = "root:self",
            ["platform"] = "systrap",
        },
    };

    // -------------------------------------------------- flags_graveyard.go

    private static readonly ConcurrentDictionary<string, DateTime> s_deprecatedFlags = new(StringComparer.Ordinal);

    private static readonly DateTime s_removal2027 = new(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);

    /// <summary>Writes a warning to w (stderr by default) for each deprecated flag set in flagSet.</summary>
    public static void WarnOnDeprecatedFlagUsage(FlagSet flagSet, TextWriter? w = null)
    {
        w ??= System.Console.Error;
        flagSet.Visit(f =>
        {
            if (s_deprecatedFlags.TryGetValue(f.Name, out DateTime date))
            {
                w.Write($"\u001b[1mWARNING\u001b[0m: --{f.Name} is deprecated. Expect it to be removed by {date.ToString("yyyy-MM", CultureInfo.InvariantCulture)}.\n--{f.Name} usage: {f.Usage}\n\n");
            }
        });
    }

    private static void DeprecatedBool(FlagSet flagSet, string name, bool defaultValue, string usage, DateTime removalDate)
    {
        flagSet.Bool(name, defaultValue, usage);
        s_deprecatedFlags.TryAdd(name, removalDate);
    }

    private static void DeprecatedVar(FlagSet flagSet, Flag.IValue value, string name, string usage, DateTime removalDate)
    {
        flagSet.Var(value, name, usage);
        s_deprecatedFlags.TryAdd(name, removalDate);
    }

    // Go: sidecarUsagePolicy, the value of the retired --sidecar-usage-policy.
    private sealed class SidecarUsagePolicy(string value) : Flag.IGetter, Flag.IZeroString
    {
        private string _value = value;

        public Exception? Set(string v)
        {
            switch (v.ToUpperInvariant())
            {
                case "DEFAULT" or "STRICT":
                    _value = v.ToUpperInvariant();
                    return null;
                case "LEGACY_DEPRECATED_SLOW_EMBEDDED_FALLBACK":
                    return new ConfigException("the embedded sidecar fallback has been removed; install the sidecar binaries per https://gvisor.dev/docs/user_guide/install/ instructions and drop this flag");
            }
            return new ConfigException($"invalid value {GoText.Quote(v)}; must be DEFAULT or STRICT");
        }

        public string String() => _value;

        public object? Get() => _value;

        public string ZeroString() => "";
    }

    /// <summary>Registers the flags that are planned for removal.</summary>
    public static void RegisterDeprecatedFlags(FlagSet flagSet)
    {
        DeprecatedBool(flagSet, "buffer-pooling", true, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "vfs2", true, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "fuse", true, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "lisafs", true, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "cgroupfs", false, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "fsgofer-host-uds", false, "DEPRECATED: use host-uds=all", s_removal2027);
        DeprecatedBool(flagSet, "save-restore-netstack", true, "DEPRECATED: this flag has no effect.", s_removal2027);
        DeprecatedBool(flagSet, "mount-cgroup-v2", false, "DEPRECATED: use in-sandbox-cgroup=v2", s_removal2027);
        DeprecatedVar(flagSet, new SidecarUsagePolicy("DEFAULT"), "sidecar-usage-policy", "DEPRECATED: this flag has no effect; sidecar binaries must always be installed in `gvisor-bin` (or `GVISOR_SIDECAR_BINARIES_DIR`).", s_removal2027);
    }
}

/// <summary>A set of flag name and value pairs (Go config.Bundle).</summary>
public sealed class Bundle : Dictionary<string, string>
{
    public Bundle()
        : base(StringComparer.Ordinal)
    {
    }

    /// <summary>
    /// Checks that each name is a runsc flag that accepts its value. Throws
    /// <see cref="ConfigException"/> with Go's message otherwise.
    /// </summary>
    public void Validate()
    {
        var flagSet = new FlagSet("tmp", ErrorHandling.ContinueOnError);
        Config.RegisterFlags(flagSet);
        foreach ((string key, string val) in this)
        {
            if (flagSet.Lookup(key) is null)
            {
                throw new ConfigException($"unknown flag {GoText.Quote(key)}");
            }
            if (flagSet.Set(key, val) is { } err)
            {
                throw new ConfigException(err.Message);
            }
        }
    }
}
