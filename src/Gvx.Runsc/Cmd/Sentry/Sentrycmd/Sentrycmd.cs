// Port of runsc/cmd/sentry/sentrycmd: the commands of the Sentry binary.
// boot.go runs the sandbox through runsc/boot after the sandbox-side setup:
// the chroot (Chroot.cs), the capability and credential re-exec, and the
// rootless user namespace sync, and the final and profiling metrics files.
// syscalls.go needs the Sentry syscall tables.

using Gvx.Errors;
using Gvx.Metric;
using Microsoft.Win32.SafeHandles;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Specs;
using Gvx.Timing;
using Gvx.Sentry.Vfs;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Specutils;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using ProfileFDArgs = Gvx.Runsc.Profile.FDArgs;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using TimingTimer = Gvx.Timing.Timer;
using MetricPkg = Gvx.Metric.Metric;

namespace Gvx.Runsc.Cmd.Sentry.Sentrycmd;

/// <summary>Implements the internal "boot" command, which starts the Sentry (Go: sentrycmd.Boot).</summary>
public sealed class Boot : InternalSubCommand
{
    private readonly StringValue _bundleDir = new();
    private readonly IntValue _specFD = new();
    private readonly IntValue _controllerFD = new();
    private readonly IntValue _deviceFD = new();
    private readonly IntValue _pinRingFD = new();
    private readonly IntFlags _ioFDs = new();
    private readonly IntValue _devIoFD = new();
    private readonly IntFlags _goferFilestoreFDs = new();
    private readonly GoferMountConfFlags _goferMountConfs = new();
    private readonly IntFlags _stdioFDs = new();
    private readonly FDMappings _passFDs = new();
    private readonly IntValue _execFD = new();
    private readonly BoolValue _applyCaps = new();
    private readonly BoolValue _setUpRoot = new();
    private readonly IntValue _cpuNum = new();
    private readonly IntValue _lifecycleCPUNum = new();
    private readonly Int64Value _cpuQuota = new();
    private readonly Int64Value _cpuPeriod = new();
    private readonly Uint64Value _totalMem = new();
    private readonly Uint64Value _totalHostMem = new();
    private readonly IntValue _userLogFD = new();
    private readonly IntValue _mountsFD = new();
    private readonly IntValue _podInitConfigFD = new();
    private readonly IntFlags _sinkFDs = new();
    private readonly IntFlags _saveFDs = new();
    private readonly BoolValue _saveCheckpointGofer = new();
    private readonly IntFlags _fsSaveFDs = new();
    private readonly BoolValue _fsSaveCheckpointGofer = new();
    private readonly IntFlags _fsRestoreFDs = new();
    private readonly BoolValue _fsRestoreCheckpointGofer = new();
    private readonly BoolValue _attached = new();
    private readonly StringValue _productName = new();
    private readonly StringValue _hostTHPShmemEnabled = new();
    private readonly StringValue _hostTHPDefrag = new();
    private readonly ProfileFDArgs _profileFDs = new();
    private readonly IntValue _finalMetricsFD = new();
    private readonly IntValue _bootTimesFD = new();
    private readonly IntValue _profilingMetricsFD = new();
    private readonly BoolValue _profilingMetricsLossy = new();
    private readonly IntValue _cpuDMALatencyFD = new();
    private readonly IntValue _procMountSyncFD = new();
    private readonly IntValue _procUmounterFD = new();
    private readonly IntValue _syncUsernsFD = new();
    private readonly StringValue _nvidiaDriverVersion = new();
    private readonly StringValue _procDriverNvidiaParams = new();
    private readonly Int64Value _nvidiaFabricIMEXManagementDevMinor = new();
    private readonly Int64Value _nvidiaMNCCManagementDevMinor = new();
    private readonly IntValue _uid = new();
    private readonly IntValue _gid = new();
    private readonly IntValue _rootfsUpperTarFD = new();
    private readonly BoolValue _noRootContainer = new();

    public override string Name() => "boot";

    public override string Synopsis() => "launch a sandbox process";

    public override string Usage() => "boot [flags] <container id>\n";

    public override void SetFlags(FlagSet f)
    {
        f.StringVar(_bundleDir, "bundle", "", "required path to the root of the bundle directory");
        f.BoolVar(_applyCaps, "apply-caps", false, "if true, apply capabilities defined in the spec to the process");
        f.BoolVar(_setUpRoot, "setup-root", false, "if true, set up an empty root for the process");
        f.IntVar(_cpuNum, "cpu-num", 0, "number of CPUs to create inside the sandbox");
        f.IntVar(_lifecycleCPUNum, "lifecycle-cpu-num", 0, "number of CPUs that the sandbox can use during checkpoint and restore (0 means the same as --cpu-num)");
        f.Int64Var(_cpuQuota, "cpu-quota", -1, "raw CFS cpu quota in usecs to expose via sandbox cgroupfs (-1 means unlimited)");
        f.Int64Var(_cpuPeriod, "cpu-period", 0, "raw CFS cpu period in usecs to expose via sandbox cgroupfs (0 means use default 100ms)");
        f.IntVar(_cpuDMALatencyFD, "cpu-dma-latency-fd", -1, "file descriptor holding /dev/cpu_dma_latency open");
        f.IntVar(_procMountSyncFD, "proc-mount-sync-fd", -1, "file descriptor that has to be written to when /proc isn't needed anymore and can be unmounted");
        f.IntVar(_procUmounterFD, "proc-umounter-fd", -1, "file descriptor of the /proc unmounter binary");
        f.IntVar(_syncUsernsFD, "sync-userns-fd", -1, "file descriptor used to synchronize rootless user namespace initialization.");
        _totalMem.Value = 0;
        f.Var(_totalMem, "total-memory", "sets the initial amount of total memory to report back to the container");
        _totalHostMem.Value = 0;
        f.Var(_totalHostMem, "total-host-memory", "total memory reported by host /proc/meminfo");
        f.BoolVar(_attached, "attached", false, "if attached is true, kills the sandbox process when the parent process terminates");
        f.StringVar(_productName, "product-name", "", "value to show in /sys/devices/virtual/dmi/id/product_name");
        f.StringVar(_hostTHPShmemEnabled, "host-thp-shmem-enabled", "", "value of /sys/kernel/mm/transparent_hugepage/shmem_enabled on the host");
        f.StringVar(_hostTHPDefrag, "host-thp-defrag", "", "value of /sys/kernel/mm/transparent_hugepage/defrag on the host");
        f.IntVar(_uid, "uid", 0, "user ID");
        f.IntVar(_gid, "gid", 0, "user ID");
        f.BoolVar(_noRootContainer, "no-root-container", false, "if true, boot the sandbox without a root container; containers are added later as subcontainers");
        f.IntVar(_specFD, "spec-fd", -1, "required fd with the container spec");
        f.IntVar(_controllerFD, "controller-fd", -1, "required FD of a stream socket for the control server that must be donated to this process");
        f.IntVar(_deviceFD, "device-fd", -1, "FD for the platform device file");
        f.IntVar(_pinRingFD, "pin-ring-fd", -1, "FD of a disabled io_uring in which the sentry pins its expensive-to-release files");
        f.Var(_ioFDs, "io-fds", "list of image FDs and/or socket FDs to connect gofer clients. They must follow this order: root first, then mounts as defined in the spec");
        f.IntVar(_devIoFD, "dev-io-fd", -1, "FD to connect dev gofer client");
        f.Var(_stdioFDs, "stdio-fds", "list of FDs containing sandbox stdin, stdout, and stderr in that order");
        f.Var(_passFDs, "pass-fd", "mapping of host to guest FDs. They must be in M:N format. M is the host and N the guest descriptor.");
        f.IntVar(_execFD, "exec-fd", -1, "host file descriptor used for program execution.");
        f.Var(_goferFilestoreFDs, "gofer-filestore-fds", "FDs to the regular files that will back the overlayfs or tmpfs mount if a gofer mount is to be overlaid.");
        f.Var(_goferMountConfs, "gofer-mount-confs", "information about how the gofer mounts have been configured.");
        f.IntVar(_userLogFD, "user-log-fd", 0, "file descriptor to write user logs to. 0 means no logging.");
        f.IntVar(_mountsFD, "mounts-fd", -1, "mountsFD is an optional file descriptor to read list of mounts after they have been resolved (direct paths, no symlinks).");
        f.IntVar(_podInitConfigFD, "pod-init-config-fd", -1, "file descriptor to the pod init configuration file.");
        f.Var(_sinkFDs, "sink-fds", "ordered list of file descriptors to be used by the sinks defined in --pod-init-config.");
        f.Var(_saveFDs, "save-fds", "ordered list of file descriptors to be used save checkpoints. Order: kernel state, page metadata, page file");
        f.BoolVar(_saveCheckpointGofer, "save-checkpoint-gofer", false, "if true, -save-fds is a socket connected to checkpoint gofer");
        f.Var(_fsSaveFDs, "fs-save-fds", "ordered list of file descriptors for filesystem checkpoint save");
        f.BoolVar(_fsSaveCheckpointGofer, "fs-save-checkpoint-gofer", false, "if true, -fs-save-fds is a socket connected to checkpoint gofer");
        f.Var(_fsRestoreFDs, "fs-restore-fds", "ordered list of file descriptors for filesystem checkpoint restore");
        f.BoolVar(_fsRestoreCheckpointGofer, "fs-restore-checkpoint-gofer", false, "if true, -fs-restore-fds is a socket connected to checkpoint gofer");
        f.IntVar(_rootfsUpperTarFD, "rootfs-upper-tar-fd", -1, "file descriptor to the tar file containing the rootfs upper layer changes.");
        _profileFDs.SetFromFlags(f);
        f.IntVar(_finalMetricsFD, "final-metrics-log-fd", -1, "file descriptor to write metrics to upon sandbox termination.");
        f.IntVar(_bootTimesFD, "boot-times-log-fd", -1, "file descriptor to write the startup timeline of the sandbox to, as JSON, when the sandbox starts.");
        f.IntVar(_profilingMetricsFD, "profiling-metrics-fd", -1, "file descriptor to write sentry profiling metrics.");
        f.BoolVar(_profilingMetricsLossy, "profiling-metrics-fd-lossy", false, "if true, treat the sentry profiling metrics FD as lossy and write a checksum to it.");
        f.StringVar(_nvidiaDriverVersion, "nvidia-driver-version", "", "Nvidia driver ABI version to use, or 'latest' for the newest supported one");
        f.StringVar(_procDriverNvidiaParams, "nvidia-host-params", "", "value of /proc/driver/nvidia/params on the host");
        f.Int64Var(_nvidiaFabricIMEXManagementDevMinor, "nvidia-fabric-imex-mgmt-minor", -1, "DeviceFileMinor in /proc/driver/nvidia/capabilities/fabric-imex-mgmt on the host");
        f.Int64Var(_nvidiaMNCCManagementDevMinor, "nvidia-mncc-mgmt-minor", -1, "DeviceFileMinor in /proc/driver/nvidia/capabilities/mncc-mgmt on the host");
    }

    /// <summary>
    /// Reports whether boot re-executes itself to change capabilities or
    /// credentials (Go: willReexec). Go re-executes when cgo is on, because
    /// it cannot reach non-Go threads. .NET has the same problem with its
    /// runtime threads, so the port always re-executes (see
    /// docs/port/divergences.md).
    /// </summary>
    internal bool WillReexec() => HasUnreachableThreads || !_applyCaps.Value || _syncUsernsFD.Value >= 0;

    // Reports whether Execute re-executes itself before it creates the
    // loader: to apply capabilities, or to drop to nobody after setting up
    // the root.
    private bool ReexecsBeforeLoader(Config conf) =>
        WillReexec() && (_applyCaps.Value || (_setUpRoot.Value && !conf.Rootless));

    // Go: config.CgoEnabled in willReexec. True: .NET threads cannot be reached.
    private const bool HasUnreachableThreads = true;

    /// <summary>The host calls of the sandbox setup; tests record them.</summary>
    internal IBootHost Host { get; set; } = HostBootHost.Instance;

    // Go: directfsSandboxCaps. The gofer's capabilities minus CAP_SYS_CHROOT,
    // which directfs does not need.
    private static readonly string[] s_directfsSandboxCaps = ["CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_FOWNER", "CAP_FSETID"];

    /// <summary>The capabilities the sandbox needs in directfs mode (Go: DirectfsSandboxLinuxCaps).</summary>
    public static LinuxCapabilities DirectfsSandboxLinuxCaps() => new()
    {
        Bounding = [.. s_directfsSandboxCaps],
        Effective = [.. s_directfsSandboxCaps],
        Permitted = [.. s_directfsSandboxCaps],
    };

    // Go: hostnetSandboxLinuxCaps (a map; the port fixes an order).
    private static readonly (int Cap, string Name)[] s_hostnetSandboxLinuxCaps =
    [
        (12, "CAP_NET_ADMIN"),
        (10, "CAP_NET_BIND_SERVICE"),
        (13, "CAP_NET_RAW"),
    ];

    /// <summary>
    /// Fails unless the only open directory descriptors are selfFD and passed
    /// ones (Go: validateOpenFDs).
    /// </summary>
    internal static void ValidateOpenFDs(IReadOnlyList<Gvx.Runsc.Boot.Sentryapi.FDMapping> passFDs, int procSelfFD)
    {
        var passHostFDs = new HashSet<long>();
        foreach (var passFD in passFDs)
        {
            passHostFDs.Add(passFD.Host);
        }
        const string selfFDDir = "/proc/self/fd";
        string[] names;
        try
        {
            names = [.. Directory.EnumerateFileSystemEntries(selfFDDir).Select(Path.GetFileName).OfType<string>()];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            RunscUtil.Fatalf($"WalkDir({selfFDDir}) failed: open {selfFDDir}: {e.Message}");
            return;
        }
        Array.Sort(names, StringComparer.Ordinal);
        foreach (string name in names)
        {
            string path = selfFDDir + "/" + name;
            if (GoOs.TryStat(path, out GoFileInfo fdInfo) is var err && err != Errno.NOERRNO)
            {
                if (err == Errno.ENOENT)
                {
                    // Descriptors closed since the listing, such as the one
                    // that listed the directory.
                    continue;
                }
                RunscUtil.Fatalf($"WalkDir({selfFDDir}) failed: os.Stat({path}) failed: stat {path}: {err.HostMessage()}");
            }
            if (!fdInfo.IsDir)
            {
                continue;
            }
            // A directory descriptor.
            if (!int.TryParse(name, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int fdNo))
            {
                RunscUtil.Fatalf($"WalkDir({selfFDDir}) failed: strconv.Atoi({name}) failed: strconv.Atoi: parsing {GoText.Quote(name)}: invalid syntax");
            }
            if (fdNo == procSelfFD)
            {
                continue;
            }
            string dirLink;
            try
            {
                dirLink = GoOs.Readlink(path);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                RunscUtil.Fatalf($"WalkDir({selfFDDir}) failed: os.Readlink({path}) failed: {e.Message}");
                return;
            }
            if (passHostFDs.Contains(fdNo))
            {
                // Passed descriptors may be directories; warn anyway.
                Log.Warningf($"Sandbox has access to FD {fdNo}, which is a directory for {dirLink}");
                continue;
            }
            RunscUtil.Fatalf($"WalkDir({selfFDDir}) failed: FD {fdNo} is a directory for {dirLink}");
        }
    }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (_specFD.Value == -1 || _controllerFD.Value == -1 || f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        TimingTimer timer = Starttime.Starttime.Timer("runsc boot");
        timer.ReachedAt("Go code running", Starttime.Starttime.GoStartTime());
        timer.Reached("boot subcommand dispatched");

        if (HostArch.CheckHostPageSize() is { } perr)
        {
            RunscUtil.Fatalf(perr);
        }
        // A process that re-executes below never builds a kernel, so it
        // skips the CPUID probe (CPUID traps in some VMs and costs
        // milliseconds) and the registries; the re-executed boot does both.
        if (!ReexecsBeforeLoader(conf))
        {
            // Initialize CPUID information.
            if (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64)
            {
                Gvx.Cpuid.Arm64.Cpuid.Initialize();
            }
            else
            {
                Gvx.Cpuid.Amd64.Cpuid.Initialize();
            }
            timer.Reached("CPUID initialized");
            // Go registers the syscall tables, platforms, and socket providers in
            // package init functions.
            BootRegistry.Register();
            // Go reads vm.mmap_min_addr in pkg/sentry/platform's init, while
            // /proc is mounted; the port reads it lazily, so force it here.
            _ = Gvx.Sentry.Platform.Platform.SystemMMapMinAddr();
        }

        var argOverride = new Dictionary<string, string>();

        // Do these before the chroot takes effect, while /proc and /sys are readable.
        if (_productName.Value.Length == 0)
        {
            try
            {
                _productName.Value = File.ReadAllText("/sys/devices/virtual/dmi/id/product_name").Trim();
                Log.Infof($"Setting product_name: {GoText.Quote(_productName.Value)}");
                argOverride["product-name"] = _productName.Value;
            }
            catch (FileNotFoundException e)
            {
                // Some hosts, including Firecracker VMs, do not expose DMI data.
                Log.Infof($"Not setting product_name: {e.Message}");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Log.Warningf($"Not setting product_name: {e.Message}");
            }
        }
        if (conf.AppHugePages)
        {
            if (_hostTHPShmemEnabled.Value.Length == 0)
            {
                try
                {
                    _hostTHPShmemEnabled.Value = Gvx.Sentry.Hostmm.Hostmm.ReadTransparentHugepageEnum("shmem_enabled");
                    Log.Infof($"Setting host-thp-shmem-enabled: {GoText.Quote(_hostTHPShmemEnabled.Value)}");
                    argOverride["host-thp-shmem-enabled"] = _hostTHPShmemEnabled.Value;
                }
                catch (IOException e)
                {
                    Log.Warningf($"Failed to infer --host-thp-shmem-enabled: {e.Message}");
                }
            }
            if (_hostTHPDefrag.Value.Length == 0)
            {
                try
                {
                    _hostTHPDefrag.Value = Gvx.Sentry.Hostmm.Hostmm.ReadTransparentHugepageEnum("defrag");
                    Log.Infof($"Setting host-thp-defrag: {GoText.Quote(_hostTHPDefrag.Value)}");
                    argOverride["host-thp-defrag"] = _hostTHPDefrag.Value;
                }
                catch (IOException e)
                {
                    Log.Warningf($"Failed to infer --host-thp-defrag: {e.Message}");
                }
            }
        }
        timer.Reached("host info read");

        if (_attached.Value)
        {
            // Kill this process when the parent terminates.
            try
            {
                Host.SetPdeathsig();
            }
            catch (RunscException e)
            {
                RunscUtil.Fatalf($"error setting parent death signal: {e.Message}");
            }
        }

        if (_syncUsernsFD.Value >= 0)
        {
            Host.SyncUsernsForRootless((int)_syncUsernsFD.Value, (uint)_uid.Value, (uint)_gid.Value);
            argOverride["sync-userns-fd"] = "-1";
        }

        // The spec descriptor stays open until a re-exec, which reads it again.
        var specFile = new GoFile((int)_specFD.Value, "spec file", FileAccess.Read);
        Spec spec;
        try
        {
            spec = SpecUtil.ReadSpecFromFile(_bundleDir.Value, specFile, "spec file", new SpecOpts { Conf = conf, NoRootContainer = _noRootContainer.Value });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"reading spec: {e.Message}");
            throw;
        }
        timer.Reached("spec read");

        if (SpecUtil.NVProxyEnabled(spec, conf))
        {
            if (_cpuDMALatencyFD.Value < 0)
            {
                // Best effort; requires root.
                bool frequentWakeups = false;
                try
                {
                    frequentWakeups = Gvx.Sentry.Platform.Platformdesc.Platformdesc.Lookup(conf.Platform).Requirements.FrequentHostThreadWakeups;
                }
                catch (KeyNotFoundException)
                {
                }
                if (frequentWakeups)
                {
                    int fd = Sandboxsetup.Sandboxsetup.MaybeCapCPUIdleStates();
                    if (fd >= 0)
                    {
                        _cpuDMALatencyFD.Value = fd;
                        argOverride["cpu-dma-latency-fd"] = fd.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    }
                }
            }
            if (_procDriverNvidiaParams.Value.Length == 0)
            {
                bool wantFabric = false;
                try
                {
                    wantFabric = (SpecUtil.NVProxyDriverCapsAllowed(conf) & DriverCaps.CapFabricIMEXManagement).Value != 0;
                }
                catch (RunscException)
                {
                }
                try
                {
                    HostSettings nvhs = Nvconf.GetHostSettings(new HostSettingsOptions(wantFabric));
                    _procDriverNvidiaParams.Value = nvhs.ProcDriverNvidiaParams;
                    argOverride["nvidia-host-params"] = nvhs.ProcDriverNvidiaParams;
                    if (nvhs.HaveFabricIMEXManagement)
                    {
                        _nvidiaFabricIMEXManagementDevMinor.Value = nvhs.FabricIMEXManagementDevMinor;
                        argOverride["nvidia-fabric-imex-mgmt-minor"] = nvhs.FabricIMEXManagementDevMinor.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    }
                    if (nvhs.HaveMNCCManagement)
                    {
                        _nvidiaMNCCManagementDevMinor.Value = nvhs.MNCCManagementDevMinor;
                        argOverride["nvidia-mncc-mgmt-minor"] = nvhs.MNCCManagementDevMinor.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    }
                }
                catch (Exception e) when (e is IOException or FormatException or InvalidOperationException)
                {
                    Log.Warningf($"Failed to get nvconf.HostSettings: {e.Message}");
                }
            }
            timer.Reached("set nvproxy flags");
        }

        // After an exec, only the synchronization descriptor survives.
        Action umountProc = () => Sandboxsetup.Sandboxsetup.UmountProc((int)_procMountSyncFD.Value);
        if (_setUpRoot.Value)
        {
            try
            {
                Chroot.SetUpChroot(Host, spec, conf, timer);
            }
            catch (Exception e) when (e is RunscException or IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                RunscUtil.Fatalf($"error setting up chroot: {e.Message}");
            }
            timer.Reached("chroot set up");
            argOverride["setup-root"] = "false";

            if (!conf.Rootless)
            {
                // A forked helper unmounts /proc, because this process drops
                // the capabilities it would need.
                if (_procUmounterFD.Value < 0)
                {
                    RunscUtil.Fatalf("--proc-umounter-fd is required to set up the root");
                }
                var umounter = new GoFile((int)_procUmounterFD.Value, "proc umounter");
                (ExecCmd? cmd, GoFile w) = Host.ExecProcUmounter(umounter);
                umounter.Dispose();
                argOverride["proc-umounter-fd"] = "-1";
                if (!WillReexec())
                {
                    // This process started the helper, so it waits for it.
                    umountProc = () => Sandboxsetup.Sandboxsetup.UmountProcFile(w, () =>
                    {
                        try
                        {
                            cmd!.Wait();
                            return null;
                        }
                        catch (ExecException e)
                        {
                            return e;
                        }
                    });
                }
                if (_procMountSyncFD.Value != -1)
                {
                    throw new InvalidOperationException("procMountSyncFD is set");
                }
                _procMountSyncFD.Value = w.Fd;
                argOverride["proc-mount-sync-fd"] = w.Fd.ToString(System.Globalization.CultureInfo.InvariantCulture);

                // Clear FD_CLOEXEC: the descriptor must survive a re-exec.
                if (Host.ClearCloexec(w.Fd) is var cr && cr < 0)
                {
                    RunscUtil.Fatalf($"error clearing CLOEXEC: {Gvx.Host.HostErrno.FromResult(cr).HostMessage()}");
                }

                if (!_applyCaps.Value)
                {
                    // Drop the steps already done from the re-executed command.
                    List<string> reexecArgs = Sandboxsetup.Sandboxsetup.PrepareArgs(Name(), f, argOverride);
                    try
                    {
                        Host.CallSelfAsNobody(reexecArgs);
                    }
                    catch (Exception e) when (e is RunscException or IOException)
                    {
                        RunscUtil.Fatalf($"callSelfAsNobody([{string.Join(' ', reexecArgs)}]): {e.Message}");
                    }
                    GC.KeepAlive(specFile);
                    throw new InvalidOperationException("unreachable");
                }
            }
        }

        SpecUtil.LogSpecDebug(spec, conf.OCISeccomp);

        if (_applyCaps.Value)
        {
            var caps = new LinuxCapabilities();
            var gPlatform = Gvx.Sentry.Platform.Platformdesc.Platformdesc.Lookup(conf.Platform);
            if (gPlatform.Requirements.RequiresCapSysPtrace)
            {
                // The ptrace platforms need CAP_SYS_PTRACE.
                const string c = "CAP_SYS_PTRACE";
                caps.Bounding = [c];
                caps.Effective = [c];
                caps.Permitted = [c];
            }
            if (conf.DirectFS)
            {
                caps = SpecUtil.MergeCapabilities(caps, DirectfsSandboxLinuxCaps());
            }
            if (conf.Network == NetworkType.Host)
            {
                var addCaps = new List<string>();
                foreach ((int c, string strCap) in s_hostnetSandboxLinuxCaps)
                {
                    if (c == 13 /* CAP_NET_RAW */ && !conf.EnableRaw)
                    {
                        continue;
                    }
                    if (Host.PermittedCap(c))
                    {
                        addCaps.Add(strCap);
                    }
                }
                if (addCaps.Count != 0)
                {
                    caps = SpecUtil.MergeCapabilities(caps, new LinuxCapabilities { Bounding = addCaps, Effective = addCaps, Permitted = addCaps });
                }
            }
            if (WillReexec())
            {
                Log.Infof($"PERF: Re-execing to change capabilities. .NET runs threads that boot cannot reach, so boot re-executes as Go does with cgo.");
                argOverride["apply-caps"] = "false";

                // Drop the steps already done from the re-executed command.
                List<string> reexecArgs = Sandboxsetup.Sandboxsetup.PrepareArgs(Name(), f, argOverride);
                try
                {
                    Host.SetCapsAndCallSelf(reexecArgs, caps);
                }
                catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
                {
                    RunscUtil.Fatalf($"setCapsAndCallSelf([{string.Join(' ', reexecArgs)}], {GoSyntax.VPtr(caps)}): {e.Message}");
                }
                GC.KeepAlive(specFile);
                throw new InvalidOperationException("unreachable");
            }
        }

        if (_syncUsernsFD.Value >= 0)
        {
            // Rootless boot must have re-executed with the new credentials.
            throw new InvalidOperationException("unreachable");
        }

        // Close the spec file so the sandbox cannot reach it.
        specFile.Dispose();

        // No re-exec follows, so rlimits may be lowered now. A limit below
        // the number of open files succeeds; the next open then fails.
        if (conf.FDLimit > -1)
        {
            int r = Host.SetrlimitNofile((ulong)conf.FDLimit, (ulong)conf.FDLimit);
            if (r == -(int)Errno.EPERM)
            {
                Log.Warningf($"FD limit {conf.FDLimit} is higher than the current hard limit or system-wide maximum");
            }
            else if (r < 0)
            {
                RunscUtil.Fatalf($"Failed to set RLIMIT_NOFILE: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            timer.Reached("FD limit applied");
        }

        // Read resolved mount list and replace the original one from the spec.
        if (_mountsFD.Value >= 0)
        {
            using var mountsFile = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)_mountsFD.Value, ownsHandle: true), FileAccess.Read);
            var resolved = SpecUtil.ReadMounts(mountsFile);
            SpecUtil.ApplyResolvedMounts(spec, _goferMountConfs, resolved);
            timer.Reached("resolved mounts read");
        }

        int procSelfFD = -1;
        if (conf.DirectFS)
        {
            // The sandbox runs with umask 0: the sentry has already applied
            // the application's umask to the modes it sends.
            Host.Umask(0);

            // Open the bind of procfs' self/fd that the chroot set up, before
            // /proc is unmounted.
            string procSelfFDPath = Chroot.ProcSelfFDBindMount;
            if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
            {
                procSelfFDPath = "/proc/self/fd";
            }
            try
            {
                procSelfFD = Host.Open(procSelfFDPath, Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_DIRECTORY | Gvx.Abi.Linux.O_CLOEXEC);
            }
            catch (RunscException e)
            {
                RunscUtil.Fatalf($"opening {GoText.Quote(procSelfFDPath)}: {e.Message}");
            }
            timer.Reached("procfs self/fd opened");
        }

        // Enable nftables if the network is managed by the sandbox.
        if ((conf.Network == NetworkType.None || conf.Network == NetworkType.Sandbox) && conf.Nftables)
        {
            Gvx.Tcpip.Nftables.Nft.EnableNFTables();
        }

        DriverVersion nvidiaDriverVersion = default;
        if (_nvidiaDriverVersion.Value == "latest")
        {
            Gvx.Sentry.Devices.Nvproxy.Nvproxy.Init();
            nvidiaDriverVersion = Gvx.Sentry.Devices.Nvproxy.Nvproxy.LatestDriver();
        }
        else if (_nvidiaDriverVersion.Value.Length != 0)
        {
            try
            {
                nvidiaDriverVersion = Nvconf.DriverVersionFrom(_nvidiaDriverVersion.Value);
            }
            catch (FormatException e)
            {
                RunscUtil.Fatalf($"Failed to parse nvidia driver version: {e.Message}");
            }
        }

        Gvx.Rdma.Snapshot? rdmaSnap = null;
        if (SpecUtil.RDMAEnabled(spec, conf))
        {
            // Load the RDMA sysfs snapshot serialized by the chroot stage.
            try
            {
                rdmaSnap = Gvx.Rdma.Snapshot.Load(Gvx.Rdma.Snapshot.SnapshotPath);
            }
            catch (IOException e)
            {
                RunscUtil.Fatalf($"loading RDMA sysfs snapshot: {e.Message}");
            }
            timer.Reached("RDMA snapshot loaded");
        }

        var bootArgs = new LoaderArgs
        {
            ID = (string)f.Arg(0),
            RDMASysfs = rdmaSnap,
            Spec = spec,
            Conf = conf,
            ControllerFD = (int)_controllerFD.Value,
            Device = Gvx.Fd.FD.New(_deviceFD.Value),
            PinRingFD = (int)_pinRingFD.Value,
            CPUDMALatencyFD = (int)_cpuDMALatencyFD.Value,
            GoferFDs = [.. _ioFDs.Select(v => (int)v)],
            DevGoferFD = (int)_devIoFD.Value,
            StdioFDs = [.. _stdioFDs.Select(v => (int)v)],
            PassFDs = [.. _passFDs],
            ExecFD = (int)_execFD.Value,
            ProcSelfFD = procSelfFD,
            GoferFilestoreFDs = [.. _goferFilestoreFDs.Select(v => (int)v)],
            GoferMountConfs = [.. _goferMountConfs],
            NumCPU = _cpuNum.Value,
            LifecycleNumCPU = _lifecycleCPUNum.Value,
            CPUQuota = _cpuQuota.Value,
            CPUPeriod = _cpuPeriod.Value,
            TotalMem = _totalMem.Value,
            TotalHostMem = _totalHostMem.Value,
            UserLogFD = (int)_userLogFD.Value,
            ProductName = _productName.Value,
            NvidiaDriverVersion = nvidiaDriverVersion,
            NvidiaHostSettings = new HostSettings
            {
                ProcDriverNvidiaParams = _procDriverNvidiaParams.Value,
                HaveFabricIMEXManagement = _nvidiaFabricIMEXManagementDevMinor.Value >= 0,
                FabricIMEXManagementDevMinor = (uint)_nvidiaFabricIMEXManagementDevMinor.Value,
                HaveMNCCManagement = _nvidiaMNCCManagementDevMinor.Value >= 0,
                MNCCManagementDevMinor = (uint)_nvidiaMNCCManagementDevMinor.Value,
            },
            PodInitConfigFD = (int)_podInitConfigFD.Value,
            SinkFDs = [.. _sinkFDs.Select(v => (int)v)],
            ProfileOpts = Gvx.Runsc.Profile.Profile.MakeOpts(_profileFDs, conf.ProfileGCInterval),
            HostTHP = new HostTHP { ShmemEnabled = _hostTHPShmemEnabled.Value, Defrag = _hostTHPDefrag.Value },
            SaveFDs = [.. _saveFDs.GetFDs()],
            SaveCheckpointGofer = _saveCheckpointGofer.Value,
            FSSaveFDs = [.. _fsSaveFDs.GetFDs()],
            FSSaveCheckpointGofer = _fsSaveCheckpointGofer.Value,
            FSRestoreFDs = [.. _fsRestoreFDs.GetFDs()],
            FSRestoreCheckpointGofer = _fsRestoreCheckpointGofer.Value,
            RootfsUpperTarFD = (int)_rootfsUpperTarFD.Value,
            NoRootContainer = _noRootContainer.Value,
            StartupTimer = timer,
        };
        timer.Reached("creating loader");
        Loader l;
        try
        {
            l = Host.NewLoader(bootArgs);
        }
        catch (InvalidOperationException e)
        {
            RunscUtil.Fatalf($"creating loader: {e.Message}");
            throw;
        }
        timer.Reached("loader created");

        // Exits skip finally blocks, so l must be destroyed explicitly from here.
        l.PreSeccompCallback = selfFD =>
        {
            if (_procMountSyncFD.Value != -1)
            {
                // Check the open descriptors before /proc goes away.
                ValidateOpenFDs(bootArgs.PassFDs, selfFD);
                timer.Reached("open FDs validated");
                // Unmount /proc right before the seccomp filters go in.
                umountProc();
            }
            // Close the error log (--log): the sandbox must not hold it once
            // untrusted code runs, as it can be a TTY.
            if (RunscUtil.ErrorLogger is FileStream errorLog)
            {
                RunscUtil.ErrorLogger = null;
                try
                {
                    errorLog.Dispose();
                }
                catch (IOException e)
                {
                    Log.Warningf($"Failed to close error log: {e.Message}");
                }
            }
        };

        // Prepare metrics. This runs after the kernel is initialized, so all
        // metrics are registered, and before the control server starts, as
        // runsc queries the registered metrics before the start signal.
        _ = MetricPkg.Initialize();
        timer.Reached("metrics initialized");
        SafeFileHandle? finalMetricsFile = null;
        if (_finalMetricsFD.Value != -1)
        {
            finalMetricsFile = new SafeFileHandle((nint)_finalMetricsFD.Value, ownsHandle: true);
        }
        bool profilingMetrics = false;
        if (_profilingMetricsFD.Value != -1)
        {
            GoError? pmerr = MetricPkg.StartProfilingMetrics(new ProfilingMetricsOptions
            {
                Sink = new FdProfilingMetricsWriter((int)_profilingMetricsFD.Value),
                Lossy = _profilingMetricsLossy.Value,
                Metrics = conf.ProfilingMetrics,
                RateNs = conf.ProfilingMetricsRate * 1000,
            });
            if (pmerr is not null)
            {
                l.Destroy();
                RunscUtil.Fatalf($"unable to start profiling metrics: {pmerr.Message}");
            }
            profilingMetrics = true;
        }

        l.StartControlServer();
        // Wait for the start signal from runsc.
        l.WaitForStartSignal();
        timer.Reached("start signal received");
        if (_bootTimesFD.Value != -1)
        {
            int bootTimesFD = (int)_bootTimesFD.Value;
            l.PostStartCallback = () =>
            {
                try
                {
                    using var bootTimesFile = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle(bootTimesFD, ownsHandle: true), FileAccess.Write);
                    byte[] json = System.Text.Encoding.UTF8.GetBytes((timer.Export()?.ToJson() ?? "null") + "\n");
                    bootTimesFile.Write(json);
                }
                catch (IOException e)
                {
                    Log.Warningf($"Failed to write boot times: {e.Message}");
                }
            };
        }
        // Run the application and wait for it to finish.
        try
        {
            l.Run();
        }
        catch (Exception e) when (e is InvalidOperationException or VfsException or IOException)
        {
            l.Destroy();
            RunscUtil.Fatalf($"running sandbox: {e.Message}");
        }
        timer.Log();
        var ws = l.WaitExit();
        Log.Infof($"application exiting with {ws.Value}");
        if (args.Length > 1 && args[1] is WaitStatusRef waitStatus)
        {
            waitStatus.Value = new GoWaitStatus(ws.Value);
        }

        if (finalMetricsFile is not null && ExportFinalMetrics(MetricSet.Default, finalMetricsFile) is { } ferr)
        {
            l.Destroy();
            RunscUtil.Fatalf($"unable to export final metrics: {ferr}");
        }

        l.Destroy();
        // Go: defer metric.StopProfilingMetrics().
        if (profilingMetrics)
        {
            MetricPkg.StopProfilingMetrics();
        }
        return ExitStatus.ExitSuccess;
    }

    /// <summary>
    /// Writes every metric of set to f in Prometheus format with the runsc_
    /// prefix, then closes f (Go: exportFinalMetrics). Returns Go's error
    /// text, or null.
    /// </summary>
    internal static string? ExportFinalMetrics(MetricSet set, SafeFileHandle f)
    {
        Gvx.Prometheus.Snapshot snapshot;
        try
        {
            snapshot = Gvx.Sentry.Control.SnapshotConverter.GetSnapshot(set, null);
        }
        catch (InvalidOperationException e)
        {
            f.Dispose();
            return $"getting metrics snapshot: {e.Message}";
        }
        using (var w = new FileStream(f, FileAccess.Write, bufferSize: 0))
        {
            GoError? err = Gvx.Prometheus.Prometheus.Write(w, default, new Dictionary<Gvx.Prometheus.Snapshot, Gvx.Prometheus.SnapshotExportOptions>
            {
                [snapshot] = new Gvx.Prometheus.SnapshotExportOptions { ExporterPrefix = "runsc_" },
            }, out _);
            if (err is not null)
            {
                return $"writing metrics snapshot: {err.Message}";
            }
        }
        return null;
    }
}

/// <summary>Prints syscall compatibility information (Go: sentrycmd.Syscalls).</summary>
public sealed class Syscalls : Forwardcmd.Syscalls
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) =>
        throw CmdFuncs.Unported("syscalls: the Sentry syscall tables (pkg/sentry/kernel SyscallTable registry and pkg/sentry/syscalls/linux)");
}

/// <summary>Package-level functions of sentrycmd.</summary>
public static class SentrycmdFuncs
{
    /// <summary>The driver versions nvproxy supports (Go: NvproxySupportedDrivers).</summary>
    public static List<DriverVersion> NvproxySupportedDrivers()
    {
        Gvx.Sentry.Devices.Nvproxy.Nvproxy.Init();
        return Gvx.Sentry.Devices.Nvproxy.Nvproxy.SupportedDrivers();
    }
}
