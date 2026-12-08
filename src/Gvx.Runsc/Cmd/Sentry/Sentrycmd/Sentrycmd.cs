// Port of runsc/cmd/sentry/sentrycmd: the commands of the Sentry binary.
// boot.go runs the sandbox through runsc/boot. The chroot setup, the
// capability re-exec, rootless user namespaces, directfs, and nvproxy are
// not ported and fail with a clear error. syscalls.go needs the Sentry
// syscall tables, and nvproxy.go the nvproxy driver ABI table.

using Gvx.Errors;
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

    /// <summary>Reports whether boot re-executes itself to change capabilities or credentials (Go: willReexec).</summary>
    internal bool WillReexec() => Config.CgoEnabled || !_applyCaps.Value || _syncUsernsFD.Value >= 0;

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

        // Set traceback and product name, if not already set.
        if (_productName.Value.Length == 0)
        {
            try
            {
                _productName.Value = File.ReadAllText("/sys/devices/virtual/dmi/id/product_name").Trim();
                Log.Infof($"Setting product_name: {GoText.Quote(_productName.Value)}");
            }
            catch (FileNotFoundException e)
            {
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
            // Kill the sandbox if the parent dies.
            if (Gvx.Interop.Posix.Prctl(Gvx.Abi.Linux.PR_SET_PDEATHSIG, (ulong)Gvx.Abi.Linux.SIGKILL, 0, 0, 0) is var r && r < 0)
            {
                RunscUtil.Fatalf($"error setting parent death signal: {Gvx.Host.HostErrno.FromResult((int)r).Message()}");
            }
        }
        if (_syncUsernsFD.Value >= 0)
        {
            RunscUtil.Fatalf("boot: --sync-userns-fd (rootless user namespace setup) is not ported");
        }

        Spec spec;
        using (var specFile = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)_specFD.Value, ownsHandle: true), FileAccess.Read))
        {
            spec = SpecUtil.ReadSpecFromFile(_bundleDir.Value, specFile, "spec file", new SpecOpts { Conf = conf, NoRootContainer = _noRootContainer.Value });
        }
        timer.Reached("spec read");

        if (_setUpRoot.Value)
        {
            RunscUtil.Fatalf("error setting up chroot: sentrycmd chroot setup is not ported");
        }
        SpecUtil.LogSpecDebug(spec, conf.OCISeccomp);
        if (_applyCaps.Value)
        {
            RunscUtil.Fatalf("boot: --apply-caps is not ported; run boot with the capabilities it needs");
        }

        // Set the FD limit before starting the sandbox.
        if (conf.FDLimit > -1)
        {
            int r = Gvx.Interop.Posix.Setrlimit(Gvx.Abi.Linux.RLIMIT_NOFILE, (ulong)conf.FDLimit, (ulong)conf.FDLimit);
            if (r == -(int)Errno.EPERM)
            {
                Log.Warningf($"FD limit {conf.FDLimit} is higher than the current hard limit or system-wide maximum");
            }
            else if (r < 0)
            {
                RunscUtil.Fatalf($"Failed to set RLIMIT_NOFILE: {Gvx.Host.HostErrno.FromResult((int)r).Message()}");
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
        if (conf.DirectFS)
        {
            RunscUtil.Fatalf("boot: directfs is not ported");
        }
        // Enable nftables if the network is managed by the sandbox.
        if ((conf.Network == NetworkType.None || conf.Network == NetworkType.Sandbox) && conf.Nftables)
        {
            Gvx.Tcpip.Nftables.Nft.EnableNFTables();
        }

        var bootArgs = new LoaderArgs
        {
            ID = (string)f.Arg(0),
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
            ProcSelfFD = -1,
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
            l = Loader.New(bootArgs);
        }
        catch (InvalidOperationException e)
        {
            RunscUtil.Fatalf($"creating loader: {e.Message}");
            throw;
        }
        timer.Reached("loader created");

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
        l.Destroy();
        return ExitStatus.ExitSuccess;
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
    public static List<DriverVersion> NvproxySupportedDrivers() =>
        throw CmdFuncs.Unported("nvproxy driver ABI table (pkg/sentry/devices/nvproxy: Init and SupportedDrivers)");
}
