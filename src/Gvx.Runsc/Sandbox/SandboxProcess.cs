// Port of Sandbox.New and createSandboxProcess of runsc/sandbox/sandbox.go:
// starts the sandbox process ("runsc boot" through the sentry prewarmer)
// with its namespaces, credentials, and donated descriptors.

using System.Globalization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using LinuxAbi = Gvx.Abi.Linux;
using Platformdesc = Gvx.Sentry.Platform.Platformdesc;
using StarttimePkg = Gvx.Runsc.Starttime.Starttime;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    /// <summary>
    /// Replaces specutils.StartInNS in tests: it receives the command and
    /// namespaces and returns the pid to record, or throws. Null starts the
    /// real process.
    /// </summary>
    internal static Func<ExecCmd, IReadOnlyList<LinuxNamespace>, long>? TestStartInNS { get; set; }

    private const uint Nobody = 65534;

    /// <summary>Creates the sandbox process. The caller must destroy the sandbox.</summary>
    public static Sandbox New(Config conf, Args args)
    {
        var s = new Sandbox
        {
            ID = args.ID,
            CgroupJSON = new Cgroup.CgroupJSON { Cgroup = args.Cgroup },
            CPULimits = args.CPULimits,
            UID = -1, // Not usable before it is set.
            GID = -1,
            MetricMetadata = conf.MetricMetadata(),
            MetricServerAddress = conf.MetricServer,
            MountHints = args.MountHints,
            StartTime = StarttimePkg.Get(),
            NoRootContainer = args.NoRootContainer,
            Creating = args.NoRootContainer && args.CPULimits is not null,
        };
        if (args.Spec?.Annotations is { } ann)
        {
            s.PodName = ann.GetValueOrDefault(PodNameAnnotation, "");
            s.Namespace = ann.GetValueOrDefault(NamespaceAnnotation, "");
        }
        if (conf.PodInitConfig.Length > 0)
        {
            throw new RunscException("loading init config file: --pod-init-config is not supported by this port yet");
        }
        try
        {
            s.CreateSandboxProcess(conf, args);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            try
            {
                s.DestroyCore();
            }
            catch (Exception de) when (de is IOException or RunscException)
            {
                Log.Warningf($"error destroying sandbox: {de.Message}");
            }
            throw new RunscException($"cannot create sandbox process: {e.Message}", e);
        }
        return s;
    }

    private static readonly Lock s_cloExecLock = new();

    /// <summary>
    /// Whether SetCloExeOnAllFDs already ran. Tests set it so the test host
    /// keeps the descriptors its child processes inherit.
    /// </summary>
    internal static bool CloExecDone { get; set; }

    /// <summary>
    /// Sets FD_CLOEXEC on every open descriptor, so none leaks to the sandbox.
    /// It runs once per process, like Go's sync.Once; later calls do nothing.
    /// </summary>
    public static void SetCloExeOnAllFDs()
    {
        lock (s_cloExecLock)
        {
            if (CloExecDone)
            {
                return;
            }
            CloExecDone = true;
            SetCloExeOnAllFDsOnce();
        }
    }

    private static void SetCloExeOnAllFDsOnce()
    {
        int dirFd;
        try
        {
            dirFd = GoOs.Open("/proc/self/fd", LinuxAbi.O_RDONLY | LinuxAbi.O_DIRECTORY, 0);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"failed to open /proc/self/fd: {e.Message}", e);
        }
        try
        {
            foreach (string dent in Directory.EnumerateFileSystemEntries("/proc/self/fd").Select(Path.GetFileName).OfType<string>())
            {
                if (!GoText.TryAtoi(dent, out long fd, out string? err))
                {
                    throw new RunscException($"failed to convert /proc/self/fd entry {GoText.Quote(dent)} to int: {err}");
                }
                if (fd == dirFd)
                {
                    continue;
                }
                int flags = Posix.Fcntl((int)fd, 1 /* F_GETFD */, 0);
                if (flags < 0)
                {
                    // The descriptor may have closed since the listing.
                    continue;
                }
                if ((flags & 1 /* FD_CLOEXEC */) == 0)
                {
                    Posix.Fcntl((int)fd, 2 /* F_SETFD */, flags | 1);
                }
            }
        }
        finally
        {
            Posix.Close(dirFd);
        }
    }

    private void CreateSandboxProcess(Config conf, Args args)
    {
        // No descriptor may leak to the sandbox process.
        SetCloExeOnAllFDs();
        var donations = new Agency();
        var toClose = new List<IDisposable>();
        try
        {
            CreateSandboxProcessLocked(conf, args, donations, toClose);
        }
        finally
        {
            donations.Close();
            foreach (IDisposable d in toClose)
            {
                d.Dispose();
            }
        }
    }

    private void CreateSandboxProcessLocked(Config conf, Args args, Agency donations, List<IDisposable> toClose)
    {
        Spec spec = args.Spec ?? throw new RunscException("sandbox spec is not set");
        // pgalloc briefly mlocks memory; the sentry cannot raise its own limit.
        if (Posix.Getrlimit(8 /* RLIMIT_MEMLOCK */, out ulong cur, out ulong max) < 0)
        {
            Log.Warningf($"Failed to get RLIMIT_MEMLOCK");
        }
        else if (cur != ulong.MaxValue || max != ulong.MaxValue)
        {
            if (Posix.Setrlimit(8, ulong.MaxValue, ulong.MaxValue) < 0)
            {
                // CAP_SYS_RESOURCE may be missing.
                Log.Infof($"Failed to set RLIMIT_MEMLOCK: operation not permitted");
            }
        }

        // These flags come before the "boot" command.
        const int appendFlags = LinuxAbi.O_CREAT | LinuxAbi.O_WRONLY | LinuxAbi.O_APPEND;
        try
        {
            donations.DonateLogFile("log-fd", conf.LogFilename, appendFlags, new DefaultLogFileOpts());
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to opening or donating log file {GoText.Quote(conf.LogFilename)}: {e.Message}", e);
        }
        var lfOpts = new Specutils.LogFileOpts
        {
            SandboxID = ID,
            CID = ID,
            Command = "boot",
            Timestamp = DateTime.UnixEpoch.AddTicks(StartTime.UnixNano() / 100).ToLocalTime(),
            Test = SU.TestName(conf, spec),
        };
        if (SU.IsDebugCommand(conf, "boot"))
        {
            Wrap(() => donations.DonateDebugLogFile("debug-log-fd", conf.DebugLog, lfOpts), "donating debug log file");
        }
        lfOpts.Command = "panic";
        Wrap(() => donations.DonateDebugLogFile("panic-log-fd", conf.PanicLog, lfOpts), "donating panic log file");
        string covFilename = conf.CoverageReport.Length != 0 ? conf.CoverageReport : Environment.GetEnvironmentVariable("GO_COVERAGE_FILE") ?? "";
        if (covFilename.Length != 0 && Gvx.Coverage.Available())
        {
            lfOpts.Command = "cov";
            Wrap(() => donations.DonateDebugLogFile("coverage-fd", covFilename, lfOpts), "donating coverage log file");
        }
        lfOpts.Command = "boot";

        Gvisorbinaries.Binary sentryBin = SentryBinary(conf);
        // A cgo runsc boots a cgo sentry; the plugin stack always uses cgo.
        bool sentryUsesCgo = Config.CgoEnabled || conf.Network == NetworkType.Plugin;
        string bootBinPath = sentryBin.TryPath(out Exception? perr) ?? throw new RunscException($"sidecar {GoText.Quote(sentryBin.Name)} not usable: {perr!.Message}", perr);
        Log.Infof($"Sidecar {GoText.Quote(sentryBin.Name)} found: booting sandbox with {bootBinPath}");
        // O_PATH suffices for exec and makes the descriptor execute-only.
        GoFile bootBin;
        try
        {
            bootBin = GoOs.OpenFile(bootBinPath, LinuxAbi.O_PATH, 0);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"cannot open boot binary {GoText.Quote(bootBinPath)}: {e.Message}", e);
        }
        toClose.Add(bootBin);
        Gvisorbinaries.Binary prewarmer = Gvisorbinaries.Gvisorbinaries.GvisorSentryPrewarmer;
        string prewarmerPath = prewarmer.TryPath(out perr) ?? throw new RunscException($"sidecar {GoText.Quote(prewarmer.Name)} not usable: {perr!.Message}", perr);
        Log.Infof($"Sidecar {GoText.Quote(prewarmer.Name)} found: prepending Sentry boot command with {prewarmerPath}");

        // Relay every config flag to the sandbox process.
        ExecCmd cmd = ExecCmd.Command(prewarmerPath, conf.ToFlags());
        cmd.ExtraFiles.Add(bootBin); // Descriptor SentryExeFD.
        // Detach from this session, or re-parenting sends SIGHUP and SIGCONT.
        cmd.SysProcAttr = new SysProcAttr { Setsid = true };
        if (args.CloneIntoCgroupFD is not null)
        {
            cmd.SysProcAttr.UseCgroupFD = true;
            cmd.SysProcAttr.CgroupFD = GoFile.FdOf(args.CloneIntoCgroupFD);
        }
        // Make the sandbox process easy to spot.
        cmd.Args[0] = "runsc-sandbox";
        int nextFD = donations.Transfer(cmd, SentryExeFD + 1);

        // Every flag after this belongs to the boot command.
        cmd.Args.Add("boot");
        cmd.Args.Add("--bundle=" + args.BundleDir);
        if (args.NoRootContainer)
        {
            cmd.Args.Add("--no-root-container");
        }
        cmd.Env = SandboxProcessEnv(conf, sentryUsesCgo);

        donations.DonateAndClose("io-fds", [.. args.IOFiles]);
        donations.DonateAndClose("dev-io-fd", args.DevIOFile);
        donations.DonateAndClose("gofer-filestore-fds", [.. args.GoferFilestoreFiles]);
        donations.DonateAndClose("mounts-fd", args.MountsFile);
        if (Gvisorbinaries.Gvisorbinaries.FDParking.TryPath(out Exception? parkErr) is null)
        {
            Log.Warningf($"PERF: Sidecar {GoText.Quote(Gvisorbinaries.Gvisorbinaries.FDParking.Name)} not found or usable ({parkErr!.Message}). This slows down gVisor sandbox teardown.");
        }
        else
        {
            // pkg/pinring is not ported: run without the pin ring.
            Log.Warningf($"PERF: Cannot create disabled io_uring ring: pinring is not supported by this port. This slows down gVisor sandbox teardown.");
        }
        donations.DonateLogFile("user-log-fd", args.UserLog, appendFlags, lfOpts);
        Wrap(() => Profile.Profile.DonateProfileFDs(conf, donations, false, lfOpts), "donating profile FDs");
        const int truncFlags = LinuxAbi.O_CREAT | LinuxAbi.O_WRONLY | LinuxAbi.O_TRUNC;
        Wrap(() => donations.DonateLogFile("final-metrics-log-fd", conf.FinalMetricsLog, truncFlags, lfOpts), "donating final metrics log file");
        Wrap(() => donations.DonateLogFile("boot-times-log-fd", conf.BootTimesLog, truncFlags, lfOpts), "donating boot times log file");
        string rootfsTarPath = SU.RootfsTarUpperPath(spec);
        Wrap(() => donations.DonateLogFile("rootfs-upper-tar-fd", rootfsTarPath, RootfsUpperTarFlags(rootfsTarPath), lfOpts), "donating rootfs tar file");

        if (args.GoferMountConfs.Count > 0)
        {
            cmd.Args.Add("--gofer-mount-confs=" + args.GoferMountConfs.String());
        }

        (string controlSocketPath, int sockFD) = CreateControlSocketOrThrow(conf.RootDir);
        ControlSocketPath = controlSocketPath;
        Log.Infof($"Control socket path: {GoText.Quote(ControlSocketPath)}");
        donations.DonateAndClose("controller-fd", new GoFile(sockFD, "control_server_socket"));
        donations.Donate("spec-fd", args.SpecFile);
        donations.DonateLogFile("pod-init-config-fd", conf.PodInitConfig, LinuxAbi.O_RDONLY, lfOpts);
        donations.DonateAndClose("sink-fds", [.. args.SinkFiles]);

        if (conf.TestOnlyAutosaveImagePath.Length != 0)
        {
            throw new RunscException("failed to create auto save files: checkpoint files are not supported by this port yet");
        }
        if (args.FSRestoreImagePaths.Any(p => p.Length != 0))
        {
            throw new RunscException("failed to open filesystem checkpoint files: filesystem restore is not supported by this port yet");
        }
        if (spec.Annotations is { } ann && (ann.ContainsKey("dev.gvisor.internal.checkpoint.path") || ann.ContainsKey("dev.gvisor.internal.fscheckpoint.path")))
        {
            throw new RunscException("workload-triggered checkpoints are not supported by this port yet");
        }

        Platformdesc.Desc gPlatform;
        try
        {
            gPlatform = Platformdesc.Platformdesc.Lookup(conf.Platform);
        }
        catch (Exception e) when (e is RunscException or InvalidOperationException or KeyNotFoundException)
        {
            throw new RunscException($"cannot look up platform: {e.Message}", e);
        }
        Gvx.Fd.FD? deviceFile;
        try
        {
            deviceFile = gPlatform.OpenDevice(conf.PlatformDeviceFor(conf.Platform));
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new RunscException($"opening device file for platform {GoText.Quote(conf.Platform)}: {e.Message}", e);
        }
        if (deviceFile is not null)
        {
            donations.DonateAndClose("device-fd", new GoFile((int)deviceFile.Release(), "device file"));
        }

        // Go reads only the first GODEBUG variable.
        cmd.Env.Add("GODEBUG=" + string.Join(',', SentryGODEBUG(conf)));

        // Mount, IPC, and UTS namespaces are virtualized in the sandbox, so
        // run in empty ones.
        Log.Infof($"Sandbox will be started in new cgroup, mount, IPC, PID and UTS namespaces");
        var nss = new List<LinuxNamespace>
        {
            new() { Type = SpecsGo.CgroupNamespace },
            new() { Type = SpecsGo.IPCNamespace },
            new() { Type = SpecsGo.MountNamespace },
            new() { Type = SpecsGo.UTSNamespace },
            new() { Type = SpecsGo.PIDNamespace },
        };
        if (args.NvidiaDriverVersion.Length != 0)
        {
            cmd.Args.Add("--nvidia-driver-version=" + args.NvidiaDriverVersion);
        }
        // The sandbox talks to the host network directly, possibly in the
        // container's network namespace.
        if (SU.GetNS(SpecsGo.NetworkNamespace, spec, out LinuxNamespace netns) && conf.Network != NetworkType.None)
        {
            Log.Infof($"Sandbox will be started in the container's network namespace: {GoSyntax.PlusV(netns)}");
            nss.Add(netns);
        }
        else if (conf.Network == NetworkType.Host)
        {
            Log.Infof($"Sandbox will be started in the host network namespace");
        }
        else
        {
            Log.Infof($"Sandbox will be started in new network namespace");
            nss.Add(new LinuxNamespace { Type = SpecsGo.NetworkNamespace });
        }

        UID = (uint)Posix.Getuid();
        GID = (uint)Posix.Getgid();
        bool rootlessEUID = (uint)Posix.Geteuid() != 0;
        bool setUserMappings = false;
        if (conf.Network == NetworkType.Host || conf.DirectFS)
        {
            if (SU.GetNS(SpecsGo.UserNamespace, spec, out LinuxNamespace userns))
            {
                Log.Infof($"Sandbox will be started in container's user namespace: {GoSyntax.PlusV(userns)}");
                nss.Add(userns);
                if (rootlessEUID)
                {
                    if (CanUseUnprivilegedMapping(spec))
                    {
                        SU.SetUIDGIDMappings(cmd, spec);
                        cmd.SysProcAttr.GidMappingsEnableSetgroups = false;
                    }
                    else
                    {
                        setUserMappings = true;
                    }
                    toClose.Add(ConfigureCmdForRootless(cmd, donations));
                    (uint uid, uint gid) = SandboxUserGroupIDs(spec);
                    if (uid != 0)
                    {
                        cmd.Args.Add($"--uid={uid}");
                    }
                    if (gid != 0)
                    {
                        cmd.Args.Add($"--gid={gid}");
                    }
                }
                else
                {
                    SU.SetUIDGIDMappings(cmd, spec);
                    // Capabilities in a new user namespace need uid and gid 0.
                    cmd.SysProcAttr.Credential = new Credential { Uid = 0, Gid = 0 };
                }
            }
            else
            {
                if (rootlessEUID)
                {
                    throw new RunscException("unable to run a rootless container without userns");
                }
                Log.Infof($"Sandbox will be started in the current user namespace");
            }
            // In the caller's user namespace, keep the caller's capabilities.
            cmd.Args.Add("--apply-caps=true");
            if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
            {
                Log.Warningf($"Running sandbox in test mode without chroot. This is only safe in tests!");
            }
            else if (SU.HasCapabilities(21 /* CAP_SYS_ADMIN */) || rootlessEUID)
            {
                Log.Infof($"Sandbox will be started in minimal chroot");
                cmd.Args.Add("--setup-root");
                DonateProcUmounter(conf, donations);
            }
            else
            {
                throw new RunscException("can't run sandbox process in minimal chroot since we don't have CAP_SYS_ADMIN");
            }
        }
        else
        {
            if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
            {
                Log.Warningf($"Running sandbox in test mode as current user (uid={(uint)Posix.Getuid()} gid={(uint)Posix.Getgid()}). This is only safe in tests!");
                Log.Warningf($"Running sandbox in test mode without chroot. This is only safe in tests!");
            }
            else if (rootlessEUID || SU.HasCapabilities(7 /* CAP_SETUID */, 6 /* CAP_SETGID */))
            {
                Log.Infof($"Sandbox will be started in new user namespace");
                nss.Add(new LinuxNamespace { Type = SpecsGo.UserNamespace });
                cmd.Args.Add("--setup-root");
                DonateProcUmounter(conf, donations);
                if (rootlessEUID || conf.Rootless)
                {
                    Log.Infof($"Rootless mode: sandbox will run as nobody inside user namespace, mapped to the current user, uid: {(uint)Posix.Getuid()}, gid: {(uint)Posix.Getgid()}");
                }
                else
                {
                    // Map nobody in the new namespace to nobody outside.
                    UID = Nobody;
                    GID = Nobody;
                }
                cmd.SysProcAttr.Credential = new Credential { Uid = Nobody, Gid = Nobody };
                cmd.SysProcAttr.UidMappings = [new Interop.IdMap(Nobody, UID, 1)];
                cmd.SysProcAttr.GidMappings = [new Interop.IdMap(Nobody, GID, 1)];
                // The sandbox builds an empty root for itself; CAP_SETPCAP
                // clears the bounding set.
                cmd.SysProcAttr.AmbientCaps.AddRange([21 /* CAP_SYS_ADMIN */, 18 /* CAP_SYS_CHROOT */, 8 /* CAP_SETPCAP */]);
                if (gPlatform.Requirements.RequiresCapSysPtrace)
                {
                    cmd.SysProcAttr.AmbientCaps.Add(19 /* CAP_SYS_PTRACE */);
                }
            }
            else
            {
                throw new RunscException("can't run sandbox process as user nobody since we don't have CAP_SETUID or CAP_SETGID");
            }
        }

        // The application gets this process's stdio through --stdio-fds; the
        // sandbox process itself writes to /dev/null so its errors cannot
        // reach the application.
        cmd.Stdin = null;
        cmd.Stdout = null;
        cmd.Stderr = null;
        FileStream[] stdios;
        if (spec.Process is { Terminal: true } && args.ConsoleSocket.Length != 0)
        {
            // Send the pty master to the console socket and give the
            // replica to the sandbox as its controlling terminal.
            FileStream tty;
            try
            {
                tty = Console.Console.NewWithSocket(args.ConsoleSocket);
            }
            catch (RunscException e)
            {
                throw new RunscException($"setting up console with socket {GoText.Quote(args.ConsoleSocket)}: {e.Message}", e);
            }
            toClose.Add(tty);
            cmd.SysProcAttr.Setctty = true;
            // Ctty is a descriptor of the child, so transfer what is
            // donated so far and make stdin the next donation.
            nextFD = donations.Transfer(cmd, nextFD);
            cmd.SysProcAttr.Ctty = nextFD;
            stdios = [tty, tty, tty];
            if (conf.Debug)
            {
                cmd.Stdin = tty;
                cmd.Stdout = tty;
                cmd.Stderr = tty;
            }
        }
        else
        {
            stdios = [GoFile.Stdio(0), GoFile.Stdio(1), GoFile.Stdio(2)];
            if (conf.Debug)
            {
                cmd.Stdin = stdios[0];
                cmd.Stdout = stdios[1];
                cmd.Stderr = stdios[2];
            }
        }
        ConfigureStdios(conf, stdios);
        // Stdin must be the next donation after Ctty is set above.
        donations.Donate("stdio-fds", stdios);
        if (conf.ProfilingMetricsLog == "-")
        {
            donations.Donate("profiling-metrics-fd", stdios[1]);
            cmd.Args.Add("--profiling-metrics-fd-lossy=true");
        }
        else if (conf.ProfilingMetricsLog.Length != 0)
        {
            lfOpts.Command = "metrics";
            donations.DonateDebugLogFile("profiling-metrics-fd", conf.ProfilingMetricsLog, lfOpts);
            lfOpts.Command = "boot";
            cmd.Args.Add("--profiling-metrics-fd-lossy=false");
        }

        ulong totalSysMem = Gvx.Hostos.Hostos.TotalSystemMemory();
        cmd.Args.Add("--total-host-memory");
        cmd.Args.Add(totalSysMem.ToString(CultureInfo.InvariantCulture));
        ulong mem = totalSysMem;
        if (CgroupJSON.Cgroup is { } cg)
        {
            long cgCPUNum = CgroupCPUNum(cg);
            (long cpuNum, long cpuQuota, long cpuPeriod) = CalculateCPUNum(cg, cgCPUNum, CPULimits, conf.CPUNumFromQuota);
            cmd.Args.Add("--cpu-num");
            cmd.Args.Add(cpuNum.ToString(CultureInfo.InvariantCulture));
            if (CPULimits is not null)
            {
                cmd.Args.Add("--lifecycle-cpu-num");
                cmd.Args.Add(CPULimits.LifecycleCPUNum(cgCPUNum).ToString(CultureInfo.InvariantCulture));
            }
            cmd.Env.Add("GOMAXPROCS=" + cpuNum.ToString(CultureInfo.InvariantCulture));
            if (cpuQuota > 0)
            {
                cmd.Args.Add("--cpu-quota");
                cmd.Args.Add(cpuQuota.ToString(CultureInfo.InvariantCulture));
            }
            if (cpuPeriod > 0)
            {
                cmd.Args.Add("--cpu-period");
                cmd.Args.Add(cpuPeriod.ToString(CultureInfo.InvariantCulture));
            }
            ulong memLimit;
            try
            {
                memLimit = cg.MemoryLimit();
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"getting memory limit from cgroups: {e.Message}", e);
            }
            mem = Math.Min(mem, memLimit);
        }
        cmd.Args.Add("--total-memory");
        cmd.Args.Add(mem.ToString(CultureInfo.InvariantCulture));
        string productName = SU.ProductName(spec);
        if (productName.Length != 0)
        {
            cmd.Args.Add("--product-name");
            cmd.Args.Add(productName);
        }
        if (args.Attached)
        {
            // The sandbox dies with this process, and so do its children.
            cmd.SysProcAttr.Pdeathsig = 9;
            cmd.Args.Add("--attached");
        }
        if (args.ExecFile is not null)
        {
            donations.Donate("exec-fd", args.ExecFile);
        }
        nextFD = donations.Transfer(cmd, nextFD);
        CheckNotDirectories([.. cmd.ExtraFiles.Select(f => f.SafeFileHandle)]);
        // Files passed with --pass-fd may be directories.
        _ = Agency.DonateAndTransferCustomFiles(cmd, nextFD, args.PassFiles);
        // The container id is the last argument.
        cmd.Args.Add(ID);

        Agency.LogDonations(cmd);
        Log.Debugf($"Starting sandbox: {cmd.Path} [{string.Join(' ', cmd.Args)}]");
        // Tell the sandbox when it was spawned.
        cmd.Env = [.. StarttimePkg.SpawnEnviron(cmd.Env)];
        long pid;
        try
        {
            if (TestStartInNS is { } hook)
            {
                pid = hook(cmd, nss);
            }
            else
            {
                SU.StartInNS(cmd, nss);
                pid = cmd.Pid;
            }
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            string msg = $"starting sandbox: {e.Message}";
            // A permission error may come from the binary's mode bits.
            if (msg.Contains("permission denied", StringComparison.Ordinal) && CheckBinaryPermissions(conf) is { } permsErr)
            {
                throw new RunscException($"{msg}: {permsErr}", e);
            }
            throw new RunscException(msg, e);
        }
        OriginalOOMScoreAdj = SU.GetOOMScoreAdj(pid);
        if (setUserMappings)
        {
            SetUserMappings(spec, pid);
        }
        _child = true;
        Pid.Store(pid);
        PidIdentity = SU.ProcessIdentity(pid);
        Log.Infof($"Sandbox started, PID: {pid}");
    }

    private (string Path, int Fd) CreateControlSocketOrThrow(string rootDir)
    {
        try
        {
            return CreateControlSocket(rootDir, ID);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to create control socket: {e.Message}", e);
        }
    }

    private static void Wrap(Action a, string what)
    {
        try
        {
            a();
        }
        catch (RunscException e)
        {
            throw new RunscException($"{what}: {e.Message}", e);
        }
    }

    // Donates the /proc unmounter to a sandbox that sets up its own root.
    private static void DonateProcUmounter(Config conf, Agency donations)
    {
        if (conf.Rootless)
        {
            return;
        }
        Gvisorbinaries.Binary b = Gvisorbinaries.Gvisorbinaries.ProcUmounter;
        string p = b.TryPath(out Exception? err) ?? throw new RunscException($"sidecar {GoText.Quote(b.Name)} not usable: {err!.Message}", err);
        GoFile f;
        try
        {
            f = GoOs.OpenFile(p, LinuxAbi.O_PATH, 0);
        }
        catch (GoPathError e)
        {
            throw new RunscException($"cannot open {GoText.Quote(p)}: {e.Message}", e);
        }
        donations.DonateAndClose("proc-umounter-fd", f);
    }

    /// <summary>
    /// Prepares cmd for a rootless sandbox: donates one end of a sync socket
    /// pair and sets the ambient capabilities. Returns the other end.
    /// </summary>
    public static GoFile ConfigureCmdForRootless(ExecCmd cmd, Agency donations)
    {
        int r = Posix.Socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | LinuxAbi.SOCK_CLOEXEC, 0, out int fd0, out int fd1);
        if (r < 0)
        {
            throw new GoSyscallError(Gvx.Host.HostErrno.FromResult(r));
        }
        donations.DonateAndClose("sync-userns-fd", new GoFile(fd1, "userns sync other FD"));
        cmd.SysProcAttr ??= new SysProcAttr();
        // CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID, and
        // SYS_CHROOT set up the root; SETUID and SETGID change ids;
        // SYS_ADMIN mounts; SETPCAP clears the bounding set.
        cmd.SysProcAttr.AmbientCaps = [0, 1, 2, 3, 4, 18, 7, 6, 21, 8];
        return new GoFile(fd0, "userns sync FD");
    }

    /// <summary>Reports whether the spec's id mappings map only the current user and group.</summary>
    public static bool CanUseUnprivilegedMapping(Spec spec)
    {
        if (spec.Linux is null)
        {
            return true;
        }
        if (spec.Linux.UIDMappings is { Count: > 0 } u && (u.Count != 1 || u[0].Size != 1 || u[0].HostID != (uint)Posix.Geteuid()))
        {
            return false;
        }
        // Go compares with getegid(2); the real and effective gid agree for runsc.
        if (spec.Linux.GIDMappings is { Count: > 0 } g && (g.Count != 1 || g[0].Size != 1 || g[0].HostID != (uint)Posix.Getgid()))
        {
            return false;
        }
        return true;
    }

    /// <summary>Writes the spec's id mappings for process pid with newuidmap and newgidmap.</summary>
    public static void SetUserMappings(Spec spec, long pid)
    {
        Log.Debugf($"Setting user mappings");
        foreach ((List<LinuxIDMapping>? maps, string tool) in (ReadOnlySpan<(List<LinuxIDMapping>?, string)>)[(spec.Linux!.UIDMappings, "newuidmap"), (spec.Linux.GIDMappings, "newgidmap")])
        {
            if (maps is not { Count: > 0 })
            {
                continue;
            }
            var args = new List<string> { pid.ToString(CultureInfo.InvariantCulture) };
            foreach (LinuxIDMapping m in maps)
            {
                Log.Infof($"Mapping host uid {m.HostID} to container uid {m.ContainerID} (size={m.Size})");
                args.Add(m.ContainerID.ToString(CultureInfo.InvariantCulture));
                args.Add(m.HostID.ToString(CultureInfo.InvariantCulture));
                args.Add(m.Size.ToString(CultureInfo.InvariantCulture));
            }
            var psi = new System.Diagnostics.ProcessStartInfo(tool) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            args.ForEach(psi.ArgumentList.Add);
            try
            {
                using System.Diagnostics.Process p = System.Diagnostics.Process.Start(psi)!;
                string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
                p.WaitForExit();
                Log.Debugf($"{tool}: {string.Join(' ', args)}\n{output}");
                if (p.ExitCode != 0)
                {
                    throw new RunscException($"{tool} failed: exit status {p.ExitCode}");
                }
            }
            catch (System.ComponentModel.Win32Exception e)
            {
                throw new RunscException($"{tool} failed: exec: {GoText.Quote(tool)}: {e.Message}", e);
            }
        }
    }

    private void ConfigureStdios(Config conf, FileStream[] stdios)
    {
        CheckNotDirectories([.. stdios.Select(f => new Microsoft.Win32.SafeHandles.SafeFileHandle(GoFile.FdOf(f), ownsHandle: false))]);
        if (conf.Rootless || conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            // Rootless and test sandboxes run as the current user.
            return;
        }
        if (UID < 0 || GID < 0)
        {
            throw new InvalidOperationException($"sandbox UID/GID is not set: {UID}/{GID}");
        }
        foreach (FileStream file in stdios)
        {
            Log.Debugf($"Changing {GoText.Quote(file.Name)} ownership to {UID}/{GID}");
            int r = Posix.Fchown(GoFile.FdOf(file), (uint)UID, (uint)GID);
            if (r < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e is Errno.EINVAL or Errno.EPERM or Errno.EROFS)
                {
                    Log.Warningf($"can't change an owner of {file.Name}: chown {file.Name}: {e.HostMessage()}");
                    continue;
                }
                throw new GoPathError("chown", file.Name, e);
            }
        }
    }

    // checkBinaryPermissions explains a failure to execute the sentry.
    private static string? CheckBinaryPermissions(Config conf)
    {
        // Others need execute permission, and read for ptrace.
        uint neededBits = conf.Platform == "ptrace" ? 0x5u : 0x1u;
        string? exePath = SentryBinary(conf).TryPath(out Exception? err);
        if (exePath is null)
        {
            return $"getting Sentry path: {err!.Message}";
        }
        if (GoOs.TryStat(exePath, out GoFileInfo info) is var e && e != Errno.NOERRNO)
        {
            return $"stat file: stat {exePath}: {e.HostMessage()}";
        }
        if ((info.Mode & neededBits) != neededBits)
        {
            return SU.FaqErrorMsg("runsc-perms", $"{exePath} does not have the correct permissions");
        }
        return null;
    }
}
