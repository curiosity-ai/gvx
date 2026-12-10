// Port of the creation and start paths of runsc/container/container.go:
// New, createRoot, createSubcontainer, Start, Restore, startLocked, Run,
// Update, Execute, PortForward, TarRootfsUpperLayer, ForwardSignals,
// Checkpoint, FSSave, GetNetworkConfig, the gofer process, the gofer mount
// configurations and filestores, cgroup setup, and directfs user mappings.

using System.Globalization;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cgroup;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using LinuxAbi = Gvx.Abi.Linux;
using RunscSandbox = Gvx.Runsc.Sandbox.Sandbox;
using SandboxArgs = Gvx.Runsc.Sandbox.Args;
using SandboxCPULimits = Gvx.Runsc.Sandbox.CPULimits;
using SU = Gvx.Runsc.Specutils.Specutils;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Runsc.Container;

/// <summary>Configures a new container (Go: container.Args).</summary>
public sealed class Args
{
    /// <summary>The container id.</summary>
    public string ID { get; set; } = "";

    /// <summary>The OCI spec of the container.</summary>
    public Spec? Spec { get; set; }

    /// <summary>The bundle directory.</summary>
    public string BundleDir { get; set; } = "";

    /// <summary>The Unix socket that receives the console; may be empty.</summary>
    public string ConsoleSocket { get; set; } = "";

    /// <summary>The file to write the root process pid to; may be empty.</summary>
    public string PIDFile { get; set; } = "";

    /// <summary>The user-visible log file; only for the root container.</summary>
    public string UserLog { get; set; } = "";

    /// <summary>The sandbox dies with the caller; only for the root container.</summary>
    public bool Attached { get; set; }

    /// <summary>Host files exposed to the application; only for a new sandbox.</summary>
    public Dictionary<int, FileStream> PassFiles { get; set; } = [];

    /// <summary>The host file used for program execution.</summary>
    public FileStream? ExecFile { get; set; }

    /// <summary>Filesystem checkpoints to restore; only for a new sandbox.</summary>
    public List<string> FSRestoreImagePaths { get; set; } = [];

    /// <summary>Opens the filesystem checkpoint files with O_DIRECT.</summary>
    public bool FSRestoreDirect { get; set; }

    /// <summary>The sentry checkpoint directory, the default of FSRestoreImagePaths.</summary>
    public string CheckpointDirPath { get; set; } = "";

    /// <summary>Creates a sandbox with no root container.</summary>
    public bool NoRootContainer { get; set; }
}

public sealed partial class Container
{
    /// <summary>
    /// Replaces specutils.StartInNS for the gofer in tests: it receives the
    /// command and namespaces, starts a process, and returns its pid.
    /// </summary>
    internal static Func<ExecCmd, IReadOnlyList<LinuxNamespace>, long>? TestStartGofer { get; set; }

    /// <summary>Replaces sandbox.New in tests.</summary>
    internal static Func<Config, SandboxArgs, RunscSandbox>? TestSandboxNew { get; set; }

    // Set when the gofer no longer needs its gofer-to-host RPCs; null if it
    // never needs them.
    private ManualResetEventSlim? _goferRPCDone;

    /// <summary>
    /// Creates the container in a new sandbox process, or in the existing
    /// sandbox its annotations name. The caller must destroy the container.
    /// </summary>
    public static Container New(Config conf, Args args)
    {
        Log.Debugf($"Create container, cid: {args.ID}, rootDir: {GoText.Quote(conf.RootDir)}");
        Spec spec = args.Spec ?? throw new RunscException("container spec is not set");
        args.FSRestoreImagePaths = [.. args.FSRestoreImagePaths.Where(p => p.Length != 0)];
        if (SU.IsRootContainer(spec) && args.FSRestoreImagePaths.Count == 0 && args.CheckpointDirPath.Length != 0 &&
            RunscSandbox.HasFSCheckpointManifest(args.CheckpointDirPath))
        {
            args.FSRestoreImagePaths = [args.CheckpointDirPath];
        }
        ValidateID(args.ID);
        if (args.PassFiles.Count != 0 && !SU.IsRootContainer(spec))
        {
            throw new RunscException("passed files are supported only when creating a new sandbox");
        }
        try
        {
            GoOs.MkdirAll(conf.RootDir, 0x1c9 /* 0711 */);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"creating container root directory {GoText.Quote(conf.RootDir)}: {e.Message}", e);
        }
        try
        {
            ModifySpecForDirectfs(conf, spec);
        }
        catch (RunscException e)
        {
            throw new RunscException($"failed to modify spec for directfs: {e.Message}", e);
        }
        string sandboxID = args.ID;
        if (!SU.IsRootContainer(spec))
        {
            if (!SU.SandboxID(spec, out sandboxID))
            {
                throw new RunscException("no sandbox ID found when creating container");
            }
            if (args.FSRestoreImagePaths.Count > 0)
            {
                throw new RunscException("cannot set FSRestoreImagePaths when creating container in existing sandbox");
            }
        }
        if (args.NoRootContainer)
        {
            if (!SU.IsRootContainer(spec))
            {
                throw new RunscException("NoRootContainer can only be set when creating the sandbox, not a subcontainer");
            }
            if (args.ConsoleSocket.Length != 0)
            {
                throw new RunscException("ConsoleSocket cannot be set with NoRootContainer: there is no root container process to give a terminal to");
            }
            if (args.PassFiles.Count > 0 || args.ExecFile is not null)
            {
                throw new RunscException("PassFiles and ExecFile cannot be set with NoRootContainer: there is no root container process to pass them to");
            }
        }

        var c = new Container
        {
            ID = args.ID,
            Spec = spec,
            ConsoleSocket = args.ConsoleSocket,
            BundleDir = args.BundleDir,
            Status = Gvx.Runsc.Container.Status.Creating,
            _allowWrite = true, // Never serialized yet, so writable.
            CreatedAt = Gvx.Time.GoTime.Now(),
            Owner = Environment.GetEnvironmentVariable("USER") ?? "",
            Saver = new StateFile { RootDir = conf.RootDir, ID = new FullID { SandboxID = sandboxID, ContainerID = args.ID } },
        };
        // Lock the state file to prevent concurrent creations with this id.
        try
        {
            c.Saver.LockForNew();
        }
        catch (RunscException e)
        {
            // Nothing is allocated yet; an existing container must survive.
            throw new RunscException($"cannot lock container metadata file: {e.Message}", e);
        }
        ICgroup? rootCgroup = null;
        bool ok = false;
        try
        {
            try
            {
                if (SU.IsRootContainer(spec))
                {
                    try
                    {
                        c.CreateRoot(conf, args, sandboxID);
                    }
                    catch (Exception e) when (e.Data[RollbackCgroupKey] is ICgroup cg)
                    {
                        rootCgroup = cg;
                        throw;
                    }
                }
                else
                {
                    Log.Debugf($"Creating new container, cid: {c.ID}, sandbox: {sandboxID}");
                    var fullID = new FullID { SandboxID = sandboxID, ContainerID = sandboxID };
                    Container sb;
                    try
                    {
                        sb = Load(conf.RootDir, fullID, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true });
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new RunscException($"cannot load sandbox: {e.Message}", e);
                    }
                    c.Sandbox = sb.Sandbox;
                    c.CreateSubcontainer(conf, spec);
                }
                c.ChangeStatus(Gvx.Runsc.Container.Status.Created);
                c.SaveLocked();

                // "If any prestart hook fails, the runtime MUST generate an
                // error, stop and destroy the container" -OCI spec. runc ran
                // the deprecated prestart hooks from create, before
                // CreateRuntime.
                if (c.Spec!.Hooks is { } hooks)
                {
                    SU.ExecuteHooks(hooks.Prestart, c.State());
                    SU.ExecuteHooks(hooks.CreateRuntime, c.State());
                }
                // Wait until the gofer no longer needs this process.
                c._goferRPCDone?.Wait();

                // Containerd considers create complete once the PID file
                // exists, so it comes last.
                if (args.PIDFile.Length != 0)
                {
                    try
                    {
                        GoOs.WriteFile(args.PIDFile, System.Text.Encoding.ASCII.GetBytes(c.SandboxPid().ToString(CultureInfo.InvariantCulture)), 0x1a4);
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new RunscException($"error writing PID file: {e.Message}", e);
                    }
                }
                ok = true;
                return c;
            }
            finally
            {
                c.Saver.UnlockOrDie();
            }
        }
        finally
        {
            if (!ok)
            {
                // Clean up the partially created container; keep the creation
                // error. Stop the gofer before removing its cgroup.
                try
                {
                    c.Destroy();
                }
                catch (Exception e) when (e is IOException or RunscException or InvalidOperationException)
                {
                    Log.Warningf($"destroying container after failed creation: {e.Message}");
                }
                if (rootCgroup is not null)
                {
                    try
                    {
                        rootCgroup.Uninstall();
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        Log.Warningf($"removing cgroup after failed container creation: {e.Message}");
                    }
                }
            }
        }
    }

    /// <summary>
    /// Creates the sandbox of a root container. On failure, the exception's
    /// data holds the cgroup that still needs to be removed under
    /// RollbackCgroupKey (Go returns it).
    /// </summary>
    private void CreateRoot(Config conf, Args args, string sandboxID)
    {
        Log.Debugf($"Creating new sandbox for container, cid: {args.ID}");
        Spec spec = args.Spec!;
        spec.Linux ??= new Linux();
        // The sandbox cgroup's device rules depend on the modules this loads.
        NvProxyPreGoferHostSetup(spec, conf);
        // Tests lack the permission to use cgroups.
        if (spec.Linux.CgroupsPath.Length == 0 && !conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            spec.Linux.CgroupsPath = "/" + args.ID;
        }
        ICgroup? subCgroup = null;
        ICgroup? parentCgroup = null;
        ICgroup? containerCgroup = null;
        SandboxCPULimits? cpuLimits = null;
        if (!conf.IgnoreCgroups)
        {
            cpuLimits = NewCPULimits(conf, spec.Linux.Resources, WillRestoreSandbox(args));
            if (spec.Annotations?.TryGetValue(CgroupParentAnnotation, out string? parentPath) == true && cpuLimits is not null)
            {
                LogCPUPoliciesNotApplied(conf, $"the orchestrator owns the pod cgroup {GoText.Quote(parentPath)}. Note that this means gVisor sandbox lifecycle operations are being capped by the pod CPU limit, and could go faster otherwise");
                cpuLimits = null;
            }
            // Join the cgroup before any process starts, so every process
            // and its children belong to it.
            try
            {
                (parentCgroup, subCgroup) = SetupCgroupForRoot(conf, spec, cpuLimits);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"cannot set up cgroup for root: {e.Message}", e);
            }
            if (cpuLimits is not null && parentCgroup is null)
            {
                cpuLimits = null;
            }
            if (cpuLimits is not null && !Cgroup.Cgroup.OwnsCPULimit(parentCgroup!))
            {
                LogCPUPoliciesNotApplied(conf, "runsc did not create the sandbox cgroup. Note that this means gVisor sandbox lifecycle operations are being capped by the CPU limit you set in that cgroup, and could go faster otherwise");
                cpuLimits = null;
            }
            // cgroup v2 forbids joining non-leaf cgroups (EBUSY).
            containerCgroup = subCgroup is not null && !conf.SystemdCgroup && Cgroup.Cgroup.IsOnlyV2() ? subCgroup : parentCgroup;
        }
        CompatCgroup = new CgroupJSON { Cgroup = subCgroup };
        try
        {
            PodMountHints? mountHints;
            try
            {
                mountHints = PodMountHints.NewPodMountHints(spec);
            }
            catch (InvalidOperationException e)
            {
                throw new RunscException($"error creating pod mount hints: {e.Message}", e);
            }
            string nvidiaDriverVersion = "";
            if (SU.NVProxyEnabled(spec, conf))
            {
                // runsc may join the sandbox cgroup below, which denies the
                // NVIDIA devices to a container without GPUs.
                try
                {
                    nvidiaDriverVersion = RunscSandbox.NVProxyDriverVersion(conf);
                }
                catch (RunscException e)
                {
                    throw new RunscException($"failed to get Nvidia driver version: {e.Message}", e);
                }
            }
            Cgroup.Cgroup.RunInCgroup(containerCgroup, cloneIntoCgroupFD =>
            {
                if (Cgroup.Cgroup.IsOnlyV2())
                {
                    Hostsettings.Hostsettings.ReportCgroupNSDelegate(conf, Cgroup.Cgroup.HasNSDelegate());
                    AllowDevices(conf, containerCgroup, spec);
                }
                FileStream specFile;
                try
                {
                    if (!args.NoRootContainer)
                    {
                        // C#-only HTTP egress proxy (docs/port/http-proxy.md); a no-op without it.
                        Gvx.Runsc.Gofer.Net.RunscHttpProxy.PrepareSandbox(spec);
                    }
                    specFile = SU.CopySpec(spec);
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    throw new RunscException($"cannot copy spec file: {e.Message}", e);
                }
                using (specFile)
                {
                    // Without a root container there is nothing for a gofer
                    // to serve; subcontainers get their own.
                    GoferFiles gofer = default;
                    if (!args.NoRootContainer)
                    {
                        try
                        {
                            gofer = CreateGoferProcess(conf, specFile, mountHints, args.Attached, cloneIntoCgroupFD, containerCgroup, cpuLimits);
                        }
                        catch (RunscException e)
                        {
                            throw new RunscException($"cannot create gofer process: {e.Message}", e);
                        }
                    }
                    // Any error after this point must destroy the container.
                    var sandArgs = new SandboxArgs
                    {
                        ID = sandboxID,
                        Spec = spec,
                        BundleDir = args.BundleDir,
                        ConsoleSocket = args.ConsoleSocket,
                        UserLog = args.UserLog,
                        IOFiles = [.. gofer.IOFiles ?? []],
                        DevIOFile = gofer.DevIOFile,
                        SpecFile = specFile,
                        MountsFile = gofer.MountsFile,
                        Cgroup = containerCgroup,
                        CPULimits = cpuLimits,
                        CloneIntoCgroupFD = cloneIntoCgroupFD is null ? null : new FileStream(cloneIntoCgroupFD, FileAccess.Read),
                        Attached = args.Attached,
                        GoferFilestoreFiles = [.. gofer.Filestores ?? []],
                        GoferMountConfs = GoferMountConfs ?? [],
                        MountHints = mountHints,
                        PassFiles = args.PassFiles,
                        ExecFile = args.ExecFile,
                        FSRestoreImagePaths = args.FSRestoreImagePaths,
                        FSRestoreDirect = args.FSRestoreDirect,
                        NoRootContainer = args.NoRootContainer,
                        NvidiaDriverVersion = nvidiaDriverVersion,
                    };
                    try
                    {
                        Sandbox = TestSandboxNew is { } hook ? hook(conf, sandArgs) : RunscSandbox.New(conf, sandArgs);
                    }
                    catch (RunscException e)
                    {
                        throw new RunscException($"cannot create sandbox: {e.Message}", e);
                    }
                }
            });
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            if (parentCgroup is not null)
            {
                e.Data[RollbackCgroupKey] = parentCgroup;
            }
            throw;
        }
    }

    // The exception data key under which CreateRoot leaves the cgroup to remove.
    internal const string RollbackCgroupKey = "runsc.rollbackCgroup";

    private void CreateSubcontainer(Config conf, Spec spec)
    {
        ICgroup? subCgroup = SetupCgroupForSubcontainer(conf, spec);
        CompatCgroup = new CgroupJSON { Cgroup = subCgroup };
        // With a console socket, send the pty master there and the replica
        // to the sandbox.
        FileStream? tty = null;
        if (ConsoleSocket.Length != 0)
        {
            try
            {
                tty = Console.Console.NewWithSocket(ConsoleSocket);
            }
            catch (RunscException e)
            {
                throw new RunscException($"setting up console with socket {GoText.Quote(ConsoleSocket)}: {e.Message}", e);
            }
        }
        try
        {
            Sandbox!.CreateSubcontainer(conf, ID, tty);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"cannot create subcontainer: {e.Message}", e);
        }
        finally
        {
            // The sandbox has its own copy now.
            tty?.Dispose();
        }
    }

    /// <summary>Starts the containerized process inside the sandbox.</summary>
    public void Start(Config conf)
    {
        Log.Debugf($"Start container, cid: {ID}");
        StartImpl(conf, "start", Sandbox!.StartRoot, Sandbox!.StartSubcontainer);
    }

    /// <summary>Restores the container's kernel and file system from a checkpoint.</summary>
    public void Restore(Config conf, string imagePath, Sandbox.DirectIO directIO, bool background, CreateLinksAndRoutesArgs? networkArgs)
    {
        Log.Debugf($"Restore container, cid: {ID}");
        StartImpl(conf, "restore", (cf, spec) => Sandbox!.Restore(cf, spec, ID, imagePath, directIO, background, networkArgs), Sandbox!.RestoreSubcontainer);
    }

    private delegate bool StartSub(Spec spec, Config conf, string cid, IReadOnlyList<FileStream> stdios, IReadOnlyList<FileStream> goferFiles, IReadOnlyList<FileStream> goferFilestores, FileStream? devIOFile, IReadOnlyList<GoferMountConf>? goferConfs);

    private void StartImpl(Config conf, string action, Action<Config, Spec> startRoot, StartSub startSub)
    {
        Modify(() => StartLocked(conf, action, startRoot, startSub));
        // Adjust the sandbox's oom_score_adj after saving c, without its lock.
        AdjustSandboxOOMScoreAdj(Sandbox!, Spec!, Saver.RootDir, false);
        // The gofer is dedicated to the container: give it the container's
        // oom_score_adj in case it uses too much memory.
        AdjustGoferOOMScoreAdj();
    }

    private void AdjustGoferOOMScoreAdj()
    {
        long goferPid = GoferPid.Load();
        if (goferPid == 0 || Spec!.Process?.OOMScoreAdj is not { } adj)
        {
            return;
        }
        SetOOMScoreAdj(goferPid, adj);
    }

    // Preconditions: Saver is locked.
    private void StartLocked(Config conf, string action, Action<Config, Spec> startRoot, StartSub startSub)
    {
        if (RequireStatus(action, Gvx.Runsc.Container.Status.Created) is { } statusErr)
        {
            if (Status == Gvx.Runsc.Container.Status.Stopped && IsSandboxRoot() && !IsSandboxRunning())
            {
                throw new RunscException($"{statusErr.Message}: {RunscSandbox.ExitedBeforeStartError(conf).Message}", statusErr);
            }
            throw statusErr;
        }
        // "If any prestart hook fails, the runtime MUST generate an error,
        // stop and destroy the container" -OCI spec.
        if (Spec!.Hooks is { StartContainer.Count: > 0 })
        {
            Log.Warningf($"StartContainer hook skipped because running inside container namespace is not supported");
        }
        Exception? err = null;
        if (SU.IsRootContainer(Spec))
        {
            try
            {
                startRoot(conf, Spec);
                // Save right away so NetgoferPid and other runtime updates
                // persist, letting `runsc delete` stop the netgofer even if
                // later steps fail.
                try
                {
                    SaveLocked();
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    Sandbox?.StopNetgofer();
                    throw;
                }
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                err = e;
            }
        }
        else
        {
            // Join the sandbox cgroup before the gofer starts, so it and its
            // children belong to it.
            bool subStarted = false;
            bool kernelStarted = false;
            // c.Sandbox is a copy from when this subcontainer was created;
            // Update changes only the root container's state.
            SandboxCPULimits? cpuLimits = Sandbox!.CPULimits;
            try
            {
                cpuLimits = Load(Saver.RootDir, new FullID { SandboxID = Sandbox.ID, ContainerID = Sandbox.ID }, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true }).Sandbox!.CPULimits;
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
            }
            try
            {
                Cgroup.Cgroup.RunInCgroup(Sandbox.CgroupJSON.Cgroup, cloneIntoCgroupFD =>
                {
                    AllowDevices(conf, Sandbox.CgroupJSON.Cgroup, Spec);
                    FileStream specFile;
                    try
                    {
                        specFile = SU.CopySpec(Spec);
                    }
                    catch (Exception e) when (e is IOException or RunscException)
                    {
                        throw new RunscException($"cannot copy spec file: {e.Message}", e);
                    }
                    using (specFile)
                    {
                        GoferFiles gofer = CreateGoferProcess(conf, specFile, Sandbox.MountHints, false, cloneIntoCgroupFD, Sandbox.CgroupJSON.Cgroup, cpuLimits);
                        try
                        {
                            if (gofer.MountsFile is not null)
                            {
                                List<ResolvedMount>? resolved;
                                try
                                {
                                    resolved = SU.ReadMounts(gofer.MountsFile);
                                }
                                catch (Exception e) when (e is IOException or RunscException)
                                {
                                    throw new RunscException($"reading mounts file: {e.Message}", e);
                                }
                                try
                                {
                                    SU.ApplyResolvedMounts(Spec, GoferMountConfs!, resolved);
                                }
                                catch (RunscException e)
                                {
                                    throw new RunscException($"applying resolved mounts: {e.Message}", e);
                                }
                            }
                            // Without a terminal, pass the stdios; a TTY was
                            // set up at create otherwise.
                            FileStream[] stdios = Spec.Process!.Terminal ? [] : [GoFile.Stdio(0), GoFile.Stdio(1), GoFile.Stdio(2)];
                            subStarted = true; // Even if startSub fails.
                            kernelStarted = startSub(Spec, conf, ID, stdios, gofer.IOFiles ?? [], gofer.Filestores ?? [], gofer.DevIOFile, GoferMountConfs);
                        }
                        finally
                        {
                            gofer.Dispose();
                        }
                    }
                });
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                err = e;
            }
            // In a sandbox without a root container, the first subcontainer
            // that starts ends sandbox creation, even if it fails: user code
            // may have run.
            if (kernelStarted || (subStarted && Sandbox.Creating))
            {
                try
                {
                    FinishSubcontainerStart(kernelStarted);
                }
                catch (RunscException e)
                {
                    err = err is null ? e : new RunscException(err.Message + "\n" + e.Message, err);
                }
            }
        }
        if (err is not null)
        {
            if (SU.IsRootContainer(Spec) && Sandbox is not null)
            {
                Sandbox.StopNetgofer();
            }
            // Errors from the sandbox mean it was up at some point, even if
            // it exited since.
            if (HasRemoteError(err))
            {
                // Treat the container as stopped.
                if (SU.IsRootContainer(Spec))
                {
                    try
                    {
                        if (Sandbox!.ContainerRuntimeState(ID) == ContainerRuntimeState.RuntimeStateStopped)
                        {
                            ChangeStatus(Gvx.Runsc.Container.Status.Stopped);
                            try
                            {
                                SaveLocked();
                            }
                            catch (Exception e) when (e is IOException or RunscException)
                            {
                                Log.Warningf($"Cannot mark container {GoText.Quote(ID)} as stopped: {e.Message}");
                            }
                        }
                    }
                    catch (RunscException)
                    {
                    }
                }
            }
            else if (ExitedWithin(Sandbox!.Pid.Load(), Sandbox.PidIdentity, 100 * Gvx.Time.Duration.MillisecondNs))
            {
                throw new RunscException($"{err.Message}: {RunscSandbox.ExitedBeforeStartError(conf).Message}", err);
            }
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(err);
        }
        // "If any poststart hook fails, the runtime MUST generate an error,
        // stop the container, and continue the lifecycle at step 12" - OCI spec.
        if (Spec.Hooks is { } hooks)
        {
            try
            {
                SU.ExecuteHooks(hooks.Poststart, State());
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                if (SU.IsRootContainer(Spec) && Sandbox is not null)
                {
                    Sandbox.StopNetgofer();
                }
                throw;
            }
        }
        ChangeStatus(Gvx.Runsc.Container.Status.Running);
    }

    private static bool HasRemoteError(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is UrpcRemoteException)
            {
                return true;
            }
        }
        return false;
    }

    private static bool ExitedWithin(long pid, ulong identity, long timeoutNs)
    {
        try
        {
            SU.WaitForNonChildExit(pid, identity, timeoutNs);
            return true;
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return false;
        }
    }

    /// <summary>
    /// Applies the application CPU limit under the root state file lock, so
    /// that it uses the latest limit that Update set.
    /// </summary>
    private void FinishSubcontainerStart(bool kernelStarted)
    {
        Exception? err = null;
        try
        {
            Container root = Load(Saver.RootDir, new FullID { SandboxID = Sandbox!.ID, ContainerID = Sandbox.ID }, new LoadOpts { Exact = true, SkipCheck = true });
            try
            {
                if (kernelStarted)
                {
                    root.RestoreAppCPULimitLocked();
                }
                else
                {
                    root.Modify(() => root.Sandbox!.MarkCreated());
                }
            }
            finally
            {
                root.Saver.Close();
            }
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            err = e;
        }
        if (!kernelStarted && GoOs.IsNotExist(err))
        {
            // The sandbox was deleted before creation finished.
            return;
        }
        if (err is not null)
        {
            throw Sandbox!.DestroyOverCPULimit(new RunscException($"cannot apply the application CPU limit for sandbox {GoText.Quote(Sandbox.ID)}: {err.Message}", err));
        }
    }

    // Applies the latest saved CPU limit under the root state file lock.
    private void RestoreAppCPULimitLocked()
    {
        Saver.Lock();
        try
        {
            ReloadLocked();
            Sandbox!.RestoreAppCPULimit();
        }
        finally
        {
            Saver.UnlockOrDie();
        }
    }

    /// <summary>Creates, starts, and (if attached) waits for a container.</summary>
    public static uint Run(Config conf, Args args)
    {
        Log.Debugf($"Run container, cid: {args.ID}, rootDir: {GoText.Quote(conf.RootDir)}");
        Container c;
        try
        {
            c = New(conf, args);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"creating container: {e.Message}", e);
        }
        bool release = false;
        try
        {
            try
            {
                c.Start(conf);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"starting container: {e.Message}", e);
            }
            // With a terminal, forward signals to the sandbox; otherwise
            // Ctrl+C would end this process and the terminal with it.
            Action? stopForwarding = null;
            if (c.Spec!.Process is { Terminal: true })
            {
                stopForwarding = c.ForwardSignals(0, true);
            }
            try
            {
                if (args.Attached)
                {
                    return c.Wait();
                }
                release = true;
                return 0;
            }
            finally
            {
                stopForwarding?.Invoke();
            }
        }
        finally
        {
            if (!release)
            {
                try
                {
                    c.Destroy();
                }
                catch (Exception e) when (e is IOException or RunscException or InvalidOperationException)
                {
                    // Errors of Destroy itself are ignored.
                    _ = e;
                }
            }
        }
    }

    /// <summary>Sets the resources of a running container.</summary>
    public void Update(Config conf, LinuxResources res)
    {
        Log.Debugf($"Set resources for container, cid: {ID}");
        Modify(() =>
        {
            if (RequireStatus("set resources for", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running) is { } e)
            {
                throw e;
            }
            if (Sandbox is null)
            {
                throw new RunscException("sandbox cannot be nil");
            }
            if (Sandbox.IsRootContainer(ID))
            {
                ICgroup cg = Sandbox.CgroupJSON.Cgroup ?? throw new RunscException("cgroup cannot be nil");
                SandboxCPULimits? oldCPULimits = Sandbox.CPULimits;
                if (Spec!.Annotations?.ContainsKey(CgroupParentAnnotation) != true && Cgroup.Cgroup.OwnsCPULimit(cg))
                {
                    Sandbox.CPULimits = NewCPULimits(conf, res, oldCPULimits is not null && oldCPULimits.WillRestore);
                }
                try
                {
                    cg.Update(CgroupResources(res));
                }
                catch (Exception err) when (err is IOException or RunscException)
                {
                    // Set the original back.
                    Sandbox.CPULimits = oldCPULimits;
                    try
                    {
                        cg.Update(CgroupResources(Spec.Linux!.Resources));
                    }
                    catch (Exception err2) when (err2 is IOException or RunscException)
                    {
                        throw new RunscException($"setting back cgroup configs failed due to error: {err2.Message}, your state file and actual configs might be inconsistent", err2);
                    }
                    throw;
                }
            }
            Spec!.Linux!.Resources = res;
        });
    }

    /// <summary>Runs a command in the container and returns its PID.</summary>
    public int Execute(Config conf, ExecArgs args)
    {
        Log.Debugf($"Execute in container, cid: {ID}, args: {args}");
        if (RequireStatus("execute in", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running) is { } e)
        {
            throw e;
        }
        args.ContainerID = ID;
        return Sandbox!.Execute(conf, args);
    }

    /// <summary>Starts port forwarding to the container.</summary>
    public void PortForward(PortForwardOpts opts)
    {
        if (RequireStatus("port forward", Gvx.Runsc.Container.Status.Running) is { } e)
        {
            throw e;
        }
        opts.ContainerID = ID;
        Sandbox!.PortForward(opts);
    }

    /// <summary>Writes the rootfs upper layer of the container as a tar file to outFD.</summary>
    public void TarRootfsUpperLayer(FileStream outFD)
    {
        Log.Debugf($"TarRootfsUpperLayer, cid: {ID}");
        CheckSandboxRunning();
        Sandbox!.TarRootfsUpperLayer(ID, outFD);
    }

    /// <summary>
    /// Forwards the signals this process receives to a process of the
    /// container. Returns a function that stops forwarding.
    /// </summary>
    public Action ForwardSignals(int pid, bool fgProcess)
    {
        Log.Debugf($"Forwarding all signals to container, cid: {ID}, PIDPID: {pid}, fgProcess: {B(fgProcess)}");
        Action stop = Gvx.Sighandling.Sighandling.StartSignalForwarding(sig =>
        {
            Log.Debugf($"Forwarding signal {sig} to container, cid: {ID}, PID: {pid}, fgProcess: {B(fgProcess)}");
            try
            {
                Sandbox!.SignalProcess(ID, pid, sig, fgProcess);
            }
            catch (RunscException e)
            {
                Log.Warningf($"error forwarding signal {sig} to container {GoText.Quote(ID)}: {e.Message}");
            }
        });
        return () =>
        {
            Log.Debugf($"Done forwarding signals to container, cid: {ID}, PID: {pid}, fgProcess: {B(fgProcess)}");
            stop();
        };
    }

    /// <summary>Checkpoints the container to imagePath.</summary>
    public void Checkpoint(Config conf, string imagePath, Sandbox.CheckpointOpts opts)
    {
        Log.Debugf($"Checkpoint container, cid: {ID}");
        if (RequireStatus("checkpoint", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Paused) is { } e)
        {
            throw e;
        }
        if (Status == Gvx.Runsc.Container.Status.Paused)
        {
            // Tasks cannot exit until the sandbox resumes; the caller
            // resumes or deletes it.
            opts.SkipWaitForExit = true;
        }
        Sandbox!.Checkpoint(conf, ID, imagePath, opts);
    }

    /// <summary>Checkpoints the container's filesystems to imagePath.</summary>
    public void FSSave(Config conf, string imagePath, Sandbox.FSSaveOpts opts)
    {
        Log.Debugf($"Checkpoint container filesystem, cid: {ID}");
        if (RequireStatus("filesystem checkpoint", Gvx.Runsc.Container.Status.Created, Gvx.Runsc.Container.Status.Running, Gvx.Runsc.Container.Status.Paused) is { } e)
        {
            throw e;
        }
        Sandbox!.FSSave(conf, ID, imagePath, opts);
    }

    /// <summary>The network configuration of the sandbox.</summary>
    public CreateLinksAndRoutesArgs GetNetworkConfig()
    {
        Log.Debugf($"Returns network config, cid: {ID}");
        CheckSandboxRunning();
        return Sandbox!.GetNetworkConfig();
    }

    // ------------------------------------------------------ gofer mount confs

    /// <summary>The gofer mount configuration of one mount (Go: createGoferConf).</summary>
    internal static GoferMountConf CreateGoferConf(OverlayMedium overlayMedium, string overlaySize, string mountType, string mountSrc)
    {
        GoferMountConfLowerType lower = mountType switch
        {
            Sentryapi.Bind => GoferMountConfLowerType.Lisafs,
            "tmpfs" => GoferMountConfLowerType.NoneLower,
            "erofs" => GoferMountConfLowerType.Erofs,
            _ => throw new RunscException($"unsupported mount type {GoText.Quote(mountType)} in mount hint"),
        };
        if (overlayMedium == OverlayMedium.NoOverlay)
        {
            return new GoferMountConf { Lower = lower, Upper = GoferMountConfUpperType.NoOverlay };
        }
        if (overlayMedium == OverlayMedium.Memory)
        {
            return new GoferMountConf { Lower = lower, Upper = GoferMountConfUpperType.MemoryOverlay, Size = overlaySize };
        }
        if (overlayMedium == OverlayMedium.Self)
        {
            if (GoOs.TryStat(mountSrc, out GoFileInfo fi) is var se && se != Errno.NOERRNO)
            {
                throw new RunscException($"failed to stat mount {GoText.Quote(mountSrc)} to see if it were a directory: stat {mountSrc}: {se.HostMessage()}");
            }
            if (!fi.IsDir)
            {
                Log.Warningf($"self filestore is only supported for directory mounts, but mount {GoText.Quote(mountSrc)} is not a directory, falling back to memory");
                return new GoferMountConf { Lower = lower, Upper = GoferMountConfUpperType.MemoryOverlay, Size = overlaySize };
            }
            return new GoferMountConf { Lower = lower, Upper = GoferMountConfUpperType.SelfOverlay, Size = overlaySize };
        }
        if (overlayMedium.IsBackedByAnon())
        {
            return new GoferMountConf { Lower = lower, Upper = GoferMountConfUpperType.AnonOverlay, Size = overlaySize };
        }
        throw new RunscException($"unexpected overlay medium {GoText.Quote(overlayMedium.String())}");
    }

    /// <summary>Sets GoferMountConfs: how each gofer mount is configured (Go: initGoferConfs).</summary>
    private void InitGoferConfs(Overlay2 ovlConf, PodMountHints? mountHints, RootfsHint? rootfsHint)
    {
        GoferMountConfs ??= [];
        // The root mount first.
        OverlayMedium overlayMedium = ovlConf.RootOverlayMedium();
        string overlaySize = ovlConf.RootOverlaySize();
        string mountType = Sentryapi.Bind;
        if (rootfsHint is not null)
        {
            overlayMedium = rootfsHint.OverlayMedium;
            if (!SU.IsGoferMount(rootfsHint.Mount))
            {
                mountType = rootfsHint.Mount.Type;
            }
            overlaySize = rootfsHint.Size;
        }
        if (Spec!.Root!.Readonly)
        {
            overlayMedium = OverlayMedium.NoOverlay;
        }
        GoferMountConf goferConf = CreateGoferConf(overlayMedium, overlaySize, mountType, Spec.Root.Path);
        if (rootfsHint is not null)
        {
            goferConf.SuppressDirectFS = rootfsHint.SuppressDirectFS;
        }
        GoferMountConfs.Add(goferConf);

        // Then the submounts.
        foreach (Mount m in Spec.Mounts ?? [])
        {
            if (!SU.HasMountConfig(m))
            {
                continue;
            }
            // Bind for gofer mounts, "erofs" for EROFS mounts.
            string subType = SU.IsErofsMount(m) ? "erofs" : Sentryapi.Bind;
            OverlayMedium subMedium = ovlConf.SubMountOverlayMedium();
            string subSize = ovlConf.SubMountOverlaySize();
            if (SU.IsReadonlyMount(m.Options))
            {
                subMedium = OverlayMedium.NoOverlay;
            }
            MountHint? hint = mountHints?.FindMount(m.Source);
            if (hint is not null && hint.IsSandboxLocal())
            {
                // A shared mount needs the self medium even when read-only:
                // later containers may mount it writable.
                subMedium = OverlayMedium.Self;
                if (!SU.IsGoferMount(hint.Mount))
                {
                    subType = hint.Mount.Type;
                }
                subSize = "";
            }
            GoferMountConf conf = CreateGoferConf(subMedium, subSize, subType, m.Source);
            if (hint is { SuppressDirectFS: true })
            {
                conf.SuppressDirectFS = true;
            }
            GoferMountConfs.Add(conf);
        }
    }

    /// <summary>
    /// Creates the regular files that back the overlays of the gofer mounts.
    /// The gofer must be running.
    /// </summary>
    private List<GoFile> CreateGoferFilestores(Overlay2 ovlConf, PodMountHints? mountHints)
    {
        var filestores = new List<GoFile>();
        try
        {
            // Create the filestores in the gofer's mount namespace, through
            // /proc/pid/root, so host mount points stay unmountable
            // (gvisor.dev/issue/9834).
            string goferRootfs = $"/proc/{GoferPid.Load()}/root";
            if (CreateGoferFilestore(goferRootfs, ovlConf, GoferMountConfs![0], Spec!.Root!.Path, mountHints) is { } root)
            {
                filestores.Add(root);
            }
            int mountIdx = 1;
            foreach (Mount m in Spec.Mounts ?? [])
            {
                if (!SU.HasMountConfig(m))
                {
                    continue;
                }
                GoferMountConf mountConf = GoferMountConfs[mountIdx];
                mountIdx++;
                if (CreateGoferFilestore(goferRootfs, ovlConf, mountConf, m.Source, mountHints) is { } f)
                {
                    filestores.Add(f);
                }
            }
            foreach (GoFile f in filestores)
            {
                // Outside the sandbox, whose seccomp filters may forbid it.
                Gvx.Sentry.Hostmm.Hostmm.IMAWorkAroundForMemFile((ulong)f.Fd);
            }
            return filestores;
        }
        catch
        {
            foreach (GoFile f in filestores)
            {
                f.Dispose();
            }
            throw;
        }
    }

    private GoFile? CreateGoferFilestore(string goferRootfs, Overlay2 ovlConf, GoferMountConf goferConf, string mountSrc, PodMountHints? mountHints)
    {
        if (!goferConf.IsFilestorePresent())
        {
            return null;
        }
        return goferConf.Upper switch
        {
            GoferMountConfUpperType.SelfOverlay => CreateGoferFilestoreInSelf(goferRootfs, mountSrc, mountHints),
            GoferMountConfUpperType.AnonOverlay => CreateGoferFilestoreInDir(goferRootfs, ovlConf.Medium().HostFileDir()),
            _ => throw new RunscException($"unexpected upper layer with filestore {goferConf}"),
        };
    }

    private GoFile CreateGoferFilestoreInSelf(string goferRootfs, string mountSrc, PodMountHints? mountHints)
    {
        int createFlags = LinuxAbi.O_RDWR | LinuxAbi.O_CREAT | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW | LinuxAbi.O_NONBLOCK;
        if (mountHints?.FindMount(mountSrc) is not { } hint || !hint.ShouldShareMount())
        {
            // Shared mounts may reuse a filestore another user set up.
            createFlags |= LinuxAbi.O_EXCL;
        }
        string dirPath = GoPath.Join(goferRootfs, mountSrc);
        string fileName = Sentryapi.SelfFilestoreName(SandboxID());
        int dirFD = Posix.Open(GoOs.CString(dirPath), LinuxAbi.O_RDONLY | LinuxAbi.O_DIRECTORY | LinuxAbi.O_CLOEXEC | LinuxAbi.O_NOFOLLOW, 0);
        if (dirFD < 0)
        {
            throw new RunscException($"failed to open directory {GoText.Quote(dirPath)}: {Gvx.Host.HostErrno.FromResult(dirFD).HostMessage()}");
        }
        try
        {
            Span<byte> how = stackalloc byte[24];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how, (ulong)createFlags);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how[8..], 0x1b6 /* 0666 */);
            // RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV.
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(how[16..], 0x08 | 0x04 | 0x02 | 0x01);
            int fd = Posix.Openat2(dirFD, GoOs.CString(fileName), how);
            if (fd < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(fd);
                if (e == Errno.EEXIST)
                {
                    // Each overlay mount is independent, so mounting the
                    // same unshared submount twice does not work.
                    throw new RunscException($"{GoText.Quote(mountSrc)} mount source already has a filestore file {GoText.Quote(fileName)}; repeated submounts are not supported with overlay optimizations");
                }
                throw new RunscException($"failed to create filestore file {GoText.Quote(fileName)} inside {GoText.Quote(mountSrc)}: {e.HostMessage()}");
            }
            Span<byte> st = stackalloc byte[256];
            int r = Posix.Fstatat(fd, "\0"u8, st, 0x1000 /* AT_EMPTY_PATH */);
            if (r < 0)
            {
                Posix.Close(fd);
                throw new RunscException($"failed to stat filestore file {GoText.Quote(fileName)} inside {GoText.Quote(mountSrc)}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            bool x64 = System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64;
            uint mode = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(st[(x64 ? 24 : 16)..]);
            ulong nlink = x64 ? System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(st[16..]) : System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(st[20..]);
            if ((mode & 0xf000) != 0x8000)
            {
                Posix.Close(fd);
                throw new RunscException($"filestore file {GoText.Quote(fileName)} inside {GoText.Quote(mountSrc)} is not a regular file (mode: {Convert.ToString(mode, 8)})");
            }
            if (nlink != 1)
            {
                Posix.Close(fd);
                throw new RunscException($"filestore file {GoText.Quote(fileName)} inside {GoText.Quote(mountSrc)} has unexpected link count: {nlink}");
            }
            Log.Debugf($"Created filestore file {GoText.Quote(fileName)} for mount source {GoText.Quote(mountSrc)}");
            // A named path lets Kubernetes account for it (ephemeral storage
            // limits); Destroy unlinks it.
            return new GoFile(fd, fileName);
        }
        finally
        {
            Posix.Close(dirFD);
        }
    }

    private static GoFile CreateGoferFilestoreInDir(string goferRootfs, string filestoreDir)
    {
        if (GoOs.TryStat(filestoreDir, out GoFileInfo fi) is var se && se != Errno.NOERRNO)
        {
            throw new RunscException($"failed to stat filestore directory {GoText.Quote(filestoreDir)}: stat {filestoreDir}: {se.HostMessage()}");
        }
        if (!fi.IsDir)
        {
            throw new RunscException("overlay2 flag should specify an existing directory");
        }
        // An unnamed temporary file, deleted when the last descriptor
        // closes. O_TMPFILE is not supported everywhere, so create a named
        // file and unlink it.
        string dir = GoPath.Join(goferRootfs, filestoreDir);
        GoFile f;
        try
        {
            f = CreateTemp(dir, "runsc-filestore-");
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"failed to create a temporary file inside {GoText.Quote(filestoreDir)}: {e.Message}", e);
        }
        int r = Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(f.Name), 0);
        if (r < 0)
        {
            throw new RunscException($"failed to unlink temporary file {GoText.Quote(f.Name)}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
        Log.Debugf($"Created an unnamed filestore file at {GoText.Quote(filestoreDir)}");
        return f;
    }

    // os.CreateTemp: a new file named prefix and a random number in dir.
    internal static GoFile CreateTemp(string dir, string prefix)
    {
        for (int i = 0; ; i++)
        {
            string name = GoPath.Join(dir, prefix + ((uint)Random.Shared.Next()).ToString(CultureInfo.InvariantCulture));
            try
            {
                return GoOs.OpenFile(name, LinuxAbi.O_RDWR | LinuxAbi.O_CREAT | LinuxAbi.O_EXCL, 0x180 /* 0600 */);
            }
            catch (GoPathError e) when (e.Err == Errno.EEXIST && i < 10000)
            {
            }
        }
    }

    // ---------------------------------------------------------------- gofer

    /// <summary>Whether a device gofer connection is needed.</summary>
    private static bool ShouldCreateDeviceGofer(Spec spec, Config conf) =>
        SU.GPUFunctionalityRequested(spec, conf) || SU.TPUFunctionalityRequested(spec, conf) || SU.RDMAEnabled(spec, conf);

    /// <summary>Whether the gofer process is needed: for lisafs mounts or a device gofer.</summary>
    private static bool ShouldSpawnGofer(Spec spec, Config conf, IEnumerable<GoferMountConf> goferConfs) =>
        goferConfs.Any(c => c.ShouldUseLisafs()) || ShouldCreateDeviceGofer(spec, conf);

    /// <summary>
    /// Creates a lisafs socket pair: adds the sandbox end to sandEnds and
    /// donates the gofer end.
    /// </summary>
    private static void CreateLisafsSocketPair(List<FileStream> sandEnds, Agency donations)
    {
        int r = Posix.Socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | LinuxAbi.SOCK_CLOEXEC, 0, out int fd0, out int fd1);
        if (r < 0)
        {
            throw new RunscException(Gvx.Host.HostErrno.FromResult(r).HostMessage());
        }
        sandEnds.Add(new GoFile(fd0, "sandbox IO FD"));
        donations.DonateAndClose("io-fds", new GoFile(fd1, "gofer IO FD"));
    }

    // Caps the gofer's GOMAXPROCS. One gofer serves all of a container's
    // mounts (up to 4 flipcall channels plus 1 socket handler per active
    // lisafs mount, and none steady-state under directfs).
    private const long GoferMaxProcs = 8;

    /// <summary>The GOMAXPROCS of a gofer in cg; it always honors the CPU quota.</summary>
    internal static long GoferGOMAXPROCS(ICgroup? cg, SandboxCPULimits? limits) => GoferGOMAXPROCSWithSelf(cg, limits, Cgroup.Cgroup.NewSelf);

    internal static long GoferGOMAXPROCSWithSelf(ICgroup? cg, SandboxCPULimits? limits, Func<ICgroup> selfCg)
    {
        long n;
        if (cg is not null)
        {
            n = CPUNum(cg, limits, out string? err);
            if (err is not null)
            {
                Log.Warningf($"Failed to calculate gofer CPU count from cgroup, using {n}: {err}");
            }
            return Math.Max(1, Math.Min(n, GoferMaxProcs));
        }
        // Without a container cgroup, the gofer stays in runsc's cgroup.
        ICgroup? self;
        try
        {
            self = selfCg();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            Log.Debugf($"Failed to load current cgroup for gofer CPU count, using host CPUs: {e.Message}");
            self = null;
        }
        n = CPUNum(self, limits, out string? err2);
        if (err2 is not null)
        {
            Log.Debugf($"Failed to calculate gofer CPU count from current cgroup, using {n}: {err2}");
        }
        return Math.Max(1, Math.Min(n, GoferMaxProcs));
    }

    private static long CPUNum(ICgroup? cg, SandboxCPULimits? limits, out string? err)
    {
        err = null;
        try
        {
            return RunscSandbox.CalculateCPUNum(cg, limits, true);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            err = e.Message;
            return Environment.ProcessorCount;
        }
    }

    /// <summary>The environment of the gofer, given this process's environment.</summary>
    internal static List<string> GoferEnv(Config conf, IEnumerable<string> environ, long gomaxprocs)
    {
        var env = new List<string>();
        string existingGoDebug = "";
        bool hasGoDebug = false;
        foreach (string e in environ)
        {
            // GOMAXPROCS defaults of this process do not apply (the shim
            // passes GOMAXPROCS=2).
            if (e.StartsWith("GOMAXPROCS=", StringComparison.Ordinal))
            {
                continue;
            }
            if (e.StartsWith("GODEBUG=", StringComparison.Ordinal))
            {
                // Go reads only the first GODEBUG variable.
                if (!hasGoDebug)
                {
                    existingGoDebug = e["GODEBUG=".Length..];
                    hasGoDebug = true;
                }
                continue;
            }
            env.Add(e);
        }
        string godebug = "GODEBUG=";
        if (!conf.ProfileEnable)
        {
            // Only --profile collects gofer heap profiles; do not sample.
            // Later settings win, so an inherited one can override this.
            godebug += "memprofilerate=0,";
        }
        if (existingGoDebug.Length != 0)
        {
            godebug += existingGoDebug + ",";
        }
        // Last, so an inherited GODEBUG cannot re-enable Go's cgroup CPU
        // reader inside the chroot.
        godebug += "containermaxprocs=0,updatemaxprocs=0";
        env.Add(godebug);
        env.Add("GOMAXPROCS=" + gomaxprocs.ToString(CultureInfo.InvariantCulture));
        return env;
    }

    /// <summary>The files createGoferProcess returns.</summary>
    private struct GoferFiles : IDisposable
    {
        public List<FileStream>? IOFiles;
        public List<FileStream>? Filestores;
        public FileStream? DevIOFile;
        public FileStream? MountsFile;

        public readonly void Dispose()
        {
            MountsFile?.Dispose();
            DevIOFile?.Dispose();
            foreach (FileStream f in IOFiles ?? [])
            {
                f.Dispose();
            }
            foreach (FileStream f in Filestores ?? [])
            {
                f.Dispose();
            }
        }
    }

    /// <summary>
    /// Starts the gofer of the container. Returns the files of the mounts
    /// (lisafs sockets or EROFS images), the overlay filestores, the dev gofer
    /// end, and the file to read the resolved mounts from (Go: createGoferProcess).
    /// </summary>
    private GoferFiles CreateGoferProcess(Config conf, FileStream specFile, PodMountHints? mountHints, bool attached, SafeFileHandle? cloneIntoCgroupFD, ICgroup? cg, SandboxCPULimits? cpuLimits)
    {
        RootfsHint? rootfsHint;
        try
        {
            rootfsHint = RootfsHint.NewRootfsHint(Spec!);
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException($"error creating rootfs hint: {e.Message}", e);
        }
        try
        {
            InitGoferConfs(conf.GetOverlay2(), mountHints, rootfsHint);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error initializing gofer confs: {e.Message}", e);
        }
        bool configureGPU = SU.GPUFunctionalityRequestedViaHook(Spec!, conf);
        if (!GoferMountConfs![0].ShouldUseLisafs() && configureGPU)
        {
            // The hook populates spec.Root.Path, which is an empty directory
            // with EROFS.
            throw new RunscException("nvidia-container-runtime-hook cannot be used together with non-lisafs backed root mount");
        }
        if (!ShouldSpawnGofer(Spec!, conf, GoferMountConfs))
        {
            if (!GoferMountConfs[0].ShouldUseErofs())
            {
                throw new InvalidOperationException("goferless mode is only possible with EROFS rootfs");
            }
            var images = new List<FileStream> { OpenImage(rootfsHint!.Mount.Source, "opening rootfs image", []) };
            int idx = 1;
            foreach (Mount m in Spec!.Mounts ?? [])
            {
                if (!SU.HasMountConfig(m))
                {
                    continue;
                }
                if (GoferMountConfs[idx].ShouldUseErofs())
                {
                    images.Add(OpenImage(m.Source, "opening EROFS image", images));
                }
                idx++;
            }
            return new GoferFiles { IOFiles = images };
        }

        // No descriptor may leak to the gofer.
        RunscSandbox.SetCloExeOnAllFDs();
        var donations = new Agency();
        var sandEnds = new List<FileStream>();
        var toClose = new List<IDisposable>();
        GoFile? mountsSand = null;
        GoFile? devSandEnd = null;
        List<GoFile>? filestores = null;
        bool ok = false;
        UnetSocket? rpcServ = null;
        bool rpcServStarted = false;
        try
        {
            donations.DonateLogFile("log-fd", conf.LogFilename, LinuxAbi.O_CREAT | LinuxAbi.O_WRONLY | LinuxAbi.O_APPEND, new DefaultLogFileOpts());
            // The start time matches the sandbox's for the first gofer, so
            // their log names share a timestamp; later gofers get later ones.
            var lfOpts = new LogFileOpts
            {
                SandboxID = SandboxID(),
                CID = ID,
                Command = "gofer",
                Timestamp = DateTime.UnixEpoch.AddTicks(Gvx.Runsc.Starttime.Starttime.Get().UnixNano() / 100).ToLocalTime(),
                Test = SU.TestName(conf, Spec!),
            };
            if (SU.IsDebugCommand(conf, "gofer"))
            {
                donations.DonateDebugLogFile("debug-log-fd", conf.DebugLog, lfOpts);
            }

            // The general config flags come first.
            ExecCmd cmd = ExecCmd.Command(SU.ExePath, conf.ToFlags());
            cmd.Env = GoferEnv(conf, GoOs.Environ(), GoferGOMAXPROCS(cg, cpuLimits));
            // Detach from the session, or signals to the foreground process
            // would reach the gofer twice.
            cmd.SysProcAttr = new SysProcAttr { Setsid = true };
            if (cloneIntoCgroupFD is not null)
            {
                cmd.SysProcAttr.UseCgroupFD = true;
                cmd.SysProcAttr.CgroupFD = (int)cloneIntoCgroupFD.DangerousGetHandle();
            }
            // Make the gofer easy to spot; it would show as "exe".
            cmd.Args[0] = "runsc-gofer";
            // Descriptors 0 to 2 are the stdios.
            int nextFD = donations.Transfer(cmd, 3);
            cmd.Args.AddRange(["gofer", "--bundle", BundleDir]);
            cmd.Args.Add("--gofer-mount-confs=" + GoferMountConfs.String());
            donations.Donate("spec-fd", specFile);
            try
            {
                Profile.Profile.DonateProfileFDs(conf, donations, true, lfOpts);
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                throw new RunscException($"donating gofer profile fds: {e.Message}", e);
            }

            // The gofer sends the resolved mounts through this pipe.
            int pr = Posix.Pipe2(LinuxAbi.O_CLOEXEC, out int mr, out int mw);
            if (pr < 0)
            {
                throw new RunscException($"pipe2: {Gvx.Host.HostErrno.FromResult(pr).HostMessage()}");
            }
            mountsSand = new GoFile(mr, "|0");
            donations.DonateAndClose("mounts-fd", new GoFile(mw, "|1"));

            bool willNeedHostRPC;
            try
            {
                willNeedHostRPC = GoferWillNeedHostRPC(Spec!);
            }
            catch (RunscException e)
            {
                throw new RunscException($"cannot determine whether the gofer needs gofer-to-host RPCs: {e.Message}", e);
            }
            if (willNeedHostRPC)
            {
                Errno se = UnetSocket.SocketPair(false, out rpcServ, out UnetSocket? rpcClnt);
                if (se != Errno.NOERRNO)
                {
                    throw new RunscException($"failed to create an rpc socket pair: {se.HostMessage()}");
                }
                rpcClnt!.Release(out int rpcClntFD);
                donations.DonateAndClose("rpc-fd", new GoFile(rpcClntFD, "gofer-rpc"));
                _goferRPCDone = new ManualResetEventSlim();
            }

            // The rootfs first.
            if (GoferMountConfs[0].ShouldUseLisafs())
            {
                CreateLisafsSocketPair(sandEnds, donations);
            }
            else if (GoferMountConfs[0].ShouldUseErofs())
            {
                sandEnds.Add(OpenImage(rootfsHint!.Mount.Source, "opening rootfs image", []));
            }
            // Then the submounts.
            int cfgIdx = 1;
            foreach (Mount m in Spec!.Mounts ?? [])
            {
                if (!SU.HasMountConfig(m))
                {
                    continue;
                }
                if (GoferMountConfs[cfgIdx].ShouldUseLisafs())
                {
                    CreateLisafsSocketPair(sandEnds, donations);
                }
                else if (GoferMountConfs[cfgIdx].ShouldUseErofs())
                {
                    sandEnds.Add(OpenImage(m.Source, "opening EROFS image", []));
                }
                cfgIdx++;
            }
            if (ShouldCreateDeviceGofer(Spec, conf))
            {
                int r = Posix.Socketpair(1, 1 | LinuxAbi.SOCK_CLOEXEC, 0, out int d0, out int d1);
                if (r < 0)
                {
                    throw new RunscException(Gvx.Host.HostErrno.FromResult(r).HostMessage());
                }
                devSandEnd = new GoFile(d0, "sandbox dev IO FD");
                donations.DonateAndClose("dev-io-fd", new GoFile(d1, "gofer dev IO FD"));
            }
            if (attached)
            {
                // The gofer dies with this process.
                cmd.SysProcAttr.Pdeathsig = 9;
            }

            var nss = new List<LinuxNamespace>
            {
                new() { Type = SpecsGo.CgroupNamespace },
                new() { Type = SpecsGo.IPCNamespace },
                new() { Type = SpecsGo.MountNamespace },
                new() { Type = SpecsGo.PIDNamespace },
                new() { Type = SpecsGo.UTSNamespace },
            };
            (LinuxNamespace? goferNetNS, GoFile? goferNetNSFile, bool pinGoferNetNS) = GoferNetworkNamespace(conf);
            if (goferNetNSFile is not null)
            {
                // The namespace path must stay open until the gofer starts.
                toClose.Add(goferNetNSFile);
            }
            if (goferNetNS is not null)
            {
                nss.Add(goferNetNS);
            }

            bool rootlessEUID = Posix.Geteuid() != 0;
            GoFile? usernsSync = null;
            bool setUserMappings = false;
            // The user namespace aligns the gofer's view of the filesystem
            // with the users in the sandbox.
            if (!rootlessEUID)
            {
                if (SU.GetNS(SpecsGo.UserNamespace, Spec, out LinuxNamespace userNS))
                {
                    nss.Add(userNS);
                    SU.SetUIDGIDMappings(cmd, Spec);
                    // Capabilities in a new user namespace need uid and gid 0.
                    cmd.SysProcAttr.Credential = new Credential { Uid = 0, Gid = 0 };
                    if (conf.GetHostUDS().AllowOpen() && cmd.SysProcAttr.GidMappings is { Count: > 0 } && SU.SetgroupsAllowed())
                    {
                        // Host socket connections apply the application's
                        // supplementary groups, which a user namespace that
                        // denies setgroups(2) refuses.
                        cmd.SysProcAttr.GidMappingsEnableSetgroups = true;
                    }
                }
            }
            else
            {
                if (!SU.GetNS(SpecsGo.UserNamespace, Spec, out LinuxNamespace userNS))
                {
                    throw new RunscException("unable to run a rootless container without userns");
                }
                nss.Add(userNS);
                if (RunscSandbox.CanUseUnprivilegedMapping(Spec))
                {
                    SU.SetUIDGIDMappings(cmd, Spec);
                    cmd.SysProcAttr.GidMappingsEnableSetgroups = false;
                }
                else
                {
                    setUserMappings = true;
                }
                usernsSync = RunscSandbox.ConfigureCmdForRootless(cmd, donations);
                toClose.Add(usernsSync);
                (uint uid, uint gid) = RunscSandbox.SandboxUserGroupIDs(Spec);
                if (uid != 0)
                {
                    cmd.Args.Add($"--uid={uid}");
                }
                if (gid != 0)
                {
                    cmd.Args.Add($"--gid={gid}");
                }
            }

            // runsc and the gofer share this socket for two startup steps:
            // the NVIDIA hook waits for the gofer's rootfs, and runsc opens
            // the overlay filestores through /proc/<gofer-pid>/root before
            // releasing the gofer to install the mounts and pivot_root.
            int sr = Posix.Socketpair(1, 1 | LinuxAbi.SOCK_CLOEXEC, 0, out int s0, out int s1);
            if (sr < 0)
            {
                throw new RunscException(Gvx.Host.HostErrno.FromResult(sr).HostMessage());
            }
            var chrootSync = new GoFile(s0, "chroot sync runsc FD");
            toClose.Add(chrootSync);
            donations.DonateAndClose("sync-chroot-fd", new GoFile(s1, "chroot sync gofer FD"));
            donations.Transfer(cmd, nextFD);

            // The container id is the last argument.
            cmd.Args.Add(ID);
            Log.Infof($"Starting gofer with command: [{string.Join(' ', cmd.Args)}]");
            Agency.LogDonations(cmd);
            Log.Debugf($"Starting gofer: {cmd.Path} [{string.Join(' ', cmd.Args)}]");
            long pid;
            try
            {
                if (TestStartGofer is { } hook)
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
                throw new RunscException($"gofer: {e.Message}", e);
            }
            Log.Infof($"Gofer started, PID: {pid}");
            SetGoferChild(pid);
            // Close runsc's copies of the gofer ends, so peers see its exit.
            donations.Close();
            GoferPidIdentity = SU.ProcessIdentity(pid);
            if (rpcServ is not null)
            {
                StartGoferToHostRPC(rpcServ, pid);
                rpcServStarted = true;
            }
            if (pinGoferNetNS)
            {
                // The gofer runs in a new empty network namespace; pin it so
                // future gofers join it.
                try
                {
                    PinNullNetNS(conf, pid);
                    Log.Infof($"Pinned null network namespace at {GoText.Quote(NullNetNSPath(conf))}");
                }
                catch (RunscException e)
                {
                    Log.Warningf($"PERF: Unable to pin the gofer's network namespace at {GoText.Quote(NullNetNSPath(conf))} ({e.Message}); future gofers will create new network namespaces. This slows down gVisor startup.");
                }
            }
            if (setUserMappings)
            {
                RunscSandbox.SetUserMappings(Spec, pid);
            }
            usernsSync?.Dispose();

            byte[] msg = new byte[1];
            if (configureGPU)
            {
                long n = Posix.Read(chrootSync.Fd, msg);
                if (n != 1)
                {
                    string why = n < 0 ? Gvx.Host.HostErrno.FromResult(n).HostMessage() : "EOF";
                    throw new RunscException($"waiting for gofer rootfs: {why}");
                }
                try
                {
                    NvproxySetup(Spec, conf, GoferPid.Load());
                }
                catch (RunscException e)
                {
                    throw new RunscException($"setting up nvproxy for gofer: {e.Message}", e);
                }
            }
            try
            {
                filestores = CreateGoferFilestores(conf.GetOverlay2(), mountHints);
            }
            catch (RunscException e)
            {
                throw new RunscException($"creating gofer filestore files: {e.Message}", e);
            }
            long w = Posix.Write(chrootSync.Fd, msg);
            if (w < 0)
            {
                throw new RunscException($"releasing gofer after filestore setup: write chroot sync runsc FD: {Gvx.Host.HostErrno.FromResult(w).HostMessage()}");
            }
            ok = true;
            return new GoferFiles { IOFiles = sandEnds, Filestores = [.. filestores], DevIOFile = devSandEnd, MountsFile = mountsSand };
        }
        finally
        {
            donations.Close();
            foreach (IDisposable d in toClose)
            {
                d.Dispose();
            }
            if (rpcServ is not null && !rpcServStarted)
            {
                // The gofer never started: nothing will call.
                rpcServ.Close();
                _goferRPCDone?.Set();
            }
            if (!ok)
            {
                mountsSand?.Dispose();
                devSandEnd?.Dispose();
                foreach (FileStream f in sandEnds)
                {
                    f.Dispose();
                }
                foreach (GoFile f in filestores ?? [])
                {
                    f.Dispose();
                }
            }
        }
    }

    private static GoFile OpenImage(string path, string what, List<FileStream> opened)
    {
        try
        {
            return GoOs.OpenFile(path, LinuxAbi.O_RDONLY, 0);
        }
        catch (GoPathError e)
        {
            foreach (FileStream f in opened)
            {
                f.Dispose();
            }
            throw new RunscException($"{what} {GoText.Quote(path)}: {e.Message}", e);
        }
    }

    /// <summary>
    /// The network namespace of the gofer: null to stay in this one. The
    /// file, if any, keeps the namespace path alive until the gofer starts.
    /// With pin set, the gofer gets a new namespace to pin as the shared
    /// "null" namespace once it starts.
    /// </summary>
    internal static (LinuxNamespace? Ns, GoFile? NsFile, bool Pin) GoferNetworkNamespace(Config conf)
    {
        GoferNetworkNamespace g = conf.GoferNetworkNamespace;
        if (g == Gvx.Runsc.GoferNetworkNamespace.New)
        {
            return (new LinuxNamespace { Type = SpecsGo.NetworkNamespace }, null, false);
        }
        if (g == Gvx.Runsc.GoferNetworkNamespace.Host)
        {
            return (null, null, false);
        }
        if (g == Gvx.Runsc.GoferNetworkNamespace.Null)
        {
            GoFile? nsFile;
            try
            {
                nsFile = OpenNullNetNS(NullNetNSPath(conf));
            }
            catch (Exception e) when (e is IOException or RunscException)
            {
                if (!GoOs.IsNotExist(e))
                {
                    Log.Warningf($"PERF: No usable null network namespace at {GoText.Quote(NullNetNSPath(conf))} ({e.Message}); creating a new one. This issue is slowing down your sandboxes' startup.");
                }
                else if (conf.SharedRootDir.Length == 0 && conf.RootDir != Config.DefaultRootDir())
                {
                    Log.Warningf($"PERF: gVisor startup is slower if `--root` (or `--shared-root`) is not reused across multiple sandboxes. You can speed up sandbox startup by setting `--shared-root` to a shared system-wide directory so that the null gofer network namespace is reused across sandboxes.");
                }
                else
                {
                    Log.Infof($"PERF: No usable null network namespace at {GoText.Quote(NullNetNSPath(conf))} ({e.Message}); creating a new one. This is expected if this sandbox is the first sandbox to start with this `--shared-root` directory ({conf.SharedRoot()}). If this is not the first sandbox, this issue is slowing down your sandboxes' startup.");
                }
                return (new LinuxNamespace { Type = SpecsGo.NetworkNamespace }, null, true);
            }
            // Refer to the namespace through this process's descriptor, so it
            // stays valid even when racing with an unmount.
            return (new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = $"/proc/self/fd/{nsFile.Fd}" }, nsFile, false);
        }
        return (new LinuxNamespace { Type = SpecsGo.NetworkNamespace, Path = g.Value }, null, false);
    }

    // -------------------------------------------------------------- null_netns

    /// <summary>Opens the network namespace bind-mounted at path (Go: openNullNetNS).</summary>
    internal static GoFile OpenNullNetNS(string path)
    {
        GoFile f = GoOs.OpenFile(path, LinuxAbi.O_RDONLY, 0);
        try
        {
            Span<byte> st = stackalloc byte[120];
            int r = Posix.Fstatfs(f.Fd, st);
            if (r < 0)
            {
                throw new RunscException($"statfs {GoText.Quote(path)}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
            }
            const long NSFS_MAGIC = 0x6e736673;
            if (System.Buffers.Binary.BinaryPrimitives.ReadInt64LittleEndian(st) != NSFS_MAGIC)
            {
                throw new RunscException($"{GoText.Quote(path)} is not a namespace mount");
            }
            const ulong NS_GET_NSTYPE = 0xb703;
            int nsType = Posix.Ioctl(f.Fd, NS_GET_NSTYPE, Span<byte>.Empty);
            if (nsType < 0)
            {
                throw new RunscException($"getting namespace type of {GoText.Quote(path)}: {Gvx.Host.HostErrno.FromResult(nsType).HostMessage()}");
            }
            if (nsType != 0x40000000 /* CLONE_NEWNET */)
            {
                throw new RunscException($"{GoText.Quote(path)} is not a network namespace");
            }
            return f;
        }
        catch
        {
            f.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Pins the network namespace of process pid, which must have started
    /// in a new empty one, by bind-mounting it at the null namespace path.
    /// Concurrent pins stack mounts, which is harmless.
    /// </summary>
    internal static void PinNullNetNS(Config conf, long pid)
    {
        string path = NullNetNSPath(conf);
        try
        {
            GoOs.OpenFile(path, LinuxAbi.O_RDONLY | LinuxAbi.O_CREAT, 0x124 /* 0444 */).Dispose();
        }
        catch (GoPathError e)
        {
            throw new RunscException($"creating mount point: {e.Message}", e);
        }
        int r = Posix.Mount(GoOs.CString($"/proc/{pid}/ns/net"), GoOs.CString(path), "\0"u8, 0x1000 /* MS_BIND */, "\0"u8);
        if (r < 0)
        {
            Posix.Unlinkat(LinuxAbi.AT_FDCWD, GoOs.CString(path), 0); // Best effort.
            throw new RunscException($"bind-mounting namespace of PID {pid}: {Gvx.Host.HostErrno.FromResult(r).HostMessage()}");
        }
    }

}
