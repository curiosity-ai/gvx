// Port of runsc/boot/controller.go, events.go, and debug.go: the urpc
// control server of the sandbox and the containerManager methods that runsc
// calls to start, wait for, signal, and inspect containers.
//
// Checkpoint runs Loader.Save; restore is in LoaderRestore.cs.

using System.Text.Json.Serialization.Metadata;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Urpc;
using ControlServer = Gvx.Control.Server;
using HostFD = Gvx.Fd.FD;
using KTask = Gvx.Sentry.Kernel.Task;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;

using Linux = Gvx.Abi.Linux;
using KCgroup = Gvx.Sentry.Kernel.Cgroup;

namespace Gvx.Runsc.Boot;

/// <summary>The control server of the sandbox and its handlers (Go: controller).</summary>
internal sealed class Controller
{
    /// <summary>The control server.</summary>
    public readonly ControlServer Srv;

    /// <summary>The container manager handler.</summary>
    public readonly ContainerManager Manager;

    private readonly long _stopRPCTimeout;

    private Controller(ControlServer srv, ContainerManager manager, long stopRPCTimeout)
    {
        Srv = srv;
        Manager = manager;
        _stopRPCTimeout = stopRPCTimeout;
    }

    /// <summary>Creates the controller over the listening socket fd (Go: newController).</summary>
    public static Controller New(int fd, Loader l)
    {
        ControlServer srv = ControlServer.CreateFromFD(fd);
        var ctrl = new Controller(srv, new ContainerManager(l), l.Root.Conf.ControlRPCStopTimeout);
        ctrl.RegisterHandlers();
        return ctrl;
    }

    // Go: registerHandlers.
    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("Trimming", "IL2026", Justification = "The control handlers are not trimmed.")]
    [System.Diagnostics.CodeAnalysis.UnconditionalSuppressMessage("AOT", "IL3050", Justification = "The control handlers are not AOT compiled.")]
    private void RegisterHandlers()
    {
        Loader l = Manager.L;
        Manager.Register(Srv);
        Srv.Register(new Cgroups { Kernel = l.K });
        Srv.Register(new Fs { Kernel = l.K });
        Srv.Register(new Lifecycle { Kernel = l.K });
        Srv.Register(new Logging());
        Srv.Register(new Proc { Kernel = l.K });
        Srv.Register(new Usage { Kernel = l.K });
        Srv.Register(new Metrics());
        // The contracts resolve on the first call; building the network
        // contract's type info costs milliseconds at start-up.
        Srv.Register<Empty, string>("debug.Stacks", _ => Log.Stacks(true), () => SentryapiJson.Default.Empty, () => SentryapiJson.Default.String, () => new Empty());
        if (l.K.RootNetworkNamespace()?.Stack() is NetstackStack eps)
        {
            RegisterNetwork(new Network { Stack = eps.TcpipStack, Kernel = l.K });
        }
        if (l.K.RootNetworkNamespace()?.Stack() is Gvx.Sentry.Socket.Plugin.IPluginStack pluginStack)
        {
            RegisterNetwork(new Network { PluginStack = pluginStack });
        }
        if (l.Root.Conf.ProfileEnable)
        {
            Srv.Register(Gvx.Sentry.Control.Profile.NewProfile(l.K));
        }
    }

    /// <summary>
    /// Registers the methods of a Network handler. Go's urpc registers every
    /// exported method of the object, so both exist for either stack.
    /// </summary>
    private void RegisterNetwork(Network n)
    {
        Srv.Register<CreateLinksAndRoutesArgs, Empty>(Sentryapi.Sentryapi.NetworkCreateLinksAndRoutes, a =>
        {
            n.CreateLinksAndRoutes(a);
            return new Empty();
        }, () => SentryapiJson.Default.CreateLinksAndRoutesArgs, () => SentryapiJson.Default.Empty, () => new CreateLinksAndRoutesArgs());
        Srv.Register<InitPluginStackArgs, Empty>(Sentryapi.Sentryapi.NetworkInitPluginStack, a =>
        {
            n.InitPluginStack(a);
            return new Empty();
        }, () => SentryapiJson.Default.InitPluginStackArgs, () => SentryapiJson.Default.Empty, () => new InitPluginStackArgs());
    }

    /// <summary>Re-registers the handlers, as after a restore (Go: refreshHandlers).</summary>
    public void RefreshHandlers()
    {
        Srv.ResetServer();
        RegisterHandlers();
    }

    /// <summary>Stops the control server (Go: stop).</summary>
    public void Stop() => Srv.Stop(_stopRPCTimeout);
}

/// <summary>Manages containers in the sandbox (Go: containerManager).</summary>
internal sealed partial class ContainerManager(Loader l)
{
    // Go: initTID.
    private static readonly ThreadID InitTID = new(1);

    /// <summary>The loader.</summary>
    public readonly Loader L = l;

    /// <summary>Signaled when the root container starts (Go: startChan).</summary>
    public readonly SemaphoreSlim StartChan = new(0);

    /// <summary>The result of starting the root container (Go: startResultChan).</summary>
    public readonly System.Threading.Channels.Channel<Exception?> StartResultChan =
        System.Threading.Channels.Channel.CreateBounded<Exception?>(1);

    private readonly SemaphoreSlim _startResultTaken = new(0);

    // Registers every containerManager method with the server.
    public void Register(ControlServer srv)
    {
        var j = SentryapiJson.Default;
        var c = ControlapiJson.Default;
        // The contracts resolve on the first call: reading one configures it
        // and the types it reaches (StartArgs reaches the whole spec).
        void Reg<TArg, TResult>(string name, Func<TArg, TResult> fn, Func<JsonTypeInfo<TArg>> a, Func<JsonTypeInfo<TResult>> r, Func<TArg> zero) =>
            srv.Register(name, fn, a, r, zero);
        Empty E(Action f)
        {
            f();
            return new Empty();
        }
        Reg<string, Empty>(Sentryapi.Sentryapi.ContMgrRootContainerStart, cid => E(() => StartRoot(cid)), () => j.String, () => j.Empty, () => "");
        Reg<string, Process[]>(Sentryapi.Sentryapi.ContMgrProcesses, Processes, () => j.String, () => c.ProcessArray, () => "");
        Reg<CreateArgs, Empty>(Sentryapi.Sentryapi.ContMgrCreateSubcontainer, a => E(() => CreateSubcontainer(a)), () => j.CreateArgs, () => j.Empty, () => new CreateArgs());
        Reg<StartArgs, RestoreReply>(Sentryapi.Sentryapi.ContMgrStartSubcontainer, StartSubcontainer, () => j.StartArgs, () => j.RestoreReply, () => new StartArgs());
        Reg<string, Empty>(Sentryapi.Sentryapi.ContMgrDestroySubcontainer, cid => E(() => L.DestroySubcontainer(cid)), () => j.String, () => j.Empty, () => "");
        Reg<ExecArgs, int>(Sentryapi.Sentryapi.ContMgrExecuteAsync, ExecuteAsync, () => c.ExecArgs, () => j.Int32, () => new ExecArgs());
        Reg<SaveOpts, Empty>(Sentryapi.Sentryapi.ContMgrCheckpoint, o => E(() => Checkpoint(o)), () => c.SaveOpts, () => j.Empty, () => new SaveOpts());
        Reg<PortForwardOpts, Empty>(Sentryapi.Sentryapi.ContMgrPortForward, o => E(() => PortForward(o)), () => j.PortForwardOpts, () => j.Empty, () => new PortForwardOpts());
        Reg<RestoreOpts, RestoreReply>(Sentryapi.Sentryapi.ContMgrRestore, Restore, () => j.RestoreOpts, () => j.RestoreReply, () => new RestoreOpts());
        Reg<StartArgs, RestoreReply>(Sentryapi.Sentryapi.ContMgrRestoreSubcontainer, RestoreSubcontainer, () => j.StartArgs, () => j.RestoreReply, () => new StartArgs());
        Reg<Empty, Empty>(Sentryapi.Sentryapi.ContMgrPause, _ => E(L.K.Pause), () => j.Empty, () => j.Empty, () => new Empty());
        Reg<Empty, Empty>(Sentryapi.Sentryapi.ContMgrResume, _ => E(Resume), () => j.Empty, () => j.Empty, () => new Empty());
        Reg<string, uint>(Sentryapi.Sentryapi.ContMgrWait, Wait, () => j.String, () => j.UInt32, () => "");
        Reg<WaitPIDArgs, uint>(Sentryapi.Sentryapi.ContMgrWaitPID, WaitPID, () => j.WaitPIDArgs, () => j.UInt32, () => new WaitPIDArgs());
        Reg<Empty, Empty>(Sentryapi.Sentryapi.ContMgrWaitCheckpoint, _ => E(WaitCheckpoint), () => j.Empty, () => j.Empty, () => new Empty());
        Reg<Empty, Empty>(Sentryapi.Sentryapi.ContMgrWaitRestore, _ => E(L.WaitRestore), () => j.Empty, () => j.Empty, () => new Empty());
        Reg<Empty, Empty>(Sentryapi.Sentryapi.ContMgrWaitFSCheckpoint, _ => E(WaitFSCheckpoint), () => j.Empty, () => j.Empty, () => new Empty());
        Reg<WaitFSRestoreArgs, Empty>(Sentryapi.Sentryapi.ContMgrWaitFSRestore, a => E(() => WaitFSRestore(a)), () => j.WaitFSRestoreArgs, () => j.Empty, () => new WaitFSRestoreArgs());
        Reg<SignalArgs, Empty>(Sentryapi.Sentryapi.ContMgrSignal, a => E(() => Signal(a)), () => j.SignalArgs, () => j.Empty, () => new SignalArgs());
        Reg<CreateTraceSessionArgs, Empty>(Sentryapi.Sentryapi.ContMgrCreateTraceSession, a => E(() => CreateTraceSession(a)), () => j.CreateTraceSessionArgs, () => j.Empty, () => new CreateTraceSessionArgs());
        Reg<string, Empty>(Sentryapi.Sentryapi.ContMgrDeleteTraceSession, name => E(() => DeleteTraceSession(name)), () => j.String, () => j.Empty, () => "");
        Reg<DrainDentryCacheArgs, Empty>(Sentryapi.Sentryapi.ContMgrDrainDentryCache, a => E(() => DrainDentryCache(a)), () => j.DrainDentryCacheArgs, () => j.Empty, () => new DrainDentryCacheArgs());
        Reg<MountArgs, Empty>(Sentryapi.Sentryapi.ContMgrMount, a => E(() => Mount(a)), () => j.MountArgs, () => j.Empty, () => new MountArgs());
        Reg<string, long>(Sentryapi.Sentryapi.ContMgrContainerRuntimeState, cid => (long)ContainerRuntimeState(cid), () => j.String, () => j.Int64, () => "");
        Reg<FSSaveArgs, Empty>(Sentryapi.Sentryapi.ContMgrFSSave, a => E(() => FSSave(a)), () => j.FSSaveArgs, () => j.Empty, () => new FSSaveArgs());
        Reg<Empty, Savings>(Sentryapi.Sentryapi.ContMgrGetSavings, _ => GetSavings(), () => j.Empty, () => j.Savings, () => new Empty());
        Reg<CreateLinksAndRoutesArgs, Empty>(Sentryapi.Sentryapi.ContMgrSetNetworkArgs, a => E(() => SetNetworkArgs(a)), () => j.CreateLinksAndRoutesArgs, () => j.Empty, () => new CreateLinksAndRoutesArgs());
        Reg<Empty, CreateLinksAndRoutesArgs>(Sentryapi.Sentryapi.ContMgrGetNetworkConfig, _ => GetNetworkConfig(), () => j.Empty, () => j.CreateLinksAndRoutesArgs, () => new Empty());
        Reg<string, EventOut>(Sentryapi.Sentryapi.ContMgrEvent, Event, () => j.String, () => j.EventOut, () => "");
    }

    /// <summary>Starts the root container (Go: StartRoot).</summary>
    public void StartRoot(string cid)
    {
        Log.Debugf($"containerManager.StartRoot, cid: {cid}");
        LoaderState state;
        lock (L.Mu)
        {
            state = L.State;
        }
        if (state != LoaderState.Created)
        {
            throw new InvalidOperationException($"sandbox is not in created state, cannot start root container: state={state.String()}");
        }
        try
        {
            OnStart();
        }
        finally
        {
            L.LifecycleCPUs.ReleaseForRestore();
        }
    }

    // Go: onStart. It wakes WaitForStartSignal and waits for the result of Run.
    internal void OnStart()
    {
        StartChan.Release();
        Exception? err = StartResultChan.Reader.ReadAsync().AsTask().GetAwaiter().GetResult();
        if (err is not null)
        {
            throw new InvalidOperationException($"starting sandbox: {err.Message}", err);
        }
    }

    /// <summary>Lists the processes of a container (Go: Processes).</summary>
    public Process[] Processes(string cid)
    {
        Log.Debugf($"containerManager.Processes, cid: {cid}");
        var output = new List<Process>();
        Proc.Processes(L.K, cid, output);
        return [.. output];
    }

    /// <summary>Creates a subcontainer (Go: CreateSubcontainer). Its only file, if any, is the TTY.</summary>
    public void CreateSubcontainer(CreateArgs args)
    {
        Log.Debugf($"containerManager.CreateSubcontainer: {args.CID}");
        var files = args.Files ?? [];
        if (files.Length > 1)
        {
            throw new InvalidOperationException("start arguments must have at most 1 files for TTY");
        }
        HostFD? tty = null;
        if (files.Length == 1)
        {
            if (HostFD.NewFromFile(files[0], out HostFD f) is var e && e != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"error dup'ing TTY file: {e.Message()}");
            }
            tty = f;
        }
        L.CreateSubcontainer(args.CID, tty);
    }

    private static HostFD Dup(Microsoft.Win32.SafeHandles.SafeFileHandle file, string what)
    {
        if (HostFD.NewFromFile(file, out HostFD f) is var e && e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"error dup'ing {what}: {e.Message()}");
        }
        return f;
    }

    /// <summary>Starts a subcontainer (Go: StartSubcontainer).</summary>
    public RestoreReply StartSubcontainer(StartArgs args)
    {
        var reply = new RestoreReply();
        if (args is null)
        {
            throw new InvalidOperationException("start missing arguments");
        }
        Log.Debugf($"containerManager.StartSubcontainer, cid: {args.CID}");
        if (args.Spec is null)
        {
            throw new InvalidOperationException("start arguments missing spec");
        }
        if (args.Conf is null)
        {
            throw new InvalidOperationException("start arguments missing config");
        }
        if (args.CID.Length == 0)
        {
            throw new InvalidOperationException("start argument missing container ID");
        }
        LoaderState state;
        lock (L.Mu)
        {
            state = L.State;
        }
        if (state != LoaderState.Started && state != LoaderState.Restored)
        {
            if (state == LoaderState.RestoringUnstarted)
            {
                Log.Warningf($"StartSubcontainer called on a restoring sandbox, restoring subcontainer instead: id={args.CID}");
                return RestoreSubcontainer(args);
            }
            throw new InvalidOperationException($"sandbox is not in started state, cannot start subcontainer: state={state.String()}");
        }
        long expectedFDs = 1; // At least one FD for the root filesystem.
        expectedFDs += args.NumGoferFilestoreFDs;
        if (args.IsDevIoFilePresent)
        {
            expectedFDs++;
        }
        if (!args.Spec.Process!.Terminal)
        {
            expectedFDs += 3;
        }
        if (args.IsRootfsUpperTarFilePresent)
        {
            if (L.FsRestore is not null)
            {
                throw new InvalidOperationException("rootfs upper tar file is mutually exclusive with filesystem checkpoint restore");
            }
            expectedFDs++;
        }
        var goferFiles = args.Files ?? [];
        if (goferFiles.Length < expectedFDs)
        {
            throw new InvalidOperationException($"start arguments must contain at least {expectedFDs} FDs, but only got {goferFiles.Length}");
        }
        SpecUtil.LogSpecDebug(args.Spec, args.Conf.OCISeccomp);

        var toClose = new List<HostFD>();
        try
        {
            var stdios = new List<HostFD>();
            int idx = 0;
            if (!args.Spec.Process.Terminal)
            {
                for (int i = 0; i < 3; i++)
                {
                    stdios.Add(Dup(goferFiles[idx++], "stdio files"));
                }
                toClose.AddRange(stdios);
            }
            var goferFilestoreFDs = new List<HostFD>();
            for (long i = 0; i < args.NumGoferFilestoreFDs; i++)
            {
                goferFilestoreFDs.Add(Dup(goferFiles[idx++], "gofer filestore file"));
            }
            toClose.AddRange(goferFilestoreFDs);
            HostFD? devGoferFD = null;
            if (args.IsDevIoFilePresent)
            {
                devGoferFD = Dup(goferFiles[idx++], "dev gofer file");
                toClose.Add(devGoferFD);
            }
            HostFD? rootfsUpperTarFD = null;
            if (args.IsRootfsUpperTarFilePresent)
            {
                rootfsUpperTarFD = Dup(goferFiles[idx++], "rootfs upper tar file");
                toClose.Add(rootfsUpperTarFD);
            }
            var goferFDs = new List<HostFD>();
            for (; idx < goferFiles.Length; idx++)
            {
                goferFDs.Add(Dup(goferFiles[idx], "gofer files"));
            }
            toClose.AddRange(goferFDs);
            try
            {
                L.StartSubcontainer(args.Spec, args.Conf, args.CID, stdios, goferFDs, goferFilestoreFDs, devGoferFD, [.. args.GoferMountConfs ?? []], rootfsUpperTarFD);
            }
            catch (Exception e)
            {
                Log.Debugf($"containerManager.StartSubcontainer failed, cid: {args.CID}, err: {e.Message}");
                throw;
            }
            Log.Debugf($"Container started, cid: {args.CID}");
            L.ReleaseStartupHeapWhenIdle();
            return reply;
        }
        finally
        {
            // Used FDs are released; the rest are closed.
            foreach (HostFD f in toClose)
            {
                f.Close();
            }
        }
    }

    /// <summary>Executes a command in a container without waiting for it (Go: ExecuteAsync).</summary>
    public int ExecuteAsync(ExecArgs args)
    {
        Log.Debugf($"containerManager.ExecuteAsync, cid: {args.ContainerID}, args: {args}");
        try
        {
            return L.ExecuteAsync(args).Value;
        }
        catch (Exception e)
        {
            Log.Debugf($"containerManager.ExecuteAsync failed, cid: {args.ContainerID}, err: {e.Message}");
            throw;
        }
    }

    /// <summary>Pauses the sandbox and saves its state (Go: Checkpoint).</summary>
    public void Checkpoint(SaveOpts o)
    {
        Log.Debugf($"containerManager.Checkpoint");
        o.RunscVersion = Gvx.Runsc.Version.Version.Get();
        L.LifecycleCPUs.Hold();
        try
        {
            L.Save(o);
        }
        finally
        {
            L.LifecycleCPUs.Release();
        }
    }

    /// <summary>Resumes every task and runs the post-resume hooks (Go: Resume).</summary>
    public void Resume()
    {
        L.K.Unpause();
        StateControl.PostResume(L.K);
    }

    /// <summary>Waits for the next filesystem checkpoint and throws its error (Go: WaitFSCheckpoint).</summary>
    public void WaitFSCheckpoint()
    {
        Log.Debugf($"containerManager.WaitFSCheckpoint");
        Exception? err = L.K.WaitForFSSave();
        Log.Debugf($"containerManager.WaitFSCheckpoint done, err = {(err is null ? "<nil>" : err.Message)}");
        if (err is not null)
        {
            throw err as InvalidOperationException ?? new InvalidOperationException(err.Message, err);
        }
    }

    /// <summary>Waits for the container's filesystems to be restored (Go: WaitFSRestore).</summary>
    public void WaitFSRestore(WaitFSRestoreArgs args)
    {
        Log.Debugf($"containerManager.WaitFSRestore");
        Exception? err = null;
        try
        {
            L.FsRestore.WaitOrFail(args.CID);
        }
        catch (InvalidOperationException e)
        {
            err = e;
        }
        Log.Debugf($"containerManager.WaitFSRestore done, err = {(err is null ? "<nil>" : err.Message)}");
        if (err is not null)
        {
            throw err;
        }
    }

    /// <summary>Saves a filesystem checkpoint (Go: FSSave).</summary>
    public void FSSave(FSSaveArgs args)
    {
        Log.Debugf($"containerManager.FSSave");
        Gvx.Sentry.Kernel.FSSaveOpts kopts;
        try
        {
            kopts = Loader.ConvertToKernelFSSaveOpts(args);
        }
        catch (InvalidOperationException e)
        {
            L.K.SignalAllFSSaveWaiters(e);
            throw;
        }
        try
        {
            L.K.FSSave(L.K.SupervisorContext(), kopts);
        }
        catch (Exception e) when (e is IOException or Gvx.State.StateException or NotSupportedException)
        {
            throw new InvalidOperationException(e.Message, e);
        }
    }

    /// <summary>Waits for the kernel to be checkpointed and throws its error (Go: WaitCheckpoint).</summary>
    public void WaitCheckpoint()
    {
        Log.Debugf($"containerManager.WaitCheckpoint");
        Exception? err = L.K.WaitForCheckpoint();
        Log.Debugf($"containerManager.WaitCheckpoint done, err = {(err is null ? "<nil>" : err.Message)}");
        if (err is not null)
        {
            throw err as InvalidOperationException ?? new InvalidOperationException(err.Message, err);
        }
    }

    /// <summary>Forwards a port of a container to a stream (Go: PortForward).</summary>
    public void PortForward(PortForwardOpts opts)
    {
        Log.Debugf($"containerManager.PortForward, cid: {opts.ContainerID}, port: {opts.Port}");
        L.PortForward(opts);
    }

    // Go: onRestoreFailed.
    internal void OnRestoreFailed(Exception err)
    {
        L.LifecycleCPUs.ReleaseForRestore();
        L.SetRestoreFailed(err);
        Restorer = null;
    }

    /// <summary>Waits for the init process of a container (Go: Wait).</summary>
    public uint Wait(string cid)
    {
        Log.Debugf($"containerManager.Wait, cid: {cid}");
        uint ws = L.WaitContainer(cid);
        Log.Debugf($"containerManager.Wait returned, cid: {cid}, waitStatus: {"0x" + ws.ToString("x", System.Globalization.CultureInfo.InvariantCulture)}");
        return ws;
    }

    /// <summary>Waits for a process of a container (Go: WaitPID).</summary>
    public uint WaitPID(WaitPIDArgs args)
    {
        Log.Debugf($"containerManager.Wait, cid: {args.CID}, pid: {args.PID}");
        return L.WaitPID(new ThreadID(args.PID), args.CID);
    }

    /// <summary>Sends a signal to processes of a container (Go: Signal).</summary>
    public void Signal(SignalArgs args)
    {
        Log.Debugf($"containerManager.Signal: cid: {args.CID}, PID: {args.PID}, signal: {args.Signo}, mode: {args.Mode.String()}");
        L.Signal(args.CID, args.PID, args.Signo, args.Mode);
    }

    /// <summary>Creates a trace session (Go: CreateTraceSession).</summary>
    public void CreateTraceSession(CreateTraceSessionArgs args)
    {
        var files = args.Files ?? [];
        long[] sinkIndexes = args.SinkIndexes ?? [];
        if (sinkIndexes.Length != files.Length)
        {
            throw new InvalidOperationException($"got {sinkIndexes.Length} sink indexes for {files.Length} sink endpoints");
        }
        var sinks = args.Config.Sinks ?? [];
        for (int i = 0; i < files.Length; i++)
        {
            long sinkIdx = sinkIndexes[i];
            if (sinkIdx < 0 || sinkIdx >= sinks.Count)
            {
                throw new InvalidOperationException($"sink index {sinkIdx} of endpoint {i} is out of range, session has {sinks.Count} sinks");
            }
            HostFD fd = Dup(files[i], "sink file");
            sinks[(int)sinkIdx].FD = new FDSinkEndpoint((int)fd.Release());
        }
        if (SeccheckPkg.Create(args.Config, args.Force) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
    }

    /// <summary>Deletes a trace session (Go: DeleteTraceSession).</summary>
    public void DeleteTraceSession(string name)
    {
        Log.Debugf($"containerManager.DeleteTraceSession: name: {GoText.Quote(name)}");
        if (SeccheckPkg.Delete(name) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
    }

    /// <summary>Drains the dentry cache under a path in a container (Go: DrainDentryCache).</summary>
    public void DrainDentryCache(DrainDentryCacheArgs args)
    {
        if (!args.Path.StartsWith('/') || args.Path.Contains('\0', StringComparison.Ordinal) || System.Text.Encoding.UTF8.GetByteCount(args.Path) >= Linux.PATH_MAX)
        {
            throw new InvalidOperationException("a valid absolute path shorter than PATH_MAX must be provided");
        }
        lock (L.Mu)
        {
            if (!L.Processes.TryGetValue(new ExecID(args.ContainerID, 0), out ExecProcess? ep))
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} is deleted");
            }
            if (ep.Tg is null)
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} isn't started");
            }
            KTask t = ep.Tg.Leader() ?? throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} has no init process");
            IContext ctx = L.K.SupervisorContext();
            VirtualDentry root = t.FSContext().RootDirectory();
            if (!root.Ok())
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} init process has exited");
            }
            try
            {
                var pop = new PathOperation
                {
                    Root = root,
                    Start = root,
                    Path = Gvx.Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(args.Path)),
                    FollowFinalSymlink = true,
                };
                if (L.K.VFS().DrainDentryCache(ctx, t.Credentials(), ref pop) is var err && err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException(err.Message());
                }
            }
            finally
            {
                root.DecRef(ctx);
            }
        }
    }

    /// <summary>Mounts an EROFS image into a running container (Go: Mount).</summary>
    public void Mount(MountArgs args)
    {
        Log.Debugf($"containerManager.Mount, cid: {args.ContainerID}");
        lock (L.Mu)
        {
            if (!L.Processes.TryGetValue(new ExecID(args.ContainerID, 0), out ExecProcess? ep))
            {
                throw new InvalidOperationException($"container {args.ContainerID} is deleted");
            }
            if (ep.Tg is null)
            {
                throw new InvalidOperationException($"container {args.ContainerID} isn't started");
            }
            KTask t = ep.Tg.PIDNamespace().TaskWithID(InitTID) ?? throw new InvalidOperationException("failed to find init process");
            string source = args.Source;
            string dest = GoPath.Clean(args.Destination);
            string fstype = args.FsType;
            if (dest[0] != '/')
            {
                throw new InvalidOperationException("absolute path must be provided for destination");
            }
            MountOptions opts;
            int imageFD = -1;
            switch (fstype)
            {
                case "erofs":
                    {
                        var files = args.Files ?? [];
                        if (files.Length != 1)
                        {
                            throw new InvalidOperationException("exactly one image file must be provided");
                        }
                        imageFD = Gvx.Interop.Posix.Dup((int)files[0].DangerousGetHandle());
                        if (imageFD < 0)
                        {
                            throw new InvalidOperationException($"failed to dup image FD: {Gvx.Host.HostErrno.FromResult(imageFD).Message()}");
                        }
                        opts = new MountOptions
                        {
                            ReadOnly = true,
                            GetFilesystemOptions = new GetFilesystemOptions
                            {
                                InternalMount = true,
                                Data = $"ifd={imageFD}",
                            },
                        };
                        break;
                    }
                default:
                    throw new InvalidOperationException($"unsupported filesystem type: {fstype}");
            }
            IContext ctx = t.Kernel().SupervisorContext();
            VirtualDentry root = t.FSContext().RootDirectory();
            try
            {
                var pop = new PathOperation { Root = root, Start = root, Path = Gvx.Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(dest)) };
                if (t.Kernel().VFS().MountAt(ctx, t.Credentials(), source, ref pop, fstype, opts, out _) is var err && err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException(err.Message());
                }
            }
            finally
            {
                root.DecRef(ctx);
            }
            Log.Infof($"Mounted {GoText.Quote(source)} to {GoText.Quote(dest)} type: {fstype}, internal-options: {GoText.Quote(opts.GetFilesystemOptions.Data)}, in container {GoText.Quote(args.ContainerID)}");
        }
    }

    /// <summary>The runtime state of a container (Go: ContainerRuntimeState).</summary>
    public ContainerRuntimeState ContainerRuntimeState(string cid)
    {
        Log.Debugf($"containerManager.ContainerRuntimeState: cid: {cid}");
        return L.ContainerRuntimeState(cid);
    }

    /// <summary>The restore savings (Go: GetSavings).</summary>
    public Savings GetSavings() => L.GetSavings();

    /// <summary>Stores the network arguments to apply at start (Go: SetNetworkArgs).</summary>
    public void SetNetworkArgs(CreateLinksAndRoutesArgs args)
    {
        Log.Debugf($"containerManager.SetNetworkArgs");
        if (args is null)
        {
            throw new InvalidOperationException("cannot set nil networkArgs");
        }
        LoaderState state;
        lock (L.Mu)
        {
            state = L.State;
        }
        if (state is LoaderState.Started or LoaderState.Restored or LoaderState.RestoringStarted)
        {
            Log.Warningf($"SetNetworkArgs called after sandbox started (state={state.String()}), ignoring");
            return;
        }
        var files = args.Files ?? [];
        if (HostFD.NewFromFiles(files, out HostFD[]? duped) is var derr && derr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to dup network FDs: {derr.Message()}");
        }
        bool ok = false;
        try
        {
            int fdIdx = 0;
            foreach (FDBasedLink link in args.FDBasedLinks ?? [])
            {
                link.IsPacket = new bool[link.NumChannels];
                int fid = -1;
                for (long ch = 0; ch < link.NumChannels; ch++)
                {
                    if (fdIdx >= duped!.Length)
                    {
                        throw new InvalidOperationException($"insufficient FDs provided for link {GoText.Quote(link.Name)}");
                    }
                    HostFD f = duped[fdIdx++];
                    L.PinRing.Add((int)f.FD);
                    bool isSocket = Gvx.Tcpip.Link.Fdbased.Fdbased.IsSocketFD((int)f.FD);
                    bool isPacket = Gvx.Tcpip.Link.Fdbased.Fdbased.IsPacketSocket((int)f.FD, isSocket);
                    link.IsPacket[ch] = isPacket;
                    if (isPacket)
                    {
                        try
                        {
                            if (fid < 0)
                            {
                                fid = Gvx.Tcpip.Link.Fdbased.Fdbased.CreatePacketFanoutGroup((int)f.FD);
                            }
                            else
                            {
                                Gvx.Tcpip.Link.Fdbased.Fdbased.JoinPacketFanoutGroup((int)f.FD, fid);
                            }
                        }
                        catch (Exception e) when (e is InvalidOperationException or IOException)
                        {
                            throw new InvalidOperationException($"pre-configuring PACKET_FANOUT failed for link {GoText.Quote(link.Name)}: {e.Message}", e);
                        }
                    }
                }
                if (args.PCAP)
                {
                    fdIdx++;
                }
                link.PreConfigured = true;
            }
            args.Files = HostFD.ReleaseToFiles(duped!);
            ok = true;
        }
        finally
        {
            if (!ok)
            {
                foreach (HostFD f in duped ?? [])
                {
                    f.Close();
                }
            }
        }
        lock (L.Mu)
        {
            L.NetworkArgs = args;
        }
    }

    /// <summary>The stored network arguments (Go: GetNetworkConfig).</summary>
    public CreateLinksAndRoutesArgs GetNetworkConfig()
    {
        Log.Debugf($"containerManager.GetNetworkConfig");
        lock (L.Mu)
        {
            return L.NetworkArgs ?? new CreateLinksAndRoutesArgs();
        }
    }

    /// <summary>Returns the stats of a container (Go: Event, events.go).</summary>
    public EventOut Event(string cid)
    {
        var output = new EventOut { Event = new Event { ID = cid, Type = "stats" } };
        long pids = L.PidsCount(cid);
        output.Event.Data.Pids.Current = (ulong)pids;
        output.Event.Data.NetworkInterfaces = L.NetworkStats();
        long numContainers = L.ContainerCount();
        if (numContainers == 0)
        {
            throw new InvalidOperationException("no container was found");
        }
        ulong memUsage;
        try
        {
            var memFile = new CgroupControlFile { Controller = "memory", Path = "/" + cid, Name = "memory.usage_in_bytes" };
            if (L.K.Cgroup2FS().EverMounted())
            {
                memFile.Name = "memory.current";
            }
            memUsage = ulong.Parse(ReadControlFile(memFile), System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or NotSupportedException or OverflowException or ControlException)
        {
            Log.Warningf($"could not get container memory usage from cgroups, error:  {e.Message}");
            // Fall back to the sandbox memory usage split between containers.
            L.K.MemoryFile()!.UpdateUsage(null);
            ulong totalUsage = Gvx.Sentry.Usage.Usage.MemoryAccounting!.Copy().Total;
            if (numContainers == 1)
            {
                memUsage = totalUsage;
            }
            else
            {
                // The sandbox container is not counted in a multi-container sandbox.
                memUsage = cid == L.SandboxID ? 0 : totalUsage / (ulong)(numContainers - 1);
            }
        }
        output.Event.Data.Memory.Usage.Usage = memUsage;
        try
        {
            output.ContainerUsage = GetCPUUsageFromCgroups();
        }
        catch (Exception e) when (e is InvalidOperationException or FormatException or NotSupportedException or OverflowException or ControlException)
        {
            Log.Warningf($"could not get container cpu usage from cgroups, error:  {e.Message}");
            output.ContainerUsage = Proc.ContainerUsage(L.K);
        }
        return output;
    }

    // Go: readControlFile.
    private string ReadControlFile(CgroupControlFile file)
    {
        var output = new CgroupsResults();
        var args = new CgroupsReadArgs { Args = [new CgroupsReadArg { File = file }] };
        new Cgroups { Kernel = L.K }.ReadControlFiles(args, output);
        var results = output.Results ?? [];
        if (results.Length != 1)
        {
            throw new InvalidOperationException($"expected 1 result, got {results.Length}");
        }
        return results[0].Unpack();
    }

    // Go: getCPUUsageFromCgroups.
    private Dictionary<string, ulong> GetCPUUsageFromCgroups()
    {
        var usage = new Dictionary<string, ulong>(StringComparer.Ordinal);
        lock (L.Mu)
        {
            bool isV2 = L.K.Cgroup2FS().EverMounted();
            foreach (var (name, cid) in L.ContainerIDs)
            {
                string id = isV2 ? cid : name;
                var file = new CgroupControlFile { Controller = "cpuacct", Path = "/" + id, Name = "cpuacct.usage" };
                if (isV2)
                {
                    file.Controller = "cpu";
                    file.Name = "cpu.stat";
                }
                string valStr = ReadControlFile(file);
                ulong cpuUsage = 0;
                if (isV2)
                {
                    foreach (string raw in valStr.Split('\n'))
                    {
                        string line = raw.Trim();
                        if (line.StartsWith("usage_usec ", StringComparison.Ordinal))
                        {
                            cpuUsage = ulong.Parse(line["usage_usec ".Length..], System.Globalization.CultureInfo.InvariantCulture) * 1000;
                            break;
                        }
                    }
                }
                else
                {
                    cpuUsage = ulong.Parse(valStr, System.Globalization.CultureInfo.InvariantCulture);
                }
                usage[id] = cpuUsage;
            }
        }
        return usage;
    }
}

/// <summary>A seccheck sink endpoint over a donated socket descriptor (Go: the fd.FD of a sink).</summary>
internal sealed class FDSinkEndpoint(int fd) : Gvx.Sentry.Seccheck.ISinkEndpoint
{
    private readonly System.Net.Sockets.Socket _socket = new(new System.Net.Sockets.SafeSocketHandle(fd, true)) { Blocking = false };

    public Errno Send(ReadOnlySpan<byte> message)
    {
        try
        {
            _socket.Send(message, System.Net.Sockets.SocketFlags.None);
            return Errno.NOERRNO;
        }
        catch (System.Net.Sockets.SocketException e) when (e.SocketErrorCode == System.Net.Sockets.SocketError.WouldBlock)
        {
            return Errno.EAGAIN;
        }
        catch (System.Net.Sockets.SocketException)
        {
            return Errno.EPIPE;
        }
    }

    public void Dispose() => _socket.Dispose();
}
