// Port of runsc/boot/loader.go, continued: running the root container,
// subcontainers, exec, wait, signals, the sandbox network stack, host
// filesystem access levels, and seccomp filter installation.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Control;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Specs;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Timing;
using FilterPkg = Gvx.Runsc.Boot.Filter.Filter;
using FilterOptions = Gvx.Runsc.Boot.Filter.Config.Options;
using HostFD = Gvx.Fd.FD;
using HostFSAccess = Gvx.Runsc.Boot.Filter.Config.HostFSAccess;
using HostinetStack = Gvx.Sentry.Socket.Hostinet.Stack;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using HostTTY = Gvx.Sentry.Fsimpl.Host.TTYFileDescription;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using NetstackStack = Gvx.Sentry.Socket.Netstack.Stack;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using UserPkg = Gvx.Sentry.Fsimpl.User.User;

using Gvx.Runsc.Boot.Filter.Config;
using Linux = Gvx.Abi.Linux;
using KCgroup = Gvx.Sentry.Kernel.Cgroup;

namespace Gvx.Runsc.Boot;

public sealed partial class Loader
{
    /// <summary>
    /// Runs the root container (Go: Run). It reports the result to the
    /// controller, which StartRoot waits for. Throws on failure.
    /// </summary>
    public void Run()
    {
        Exception? err = null;
        try
        {
            RunLocked();
        }
        catch (Exception e)
        {
            err = e;
        }
        if (err is null)
        {
            PostStartCallback?.Invoke();
        }
        _ctrl.Manager.StartResultChan.Writer.WriteAsync(err).AsTask().GetAwaiter().GetResult();
        if (err is not null)
        {
            // Give the controller some time to send the error to the runtime.
            Thread.Sleep(TimeSpan.FromSeconds(2));
            throw err;
        }
    }

    /// <summary>
    /// Returns the free heap memory to the host when the application is next
    /// idle (Go: releaseStartupHeapWhenIdle). The CLR has no FreeOSMemory;
    /// this runs a compacting collection instead.
    /// </summary>
    internal void ReleaseStartupHeapWhenIdle()
    {
        if (Interlocked.CompareExchange(ref _startupHeapReleasePending, 1, 0) != 0)
        {
            return;
        }
        var t = new Thread(() =>
        {
            Thread.Sleep(TimeSpan.FromTicks(StartupHeapReleaseIdleDelay / 100));
            Volatile.Write(ref _startupHeapReleasePending, 0);
            GC.Collect(GC.MaxGeneration, GCCollectionMode.Optimized, false);
        })
        { IsBackground = true, Name = "startup-heap-release" };
        t.Start();
    }

    // Go: run.
    private void RunLocked()
    {
        if (Root.Conf.Network == NetworkType.Host)
        {
            // Host networking is configured here because the network
            // namespace is set up after the loader is created and before Run.
            Log.Debugf($"Configuring host network");
            var s = (HostinetStack)K.RootNetworkNamespace()!.Stack()!;
            Errno cerr = s.Configure(Root.Conf.EnableRaw);
            if (cerr != Errno.NOERRNO)
            {
                throw new InvalidOperationException(LinuxErr.HostMessage(cerr));
            }
            _startupTimer.Reached("host network configured");
        }
        lock (Mu)
        {
            var eid = new ExecID(SandboxID, 0);
            if (!Processes.TryGetValue(eid, out ExecProcess? ep))
            {
                throw new InvalidOperationException($"trying to start deleted container {GoText.Quote(SandboxID)}");
            }
            switch (State)
            {
                case LoaderState.Created:
                    if (Root.Conf.ProfileEnable)
                    {
                        Pprof.Pprof.Initialize();
                    }
                    if (NetworkArgs is not null)
                    {
                        ConfigureNetwork(K.RootNetworkNamespace()!.Stack()!);
                        _startupTimer.Reached("network configured");
                    }
                    if (PinRing.FinalizeRing() is { } perr)
                    {
                        Log.Warningf($"PERF: Cannot pin files to the pin ring: {perr.Message}. This slows down gVisor sandbox teardown.");
                    }
                    // Finally done with all configuration. Set up filters before user code is loaded.
                    HostFSAccess hostFS = RootHostFSAccess();
                    InstallSeccompFilters(hostFS);
                    HostFS = hostFS;
                    _startupTimer.Reached("seccomp filters installed");
                    if (!_noRootContainer.Enabled)
                    {
                        // Create the root container init task. It runs when the kernel starts.
                        Root.StartupTimeline = _startupTimer.Fork("root container");
                        var (tg, tty) = CreateContainerProcess(Root);
                        ep.Tty = tty;
                        _startupTimer.Reached("root container created");
                        EmitContainerStart(SandboxID, Root.Spec, tg);
                    }
                    break;
                case LoaderState.RestoringUnstarted:
                    // If we are restoring, we do not want to create a process.
                    break;
                default:
                    throw new InvalidOperationException($"Loader.Run() called in unexpected state={State.String()}");
            }
            if (!_noRootContainer.Enabled)
            {
                ep.Tg = K.GlobalInit();
            }
            if (SpecUtil.GetNS(SpecsGo.PIDNamespace, Root.Spec, out LinuxNamespace ns))
            {
                // The root container's process always runs in the root PID namespace.
                ep.PidnsPath = ns.Path;
                ep.Pidns = K.RootPIDNamespace();
                ep.Pidns.IncRef();
            }

            // Handle signals by forwarding them to the root container process
            // (except for the panic signal, which should cause a panic).
            _stopSignalForwarding = Gvx.Sighandling.Sighandling.StartSignalForwarding(ForwardSignal);
            _startupTimer.Reached("signal forwarding started");

            Log.Infof($"Process should have started...");
            _watchdog.Start();
            if (K.Start() is { } serr)
            {
                throw new InvalidOperationException(serr);
            }
            _startupTimer.Reached("kernel started");
            Root.StartupTimeline.End();
            Root.StartupTimeline = null;
            switch (State)
            {
                case LoaderState.Created:
                    State = LoaderState.Started;
                    ReleaseStartupHeapWhenIdle();
                    break;
                case LoaderState.RestoringUnstarted:
                    State = LoaderState.RestoringStarted;
                    break;
                default:
                    throw new InvalidOperationException($"state={State.String()} in Loader.run() should be impossible");
            }
        }
    }

    private void ForwardSignal(int sig)
    {
        // The panic signal should cause a panic.
        if (Root.Conf.PanicSignal != -1 && sig == Root.Conf.PanicSignal)
        {
            throw new InvalidOperationException("Signal-induced panic");
        }
        if (Root.Conf.DumpGoroutinesSignal > 0 && sig == Root.Conf.DumpGoroutinesSignal)
        {
            Log.Infof($"Received non-fatal dump signal {sig}\n{Log.Stacks(true)}");
            return;
        }
        // No root container to forward to: SIGTERM and SIGINT stop the sandbox, the rest are dropped.
        if (_noRootContainer.Enabled)
        {
            if (sig is (int)Linux.SIGTERM or (int)Linux.SIGINT)
            {
                Log.Infof($"Received external signal {sig}, stopping sandbox");
                _noRootContainer.Stop();
            }
            else
            {
                Log.Infof($"Received external signal {sig}, ignoring: sandbox has no root container");
            }
            return;
        }
        // With a console, forward to the foreground process group so that job
        // control signals like ^C are handled properly.
        SignalDeliveryMode deliveryMode = Root.Spec.Process!.Terminal ? SignalDeliveryMode.DeliverToForegroundProcessGroup : SignalDeliveryMode.DeliverToProcess;
        Log.Infof($"Received external signal {sig}, mode: {deliveryMode.String()}");
        try
        {
            Signal(SandboxID, 0, sig, deliveryMode);
        }
        catch (InvalidOperationException e)
        {
            Log.Warningf($"error sending signal {sig} to container {GoText.Quote(SandboxID)}: {e.Message}");
        }
    }

    // Go: the seccheck.PointContainerStart blocks of run and startSubcontainer.
    // The context fields of the event are not ported.
    private static void EmitContainerStart(string id, Spec spec, ThreadGroup tg)
    {
        var global = Gvx.Sentry.Seccheck.Seccheck.Global;
        if (!global.Enabled(Gvx.Sentry.Seccheck.Point.ContainerStart))
        {
            return;
        }
        var evt = new Gvx.Sentry.Seccheck.Points.Proto.Start
        {
            Id = id,
            Cwd = spec.Process!.Cwd,
            Terminal = spec.Process.Terminal,
        };
        evt.Args.AddRange(spec.Process.Args ?? []);
        var fields = global.GetFieldSet(Gvx.Sentry.Seccheck.Point.ContainerStart);
        if (fields.Local.Contains(Gvx.Sentry.Seccheck.Field.ContainerStartEnv))
        {
            evt.Env.AddRange(spec.Process.Env ?? []);
        }
        _ = tg;
        global.SentToSinks(c => c.ContainerStart(null, fields, evt));
    }

    /// <summary>Creates a new container entry in the sandbox (Go: createSubcontainer).</summary>
    internal void CreateSubcontainer(string cid, HostFD? tty)
    {
        lock (Mu)
        {
            var eid = new ExecID(cid, 0);
            if (Processes.ContainsKey(eid))
            {
                throw new InvalidOperationException($"container {GoText.Quote(cid)} already exists");
            }
            Processes[eid] = new ExecProcess { HostTTY = tty };
        }
    }

    /// <summary>
    /// Starts a child container (Go: startSubcontainer). Used FDs are closed
    /// or released; the caller may close the rest.
    /// </summary>
    internal void StartSubcontainer(Spec spec, Config conf, string cid, List<HostFD> stdioFDs, List<HostFD> goferFDs, List<HostFD> goferFilestoreFDs, HostFD? devGoferFD, List<GoferMountConf> goferMountConfs, HostFD? rootfsUpperTarFD)
    {
        lock (Mu)
        {
            bool ok = false;
            string containerName = "";
            bool removeDevGofer = false;
            try
            {
                if (!Processes.TryGetValue(new ExecID(cid, 0), out ExecProcess? ep))
                {
                    throw new InvalidOperationException($"trying to start a deleted container {GoText.Quote(cid)}");
                }
                CheckSubcontainerHostFSAccess(conf, spec, goferMountConfs, devGoferFD is not null, cid);

                // Reuse the root user namespace: the sentry supports one mount
                // namespace, which is tied to a single user namespace.
                Credentials creds = GetRootCredentials(spec, conf, K.RootUserNamespace()) ?? throw new InvalidOperationException("getting root credentials");
                PIDNamespace? pidns = null;
                if (SpecUtil.GetNS(SpecsGo.PIDNamespace, spec, out LinuxNamespace ns))
                {
                    if (ns.Path.Length != 0)
                    {
                        foreach (var (id, p) in Processes)
                        {
                            if (ns.Path != p.PidnsPath)
                            {
                                continue;
                            }
                            if (p.Tg is not null)
                            {
                                Log.Debugf($"Joining PID namespace named {GoText.Quote(ns.Path)}");
                                pidns = p.Pidns;
                                pidns!.IncRef();
                                break;
                            }
                            // The sandbox's entry has no thread group; its PID namespace is the root one.
                            if (_noRootContainer.Enabled && id.Cid == SandboxID)
                            {
                                Log.Debugf($"Joining sandbox PID namespace named {GoText.Quote(ns.Path)}");
                                pidns = K.RootPIDNamespace();
                                pidns.IncRef();
                                break;
                            }
                        }
                    }
                    if (pidns is null)
                    {
                        Log.Warningf($"PID namespace {GoText.Quote(ns.Path)} not found, running in new PID namespace");
                        pidns = K.RootPIDNamespace().NewChild(K.SupervisorContext(), K, K.RootUserNamespace()!);
                    }
                    // Publish the namespace, so that containers joining it do not depend on this one starting.
                    ep.PidnsPath = ns.Path;
                    ep.Pidns = pidns;
                }
                else
                {
                    pidns = K.RootPIDNamespace();
                }

                containerName = RegisterContainerLocked(spec, cid);
                K.RegisterContainerName(cid, containerName);
                var info = new ContainerInfo
                {
                    Cid = cid,
                    ContainerName = containerName,
                    Conf = conf,
                    Spec = spec,
                    GoferFDs = goferFDs,
                    DevGoferFD = devGoferFD,
                    GoferFilestoreFDs = goferFilestoreFDs,
                    GoferMountConfs = goferMountConfs,
                    NvidiaHostSettings = Root.NvidiaHostSettings,
                    NvproxyDevInfo = Root.NvproxyDevInfo,
                    RootfsUpperTarFD = rootfsUpperTarFD,
                };
                try
                {
                    info.ProcArgs = CreateProcessArgsFor(cid, spec, conf, creds, K, pidns);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"creating new process: {e.Message}", e);
                }

                // Use stdios or TTY depending on the spec configuration.
                if (spec.Process!.Terminal)
                {
                    if (stdioFDs.Count != 0)
                    {
                        throw new InvalidOperationException($"using TTY, stdios not expected: {stdioFDs.Count}");
                    }
                    if (ep.HostTTY is null)
                    {
                        throw new InvalidOperationException("terminal enabled but no TTY provided. Did you set --console-socket on create?");
                    }
                    info.StdioFDs = [ep.HostTTY, ep.HostTTY, ep.HostTTY];
                    ep.HostTTY = null;
                }
                else
                {
                    info.StdioFDs = stdioFDs;
                }
                removeDevGofer = devGoferFD is not null;
                var (tg, tty) = CreateContainerProcess(info);
                ep.Tg = tg;
                ep.Tty = tty;
                EmitContainerStart(cid, spec, tg);
                K.StartProcess(tg);
                // No more failures from this point on.
                ok = true;
            }
            finally
            {
                if (!ok)
                {
                    FailedToStart.Add(cid);
                    if (removeDevGofer)
                    {
                        K.RemoveDevGofer(containerName);
                    }
                }
            }
        }
    }

    // Go: createContainerProcess. Callers hold Mu.
    private (ThreadGroup, HostTTY?) CreateContainerProcess(ContainerInfo info)
    {
        // Create the FD map, which sets stdin, stdout, and stderr.
        IContext ctx = info.ProcArgs.NewContext(K);
        HostTTY? ttyFile;
        FDTable fdTable;
        try
        {
            (fdTable, ttyFile) = CreateFDTable(ctx, info.Spec.Process!.Terminal, info.StdioFDs, info.PassFDs, info.Spec.Process.User, info.ContainerName);
        }
        catch (Exception e) when (e is InvalidOperationException or VfsException)
        {
            throw new InvalidOperationException($"importing fds: {e.Message}", e);
        }
        info.StartupTimeline.Reached("FD table created");
        // CreateProcess takes a reference on fdTable if successful. We don't need ours either way.
        info.ProcArgs.FDTable = fdTable;
        try
        {
            if (ttyFile is not null)
            {
                info.ProcArgs.TTY = ttyFile.TTY();
            }
            FileDescription? execFile = null;
            try
            {
                if (info.ExecFD is not null)
                {
                    if (info.ProcArgs.Filename.Length != 0)
                    {
                        throw new InvalidOperationException("process must either be started from a file or a filename, not both");
                    }
                    if (HostPkg.NewFD(ctx, K.HostMount()!, (int)info.ExecFD.FD, new Gvx.Sentry.Fsimpl.Host.NewFDOptions
                    {
                        Readonly = true,
                        Savable = true,
                        VirtualOwner = true,
                        UID = new KUID(info.Spec.Process.User.UID),
                        GID = new KGID(info.Spec.Process.User.GID),
                    }, out execFile) is var nerr && nerr != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException(nerr.Message());
                    }
                    info.ExecFD.Release();
                    info.ProcArgs.File = execFile;
                }

                // Gofer FDs must be ordered and the first FD is always the rootfs.
                if (info.GoferFDs.Count < 1)
                {
                    throw new InvalidOperationException("rootfs gofer FD not found");
                }
                StartGoferMonitor(info);

                if (Root.Cid == SandboxID)
                {
                    if (Root.Conf.InSandboxCgroup == InSandboxCgroupType.V2)
                    {
                        SetupCgroup2();
                    }
                    else
                    {
                        // Mounts cgroups for all the controllers.
                        MountCgroupMounts(info.Conf, info.ProcArgs.Credentials);
                    }
                }
                Action? cgCleanup = null;
                if (Root.Conf.InSandboxCgroup == InSandboxCgroupType.V2)
                {
                    // Create the container's cgroup and resolve its cgroup namespace
                    // before its mounts, so its /sys/fs/cgroup is rooted per the namespace.
                    cgCleanup = SetupContainerCgroup2(info);
                }
                try
                {
                    info.StartupTimeline.Reached("cgroups mounted");

                    // l.SharedMounts is shared with the mounter while Mu is held.
                    var mntr = NewContainerMounter(info);
                    SetupContainerVFS(ctx, info, mntr, info.ProcArgs);
                    try
                    {
                        // Add the HOME environment variable if it is not already set.
                        info.ProcArgs.Envv = UserPkg.MaybeAddExecUserHome(ctx, info.ProcArgs.MountNamespace!, info.ProcArgs.Credentials.RealKUID, info.ProcArgs.Envv);
                        info.StartupTimeline.Reached("exec user home resolved");

                        if (ttyFile is not null)
                        {
                            try
                            {
                                ttyFile = Gvx.Sentry.Fdimport.Fdimport.ExposeConsole(ctx, info.ProcArgs.MountNamespace!, info.ProcArgs.FDTable, ttyFile);
                            }
                            catch (Exception e) when (e is VfsException or InvalidOperationException)
                            {
                                Log.Warningf($"Console is not exposed in devpts: {e.Message}");
                            }
                        }

                        // Create and start the new process.
                        if (K.CreateProcess(info.ProcArgs, out ThreadGroup? tg, out _) is { } cerr)
                        {
                            throw new InvalidOperationException($"creating process: {cerr}");
                        }
                        // Install seccomp filters with the new task if there are any.
                        if (OciSeccomp.BuildOCISeccompFilter(info.Conf, info.Spec) is { } filter)
                        {
                            KTask task = tg!.Leader()!;
                            if (task.AppendSyscallFilter(filter, true) is var aerr && aerr != Errno.NOERRNO)
                            {
                                throw new InvalidOperationException($"appending seccomp filters: {aerr.Message()}");
                            }
                            info.StartupTimeline.Reached("OCI seccomp filters applied");
                        }
                        return (tg!, ttyFile);
                    }
                    finally
                    {
                        if (info.ProcArgs.InitialCgroups is { } cgs)
                        {
                            foreach (KCgroup cg in cgs.Keys)
                            {
                                cg.Dentry.DecRef(ctx);
                            }
                        }
                    }
                }
                finally
                {
                    cgCleanup?.Invoke();
                }
            }
            finally
            {
                execFile?.DecRef(ctx);
            }
        }
        finally
        {
            fdTable.DecRef(ctx);
        }
    }

    /// <summary>
    /// Watches the gofer connection and kills the container's processes when it
    /// disconnects (Go: startGoferMonitor).
    /// </summary>
    private void StartGoferMonitor(ContainerInfo info)
    {
        // Only the rootfs or dev gofer connection lives for the whole container lifecycle.
        int goferFD = -1;
        if (info.GoferMountConfs.Count > 0 && info.GoferMountConfs[0].ShouldUseLisafs())
        {
            goferFD = (int)info.GoferFDs[0].FD;
        }
        else if (info.DevGoferFD is not null)
        {
            goferFD = (int)info.DevGoferFD.FD;
        }
        if (goferFD < 0)
        {
            Log.Warningf($"could not find a suitable gofer FD to monitor");
            return;
        }
        string cid = info.Cid;
        var t = new Thread(() =>
        {
            Log.Debugf($"Monitoring gofer health for container {GoText.Quote(cid)}");
            Span<Gvx.Interop.PollEvent> events = [new Gvx.Interop.PollEvent { FD = goferFD, Events = (short)(Linux.EPOLLHUP | Linux.EPOLLRDHUP) }];
            while (true)
            {
                int r = Gvx.Interop.Posix.Poll(events, -1);
                if (r >= 0)
                {
                    break;
                }
                if (r != -(int)Errno.EINTR)
                {
                    throw new InvalidOperationException($"Error monitoring gofer FDs: {Gvx.Host.HostErrno.FromResult(r).Message()}");
                }
            }
            ThreadGroup? tg;
            try
            {
                tg = ThreadGroupFromID(new ExecID(cid, 0));
            }
            catch (InvalidOperationException)
            {
                return;
            }
            Log.Infof($"Gofer socket disconnected, killing container {GoText.Quote(cid)}");
            if (SignalAllProcesses(cid, (int)Linux.SIGKILL) is var err && err != Errno.NOERRNO)
            {
                Log.Warningf($"Error killing container {GoText.Quote(cid)} after gofer stopped: {err.Message()}");
            }
            _ = tg;
        })
        { IsBackground = true, Name = "gofer-monitor" };
        t.Start();
    }

    /// <summary>Kills a subcontainer and frees its resources (Go: destroySubcontainer).</summary>
    internal void DestroySubcontainer(string cid)
    {
        lock (Mu)
        {
            ThreadGroup? tg = TryThreadGroupFromIDLocked(new ExecID(cid, 0));
            // The container exists, but has it been started?
            if (tg is not null)
            {
                if (SignalAllProcesses(cid, (int)Linux.SIGKILL) is var err && err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"sending SIGKILL to all container processes: {err.Message()}");
                }
                // Wait for all processes that belong to the container to exit.
                foreach (KTask t in K.TaskSet()!.Root.TasksList())
                {
                    if (t.ContainerID() == cid)
                    {
                        t.ThreadGroup().WaitExited();
                    }
                }
            }
            // Remove all processes that belong to the container.
            foreach (ExecID key in Processes.Keys.ToList())
            {
                if (key.Cid == cid)
                {
                    Processes[key].ReleasePIDNamespace(K.SupervisorContext());
                    Processes.Remove(key);
                }
            }
            K.RemoveDevGofer(K.ContainerName(cid));
            UnregisterContainerLocked(cid);
            if (Root.Conf.InSandboxCgroup == InSandboxCgroupType.V2)
            {
                RemoveContainerCgroup2(cid);
            }
            Log.Debugf($"Container destroyed, cid: {cid}");
        }
    }

    /// <summary>Starts a process in a container without waiting for it (Go: executeAsync).</summary>
    internal ThreadID ExecuteAsync(ExecArgs args)
    {
        lock (Mu)
        {
            ThreadGroup tg = TryThreadGroupFromIDLocked(new ExecID(args.ContainerID, 0)) ?? throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} not started");
            // Get the container's MountNamespace from the init task.
            MountNamespace? mntns = tg.Leader()?.MountNamespace();
            if (mntns is null || !mntns.TryIncRef())
            {
                throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} has stopped");
            }
            IContext sctx = K.SupervisorContext();
            VirtualDentry root = mntns.Root(sctx);
            CgroupNamespace? cgroupns = null;
            try
            {
                IContext ctx = Vfs.WithRoot(sctx, root);
                var req = new ExecRequest { Args = args, MountNamespace = mntns };
                // Resolve the environment variables, which may contain duplicates.
                try
                {
                    args.Envv = [.. SpecUtil.ResolveEnvs([.. args.Envv ?? []])];
                }
                catch (RunscException e)
                {
                    throw new InvalidOperationException($"resolving env: {e.Message}", e);
                }
                // Add the HOME environment variable if it is not already set.
                args.Envv = UserPkg.MaybeAddExecUserHome(ctx, mntns, args.KUID, args.Envv);
                req.PIDNamespace = tg.PIDNamespace();
                if (Root.Conf.InSandboxCgroup == InSandboxCgroupType.V2)
                {
                    KTask leader = tg.Leader()!;
                    req.InitialCgroupV2 = leader.Cgroup2();
                    if (leader.GetCgroupNamespace() is { } ns)
                    {
                        cgroupns = ns;
                        req.CgroupNamespace = ns;
                    }
                }
                string containerName = K.ContainerName(args.ContainerID);
                if (!ContainerSpecs.TryGetValue(containerName, out Spec? spec))
                {
                    throw new InvalidOperationException($"container {GoText.Quote(args.ContainerID)} spec not found");
                }
                try
                {
                    req.Limits = BootLimits.CreateLimitSet(spec, SpecUtil.TPUProxyEnabled(spec, Root.Conf));
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"creating limits: {e.Message}", e);
                }
                req.SeccompFilter = OciSeccomp.BuildOCISeccompFilter(Root.Conf, spec);
                var proc = new Proc { Kernel = K };
                var (newTG, tgid, ttyFile) = Proc.ExecAsync(proc, req);
                Processes[new ExecID(args.ContainerID, tgid.Value)] = new ExecProcess { Tg = newTG, Tty = ttyFile };
                Log.Debugf($"updated processes: {Processes.Count}");
                return tgid;
            }
            finally
            {
                cgroupns?.DecRef(sctx);
                mntns.DecRef(sctx);
                root.DecRef(sctx);
            }
        }
    }

    /// <summary>Waits for the init process of a container and returns its wait status (Go: waitContainer).</summary>
    internal uint WaitContainer(string cid)
    {
        Mu.Enter();
        LoaderState state = State;
        if (state == LoaderState.RestoringUnstarted)
        {
            Log.Infof($"Waiting for the container to restore, CID: {GoText.Quote(cid)}");
            Mu.Exit();
            WaitRestoreDone();
            Log.Infof($"Restore is completed, trying to wait for container {GoText.Quote(cid)} again.");
            return WaitContainer(cid);
        }
        if (_noRootContainer.Enabled && cid == SandboxID)
        {
            Mu.Exit();
            if (state != LoaderState.RestoreFailed)
            {
                _noRootContainer.WaitExit();
                lock (Mu)
                {
                    state = State;
                }
            }
            return state == LoaderState.RestoreFailed ? 1u : 0u;
        }
        ThreadGroup? tg;
        try
        {
            tg = TryThreadGroupFromIDLocked(new ExecID(cid, 0));
        }
        finally
        {
            Mu.Exit();
        }
        if (tg is null)
        {
            switch (state)
            {
                case LoaderState.Created or LoaderState.Started:
                    throw new InvalidOperationException($"container {GoText.Quote(cid)} not started");
                case LoaderState.RestoringStarted or LoaderState.Restored:
                    throw new InvalidOperationException($"could not find init process of restored container {GoText.Quote(cid)} in state {GoText.Quote(state.String())}");
                case LoaderState.RestoreFailed:
                    Log.Warningf($"Restore failed, returning from waitContainer with non-zero exit status");
                    return 1;
                default:
                    throw new InvalidOperationException($"Invalid state: {state.String()}");
            }
        }
        // Wait for the container's init task to finish.
        return Wait(tg);
    }

    private readonly ManualResetEventSlim _restoreDone = new();

    private void WaitRestoreDone() => _restoreDone.Wait();

    /// <summary>Marks the restore as failed and wakes waiters (Go: onRestoreFailed).</summary>
    internal void SetRestoreFailed(Exception err)
    {
        lock (Mu)
        {
            State = LoaderState.RestoreFailed;
            _restoreErr = err;
        }
        _restoreDone.Set();
    }

    /// <summary>The restore savings (Go: GetSavings).</summary>
    internal Savings GetSavings()
    {
        lock (Mu)
        {
            return _savings;
        }
    }

    /// <summary>Waits for the sandbox restore to complete (Go: waitRestore).</summary>
    internal void WaitRestore()
    {
        LoaderState state;
        lock (Mu)
        {
            state = State;
            if (state is LoaderState.Restored or LoaderState.RestoreFailed)
            {
                if (_restoreErr is not null)
                {
                    throw new InvalidOperationException(_restoreErr.Message, _restoreErr);
                }
                return;
            }
            if (state is not LoaderState.RestoringUnstarted and not LoaderState.RestoringStarted)
            {
                throw new InvalidOperationException($"sandbox is not being restored, cannot wait for restore: state={state.String()}");
            }
        }
        Log.Infof($"Waiting for the sandbox to restore");
        WaitRestoreDone();
        lock (Mu)
        {
            if (_restoreErr is not null)
            {
                throw new InvalidOperationException(_restoreErr.Message, _restoreErr);
            }
        }
    }

    /// <summary>Waits for a process of a container and returns its wait status (Go: waitPID).</summary>
    internal uint WaitPID(ThreadID tgid, string cid)
    {
        if (tgid.Value <= 0)
        {
            throw new InvalidOperationException($"PID ({tgid.Value}) must be positive");
        }
        // Try to find a process that was exec'd.
        var eid = new ExecID(cid, tgid.Value);
        ThreadGroup? execTG = null;
        try
        {
            execTG = ThreadGroupFromID(eid);
        }
        catch (InvalidOperationException)
        {
        }
        if (execTG is not null)
        {
            uint ws = Wait(execTG);
            lock (Mu)
            {
                // Remove the process from the map once it has been waited for.
                Processes.Remove(eid);
                Log.Debugf($"updated processes (removal): {Processes.Count}");
            }
            return ws;
        }
        // The caller may be waiting on a process not started directly via exec.
        ThreadGroup initTG;
        try
        {
            initTG = ThreadGroupFromID(new ExecID(cid, 0));
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"waiting for PID {tgid.Value}: {e.Message}", e);
        }
        ThreadGroup tg = initTG.PIDNamespace().ThreadGroupWithID(tgid) ?? throw new InvalidOperationException($"waiting for PID {tgid.Value}: no such process");
        if (tg.Leader()!.ContainerID() != cid)
        {
            throw new InvalidOperationException($"process {tgid.Value} is part of a different container: {GoText.Quote(tg.Leader()!.ContainerID())}");
        }
        return Wait(tg);
    }

    // Go: wait. Waits for every task in tg to exit.
    private static uint Wait(ThreadGroup tg)
    {
        tg.WaitExited();
        return tg.ExitStatus().Value;
    }

    /// <summary>Waits for the root container to be started (Go: WaitForStartSignal).</summary>
    public void WaitForStartSignal() => _ctrl.Manager.StartChan.Wait();

    /// <summary>
    /// Waits for the root container to exit and returns its exit status (Go: WaitExit).
    /// </summary>
    public WaitStatus WaitExit()
    {
        if (_noRootContainer.Enabled)
        {
            _noRootContainer.WaitExit();
            K.Kill(Linux.WaitStatusTerminationSignal(Linux.SIGKILL));
            K.WaitExited();
            return new WaitStatus(0);
        }
        // Wait for the container.
        K.WaitExited();
        // Check the status.
        return K.GlobalInit()!.ExitStatus();
    }

    // Go: newRootNetworkNamespace.
    internal static InetNamespace NewRootNetworkNamespace(Config conf, UserNamespace userns, Gvx.Sentry.Kernel.Kernel k, Gvx.Sentry.Kernel.Timekeeper? tk = null)
    {
        switch (conf.Network)
        {
            case NetworkType.Host:
                {
                    // Raw sockets on the host stack need CAP_NET_RAW on the host.
                    if (conf.EnableRaw && !SpecUtil.HasCapabilities(13 /* CAP_NET_RAW */))
                    {
                        throw new InvalidOperationException("configuring network=host with raw sockets requires CAP_NET_RAW capability");
                    }
                    // A child network namespace cannot share the host stack.
                    // Children get the loopback-only netstack of network=none.
                    var creator = new SandboxNetstackCreator(conf, k) { Clock = tk?.TcpipClock() };
                    return InetNamespace.NewRootNamespace(HostinetStack.NewStack(), creator, userns);
                }
            case NetworkType.None or NetworkType.Sandbox:
                {
                    var creator = new SandboxNetstackCreator(conf, k) { Clock = tk?.TcpipClock() };
                    NetstackStack s = creator.NewEmptySandboxNetworkStack();
                    return InetNamespace.NewRootNamespace(s, creator, userns);
                }
            case NetworkType.Plugin:
                // Go passes GetPluginStack() even when it is nil: without the
                // network_plugins build no stack registers, and the root
                // namespace has no stack, so guest sockets of the inet
                // families are not supported.
                return InetNamespace.NewRootNamespace(Gvx.Sentry.Socket.Plugin.Plugin.GetPluginStack(), null, userns);
            default:
                throw new InvalidOperationException($"invalid network configuration: {(long)conf.Network}");
        }
    }

    // Go: setTCPDelayedACK.
    internal static void SetTCPDelayedACK(TcpipStack s, TCPDelayedACK mode)
    {
        var opt = new TCPDelayedACKEnabled { Value = mode == TCPDelayedACK.Enabled };
        if (s.SetTransportProtocolOption(Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber, opt) is { } err)
        {
            throw new InvalidOperationException($"SetTransportProtocolOption({(int)Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber}, &tcpip.TCPDelayedACKEnabled({(opt.Value ? "true" : "false")})): {err}");
        }
    }

    /// <summary>Sends a signal to container processes (Go: signal). Throws with Go's error text.</summary>
    internal void Signal(string cid, int pid, int signo, SignalDeliveryMode mode)
    {
        if (pid < 0)
        {
            throw new InvalidOperationException($"PID ({pid}) must be positive");
        }
        switch (mode)
        {
            case SignalDeliveryMode.DeliverToProcess:
                try
                {
                    SignalProcess(cid, new ThreadID(pid), signo);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"signaling process in container {GoText.Quote(cid)} PID {pid}: {e.Message}", e);
                }
                return;
            case SignalDeliveryMode.DeliverToForegroundProcessGroup:
                try
                {
                    SignalForegroundProcessGroup(cid, new ThreadID(pid), signo);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"signaling foreground process group in container {GoText.Quote(cid)} PID {pid}: {e.Message}", e);
                }
                return;
            case SignalDeliveryMode.DeliverToAllProcesses:
                if (pid != 0)
                {
                    throw new InvalidOperationException($"PID ({pid}) cannot be set when signaling all processes");
                }
                // Check that the container has actually started before signaling it.
                ThreadGroupFromID(new ExecID(cid, 0));
                if (SignalAllProcesses(cid, signo) is var err && err != Errno.NOERRNO)
                {
                    throw new InvalidOperationException($"signaling all processes in container {GoText.Quote(cid)}: {err.Message()}");
                }
                return;
            case SignalDeliveryMode.DeliverToProcessGroup:
                if (pid == 0)
                {
                    throw new InvalidOperationException("PGID must be set when signaling a process group");
                }
                try
                {
                    SignalProcessGroup(cid, new ProcessGroupID(pid), signo);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"signaling process group {pid}: {e.Message}", e);
                }
                return;
            default:
                throw new InvalidOperationException($"unknown signal delivery mode {mode.String()}");
        }
    }

    private static void Check(Errno e)
    {
        if (e != Errno.NOERRNO)
        {
            throw new InvalidOperationException(e.Message());
        }
    }

    // Go: signalProcess.
    private void SignalProcess(string cid, ThreadID tgid, int signo)
    {
        // Check if the signal is for a process that was exec'd.
        ThreadGroup? execTG = null;
        try
        {
            execTG = ThreadGroupFromID(new ExecID(cid, tgid.Value));
        }
        catch (InvalidOperationException)
        {
        }
        if (execTG is not null)
        {
            Check(K.SendExternalSignalThreadGroup(execTG, new SignalInfo { Signo = signo }));
            return;
        }
        // The caller may be signaling a process not started directly via exec.
        ThreadGroup tg = K.RootPIDNamespace().ThreadGroupWithID(tgid) ?? throw new InvalidOperationException($"no such process with PID {tgid.Value}");
        if (tg.Leader()!.ContainerID() != cid)
        {
            throw new InvalidOperationException($"process {tgid.Value} belongs to a different container: {GoText.Quote(tg.Leader()!.ContainerID())}");
        }
        Check(K.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = signo }));
    }

    // Go: signalForegrondProcessGroup.
    private void SignalForegroundProcessGroup(string cid, ThreadID tgid, int signo)
    {
        ThreadGroup? tg;
        HostTTY? tty;
        lock (Mu)
        {
            try
            {
                tg = TryThreadGroupFromIDLocked(new ExecID(cid, tgid.Value));
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"no thread group found: {e.Message}", e);
            }
            if (tg is null)
            {
                throw new InvalidOperationException($"container {GoText.Quote(cid)} not started");
            }
            tty = FindProcessLocked(new ExecID(cid, tgid.Value)).Tty;
        }
        if (tty is null)
        {
            throw new InvalidOperationException("no TTY attached");
        }
        var si = new SignalInfo { Signo = signo };
        ThreadGroup? ttyTg = tty.ThreadGroup();
        if (ttyTg is null)
        {
            // No thread group has the TTY: send the signal directly.
            Log.Warningf($"No thread group for container {GoText.Quote(cid)} and PID {tgid.Value}. Sending signal directly to PID {tgid.Value}.");
            Check(K.SendExternalSignalThreadGroup(tg, si));
            return;
        }
        ttyTg.ForegroundProcessGroup(tty.TTY(), out ProcessGroup? pg);
        if (pg is null)
        {
            // No foreground process group, as when the process is in the background.
            Log.Warningf($"No foreground process group for container {GoText.Quote(cid)} and PID {tgid.Value}. Sending signal directly to PID {tgid.Value}.");
            Check(K.SendExternalSignalThreadGroup(tg, si));
            return;
        }
        Check(K.SendExternalSignalProcessGroup(pg, si));
    }

    // Go: signalAllProcesses. Pauses the kernel so no new processes start.
    internal Errno SignalAllProcesses(string cid, int signo)
    {
        K.Pause();
        try
        {
            return K.SendContainerSignal(cid, new SignalInfo { Signo = signo });
        }
        finally
        {
            K.Unpause();
        }
    }

    // Go: signalProcessGroup.
    private void SignalProcessGroup(string cid, ProcessGroupID pgid, int signo)
    {
        ProcessGroup pg = K.RootPIDNamespace().ProcessGroupWithID(pgid) ?? throw new InvalidOperationException($"no such process group with PGID {pgid.Value}");
        // Check that the process group belongs to the container.
        bool found = false;
        foreach (ThreadGroup tg in K.TaskSet()!.Root.ThreadGroups())
        {
            if (tg.ProcessGroup() == pg && tg.Leader()!.ContainerID() == cid)
            {
                found = true;
                break;
            }
        }
        if (!found)
        {
            throw new InvalidOperationException($"process group {pgid.Value} does not belong to container {GoText.Quote(cid)}");
        }
        Check(K.SendExternalSignalProcessGroup(pg, new SignalInfo { Signo = signo }));
    }

    // Go: threadGroupFromID.
    internal ThreadGroup ThreadGroupFromID(ExecID key)
    {
        lock (Mu)
        {
            return TryThreadGroupFromIDLocked(key) ?? throw new InvalidOperationException($"container {GoText.Quote(key.Cid)} not started");
        }
    }

    // Go: tryThreadGroupFromIDLocked. Null when the container has not started.
    internal ThreadGroup? TryThreadGroupFromIDLocked(ExecID key) => FindProcessLocked(key).Tg;

    // Go: findProcessLocked.
    internal ExecProcess FindProcessLocked(ExecID key) =>
        Processes.TryGetValue(key, out ExecProcess? ep) ? ep : throw new InvalidOperationException($"container {GoText.Quote(key.Cid)} not found");

    /// <summary>Creates the descriptor table of a container's init process (Go: createFDTable).</summary>
    internal static (FDTable, HostTTY?) CreateFDTable(IContext ctx, bool console, List<HostFD> stdioFDs, List<FDMappingFD> passFDs, User user, string containerName)
    {
        if (stdioFDs.Count != 3)
        {
            throw new InvalidOperationException($"stdioFDs should contain exactly 3 FDs (stdin, stdout, and stderr), but {stdioFDs.Count} FDs received");
        }
        var fdMap = new Dictionary<int, HostFD> { [0] = stdioFDs[0], [1] = stdioFDs[1], [2] = stdioFDs[2] };
        // Create the mapping for the user-supplied FDs.
        foreach (FDMappingFD customFD in passFDs)
        {
            if (customFD.Guest < 0)
            {
                throw new InvalidOperationException("guest file descriptors must be 0 or greater");
            }
            fdMap[customFD.Guest] = customFD.Host;
        }
        KernelT k = KernelT.KernelFromContext(ctx)!;
        FDTable fdTable = k.NewFDTable();
        var opts = new Gvx.Sentry.Fdimport.ImportOptions
        {
            Console = console,
            Restorable = true,
            UID = new KUID(user.UID),
            GID = new KGID(user.GID),
            ContainerName = containerName,
            SupportTTYs = true,
        };
        Errno err;
        HostTTY? ttyFile;
        try
        {
            err = Gvx.Sentry.Fdimport.Fdimport.Import(ctx, fdTable, fdMap, opts, out ttyFile);
        }
        catch
        {
            fdTable.DecRef(ctx);
            throw;
        }
        if (err != Errno.NOERRNO)
        {
            fdTable.DecRef(ctx);
            throw new InvalidOperationException(err.Message());
        }
        return (fdTable, ttyFile);
    }

    /// <summary>Forwards a container port to a host stream (Go: portForward).</summary>
    internal void PortForward(PortForwardOpts opts)
    {
        var files = opts.Files ?? [];
        if (files.Length != 1)
        {
            throw new InvalidOperationException("stream FD is required for port forward");
        }
        lock (Mu)
        {
            string cid = opts.ContainerID;
            ThreadGroup? tg;
            try
            {
                tg = TryThreadGroupFromIDLocked(new ExecID(cid, 0));
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to get threadgroup from {GoText.Quote(cid)}: {e.Message}", e);
            }
            if (tg is null)
            {
                throw new InvalidOperationException($"container {GoText.Quote(cid)} not started");
            }
            IContext ctx = K.SupervisorContext();
            FileDescription fd;
            try
            {
                fd = ImportFD(ctx, files[0]);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"importing stream fd: {e.Message}", e);
            }
            bool ok = false;
            try
            {
                var pair = new Portforward.ProxyPair { To = Portforward.Portforward.NewFileDescriptionConn(fd) };
                switch (Root.Conf.Network)
                {
                    case NetworkType.Sandbox:
                        {
                            var stack = ((NetstackStack)K.RootNetworkNamespace()!.Stack()!).TcpipStack;
                            try
                            {
                                pair.From = Portforward.Portforward.NewNetstackConn(stack, opts.Port);
                            }
                            catch (Exception e) when (e is InvalidOperationException or IOException)
                            {
                                throw new InvalidOperationException($"creating netstack port forward connection: {e.Message}", e);
                            }
                            break;
                        }
                    case NetworkType.Host:
                        try
                        {
                            pair.From = Portforward.Portforward.NewHostInetConn(opts.Port);
                        }
                        catch (Exception e) when (e is InvalidOperationException or IOException)
                        {
                            throw new InvalidOperationException($"creating hostinet port forward connection: {e.Message}", e);
                        }
                        break;
                    default:
                        throw new InvalidOperationException($"unsupported network type {GoText.Quote(Root.Conf.Network.ToString().ToLowerInvariant())} for container {GoText.Quote(cid)}");
                }
                ok = true;
                var proxy = new Portforward.Proxy(pair, opts.ContainerID);
                _portForwardProxies.Add(proxy);
                proxy.AddCleanup(() =>
                {
                    lock (Mu)
                    {
                        _portForwardProxies.Remove(proxy);
                    }
                });
                proxy.Start(ctx);
            }
            finally
            {
                if (!ok)
                {
                    fd.DecRef(ctx);
                }
            }
        }
    }

    // Go: importFD.
    private FileDescription ImportFD(IContext ctx, Microsoft.Win32.SafeHandles.SafeFileHandle f)
    {
        if (HostFD.NewFromFile(f, out HostFD hostFD) is var e && e != Errno.NOERRNO)
        {
            throw new InvalidOperationException(e.Message());
        }
        if (HostPkg.NewFD(ctx, K.HostMount()!, (int)hostFD.FD, new Gvx.Sentry.Fsimpl.Host.NewFDOptions
        {
            // Disconnected and closed on save; not visible to the application.
            Savable = false,
            IsTTY = false,
            VirtualOwner = false,
        }, out FileDescription? fd) is var err && err != Errno.NOERRNO)
        {
            hostFD.Close();
            throw new InvalidOperationException(err.Message());
        }
        hostFD.Release();
        return fd!;
    }

    // Go: containerCount.
    internal long ContainerCount()
    {
        lock (Mu)
        {
            return Processes.Keys.Count(id => id.Pid == 0);
        }
    }

    // Go: pidsCount.
    internal long PidsCount(string cid)
    {
        lock (Mu)
        {
            // Return an error if the container was not found.
            TryThreadGroupFromIDLocked(new ExecID(cid, 0));
        }
        return K.TaskSet()!.Root.NumTasksPerContainer(cid);
    }

    // Go: networkStats.
    internal NetworkInterface?[]? NetworkStats()
    {
        List<NetworkInterface?>? stats = null;
        var stack = K.RootNetworkNamespace()!.Stack()!;
        foreach (var i in stack.Interfaces().OrderBy(kv => kv.Key).Select(kv => kv.Value))
        {
            var stat = new System.Runtime.CompilerServices.StrongBox<Gvx.Sentry.Inet.StatDev>();
            Check(stack.Statistics(stat, i.Name ?? ""));
            stats ??= [];
            stats.Add(new NetworkInterface
            {
                Name = i.Name ?? "",
                RxBytes = stat.Value[0],
                RxPackets = stat.Value[1],
                RxErrors = stat.Value[2],
                RxDropped = stat.Value[3],
                TxBytes = stat.Value[8],
                TxPackets = stat.Value[9],
                TxErrors = stat.Value[10],
                TxDropped = stat.Value[11],
            });
        }
        return stats?.ToArray();
    }

    // Go: registerContainer.
    internal string RegisterContainer(Spec spec, string cid)
    {
        lock (Mu)
        {
            return RegisterContainerLocked(spec, cid);
        }
    }

    // Go: registerContainerLocked.
    internal string RegisterContainerLocked(Spec spec, string cid)
    {
        string containerName = SpecUtil.ContainerName(spec);
        if (containerName.Length == 0)
        {
            // If no name was provided, require containers to be restored in the same order.
            containerName = UnnamedContainerPrefix + _nextUnnamed.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        RegisterContainerNameLocked(spec, cid, containerName);
        return containerName;
    }

    // Go: registerContainerNameLocked.
    private void RegisterContainerNameLocked(Spec spec, string cid, string containerName)
    {
        if (UnnamedContainerNumber(containerName, out long n) && n >= _nextUnnamed)
        {
            _nextUnnamed = n + 1;
        }
        ContainerIDs[containerName] = cid;
        ContainerSpecs[containerName] = spec;
    }

    // Go: unregisterContainerLocked.
    private void UnregisterContainerLocked(string cid)
    {
        string containerName = K.ContainerName(cid);
        if (ContainerIDs.TryGetValue(containerName, out string? id) && id == cid)
        {
            ContainerIDs.Remove(containerName);
            ContainerSpecs.Remove(containerName);
        }
    }

    // Go: unnamedContainerNumber.
    internal static bool UnnamedContainerNumber(string containerName, out long n)
    {
        n = 0;
        if (!containerName.StartsWith(UnnamedContainerPrefix, StringComparison.Ordinal))
        {
            return false;
        }
        return GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(containerName[UnnamedContainerPrefix.Length..]), 10, 64, out n, out _);
    }

    // Go: containerRuntimeState.
    internal ContainerRuntimeState ContainerRuntimeState(string cid)
    {
        lock (Mu)
        {
            if (!Processes.TryGetValue(new ExecID(cid, 0), out ExecProcess? exec))
            {
                // Can't distinguish between invalid CID and stopped container; assume stopped.
                return Sentryapi.ContainerRuntimeState.RuntimeStateStopped;
            }
            if (exec.Tg is null)
            {
                if (State == LoaderState.RestoreFailed || FailedToStart.Contains(cid))
                {
                    return Sentryapi.ContainerRuntimeState.RuntimeStateStopped;
                }
                // The container has been created but not started.
                return Sentryapi.ContainerRuntimeState.RuntimeStateCreating;
            }
            if (exec.Tg.HasNonExitingTasks())
            {
                return Sentryapi.ContainerRuntimeState.RuntimeStateRunning;
            }
            return Sentryapi.ContainerRuntimeState.RuntimeStateStopped;
        }
    }

    /// <summary>A copy of the container specs by name (Go: GetContainerSpecs).</summary>
    public Dictionary<string, Spec> GetContainerSpecs()
    {
        lock (Mu)
        {
            return new Dictionary<string, Spec>(ContainerSpecs, StringComparer.Ordinal);
        }
    }

    // Go: hostFSAccess.
    internal HostFSAccess HostFSAccessFor(HostFSAccess minAccess, IEnumerable<ContainerInfo> containers)
    {
        if (!Root.Conf.DirectFS)
        {
            return HostFSAccess.None;
        }
        if (_noRootContainer.Enabled || SpecUtil.SpecContainerType(Root.Spec) != ContainerType.Unspecified)
        {
            return HostFSAccess.ReadWrite;
        }
        HostFSAccess access = minAccess > HostFSAccess.None ? minAccess : HostFSAccess.None;
        if (access >= HostFSAccess.ReadWrite)
        {
            return HostFSAccess.ReadWrite;
        }
        foreach (ContainerInfo cont in containers)
        {
            HostFSAccess need;
            try
            {
                need = ContainerHostFSAccess(cont.Conf, cont.Spec, cont.GoferMountConfs, MountHints, cont.DevGoferFD is not null);
            }
            catch (InvalidOperationException)
            {
                return HostFSAccess.ReadWrite;
            }
            access = access > need ? access : need;
            if (access >= HostFSAccess.ReadWrite)
            {
                return HostFSAccess.ReadWrite;
            }
        }
        if (access > HostFSAccess.None && access < HostFSAccess.ReadWrite)
        {
            bool hasDeviceProxy = SpecUtil.NVProxyEnabled(Root.Spec, Root.Conf) || SpecUtil.TPUProxyEnabled(Root.Spec, Root.Conf) || SpecUtil.RDMAEnabled(Root.Spec, Root.Conf);
            if (hasDeviceProxy)
            {
                return HostFSAccess.ReadWrite;
            }
        }
        return access;
    }

    // Go: rootHostFSAccess.
    internal HostFSAccess RootHostFSAccess() => HostFSAccessFor(HostFSAccess.None, [Root]);

    // Go: checkDirectFSMount.
    internal void CheckDirectFSMount()
    {
        lock (Mu)
        {
            if (!Root.Conf.DisableSeccomp && HostFS < HostFSAccess.ReadWrite)
            {
                throw new InvalidOperationException($"cannot mount a directfs filesystem: the seccomp filters of the sandbox only allow {HostFS.String()} access to the host filesystem");
            }
        }
    }

    private static HostFSAccess Max(HostFSAccess a, HostFSAccess b) => a > b ? a : b;

    /// <summary>The host filesystem access a container needs (Go: containerHostFSAccess).</summary>
    internal static HostFSAccess ContainerHostFSAccess(Config conf, Spec? spec, List<GoferMountConf> mountConfs, PodMountHints? mountHints, bool hasDevGofer)
    {
        if (!conf.DirectFS)
        {
            return HostFSAccess.None;
        }
        if (mountConfs.Count == 0)
        {
            throw new InvalidOperationException("missing root gofer mount config");
        }
        if (hasDevGofer)
        {
            return HostFSAccess.ReadWrite;
        }
        HostFSAccess need = HostFSAccess.None;
        if (mountConfs[0].ShouldUseLisafs())
        {
            bool suppressDirectFS = false;
            if (spec is not null)
            {
                RootfsHint? rootfsHint;
                try
                {
                    rootfsHint = RootfsHint.NewRootfsHint(spec);
                }
                catch (Exception e) when (e is InvalidOperationException or FormatException or ArgumentException)
                {
                    throw new InvalidOperationException($"parsing rootfs hint: {e.Message}", e);
                }
                suppressDirectFS = rootfsHint is not null && rootfsHint.SuppressDirectFS;
            }
            if (!suppressDirectFS)
            {
                if (mountConfs[0].ShouldUseOverlayfs())
                {
                    need = Max(need, HostFSAccess.ReadOnly);
                }
                else
                {
                    return HostFSAccess.ReadWrite;
                }
            }
        }
        int mountIdx = 1; // The first mount config is the root.
        if (spec is not null)
        {
            foreach (Gvx.Specs.Mount orig in spec.Mounts ?? [])
            {
                Gvx.Specs.Mount m = CloneMount(orig);
                bool isErofs = SpecUtil.IsErofsMount(m);
                if (!isErofs)
                {
                    SpecUtil.MaybeConvertToBindMount(m);
                }
                if (!SpecUtil.HasMountConfig(m))
                {
                    continue;
                }
                if (mountIdx >= mountConfs.Count)
                {
                    throw new InvalidOperationException($"missing gofer mount config for mount {GoText.Quote(m.Source)} (dest: {GoText.Quote(m.Destination)})");
                }
                GoferMountConf mc = mountConfs[mountIdx];
                mountIdx++;
                if (!mc.ShouldUseTmpfs() && mc.ShouldUseErofs() != isErofs)
                {
                    throw new InvalidOperationException($"mount {GoText.Quote(m.Source)} (dest: {GoText.Quote(m.Destination)}, type: {GoText.Quote(m.Type)}) does not match gofer mount config {mc}");
                }
                if (!mc.ShouldUseLisafs())
                {
                    continue;
                }
                MountHint? hint = mountHints?.FindMount(m.Source);
                if (hint is not null && hint.SuppressDirectFS)
                {
                    continue;
                }
                if (mc.ShouldUseOverlayfs() && (hint is null || !hint.ShouldShareMount()))
                {
                    need = Max(need, HostFSAccess.ReadOnly);
                }
                else if (mc.NonDir)
                {
                    need = Max(need, HostFSAccess.ReadWriteExistingFiles);
                }
                else
                {
                    return HostFSAccess.ReadWrite;
                }
            }
        }
        for (; mountIdx < mountConfs.Count; mountIdx++)
        {
            if (mountConfs[mountIdx].ShouldUseLisafs())
            {
                if (mountConfs[mountIdx].ShouldUseOverlayfs())
                {
                    need = Max(need, HostFSAccess.ReadOnly);
                }
                else if (mountConfs[mountIdx].NonDir)
                {
                    need = Max(need, HostFSAccess.ReadWriteExistingFiles);
                }
                else
                {
                    return HostFSAccess.ReadWrite;
                }
            }
        }
        return need;
    }

    // Go: checkSubcontainerHostFSAccess.
    private void CheckSubcontainerHostFSAccess(Config conf, Spec spec, List<GoferMountConf> mountConfs, bool hasDevGofer, string cid)
    {
        if (Root.Conf.DisableSeccomp)
        {
            return;
        }
        HostFSAccess need = ContainerHostFSAccess(conf, spec, mountConfs, MountHints, hasDevGofer);
        if (need <= HostFS)
        {
            return;
        }
        if (!Root.Conf.DirectFS)
        {
            throw new InvalidOperationException($"container {GoText.Quote(cid)} needs {need.String()} access to the host filesystem, but directfs is disabled for the sandbox");
        }
        if (!_noRootContainer.Enabled && SpecUtil.SpecContainerType(Root.Spec) == ContainerType.Unspecified)
        {
            throw new InvalidOperationException($"container {GoText.Quote(cid)} needs {need.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {HostFS.String()} (annotate the root container as a sandbox or use --no-root-container for multi-container sandboxes)");
        }
        throw new InvalidOperationException($"container {GoText.Quote(cid)} needs {need.String()} access to the host filesystem, but the seccomp filters of the sandbox only allow {HostFS.String()}");
    }

    // Go: prepareSeccompFilters.
    private void PrepareSeccompFilters(HostFSAccess hostFS)
    {
        if (hostFS < HostFSAccess.None || hostFS > HostFSAccess.ReadWrite)
        {
            throw new InvalidOperationException($"invalid host filesystem access level: {hostFS.String()}");
        }
        if (_procSelfFD == 0)
        {
            throw new InvalidOperationException("invalid procSelfFD: 0");
        }
        if (!Root.Conf.DisableSeccomp)
        {
            if (hostFS == HostFSAccess.None)
            {
                if (_procSelfFD > 0)
                {
                    Gvx.Sentry.Fsimpl.Gofer.Gofer.SetProcSelfFD(-1);
                    if (Gvx.Interop.Posix.Close(_procSelfFD) is var r && r < 0)
                    {
                        throw new InvalidOperationException($"closing procSelfFD: {Gvx.Host.HostErrno.FromResult(r).Message()}");
                    }
                    _procSelfFD = -1;
                }
            }
            else if (_procSelfFD < 0)
            {
                throw new InvalidOperationException($"host filesystem access level {hostFS.String()} requires procSelfFD");
            }
        }
        if (PreSeccompCallback is not null)
        {
            PreSeccompCallback(_procSelfFD);
            _startupTimer.Reached("pre-seccomp callback done");
        }
    }

    // Go: installSeccompFilters.
    private void InstallSeccompFilters(HostFSAccess hostFS)
    {
        PrepareSeccompFilters(hostFS);
        if (Root.Conf.DisableSeccomp)
        {
            Log.Warningf($"*** SECCOMP WARNING: syscall filter is DISABLED. Running in less secure mode.");
            return;
        }
        bool hostnet = Root.Conf.Network == NetworkType.Host;
        var opts = new FilterOptions
        {
            Platform = K.Platform.SeccompInfo(),
            HostNetwork = hostnet,
            HostNetworkRawSockets = hostnet && Root.Conf.EnableRaw,
            HostFS = hostFS,
            ProcSelfFD = (uint)_procSelfFD,
            ProfileEnable = Root.Conf.ProfileEnable,
            NVProxy = false,
            TPUProxy = SpecUtil.TPUProxyEnabled(Root.Spec, Root.Conf),
            RDMAProxy = SpecUtil.RDMAEnabled(Root.Spec, Root.Conf),
            ControllerFD = (uint)_ctrl.Srv.FD(),
            CgoEnabled = Config.CgoEnabled,
            PluginNetwork = Root.Conf.Network == NetworkType.Plugin,
            VendorSyscalls = FilterPkg.HostVendorSyscalls(),
        };
        try
        {
            FilterPkg.Install(opts, _startupTimer);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or ArgumentException)
        {
            throw new InvalidOperationException($"installing seccomp filters: {e.Message}", e);
        }
    }
}

/// <summary>Creates the sandbox netstacks of network namespaces (Go: sandboxNetstackCreator).</summary>
internal sealed partial class SandboxNetstackCreator(bool allowPacketEndpointWrite, bool allowLiveTCPMigration, TCPDelayedACK tcpDelayedACK, Gvx.Sentry.Kernel.Kernel? k, Func<ulong> uid) : Gvx.Sentry.Inet.INetworkStackCreator, Gvx.Sentry.Inet.IRestoreNetworkStackCreator
{
    private readonly bool _allowPacketEndpointWrite = allowPacketEndpointWrite;
    private readonly bool _allowLiveTCPMigration = allowLiveTCPMigration;
    private readonly TCPDelayedACK _tcpDelayedACK = tcpDelayedACK;

    // Go's clock: the Timekeeper the loader created, before the kernel
    // holds it. Null takes the kernel's Timekeeper, or the host clock.
    internal Gvx.Tcpip.IClock? Clock;

    // The kernel, which is Go's clock (through its Timekeeper) and uid
    // provider; null in tests that give only uid.
    private readonly Gvx.Sentry.Kernel.Kernel? _k = k;

    // Go: newSandboxNetstackCreator.
    public SandboxNetstackCreator(Config conf, Gvx.Sentry.Kernel.Kernel k)
        : this(conf.AllowPacketEndpointWrite, conf.AllowLiveTCPMigration, conf.TCPDelayedACK, k, k.UniqueID)
    {
    }

    // A creator whose unique IDs come from uid and that cannot be saved.
    public SandboxNetstackCreator(Config conf, Func<ulong> uid)
        : this(conf.AllowPacketEndpointWrite, conf.AllowLiveTCPMigration, conf.TCPDelayedACK, null, uid)
    {
    }

    // Go: newEmptySandboxNetworkStack. The stack's clock is the kernel's
    // Timekeeper (the host clock for creators without a kernel), and its
    // tables are netfilter's default Linux tables.
    public NetstackStack NewEmptySandboxNetworkStack()
    {
        var s = NetstackStack.NewStack(TcpipStack.New(new Gvx.Tcpip.Stack.Options
        {
            Clock = Clock ?? _k?.Timekeeper()?.TcpipClock(),
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol, Gvx.Tcpip.Network.Arp.Arp.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol6],
            HandleLocal = true,
            // Enable raw sockets for users with sufficient privileges.
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            AllowPacketEndpointWrite = _allowPacketEndpointWrite,
            // The guest reads the tables back through netfilter, which
            // marshals only its own target types.
            DefaultIPTables = Gvx.Sentry.Socket.Netfilter.Netfilter.DefaultLinuxTables,
        }), uid());
        if (Gvx.Tcpip.Nftables.Nft.IsNFTablesEnabled())
        {
            s.TcpipStack.SetNFTables(Gvx.Tcpip.Nftables.NFTables.NewNFTables(s.TcpipStack, s.TcpipStack.Clock(), s.TcpipStack.SecureRNG()));
        }
        var tcp = Gvx.Tcpip.Transport.Tcp.Tcp.ProtocolNumber;
        // Enable SACK Recovery.
        if (s.TcpipStack.SetTransportProtocolOption(tcp, new TCPSACKEnabled { Value = true }) is { } e1)
        {
            throw new InvalidOperationException($"SetTransportProtocolOption({(int)tcp}, &tcpip.TCPSACKEnabled(true)): {e1}");
        }
        // Set the default TTL as Linux does.
        var ttl = new DefaultTTLOption { Value = Gvx.Sentry.Socket.Netstack.Netstack.DefaultTTL };
        foreach (var proto in (ReadOnlySpan<NetworkProtocolNumber>)[Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber])
        {
            if (s.TcpipStack.SetNetworkProtocolOption(proto, ttl) is { } e2)
            {
                throw new InvalidOperationException($"SetNetworkProtocolOption({(int)proto}, &tcpip.DefaultTTLOption({ttl.Value})): {e2}");
            }
        }
        // Enable Receive Buffer Auto-Tuning.
        if (s.TcpipStack.SetTransportProtocolOption(tcp, new TCPModerateReceiveBufferOption { Value = true }) is { } e3)
        {
            throw new InvalidOperationException($"SetTransportProtocolOption({(int)tcp}, &tcpip.TCPModerateReceiveBufferOption(true)): {e3}");
        }
        Loader.SetTCPDelayedACK(s.TcpipStack, _tcpDelayedACK);
        return s;
    }

    public Errno CreateStack(out Gvx.Sentry.Inet.IStack? stack)
    {
        stack = CreateStackImpl(false);
        return Errno.NOERRNO;
    }

    public Errno CreateStackForRestore(out Gvx.Sentry.Inet.IStack? stack)
    {
        stack = CreateStackImpl(true);
        return Errno.NOERRNO;
    }

    // Go: createStack. A new namespace's loopback starts down, except after a restore.
    internal NetstackStack CreateStackImpl(bool loopbackUp)
    {
        NetstackStack s = NewEmptySandboxNetworkStack();
        NICID nicID = s.TcpipStack.NextNICID();
        if ((int)nicID != Linux.LOOPBACK_IFINDEX)
        {
            throw new InvalidOperationException($"loopback device should always have index {Linux.LOOPBACK_IFINDEX}, got {(int)nicID}");
        }
        LoopbackLink link = Sentryapi.Sentryapi.DefaultLoopbackLink;
        var linkEP = Gvx.Tcpip.Link.Ethernet.Ethernet.NewWithNetworkMTU(Gvx.Tcpip.Link.Loopback.Loopback.New());
        var opts = new NICOptions
        {
            Name = link.Name,
            DeliverLinkPackets = true,
            Disabled = !loopbackUp,
        };
        Network.CreateNICWithAddrs(s.TcpipStack, nicID, linkEP, opts, loopbackUp ? link.Addresses : null);
        return s;
    }
}

/// <summary>The CPUs that checkpoint and restore can use (Go: lifecycleCPUs).</summary>
internal sealed class LifecycleCPUs
{
    // Go: maxLifecycleProcs.
    private const long MaxLifecycleProcs = 12;

    private readonly Lock _mu = new();
    private long _procs;
    private long _holds;
    private bool _restoring;

    /// <summary>The number of CPUs that checkpoint and restore can use.</summary>
    public long Num;

    /// <summary>Sets the number of CPUs from the flag and the base (Go: init).</summary>
    public void Init(long num, long @base)
    {
        Num = Math.Max(num, @base);
        _procs = Math.Min(Num - @base, MaxLifecycleProcs);
    }

    public void Hold()
    {
        lock (_mu)
        {
            HoldLocked();
        }
    }

    public void Release()
    {
        lock (_mu)
        {
            ReleaseLocked();
        }
    }

    public void HoldForRestore()
    {
        lock (_mu)
        {
            if (!_restoring)
            {
                _restoring = true;
                HoldLocked();
            }
        }
    }

    public void ReleaseForRestore()
    {
        lock (_mu)
        {
            if (_restoring)
            {
                _restoring = false;
                ReleaseLocked();
            }
        }
    }

    private void HoldLocked()
    {
        if (_holds == 0)
        {
            Gomaxprocs.Gomaxprocs.Add(_procs);
        }
        _holds++;
    }

    private void ReleaseLocked()
    {
        _holds--;
        if (_holds == 0)
        {
            Gomaxprocs.Gomaxprocs.Add(-_procs);
        }
    }
}
