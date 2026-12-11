// Port of pkg/shim/v1/runsc/service.go, service_linux.go, sandbox.go,
// api.go, and debug.go: the containerd task service of the runsc shim.
//
// Go's goroutines (exit processing, event forwarding, the OOM poller, the
// console epoller) are background threads. The SIGUSR2 stack dump of
// debug.go logs a note instead, because .NET cannot dump every thread.

using System.Threading.Channels;
using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Gvx.Containerd;
using Gvx.Containerd.Events.Proto;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Containerd.Types.Runc.Options.Proto;
using Gvx.Containerd.Types.Task.Proto;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Runsc.Specutils;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Proc;
using Gvx.Shim.V1.Runsccmd;
using Gvx.Shim.V1.Taskserver;
using Gvx.Specs;
using Gvx.Time;
using ConsoleT = Gvx.Containerd.Console;
using TsPb = Gvx.Shim.V1.Taskserver.Proto;
using ProcExit = Gvx.Shim.V1.Proc.Exit;
using RunscCmd = Gvx.Shim.V1.Runsccmd.Runsc;
using ShimUtils = Gvx.Shim.V1.Utils.Utils;
using TaskStatus = Gvx.Containerd.Types.Task.Proto.Status;

namespace Gvx.Shim.V1.Runsc;

/// <summary>The runsc shim's task service (Go: runscService).</summary>
public sealed class RunscService : ITaskServiceExt, ISandboxService
{
    private const string CgroupParentAnnotation = "dev.gvisor.spec.cgroup-parent";

    private static readonly Empty s_empty = new();

    private readonly Lock _mu = new();
    private readonly Channel<IMessage> _events = Channel.CreateBounded<IMessage>(128);
    private IPlatform? _platform;
    private readonly Channel<ProcExit> _ec;
    private readonly IOomPoller _oomPoller;
    private readonly Dictionary<string, Container> _containers = new(StringComparer.Ordinal);
    private string? _versionCommand;
    private readonly IShutdownService _shutdown;

    private RunscService(Channel<ProcExit> ec, IOomPoller oom, IShutdownService sd)
    {
        _ec = ec;
        _oomPoller = oom;
        _shutdown = sd;
    }

    /// <summary>The cgroup mode the service picks its OOM poller and cgroup loader by; tests pin it.</summary>
    internal static Func<CGMode> CgroupMode = CgroupHost.Mode;

    /// <summary>The OOM poller, for tests.</summary>
    internal object OomPoller => _oomPoller;

    /// <summary>
    /// Creates the service and starts its exit, event, OOM, and console
    /// threads (Go: NewTaskService). Throws on failure.
    /// </summary>
    public static RunscService NewTaskService(ShimContext ctx, IPublisher publisher, IShutdownService sd)
    {
        IOomPoller ep = CgroupMode() == CGMode.Unified ? new WatcherV2(publisher) : OomEpoller.New(publisher);
        Spawn("oom-poller", () => ep.Run(ctx));
        var s = new RunscService(Proc.Proc.ExitCh, ep, sd);
        Spawn("process-exits", () => s.ProcessExits(ctx));
        Runsccmd.Runsccmd.Monitor = new LogMonitor(Reaper.Default);
        try
        {
            s.InitPlatform();
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("failed to initialized platform behavior", e);
        }
        Spawn("event-forward", () => s.Forward(ctx, publisher));
        sd.RegisterCallback(_ =>
        {
            s._events.Writer.TryComplete();
            return null;
        });
        return s;
    }

    private static void Spawn(string name, Action a)
    {
        var t = new Thread(() => a()) { IsBackground = true, Name = name };
        t.Start();
    }

    private Container GetContainer(string id)
    {
        lock (_mu)
        {
            return _containers.GetValueOrDefault(id) ?? throw Errgrpc.ToGRPCf(Errdefs.ErrNotFound, "container not created");
        }
    }

    public CreateTaskResponse Create(ShimContext ctx, CreateTaskRequest r) =>
        CreateWithFSRestore(ctx, new CreateWithFSRestoreRequest(r, default));

    // Go: hasPodCgroupParent.
    internal static bool HasPodCgroupParent(string bundle, string cgPath)
    {
        Spec spec;
        try
        {
            spec = ShimUtils.ReadSpec(bundle);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Warningf($"Failed to read spec from {GoText.Quote(bundle)}: {e.Message}");
            return false;
        }
        if (Specutils.SpecContainerType(spec) == ContainerType.Unspecified || spec.Linux is null)
        {
            return false;
        }
        string[] fields = spec.Linux.CgroupsPath.Split(':');
        if (fields.Length != 3)
        {
            return false;
        }
        return fields[0] == GoPath.Base(GoPath.Dir(cgPath));
    }

    public CreateTaskResponse CreateWithFSRestore(ShimContext ctx, CreateWithFSRestoreRequest rfs)
    {
        CreateTaskRequest req = rfs.Create;
        Container c = Container.New(ctx, _platform, new ContainerConfig
        {
            ID = req.Id,
            Bundle = req.Bundle,
            Rootfs = req.Rootfs,
            Options = req.Options,
            Terminal = req.Terminal,
            Stdin = req.Stdin,
            Stdout = req.Stdout,
            Stderr = req.Stderr,
            FSRestoreImagePath = rfs.Conf.ImagePath ?? "",
            FSRestoreDirect = rfs.Conf.Direct,
        });
        lock (_mu)
        {
            _containers[req.Id] = c;
        }
        IProcess p = c.Process("");
        if (p is Init { Sandbox: true } initProcess)
        {
            Volatile.Write(ref _versionCommand, initProcess.Runtime().Command);
        }
        long pid = p.Pid;
        if (pid > 0)
        {
            object cg;
            try
            {
                if (CgroupMode() == CGMode.Unified)
                {
                    string cgPath = Cgroup2Manager.PidGroupPath(pid);
                    Cgroup2Manager mgr = Cgroup2Manager.Load(cgPath);
                    cg = new CgroupV2(mgr, cgPath, HasPodCgroupParent(req.Bundle, cgPath));
                }
                else
                {
                    cg = Cgroup1.LoadPid(pid);
                }
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap($"loading cgroup for {pid}", e);
            }
            try
            {
                _oomPoller.Add(req.Id, cg);
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap("add cg to OOM monitor", e);
            }
        }
        return new CreateTaskResponse { Pid = (uint)pid };
    }

    public StartResponse Start(ShimContext ctx, StartRequest r)
    {
        Container c = GetContainer(r.Id);
        IProcess p;
        try
        {
            p = c.Start(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        if (r.ExecId.Length == 0)
        {
            Send(new TaskStart { ContainerId = r.Id, Pid = (uint)p.Pid });
        }
        else
        {
            Send(new TaskExecStarted { ContainerId = r.Id, ExecId = r.ExecId, Pid = (uint)p.Pid });
        }
        return new StartResponse { Pid = (uint)p.Pid };
    }

    public DeleteResponse Delete(ShimContext ctx, DeleteRequest r)
    {
        Container c = GetContainer(r.Id);
        IProcess p;
        try
        {
            p = c.Delete(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        if (r.ExecId.Length == 0)
        {
            bool hasCont;
            lock (_mu)
            {
                _containers.Remove(r.Id);
                hasCont = _containers.Count > 0;
            }
            if (!hasCont)
            {
                try
                {
                    _platform?.Close();
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                }
            }
        }
        return new DeleteResponse { ExitStatus = (uint)p.ExitStatus, ExitedAt = ToTimestamp(p.ExitedAt), Pid = (uint)p.Pid };
    }

    /// <summary>Go: protobuf.ToTimestamp, which keeps the zero time's seconds.</summary>
    internal static Timestamp ToTimestamp(GoTime t) => new() { Seconds = t.Unix(), Nanos = t.Nanosecond() };

    public Empty Exec(ShimContext ctx, ExecProcessRequest r)
    {
        Container c = GetContainer(r.Id);
        if (c.TryProcess(r.ExecId) is not null)
        {
            throw Errgrpc.ToGRPCf(Errdefs.ErrAlreadyExists, $"id {r.ExecId}");
        }
        IProcess p = c.Exec(ctx, r);
        Send(new TaskExecAdded { ContainerId = r.Id, ExecId = p.ID });
        return s_empty;
    }

    public Empty ResizePty(ShimContext ctx, ResizePtyRequest r)
    {
        Container c;
        try
        {
            c = GetContainer(r.Id);
        }
        catch (Exception)
        {
            throw Errgrpc.ToGRPCf(Errdefs.ErrFailedPrecondition, "container must be created");
        }
        try
        {
            c.ResizePty(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        return s_empty;
    }

    public StateResponse State(ShimContext ctx, StateRequest r)
    {
        Container c = GetContainer(r.Id);
        IProcess p;
        try
        {
            p = c.Process(r.ExecId);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Debugf($"State failed to find process: {e.Message}");
            throw Errgrpc.ToGRPC(e);
        }
        string st;
        try
        {
            st = p.Status(ctx);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Debugf($"State failed: {e.Message}");
            throw;
        }
        TaskStatus status = st switch
        {
            "created" => TaskStatus.Created,
            "running" => TaskStatus.Running,
            "stopped" => TaskStatus.Stopped,
            "pausing" => TaskStatus.Pausing,
            "paused" => TaskStatus.Paused,
            _ => TaskStatus.Unknown,
        };
        Gvx.Shim.V1.Extension.Stdio sio = p.Stdio;
        return new StateResponse
        {
            Id = p.ID,
            Bundle = c.Bundle,
            Pid = (uint)p.Pid,
            Status = status,
            Stdin = sio.Stdin,
            Stdout = sio.Stdout,
            Stderr = sio.Stderr,
            Terminal = sio.Terminal,
            ExitStatus = (uint)p.ExitStatus,
            ExitedAt = ToTimestamp(p.ExitedAt),
        };
    }

    public Empty Pause(ShimContext ctx, PauseRequest r)
    {
        Container c = GetContainer(r.Id);
        try
        {
            c.Pause(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        Send(new TaskPaused { ContainerId = c.ID });
        return s_empty;
    }

    public Empty Resume(ShimContext ctx, ResumeRequest r)
    {
        Container c = GetContainer(r.Id);
        try
        {
            c.Resume(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        Send(new TaskResumed { ContainerId = c.ID });
        return s_empty;
    }

    public Empty Kill(ShimContext ctx, KillRequest r)
    {
        Container c = GetContainer(r.Id);
        try
        {
            c.Kill(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        return s_empty;
    }

    public PidsResponse Pids(ShimContext ctx, PidsRequest r)
    {
        Container c = GetContainer(r.Id);
        List<uint> pids;
        try
        {
            pids = GetContainerPids(ctx, c);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        var resp = new PidsResponse();
        foreach (uint pid in pids)
        {
            var info = new ProcessInfo { Pid = pid };
            foreach (IProcess p in c.ExecdProcesses())
            {
                if (p.Pid == pid)
                {
                    info.Info = Container.ToAny(new ProcessDetails { ExecId = p.ID });
                    break;
                }
            }
            resp.Processes.Add(info);
        }
        return resp;
    }

    public Empty CloseIO(ShimContext ctx, CloseIORequest r)
    {
        Container c = GetContainer(r.Id);
        try
        {
            c.CloseIO(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        return s_empty;
    }

    /// <summary>Go: Checkpoint, which returns the empty response with the error.</summary>
    public Empty Checkpoint(ShimContext ctx, CheckpointTaskRequest r) => throw Errdefs.ErrNotImplemented;

    public StartResponse Restore(ShimContext ctx, RestoreRequest r)
    {
        Container c = GetContainer(r.Start.Id);
        IProcess p = c.Restore(ctx, r);
        return new StartResponse { Pid = (uint)p.Pid };
    }

    public ConnectResponse Connect(ShimContext ctx, ConnectRequest r)
    {
        long pid = 0;
        Container? c;
        lock (_mu)
        {
            c = _containers.GetValueOrDefault(r.Id);
        }
        if (c is not null)
        {
            pid = c.Pid();
        }
        return new ConnectResponse { ShimPid = (uint)ShimPid, TaskPid = (uint)pid };
    }

    /// <summary>The shim's pid as Connect reports it (Go: os.Getpid); tests pin it.</summary>
    internal static long ShimPid = Environment.ProcessId;

    public Empty Shutdown(ShimContext ctx, ShutdownRequest r)
    {
        lock (_mu)
        {
            if (_containers.Count > 0)
            {
                throw new RunscException($"shim still servicing {_containers.Count} containers");
            }
        }
        return s_empty;
    }

    public StatsResponse Stats(ShimContext ctx, StatsRequest r) => GetContainer(r.Id).Stats(ctx);

    public Empty Update(ShimContext ctx, UpdateTaskRequest r)
    {
        Container c = GetContainer(r.Id);
        try
        {
            c.Update(ctx, r);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        return s_empty;
    }

    public WaitResponse Wait(ShimContext ctx, WaitRequest r)
    {
        Container c = GetContainer(r.Id);
        IProcess p;
        try
        {
            p = c.Process(r.ExecId);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errgrpc.ToGRPC(e);
        }
        p.Wait();
        var res = new WaitResponse { ExitStatus = (uint)p.ExitStatus, ExitedAt = ToTimestamp(p.ExitedAt) };
        Gvx.Log.Debugf($"Wait succeeded, response: {res}");
        return res;
    }

    // Go: processExits.
    private void ProcessExits(ShimContext ctx)
    {
        ChannelReader<ProcExit> r = _ec.Reader;
        while (r.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            while (r.TryRead(out ProcExit e))
            {
                CheckProcesses(ctx, e);
            }
        }
    }

    // Go: checkProcesses.
    internal void CheckProcesses(ShimContext ctx, ProcExit e)
    {
        string containerID = "";
        IProcess? exitingP = null;
        lock (_mu)
        {
            foreach ((string cid, Container c) in _containers)
            {
                foreach (IProcess p in c.All())
                {
                    if (p.ID == e.ID)
                    {
                        containerID = cid;
                        exitingP = p;
                        break;
                    }
                }
                if (exitingP is not null)
                {
                    break;
                }
            }
        }
        if (exitingP is null)
        {
            return;
        }
        bool isInit = exitingP is Init;
        if (exitingP is Init ip)
        {
            Gvx.Log.Debugf($"Container init process exited, killing all container processes");
            ip.KillAll(ctx);
        }
        OomStatus oom = isInit ? _oomPoller.IsOOM(containerID) : OomStatus.NotKilled;
        long status = e.Status;
        if (oom != OomStatus.NotKilled && status == Proc.Proc.InternalErrorCode)
        {
            status = 128 + 9;
        }
        exitingP.SetExited(status);
        if (oom == OomStatus.KilledUnpublished)
        {
            Send(new TaskOOM { ContainerId = containerID });
        }
        Send(new TaskExit
        {
            ContainerId = containerID,
            Id = exitingP.ID,
            Pid = (uint)exitingP.Pid,
            ExitStatus = (uint)status,
            ExitedAt = ToTimestamp(exitingP.ExitedAt),
        });
    }

    // Go: send. A send after shutdown closed the queue panics in Go; it is dropped here.
    private void Send(IMessage evt) => _events.Writer.WriteAsync(evt).AsTask().ContinueWith(static _ => { }, TaskScheduler.Default).GetAwaiter().GetResult();

    /// <summary>Queues an event behind the ones already sent; tests use it as a barrier.</summary>
    internal void SendForTest(IMessage evt) => Send(evt);

    // Go: getContainerPids.
    private static List<uint> GetContainerPids(ShimContext ctx, Container c)
    {
        var p = (Init)c.Process("");
        List<long>? ps = null;
        p.RuntimeCall(ctx, (cx, rt) => ps = rt.Ps(cx.Token, c.ID));
        var pids = new List<uint>(ps?.Count ?? 0);
        foreach (long pid in ps ?? [])
        {
            pids.Add((uint)pid);
        }
        return pids;
    }

    // Go: forward.
    private void Forward(ShimContext ctx, IPublisher publisher)
    {
        ShimContext pctx = ShimContext.Background;
        if (ctx.Namespace is { } ns)
        {
            pctx = ShimContext.WithNamespace(ShimContext.Background, ns);
        }
        ChannelReader<IMessage> r = _events.Reader;
        while (r.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            while (r.TryRead(out IMessage? e))
            {
                string topic = GetTopic(e);
                try
                {
                    publisher.Publish(pctx, topic, e);
                }
                catch (Exception err) when (Init.IsErr(err))
                {
                    Gvx.Log.Warningf($"Failed to post event, topic: {GoText.Quote(topic)}: {err.Message}");
                }
            }
        }
        publisher.Close();
    }

    /// <summary>The topic of an event (Go: getTopic).</summary>
    public static string GetTopic(IMessage e)
    {
        switch (e)
        {
            case TaskCreate: return Topics.TaskCreate;
            case TaskStart: return Topics.TaskStart;
            case TaskOOM: return Topics.TaskOOM;
            case TaskExit: return Topics.TaskExit;
            case TaskDelete: return Topics.TaskDelete;
            case TaskExecAdded: return Topics.TaskExecAdded;
            case TaskExecStarted: return Topics.TaskExecStarted;
            case TaskPaused: return Topics.TaskPaused;
            case TaskResumed: return Topics.TaskResumed;
            default:
                Gvx.Log.Infof($"no topic for type {e.Descriptor.FullName}");
                return Topics.TaskUnknown;
        }
    }

    /// <summary>Creates the init process of a container (Go: newInit). Throws Go's errors.</summary>
    internal static Init NewInit(string workDir, string ns, IPlatform? platform, CreateConfig r, Options options, string rootfs)
    {
        Spec spec;
        try
        {
            spec = ShimUtils.ReadSpec(r.Bundle);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("read oci spec", e);
        }
        bool updated;
        try
        {
            updated = ShimUtils.UpdateVolumeAnnotations(spec);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("update volume annotations", e);
        }
        updated = SetPodCgroup(spec) || updated;
        if (updated)
        {
            ShimUtils.WriteSpec(r.Bundle, spec);
        }
        RunscCmd runtime = Init.NewRunsc(options.Root, r.Bundle, ns, options.BinaryName, options.RunscConfig, spec);
        Init p = Init.New(r.ID, runtime, new Gvx.Shim.V1.Extension.Stdio(r.Stdin, r.Stdout, r.Stderr, r.Terminal));
        p.Bundle = r.Bundle;
        p.Platform = platform;
        p.Rootfs = rootfs;
        p.WorkDir = workDir;
        p.IoUID = options.IoUID;
        p.IoGID = options.IoGID;
        p.Sandbox = Specutils.SpecContainerType(spec) == ContainerType.Sandbox;
        p.UserLog = ShimUtils.UserLogPath(spec);
        try
        {
            p.K8sPodUID = ShimUtils.PodUID(spec, r.Bundle);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
        }
        p.FuseAbort = ShimUtils.FuseAbortOnTeardown(spec, r.Bundle);
        p.Monitor = Reaper.Default;
        return p;
    }

    // Go: setPodCgroup.
    internal static bool SetPodCgroup(Spec spec)
    {
        if (!ShimUtils.IsSandbox(spec) || spec.Linux is null || spec.Linux.CgroupsPath.Length == 0)
        {
            return false;
        }
        string cgroupsPath = spec.Linux.CgroupsPath;
        string[] parts = cgroupsPath.Split('/');
        for (int i = parts.Length - 1; i >= 0; i--)
        {
            if (parts[i].StartsWith("pod", StringComparison.Ordinal))
            {
                string path = "";
                for (int j = 0; j <= i; j++)
                {
                    path = GoPath.Join(path, parts[j]);
                }
                if (cgroupsPath.StartsWith('/'))
                {
                    path = "/" + path;
                }
                if (cgroupsPath == path)
                {
                    return false;
                }
                spec.Annotations ??= [];
                spec.Annotations[CgroupParentAnnotation] = path;
                return true;
            }
        }
        return false;
    }

    // ------------------------------------------------------ service_linux.go

    private void InitPlatform()
    {
        if (_platform is not null)
        {
            return;
        }
        Epoller epoller;
        try
        {
            epoller = Epoller.New();
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            throw Errdefs.Wrap("failed to initialize epoller", e);
        }
        _platform = new LinuxPlatform(epoller);
        Spawn("console-epoller", () => epoller.Wait());
    }

    // ------------------------------------------------------------ sandbox.go

    /// <summary>The sandbox API, which the runsc shim does not implement (Go: CreateSandbox and the rest).</summary>
    public static Exception SandboxUnimplemented(string method, string sandboxID)
    {
        Gvx.Log.Debugf($"{method} (unimplemented), id: {sandboxID}");
        return Errdefs.ErrNotImplemented;
    }

    public CreateSandboxResponse CreateSandbox(ShimContext ctx, CreateSandboxRequest req) => throw SandboxUnimplemented("CreateSandbox", req.SandboxId);

    public StartSandboxResponse StartSandbox(ShimContext ctx, StartSandboxRequest req) => throw SandboxUnimplemented("StartSandbox", req.SandboxId);

    public PlatformResponse Platform(ShimContext ctx, PlatformRequest req) => throw SandboxUnimplemented("Platform", req.SandboxId);

    public StopSandboxResponse StopSandbox(ShimContext ctx, StopSandboxRequest req) => throw SandboxUnimplemented("StopSandbox", req.SandboxId);

    public WaitSandboxResponse WaitSandbox(ShimContext ctx, WaitSandboxRequest req) => throw SandboxUnimplemented("WaitSandbox", req.SandboxId);

    public SandboxStatusResponse SandboxStatus(ShimContext ctx, SandboxStatusRequest req) => throw SandboxUnimplemented("SandboxStatus", req.SandboxId);

    public PingResponse PingSandbox(ShimContext ctx, PingRequest req) => throw SandboxUnimplemented("PingSandbox", req.SandboxId);

    public ShutdownSandboxResponse ShutdownSandbox(ShimContext ctx, ShutdownSandboxRequest req) => throw SandboxUnimplemented("ShutdownSandbox", req.SandboxId);

    public SandboxMetricsResponse SandboxMetrics(ShimContext ctx, SandboxMetricsRequest req) => throw SandboxUnimplemented("SandboxMetrics", req.SandboxId);

    // ------------------------------------------------------- GvisorTaskServer

    internal Container GetContainerForServer(string id) => GetContainer(id);

    internal string? VersionCommand => Volatile.Read(ref _versionCommand);
}

/// <summary>The Linux console platform (Go: linuxPlatform).</summary>
internal sealed class LinuxPlatform(Epoller? epoller) : IPlatform
{
    public ConsoleT CopyConsole(ShimContext ctx, ConsoleT console, string id, string stdin, string stdout, string stderr, WaitGroup wg)
    {
        if (epoller is null)
        {
            throw new RunscException("uninitialized epoller");
        }
        EpollConsole epollConsole = epoller.Add(console);
        if (stdin.Length != 0)
        {
            Fifo inFifo = Fifo.OpenFifo(ShimContext.Background, stdin, 0x800 /* O_RDONLY|O_NONBLOCK */, 0);
            var tin = new Thread(() =>
            {
                byte[] p = System.Buffers.ArrayPool<byte>.Shared.Rent(32 << 10);
                try
                {
                    Proc.Proc.CopyBuffer(epollConsole, inFifo, p);
                }
                catch (Exception e) when (Init.IsErr(e) || e is ObjectDisposedException)
                {
                }
                finally
                {
                    System.Buffers.ArrayPool<byte>.Shared.Return(p);
                }
            })
            { IsBackground = true, Name = "console-stdin" };
            tin.Start();
        }
        Fifo outw = Fifo.OpenFifo(ctx, stdout, 0x1 /* O_WRONLY */, 0);
        Fifo outr = Fifo.OpenFifo(ctx, stdout, 0 /* O_RDONLY */, 0);
        wg.Add(1);
        var tout = new Thread(() =>
        {
            byte[] p = System.Buffers.ArrayPool<byte>.Shared.Rent(32 << 10);
            try
            {
                Proc.Proc.CopyBuffer(outw, epollConsole, p);
            }
            catch (Exception e) when (Init.IsErr(e) || e is ObjectDisposedException)
            {
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(p);
            }
            epollConsole.Dispose();
            outr.Dispose();
            outw.Dispose();
            wg.Done();
        })
        { IsBackground = true, Name = "console-stdout" };
        tout.Start();
        return epollConsole;
    }

    public void ShutdownConsole(ShimContext ctx, ConsoleT? cons)
    {
        if (epoller is null)
        {
            throw new RunscException("uninitialized epoller");
        }
        if (cons is not EpollConsole epollConsole)
        {
            throw new RunscException($"expected EpollConsole, got {(cons is null ? "<nil>" : cons.GetType().Name)}");
        }
        epollConsole.Shutdown(epoller.CloseConsole);
    }

    public void Close() => epoller!.Close();
}

/// <summary>The gVisor task service extensions over the runsc service (Go: GvisorTaskServer).</summary>
public sealed class GvisorTaskServer : IGvisorTaskServiceExt
{
    private readonly RunscService _s;

    private GvisorTaskServer(RunscService s) => _s = s;

    /// <summary>The server for a runsc service, or null for another service (Go: NewGvisorTaskServer).</summary>
    public static GvisorTaskServer? New(ITaskServiceExt s) => s is RunscService rs ? new GvisorTaskServer(rs) : null;

    private Init InitOf(string id)
    {
        Container c = _s.GetContainerForServer(id);
        IProcess p = c.Process("");
        return p as Init ?? throw new RunscException("process is not init process");
    }

    /// <summary>The ttRPC handler form: the context comes from the token.</summary>
    public TsPb.CheckpointResponse? Checkpoint(TsPb.CheckpointRequest req, CancellationToken ct) => Checkpoint(Ctx(ct), req);

    public TsPb.WaitResponse? Wait(TsPb.WaitRequest req, CancellationToken ct) => Wait(Ctx(ct), req);

    public TsPb.StateResponse? State(TsPb.StateRequest req, CancellationToken ct) => State(Ctx(ct), req);

    public TsPb.VersionResponse? Version(TsPb.VersionRequest req, CancellationToken ct) => Version(Ctx(ct), req);

    private static ShimContext Ctx(CancellationToken ct)
    {
        ShimContext c = ShimContext.WithCancel(ShimContext.Background);
        ct.Register(c.Cancel);
        return c;
    }

    /// <summary>Go: Checkpoint.</summary>
    public TsPb.CheckpointResponse Checkpoint(ShimContext ctx, TsPb.CheckpointRequest req)
    {
        Container c = _s.GetContainerForServer(req.Id);
        Init initProc = InitOf(req.Id);
        var opts = new CheckpointOpts
        {
            ImagePath = req.ImagePath,
            LeaveRunning = req.LeaveRunning,
            Direct = req.Direct,
            Compression = req.Compression,
            ExcludeCommittedZeroPages = req.ExcludeCommittedZeroPages,
            SaveRestoreExecArgv = req.SaveRestoreExecArgv,
            SaveRestoreExecTimeout = req.SaveRestoreExecTimeout,
            CudaCheckpointPath = req.CudaCheckpointPath,
            CudaCheckpointSequential = req.CudaCheckpointSequential,
            WorkPath = req.WorkPath,
            FSPath = req.FsPath,
        };
        initProc.Checkpoint(ctx, (cx, runtime) =>
        {
            RunscCmd r = SetDebug(runtime, req.Debug)!;
            if (req.FsCheckpoint)
            {
                r.FSCheckpoint(cx.Token, c.ID, opts);
            }
            else
            {
                r.Checkpoint(cx.Token, c.ID, opts);
            }
        });
        return new TsPb.CheckpointResponse();
    }

    /// <summary>Go: Wait.</summary>
    public TsPb.WaitResponse Wait(ShimContext ctx, TsPb.WaitRequest req)
    {
        Container c = _s.GetContainerForServer(req.Id);
        Init initProc = InitOf(req.Id);
        RunscCmd runsc = SetDebug(initProc.Runtime(), req.Debug)!;
        var opts = new WaitOpts { PID = req.Pid, RootPID = req.RootPid };
        switch (req.WaitType)
        {
            case TsPb.WaitRequest.Types.WaitType.Checkpoint: opts.Checkpoint = true; break;
            case TsPb.WaitRequest.Types.WaitType.Restore: opts.Restore = true; break;
            case TsPb.WaitRequest.Types.WaitType.Fscheckpoint: opts.FSCheckpoint = true; break;
            case TsPb.WaitRequest.Types.WaitType.Fsrestore: opts.FSRestore = true; break;
        }
        long exitStatus = runsc.WaitWithOptions(ctx.Token, c.ID, opts);
        return new TsPb.WaitResponse { ExitStatus = (int)exitStatus };
    }

    /// <summary>Go: State.</summary>
    public TsPb.StateResponse State(ShimContext ctx, TsPb.StateRequest req)
    {
        try
        {
            Container c = _s.GetContainerForServer(req.Id);
            if (c.Process("") is Init initProc)
            {
                try
                {
                    initProc.RuntimeCall(ctx, (cx, runtime) => SetDebug(runtime, req.Debug)!.State(cx.Token, c.ID));
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    Gvx.Log.Debugf($"State with debug failed: {e.Message}");
                }
            }
        }
        catch (Exception e) when (Init.IsErr(e))
        {
        }
        StateResponse resp = _s.State(ctx, new StateRequest { Id = req.Id });
        string stateStr = resp.Status switch
        {
            TaskStatus.Created => "created",
            TaskStatus.Running => "running",
            TaskStatus.Stopped => "stopped",
            TaskStatus.Pausing => "pausing",
            TaskStatus.Paused => "paused",
            _ => "unknown",
        };
        return new TsPb.StateResponse { Id = resp.Id, State = stateStr, Pid = (int)resp.Pid };
    }

    /// <summary>The runsc version, from the configured binary (Go: Version).</summary>
    public TsPb.VersionResponse Version(ShimContext ctx0, TsPb.VersionRequest req)
    {
        using ShimContext ctx = ShimContext.WithTimeout(ctx0, TimeSpan.FromSeconds(30));
        string command = _s.VersionCommand is { Length: > 0 } v ? v : Runsccmd.Runsccmd.DefaultCommand;
        ExecCommand cmd = ExecCommand.CommandContext(ctx.Token, command, ["-version"]);
        cmd.WaitDelay = 5_000_000_000;
        var output = new MemoryStream();
        cmd.Stdout = output;
        cmd.Stderr = output;
        string? err = null;
        try
        {
            cmd.Start();
            ExecWaitResult w = cmd.Wait(out int ws);
            if (w != ExecWaitResult.Ok)
            {
                err = (ws & 0x7f) == 0 ? $"exit status {(ws >> 8) & 0xff}" : $"signal: {SignalName(ws & 0x7f)}";
            }
        }
        catch (RunscException e)
        {
            err = e.Message;
        }
        string out_ = System.Text.Encoding.UTF8.GetString(output.ToArray());
        if (err is not null)
        {
            throw new RunscException($"failed to get runsc version: {err}, output: {out_}");
        }
        return new TsPb.VersionResponse { Version = out_.Trim() };
    }

    // Go's syscall.Signal.String on linux.
    private static string SignalName(int sig) => sig switch
    {
        1 => "hangup", 2 => "interrupt", 3 => "quit", 4 => "illegal instruction", 5 => "trace/breakpoint trap",
        6 => "aborted", 7 => "bus error", 8 => "floating point exception", 9 => "killed", 10 => "user defined signal 1",
        11 => "segmentation fault", 12 => "user defined signal 2", 13 => "broken pipe", 14 => "alarm clock", 15 => "terminated",
        _ => $"signal {sig}",
    };

    // Go: setDebug. A copy of r with the request's debug settings.
    internal static RunscCmd? SetDebug(RunscCmd? r, TsPb.Debug? d)
    {
        if (r is null)
        {
            return null;
        }
        RunscCmd cp = r.Clone();
        if (d is null)
        {
            cp.Debug = false;
            cp.DebugLog = "";
            cp.DebugLogFD = null;
            return cp;
        }
        cp.Debug = true;
        cp.DebugLog = d.DebugLog;
        cp.DebugLogFD = d.DebugLogFd != 0 ? d.DebugLogFd : null;
        return cp;
    }
}
