// Port of pkg/shim/v1/service.go: the task service that containerd talks
// to. It forwards every call to the runsc task service, or to an extension
// that a Create call installs, and converts errors to gRPC statuses.

using Google.Protobuf;
using Grpc.Core;
using Gvx.Containerd;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Runsc;
using Gvx.Shim.V1.Taskserver;
using Empty = Google.Protobuf.WellKnownTypes.Empty;
using Method = Gvx.Shim.Ttrpc.Method;
using RunscOptions = Gvx.Shim.V1.Runsc.Options;
using TtrpcServer = Gvx.Shim.Ttrpc.Server;

namespace Gvx.Shim.V1;

/// <summary>
/// The task service extension over ttRPC (Go: shimRedirector). It sits
/// between the containerd API and the runsc task service.
/// </summary>
public sealed class ShimRedirector : ITaskServiceExt, ISandboxService, ITTRPCService
{
    /// <summary>The relative path of the file that holds the shim's socket address (Go: shimAddressPath).</summary>
    public const string ShimAddressPath = "address";

    /// <summary>The annotation that names a pod's sandbox (Go: kubernetesGroupAnnotation).</summary>
    public const string KubernetesGroupAnnotation = "io.kubernetes.cri.sandbox-id";

    private static readonly Empty s_empty = new();

    private readonly Lock _mu = new();
    private readonly ITaskServiceExt _main;
    private ITaskServiceExt? _ext;
    private bool _extInitialized;
    private readonly bool _grouping;
    private readonly IShutdownService _shutdown;

    private ShimRedirector(IShutdownService sd, ITaskServiceExt main, RunscOptions opts)
    {
        _shutdown = sd;
        _main = main;
        RuntimeOptions = opts;
        _grouping = opts.Grouping;
    }

    /// <summary>The shim options the redirector read at start.</summary>
    public RunscOptions RuntimeOptions { get; }

    /// <summary>
    /// Creates the redirector over a new runsc task service (Go:
    /// NewShimRedirector). Throws, after starting shutdown, if the service
    /// cannot start.
    /// </summary>
    public static ShimRedirector New(ShimContext ctx, IPublisher publisher, IShutdownService sd)
    {
        RunscService runsc;
        try
        {
            runsc = RunscService.NewTaskService(ctx, publisher, sd);
        }
        catch (Exception e) when (Gvx.Shim.V1.Proc.Init.IsErr(e))
        {
            sd.Shutdown();
            throw;
        }
        RunscOptions runtimeOptions = RunscOptions.GetRuntimeOptions();
        var s = new ShimRedirector(sd, runsc, runtimeOptions);
        if (runtimeOptions.EnableHibernateServer && IsDaemon())
        {
            StartTaskServer(ctx, sd, runsc, runtimeOptions);
        }
        string address = "";
        try
        {
            address = ShimUtil.ReadAddress(ShimAddressPath);
        }
        catch (Exception e) when (Gvx.Shim.V1.Proc.Init.IsErr(e))
        {
        }
        if (address.Length > 0)
        {
            sd.RegisterCallback(_ =>
            {
                ShimUtil.TryRemoveSocket(address);
                return null;
            });
        }
        return s;
    }

    private static void StartTaskServer(ShimContext ctx, IShutdownService sd, RunscService runsc, RunscOptions opts)
    {
        string? id = ShimFlags.Id;
        if (string.IsNullOrEmpty(id))
        {
            Gvx.Log.Warningf($"Task server enabled but ID flag not found or empty");
            return;
        }
        string rootDir = opts.Root.Length == 0 ? "/run/containerd/runsc" : opts.Root;
        GvisorTaskServiceEndpoint ts;
        try
        {
            ts = GvisorTaskServiceEndpoint.NewServer(rootDir, id);
        }
        catch (Exception e) when (e is System.Net.Sockets.SocketException or IOException or UnauthorizedAccessException)
        {
            Gvx.Log.Warningf($"Failed to create task server: {e.Message}");
            return;
        }
        GvisorTaskServer? adapter = GvisorTaskServer.New(runsc);
        if (adapter is null)
        {
            Gvx.Log.Warningf($"Failed to create task server adapter: service is not *runscService");
            return;
        }
        ts.RegisterService(adapter);
        var t = new Thread(() =>
        {
            Gvx.Log.Infof($"Starting task server at {ts.Address}");
            try
            {
                ts.Serve();
            }
            catch (Exception e) when (e is ObjectDisposedException or System.Net.Sockets.SocketException or IOException)
            {
                Gvx.Log.Warningf($"Task server failed: {e.Message}");
            }
        })
        { IsBackground = true, Name = "task-server" };
        t.Start();
        sd.RegisterCallback(_ =>
        {
            Gvx.Log.Infof($"Shutting down task server");
            ts.Shutdown();
            return null;
        });
    }

    /// <summary>
    /// Reports whether this is the serving process, not a short-lived helper
    /// such as delete or state (Go: isDaemon).
    /// </summary>
    internal static bool IsDaemon()
    {
        foreach (string arg in GoProcess.Args)
        {
            if (arg is "delete" or "state" or "info" or "stats")
            {
                return false;
            }
        }
        return true;
    }

    private ITaskServiceExt Get()
    {
        lock (_mu)
        {
            return _ext ?? _main;
        }
    }

    // Go: initExt. Installs the extension that may intercept later calls.
    private void InitExt(ShimContext ctx, CreateTaskRequest r)
    {
        lock (_mu)
        {
            if (_grouping)
            {
                if (!_extInitialized && Extension.Extension.NewPodExtension is { } np)
                {
                    Gvx.Log.Debugf($"Create shim extension per pod");
                    try
                    {
                        _ext = np(ctx, _main, r);
                    }
                    catch (Exception e)
                    {
                        Gvx.Log.Debugf($"Creating shim extension per pod failed with error: {e.Message}");
                        throw;
                    }
                    _extInitialized = true;
                }
            }
            else if (Extension.Extension.NewExtension is { } ne)
            {
                Gvx.Log.Debugf($"Create shim extension per container");
                _ext = ne(ctx, _main, r);
            }
        }
    }

    // Runs one forwarded call on the current service and converts its error
    // (Go: errgrpc.ToGRPC). f is a static lambda, so a call allocates nothing.
    private TResp Call<TReq, TResp>(ShimContext ctx, TReq r, Func<ITaskServiceExt, ShimContext, TReq, TResp> f)
    {
        try
        {
            return f(Get(), ctx, r);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw Convert(e);
        }
    }

    // Like Call, on a sandbox service.
    private static TResp CallSandbox<TReq, TResp>(ISandboxService srv, ShimContext ctx, TReq r, Func<ISandboxService, ShimContext, TReq, TResp> f)
    {
        try
        {
            return f(srv, ctx, r);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw Convert(e);
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static Exception Convert(Exception e)
    {
        Exception g = Errgrpc.ToGRPC(e);
        if (ReferenceEquals(g, e))
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(e).Throw();
        }
        return g;
    }

    // Go: initExt with its error converted.
    private void InitExtOrThrow(ShimContext ctx, CreateTaskRequest r)
    {
        try
        {
            InitExt(ctx, r);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw Convert(e);
        }
    }

    public CreateTaskResponse Create(ShimContext ctx, CreateTaskRequest r)
    {
        Gvx.Log.Debugf($"Create, id: {r.Id}, bundle: {GoText.Quote(r.Bundle)}");
        InitExtOrThrow(ctx, r);
        return Call(ctx, r, static (s, c, q) => s.Create(c, q));
    }

    public CreateTaskResponse CreateWithFSRestore(ShimContext ctx, CreateWithFSRestoreRequest r)
    {
        Gvx.Log.Debugf($"CreateWithFSRestore, id: {r.Create.Id}, bundle: {GoText.Quote(r.Create.Bundle)}");
        InitExtOrThrow(ctx, r.Create);
        return Call(ctx, r, static (s, c, q) => s.CreateWithFSRestore(c, q));
    }

    public StartResponse Start(ShimContext ctx, StartRequest r)
    {
        Gvx.Log.Debugf($"Start, id: {r.Id}, execID: {r.ExecId}");
        return Call(ctx, r, static (s, c, q) => s.Start(c, q));
    }

    public DeleteResponse Delete(ShimContext ctx, DeleteRequest r)
    {
        Gvx.Log.Debugf($"Delete, id: {r.Id}, execID: {r.ExecId}");
        return Call(ctx, r, static (s, c, q) => s.Delete(c, q));
    }

    public Empty Exec(ShimContext ctx, ExecProcessRequest r)
    {
        Gvx.Log.Debugf($"Exec, id: {r.Id}, execID: {r.ExecId}");
        return Call(ctx, r, static (s, c, q) => s.Exec(c, q));
    }

    public Empty ResizePty(ShimContext ctx, ResizePtyRequest r)
    {
        Gvx.Log.Debugf($"ResizePty, id: {r.Id}, execID: {r.ExecId}, dimension: {r.Height}x{r.Width}");
        return Call(ctx, r, static (s, c, q) => s.ResizePty(c, q));
    }

    public StateResponse State(ShimContext ctx, StateRequest r)
    {
        Gvx.Log.Debugf($"State, id: {r.Id}, execID: {r.ExecId}");
        return Call(ctx, r, static (s, c, q) => s.State(c, q));
    }

    public Empty Pause(ShimContext ctx, PauseRequest r)
    {
        Gvx.Log.Debugf($"Pause, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Pause(c, q));
    }

    public Empty Resume(ShimContext ctx, ResumeRequest r)
    {
        Gvx.Log.Debugf($"Resume, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Resume(c, q));
    }

    public Empty Kill(ShimContext ctx, KillRequest r)
    {
        Gvx.Log.Debugf($"Kill, id: {r.Id}, execID: {r.ExecId}, signal: {r.Signal}, all: {(r.All ? "true" : "false")}");
        return Call(ctx, r, static (s, c, q) => s.Kill(c, q));
    }

    public PidsResponse Pids(ShimContext ctx, PidsRequest r)
    {
        Gvx.Log.Debugf($"Pids, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Pids(c, q));
    }

    public Empty CloseIO(ShimContext ctx, CloseIORequest r)
    {
        Gvx.Log.Debugf($"CloseIO, id: {r.Id}, execID: {r.ExecId}, stdin: {(r.Stdin ? "true" : "false")}");
        return Call(ctx, r, static (s, c, q) => s.CloseIO(c, q));
    }

    public Empty Checkpoint(ShimContext ctx, CheckpointTaskRequest r)
    {
        Gvx.Log.Debugf($"Checkpoint, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Checkpoint(c, q));
    }

    public ConnectResponse Connect(ShimContext ctx, ConnectRequest r)
    {
        Gvx.Log.Debugf($"Connect, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Connect(c, q));
    }

    /// <summary>
    /// Shuts the shim down once it serves no container. While containers
    /// remain, the service's error is logged and an empty reply returned, as
    /// runc's shim does: ttrpc cannot send a null reply.
    /// </summary>
    public Empty Shutdown(ShimContext ctx, ShutdownRequest r)
    {
        Gvx.Log.Debugf($"Shutdown, id: {r.Id}");
        Empty resp;
        try
        {
            resp = Get().Shutdown(ctx, r);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Gvx.Log.Debugf($"Shutdown, shim did not shutdown due to: {e.Message}");
            return new Empty();
        }
        _shutdown.Shutdown();
        return resp;
    }

    public StatsResponse Stats(ShimContext ctx, StatsRequest r)
    {
        Gvx.Log.Debugf($"Stats, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Stats(c, q));
    }

    public Empty Update(ShimContext ctx, UpdateTaskRequest r)
    {
        Gvx.Log.Debugf($"Update, id: {r.Id}");
        return Call(ctx, r, static (s, c, q) => s.Update(c, q));
    }

    public WaitResponse Wait(ShimContext ctx, WaitRequest r)
    {
        Gvx.Log.Debugf($"Wait, id: {r.Id}, execID: {r.ExecId}");
        return Call(ctx, r, static (s, c, q) => s.Wait(c, q));
    }

    public StartResponse Restore(ShimContext ctx, RestoreRequest r)
    {
        Gvx.Log.Debugf($"Restore, id: {r.Start.Id}");
        return Call(ctx, r, static (s, c, q) => s.Restore(c, q));
    }

    // Go: getSandboxService.
    private ISandboxService SandboxService()
    {
        lock (_mu)
        {
            if ((_ext ?? _main) is ISandboxService s)
            {
                return s;
            }
            if (_main is ISandboxService m)
            {
                return m;
            }
        }
        throw Errgrpc.ToGRPC(Errdefs.ErrNotImplemented);
    }

    public CreateSandboxResponse CreateSandbox(ShimContext ctx, CreateSandboxRequest req)
    {
        Gvx.Log.Debugf($"CreateSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.CreateSandbox(c, q));
    }

    public StartSandboxResponse StartSandbox(ShimContext ctx, StartSandboxRequest req)
    {
        Gvx.Log.Debugf($"StartSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.StartSandbox(c, q));
    }

    public PlatformResponse Platform(ShimContext ctx, PlatformRequest req)
    {
        Gvx.Log.Debugf($"Platform redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.Platform(c, q));
    }

    public StopSandboxResponse StopSandbox(ShimContext ctx, StopSandboxRequest req)
    {
        Gvx.Log.Debugf($"StopSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.StopSandbox(c, q));
    }

    public WaitSandboxResponse WaitSandbox(ShimContext ctx, WaitSandboxRequest req)
    {
        Gvx.Log.Debugf($"WaitSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.WaitSandbox(c, q));
    }

    public SandboxStatusResponse SandboxStatus(ShimContext ctx, SandboxStatusRequest req)
    {
        Gvx.Log.Debugf($"SandboxStatus redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.SandboxStatus(c, q));
    }

    public PingResponse PingSandbox(ShimContext ctx, PingRequest req)
    {
        Gvx.Log.Debugf($"PingSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.PingSandbox(c, q));
    }

    public ShutdownSandboxResponse ShutdownSandbox(ShimContext ctx, ShutdownSandboxRequest req)
    {
        Gvx.Log.Debugf($"ShutdownSandbox redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.ShutdownSandbox(c, q));
    }

    public SandboxMetricsResponse SandboxMetrics(ShimContext ctx, SandboxMetricsRequest req)
    {
        Gvx.Log.Debugf($"SandboxMetrics redirector, id: {req.SandboxId}");
        ISandboxService srv = SandboxService();
        return CallSandbox(srv, ctx, req, static (s, c, q) => s.SandboxMetrics(c, q));
    }

    /// <summary>Registers the Task and Sandbox services on server (Go: RegisterTTRPC).</summary>
    public void RegisterTTRPC(TtrpcServer server)
    {
        RegisterTask(server, this);
        RegisterSandbox(server, this);
    }

    /// <summary>The ttRPC handlers of containerd.task.v3.Task over svc (Go: task.RegisterTTRPCTaskService).</summary>
    public static void RegisterTask(TtrpcServer server, ITaskService svc)
    {
        server.RegisterService("containerd.task.v3.Task", new Dictionary<string, Method>
        {
            ["State"] = (p, c) => Handle(c, p, StateRequest.Parser, svc.State),
            ["Create"] = (p, c) => Handle(c, p, CreateTaskRequest.Parser, svc.Create),
            ["Start"] = (p, c) => Handle(c, p, StartRequest.Parser, svc.Start),
            ["Delete"] = (p, c) => Handle(c, p, DeleteRequest.Parser, svc.Delete),
            ["Pids"] = (p, c) => Handle(c, p, PidsRequest.Parser, svc.Pids),
            ["Pause"] = (p, c) => Handle(c, p, PauseRequest.Parser, svc.Pause),
            ["Resume"] = (p, c) => Handle(c, p, ResumeRequest.Parser, svc.Resume),
            ["Checkpoint"] = (p, c) => Handle(c, p, CheckpointTaskRequest.Parser, svc.Checkpoint),
            ["Kill"] = (p, c) => Handle(c, p, KillRequest.Parser, svc.Kill),
            ["Exec"] = (p, c) => Handle(c, p, ExecProcessRequest.Parser, svc.Exec),
            ["ResizePty"] = (p, c) => Handle(c, p, ResizePtyRequest.Parser, svc.ResizePty),
            ["CloseIO"] = (p, c) => Handle(c, p, CloseIORequest.Parser, svc.CloseIO),
            ["Update"] = (p, c) => Handle(c, p, UpdateTaskRequest.Parser, svc.Update),
            ["Wait"] = (p, c) => Handle(c, p, WaitRequest.Parser, svc.Wait),
            ["Stats"] = (p, c) => Handle(c, p, StatsRequest.Parser, svc.Stats),
            ["Connect"] = (p, c) => Handle(c, p, ConnectRequest.Parser, svc.Connect),
            ["Shutdown"] = (p, c) => Handle(c, p, ShutdownRequest.Parser, svc.Shutdown),
        });
    }

    /// <summary>The ttRPC handlers of containerd.runtime.sandbox.v1.Sandbox over svc (Go: api.RegisterTTRPCSandboxService).</summary>
    public static void RegisterSandbox(TtrpcServer server, ISandboxService svc)
    {
        server.RegisterService("containerd.runtime.sandbox.v1.Sandbox", new Dictionary<string, Method>
        {
            ["CreateSandbox"] = (p, c) => Handle(c, p, CreateSandboxRequest.Parser, svc.CreateSandbox),
            ["StartSandbox"] = (p, c) => Handle(c, p, StartSandboxRequest.Parser, svc.StartSandbox),
            ["Platform"] = (p, c) => Handle(c, p, PlatformRequest.Parser, svc.Platform),
            ["StopSandbox"] = (p, c) => Handle(c, p, StopSandboxRequest.Parser, svc.StopSandbox),
            ["WaitSandbox"] = (p, c) => Handle(c, p, WaitSandboxRequest.Parser, svc.WaitSandbox),
            ["SandboxStatus"] = (p, c) => Handle(c, p, SandboxStatusRequest.Parser, svc.SandboxStatus),
            ["PingSandbox"] = (p, c) => Handle(c, p, PingRequest.Parser, svc.PingSandbox),
            ["ShutdownSandbox"] = (p, c) => Handle(c, p, ShutdownSandboxRequest.Parser, svc.ShutdownSandbox),
            ["SandboxMetrics"] = (p, c) => Handle(c, p, SandboxMetricsRequest.Parser, svc.SandboxMetrics),
        });
    }

    // Decodes the request, builds the call's context with the namespace from
    // the ttRPC metadata (Go: namespaces.Namespace's ttRPC header fallback),
    // and ends that context when the handler returns, as ttrpc does.
    private static TResp Handle<TReq, TResp>(Gvx.Shim.Ttrpc.CallContext call, ReadOnlyMemory<byte> p, MessageParser<TReq> parser, Func<ShimContext, TReq, TResp> f)
        where TReq : IMessage<TReq>
    {
        TReq req;
        try
        {
            req = parser.ParseFrom(p.Span);
        }
        catch (InvalidProtocolBufferException e)
        {
            throw new RpcException(new Status(StatusCode.Internal, "ttrpc: error unmarshalling payload: " + e.Message));
        }
        using ShimContext ctx = CallContextOf(call);
        return f(ctx, req);
    }

    /// <summary>The ShimContext of a ttRPC call: canceled with the call, carrying its namespace header.</summary>
    public static ShimContext CallContextOf(Gvx.Shim.Ttrpc.CallContext call)
    {
        ShimContext? ctx = null;
        foreach (KeyValuePair<string, string> kv in call.Metadata)
        {
            if (kv.Key == Namespaces.TTRPCHeader)
            {
                ctx = ShimContext.WithNamespace(ShimContext.Background, kv.Value);
                break;
            }
        }
        ctx ??= ShimContext.WithCancel(ShimContext.Background);
        if (call.CancellationToken.CanBeCanceled)
        {
            call.CancellationToken.UnsafeRegister(static o => ((ShimContext)o!).Cancel(), ctx);
        }
        return ctx;
    }
}

/// <summary>The containerd shim flags the shim's plugins look up (Go: flag.Lookup on the shim's flag set).</summary>
public static class ShimFlags
{
    /// <summary>The -id flag, or null before the shim defines its flags.</summary>
    public static string? Id { get; set; }
}
