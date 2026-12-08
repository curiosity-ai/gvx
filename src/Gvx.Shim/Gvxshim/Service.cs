// Port of internal/gvxshim/service.go: the ttRPC task and sandbox handlers
// of the gvx control shim. The handlers live in Gvx.Shim, beside the ttRPC
// server, in the namespace of the rest of the gvxshim port (Gvx.Runsc).

using Google.Protobuf;
using Empty = Google.Protobuf.WellKnownTypes.Empty;
using Grpc.Core;
using Gvx.Containerd.Runtime.Sandbox.V1.Proto;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;
using Method = Gvx.Shim.Ttrpc.Method;

namespace Gvx.Internal.Gvxshim;

/// <summary>The ttRPC service of a control shim instance (Go: service).</summary>
public sealed class Service
{
    internal const string NamespaceMetadata = "containerd-namespace-ttrpc";
    internal const string StartupProbeMetadata = "gvx-startup-probe";
    internal const string ControlVersion = "gvx-control-v1";

    private static readonly RunscException s_errInvalidService = new("service requires a positive process PID and control state");

    private readonly InstanceIdentity _identity;
    private readonly string _generation;
    private readonly uint _pid;

    private Service(InstanceIdentity id, string generation, uint pid, ControlState state)
    {
        _identity = id;
        _generation = generation;
        _pid = pid;
        State = state;
    }

    /// <summary>The control state the handlers drive.</summary>
    public ControlState State { get; }

    /// <summary>Go: newService. Throws RunscException with Go's text.</summary>
    public static Service Create(InstanceIdentity id, string generation, uint pid, ControlState? state, bool windows)
    {
        try
        {
            Gvxshim.ValidateIdentity(id, windows);
        }
        catch (RunscException e)
        {
            throw new RunscException($"validate service identity: {e.Message}", e);
        }
        Gvxshim.DecodeGeneration(generation, out RunscException? ge);
        if (ge is not null)
        {
            throw new RunscException($"validate service generation: {ge.Message}", ge);
        }
        if (pid == 0 || state is null)
        {
            throw s_errInvalidService;
        }
        return new Service(id, generation, pid, state);
    }

    /// <summary>Registers the Task and Sandbox services on server (Go: Register).</summary>
    public void Register(Server server)
    {
        server.RegisterService("containerd.task.v3.Task", new Dictionary<string, Method>
        {
            ["Connect"] = (p, ctx) => Connect(ctx.Metadata, Unmarshal(ConnectRequest.Parser, p)),
            ["Shutdown"] = (p, ctx) => Shutdown(ctx.Metadata, Unmarshal(ShutdownRequest.Parser, p)),
        });
        server.RegisterService("containerd.runtime.sandbox.v1.Sandbox", new Dictionary<string, Method>
        {
            ["CreateSandbox"] = (p, ctx) => CreateSandbox(ctx.Metadata, Unmarshal(CreateSandboxRequest.Parser, p)),
            ["ShutdownSandbox"] = (p, ctx) => ShutdownSandbox(ctx.Metadata, Unmarshal(ShutdownSandboxRequest.Parser, p)),
        });
    }

    // ttrpc's codec: a payload that does not decode fails the call.
    private static T Unmarshal<T>(MessageParser<T> parser, ReadOnlyMemory<byte> p)
        where T : IMessage<T>
    {
        try
        {
            return parser.ParseFrom(p.Span);
        }
        catch (InvalidProtocolBufferException e)
        {
            throw new RpcException(new Status(StatusCode.Internal, "ttrpc: error unmarshalling payload: " + e.Message));
        }
    }

    private static RpcException Fail(StatusCode code, string message) => new(new Status(code, message));

    // The values of key in request metadata, in order; null when absent.
    private static List<string>? Values(IReadOnlyList<KeyValuePair<string, string>> md, string key)
    {
        List<string>? v = null;
        foreach (KeyValuePair<string, string> kv in md)
        {
            if (kv.Key == key)
            {
                (v ??= []).Add(kv.Value);
            }
        }
        return v;
    }

    // Go: validateRequest. Returns whether the call is a startup probe.
    private bool ValidateRequest(IReadOnlyList<KeyValuePair<string, string>> md, string id, bool allowProbe)
    {
        List<string>? namespaces = Values(md, NamespaceMetadata);
        if (namespaces is not { Count: 1 } || namespaces[0].Length == 0)
        {
            throw Fail(StatusCode.InvalidArgument, "exactly one namespace is required");
        }
        if (namespaces[0] != _identity.Namespace)
        {
            throw Fail(StatusCode.PermissionDenied, "namespace does not match control instance");
        }
        if (Gvxshim.ValidateIdentifier(id) is not null)
        {
            throw Fail(StatusCode.InvalidArgument, "invalid control instance ID");
        }
        if (id != _identity.ID)
        {
            throw Fail(StatusCode.NotFound, "control instance ID does not match");
        }
        List<string>? probes = Values(md, StartupProbeMetadata);
        if (probes is null)
        {
            return false;
        }
        if (!allowProbe || probes.Count != 1 || probes[0] != _generation)
        {
            throw Fail(StatusCode.InvalidArgument, "invalid startup probe metadata");
        }
        return true;
    }

    /// <summary>
    /// Attaches the caller, or answers a startup probe without attaching
    /// (Go: Connect). Throws RpcException.
    /// </summary>
    public ConnectResponse Connect(IReadOnlyList<KeyValuePair<string, string>> md, ConnectRequest req)
    {
        bool probe = ValidateRequest(md, req.Id, allowProbe: true);
        if (probe)
        {
            if (State.Stopping)
            {
                throw Fail(StatusCode.FailedPrecondition, "control instance is stopping");
            }
        }
        else
        {
            AttachOrFail();
        }
        return new ConnectResponse { ShimPid = _pid, TaskPid = 0, Version = ControlVersion };
    }

    /// <summary>Starts stopping and owes the caller a reply (Go: Shutdown).</summary>
    public Empty Shutdown(IReadOnlyList<KeyValuePair<string, string>> md, ShutdownRequest req)
    {
        ValidateRequest(md, req.Id, allowProbe: false);
        BeginStopOrFail();
        return new Empty();
    }

    /// <summary>Attaches, then refuses: the control shim creates no sandboxes (Go: CreateSandbox).</summary>
    public CreateSandboxResponse CreateSandbox(IReadOnlyList<KeyValuePair<string, string>> md, CreateSandboxRequest req)
    {
        ValidateRequest(md, req.SandboxId, allowProbe: false);
        AttachOrFail();
        throw Fail(StatusCode.Unimplemented, "gvx control daemon does not create sandboxes");
    }

    /// <summary>Starts stopping, as Shutdown does (Go: ShutdownSandbox).</summary>
    public ShutdownSandboxResponse ShutdownSandbox(IReadOnlyList<KeyValuePair<string, string>> md, ShutdownSandboxRequest req)
    {
        ValidateRequest(md, req.SandboxId, allowProbe: false);
        BeginStopOrFail();
        return new ShutdownSandboxResponse();
    }

    private void AttachOrFail()
    {
        try
        {
            State.Attach();
        }
        catch (RunscException e)
        {
            throw Fail(StatusCode.FailedPrecondition, e.Message);
        }
    }

    private void BeginStopOrFail()
    {
        try
        {
            State.BeginRPCStop();
        }
        catch (RunscException e)
        {
            throw Fail(StatusCode.FailedPrecondition, e.Message);
        }
    }
}
