// Port of pkg/shim/v1/taskserver/server.go.

using System.Net.Sockets;
using Google.Protobuf;
using Gvx.Shim.Ttrpc;
using Gvx.Shim.V1.Taskserver.Proto;

namespace Gvx.Shim.V1.Taskserver;

/// <summary>The gVisor task service methods (Go: GvisorTaskServiceExt). Throw to fail a call.</summary>
public interface IGvisorTaskServiceExt
{
    CheckpointResponse? Checkpoint(CheckpointRequest req, CancellationToken ct);

    WaitResponse? Wait(WaitRequest req, CancellationToken ct);

    StateResponse? State(StateRequest req, CancellationToken ct);

    VersionResponse? Version(VersionRequest req, CancellationToken ct);
}

/// <summary>
/// A ttrpc server that lets third parties talk to the shim directly, without
/// going through containerd (Go: GvisorTaskServiceEndpoint).
/// </summary>
public sealed class GvisorTaskServiceEndpoint : IDisposable
{
    /// <summary>The ttrpc service name.</summary>
    public const string ServiceName = "gvisor.task.TaskService";

    private readonly Gvx.Shim.Ttrpc.Server _server = new();
    private readonly Socket _listener;

    private GvisorTaskServiceEndpoint(string address, Socket listener)
    {
        Address = address;
        _listener = listener;
    }

    /// <summary>
    /// Creates the endpoint and listens on rootDir/id_sandbox.sock (Go:
    /// NewServer). A stale socket file from a crashed server is removed first.
    /// </summary>
    public static GvisorTaskServiceEndpoint NewServer(string rootDir, string id)
    {
        string addr = AddrFromID(rootDir, id);
        if (File.Exists(addr) || Directory.Exists(addr))
        {
            try
            {
                File.Delete(addr);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }
        var l = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            l.Bind(new UnixDomainSocketEndPoint(addr));
            l.Listen(512);
        }
        catch
        {
            l.Dispose();
            throw;
        }
        return new GvisorTaskServiceEndpoint(addr, l);
    }

    /// <summary>The address of the shim socket.</summary>
    public string Address { get; }

    /// <summary>Serves until Shutdown. The server owns the listener and closes it.</summary>
    public void Serve() => _server.Serve(_listener);

    /// <summary>Shuts down the ttrpc server.</summary>
    public void Shutdown() => _server.Shutdown();

    public void Dispose() => Shutdown();

    /// <summary>Registers the gVisor TaskService methods of srvc.</summary>
    public void RegisterService(IGvisorTaskServiceExt srvc)
    {
        _server.RegisterService(ServiceName, new Dictionary<string, Method>
        {
            ["Checkpoint"] = (p, ctx) => srvc.Checkpoint(Unmarshal(CheckpointRequest.Parser, p), ctx.CancellationToken),
            ["Wait"] = (p, ctx) => srvc.Wait(Unmarshal(WaitRequest.Parser, p), ctx.CancellationToken),
            ["State"] = (p, ctx) => srvc.State(Unmarshal(StateRequest.Parser, p), ctx.CancellationToken),
            ["Version"] = (p, ctx) => srvc.Version(Unmarshal(VersionRequest.Parser, p), ctx.CancellationToken),
        });
    }

    // protoUnmarshal: decode failures become codes.Internal.
    private static T Unmarshal<T>(MessageParser<T> parser, ReadOnlyMemory<byte> p) where T : IMessage<T>
    {
        try
        {
            return parser.ParseFrom(p.Span);
        }
        catch (InvalidProtocolBufferException e)
        {
            throw new Grpc.Core.RpcException(new Grpc.Core.Status(Grpc.Core.StatusCode.Internal, "ttrpc: error unmarshalling payload: " + e.Message));
        }
    }

    internal static string AddrFromID(string rootDir, string id) => $"{rootDir}/{id}_sandbox.sock";
}
