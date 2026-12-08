// Twin of oracle/bench_gvxshim_test.go: one unary Task Connect call over a
// Unix socket through the ttRPC server and client of Gvx.Shim.Ttrpc, as the
// gvx control shim answers containerd.

using System.Net.Sockets;
using BenchmarkDotNet.Attributes;
using Google.Protobuf;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Shim.Ttrpc;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class GvxshimBench
{
    private static readonly KeyValuePair<string, string>[] s_md = [new("containerd-namespace-ttrpc", "default")];

    private string _dir = "";
    private Server _server = null!;
    private Client _client = null!;
    private ConnectRequest _req = null!;

    [GlobalSetup]
    public void Setup()
    {
        _dir = Directory.CreateTempSubdirectory("gvxshim-bench-").FullName;
        string path = Path.Combine(_dir, "task");
        var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(path));
        listener.Listen(32);
        _server = new Server();
        _server.RegisterService("containerd.task.v3.Task", new Dictionary<string, Method>
        {
            ["Connect"] = static (p, ctx) =>
            {
                ConnectRequest.Parser.ParseFrom(p.Span);
                if (ctx.Metadata.Count != 1)
                {
                    throw new OperationCanceledException();
                }
                return new ConnectResponse { ShimPid = 4242, Version = "gvx-control-v1" };
            },
        });
        new Thread(() =>
        {
            try
            {
                _server.Serve(listener);
            }
            catch (ObjectDisposedException)
            {
            }
        }) { IsBackground = true }.Start();
        var conn = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        conn.Connect(new UnixDomainSocketEndPoint(path));
        _client = new Client(new SocketConnection(conn));
        _req = new ConnectRequest { Id = "bench" };
        if (Connect() != 4242)
        {
            throw new InvalidOperationException("Gvxshim setup failed");
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _client.Dispose();
        _server.Close();
        Directory.Delete(_dir, recursive: true);
    }

    [Benchmark(Description = "GvxshimTtrpc/Connect")]
    public uint Connect() => _client.Call("containerd.task.v3.Task", "Connect", _req, ConnectResponse.Parser, s_md).ShimPid;
}
