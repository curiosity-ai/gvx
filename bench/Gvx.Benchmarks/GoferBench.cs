using BenchmarkDotNet.Attributes;
using Gvx.Flipcall;
using FC = Gvx.Flipcall.Flipcall;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_gofer_test.go.

[Config(typeof(PortConfig))]
public class FlipcallBench
{
    private PacketWindowAllocator _pwa = null!;
    private Endpoint _client = null!;
    private Endpoint _server = null!;
    private Thread _thread = null!;

    [GlobalSetup]
    public void Setup()
    {
        PacketWindowAllocator.New(out var pwa);
        _pwa = pwa!;
        _pwa.Allocate(FC.PacketWindowLengthForDataCap(4096), out var desc);
        Endpoint.NewEndpoint(EndpointSide.ClientSide, desc, out var c);
        Endpoint.NewEndpoint(EndpointSide.ServerSide, desc, out var s);
        _client = c!;
        _server = s!;
        _thread = new Thread(() =>
        {
            var err = _server.RecvFirst(out uint n);
            while (err is null)
            {
                err = _server.SendRecv(n, out n);
            }
        })
        { IsBackground = true };
        _thread.Start();
        _client.Connect();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _server.Shutdown();
        _client.Shutdown();
        _thread.Join();
        _client.Destroy();
        _server.Destroy();
        _pwa.Destroy();
    }

    [Benchmark(Description = "Flipcall/RoundTrip")]
    public uint RoundTrip()
    {
        _client.SendRecv(64, out uint n);
        return n;
    }
}
