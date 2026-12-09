// Twin of oracle/bench_shimv1_test.go: a task call through the shim
// redirector, the service containerd talks to: Connect, forwarded to the
// runsc service.

using BenchmarkDotNet.Attributes;
using Google.Protobuf;
using Gvx.Containerd;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Internal.Gvxshim;
using Gvx.Shim.V1;
using RunsccmdPkg = Gvx.Shim.V1.Runsccmd.Runsccmd;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class ShimV1Bench
{
    private sealed class Discard : IPublisher
    {
        public void Publish(ShimContext ctx, string topic, IMessage evt)
        {
        }

        public void Close()
        {
        }
    }

    private ShimRedirector _s = null!;
    private ShimContext _ctx = null!;
    private ShutdownService _sd = null!;
    private readonly ConnectRequest _connect = new() { Id = "c1" };

    [GlobalSetup]
    public void Setup()
    {
        Gvx.Shim.GoRunc.IProcessMonitor prev = RunsccmdPkg.Monitor;
        _sd = new ShutdownService(ShimContext.Background, out ShimContext ctx);
        _ctx = ShimContext.WithNamespace(ctx, "default");
        _s = ShimRedirector.New(_ctx, new Discard(), _sd);
        RunsccmdPkg.Monitor = prev;
    }

    [GlobalCleanup]
    public void Cleanup() => _sd.Shutdown();

    [Benchmark(Description = "ShimV1/Connect")]
    public ConnectResponse Connect() => _s.Connect(_ctx, _connect);
}
