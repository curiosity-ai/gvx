using BenchmarkDotNet.Attributes;
using Gvx.Sync;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_taskblock_test.go: the handoff that Task.Block
// performs. A peer thread blocks on its channel and its interrupt channel,
// as a task thread does. Each op runs 1024 round trips per invocation, as in
// Go.

[Config(typeof(PortConfig))]
public class TaskBlockBench
{
    private const int Ops = 1024;

    private readonly Notification _ping = new();
    private readonly Notification _pong = new();
    private readonly Notification _intr1 = new();
    private readonly Notification _intr2 = new();
    private Thread? _peer;

    [GlobalSetup]
    public void Setup()
    {
        _peer = new Thread(() =>
        {
            while (true)
            {
                if (Notification.ReceiveAny(_ping, _intr2, -1) == 1)
                {
                    return;
                }
                _pong.Notify();
            }
        })
        { IsBackground = true };
        _peer.Start();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _intr2.Notify();
        _peer!.Join();
    }

    [Benchmark(Description = "TaskBlock/NotifyPingPong")]
    public void NotifyPingPong()
    {
        for (int i = 0; i < Ops; i++)
        {
            _ping.Notify();
            Notification.ReceiveAny(_pong, _intr1, -1);
        }
    }
}
