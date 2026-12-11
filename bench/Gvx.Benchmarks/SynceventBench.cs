using BenchmarkDotNet.Attributes;
using Gvx.Syncevent;
using EventWaiter = Gvx.Syncevent.Waiter;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_syncevent_test.go. Each op runs 1024 times per
// invocation, as in Go.

[Config(typeof(PortConfig))]
public class SynceventBench
{
    private const int Ops = 1024;

    private sealed class Callback : IReceiverCallback
    {
        public ulong N;

        public void NotifyPending() => N++;
    }

    private readonly Callback _cb = new();
    private readonly Broadcaster _br16 = new();
    private readonly Receiver[] _rs16 = new Receiver[16];
    private readonly Broadcaster _br8 = new();
    private readonly Receiver[] _rs8 = new Receiver[8];
    private readonly EventWaiter _w = new();
    private readonly EventWaiter _w1 = new();
    private readonly EventWaiter _w2 = new();
    private Thread? _peer;

    [GlobalSetup]
    public void Setup()
    {
        for (int i = 0; i < 16; i++)
        {
            _rs16[i] = new Receiver(_cb);
            _br16.SubscribeEvents(_rs16[i], (Set)(1UL << i) | (Set)(1UL << 16));
        }
        for (int i = 0; i < 8; i++)
        {
            _rs8[i] = new Receiver(_cb);
            _br8.SubscribeEvents(_rs8[i], (Set)1);
        }
        _peer = new Thread(() =>
        {
            while (true)
            {
                if ((_w2.WaitAndAckAll() & (Set)2) != 0)
                {
                    return;
                }
                _w1.Notify((Set)1);
            }
        })
        { IsBackground = true };
        _peer.Start();
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _w2.Notify((Set)2);
        _peer!.Join();
    }

    [Benchmark(Description = "Syncevent/Broadcast16")]
    public ulong Broadcast16()
    {
        for (int i = 0; i < Ops; i++)
        {
            _br16.Broadcast((Set)(1UL << (i & 15)));
            _rs16[i & 15].Ack(Set.AllEvents);
        }
        return _cb.N;
    }

    [Benchmark(Description = "Syncevent/SubscribeUnsubscribe")]
    public ulong SubscribeUnsubscribe()
    {
        for (int i = 0; i < Ops; i++)
        {
            _br8.UnsubscribeEvents(_br8.SubscribeEvents(_rs8[i & 7], (Set)2));
        }
        return _cb.N;
    }

    [Benchmark(Description = "Syncevent/WaiterNotifyWaitAndAck")]
    public ulong WaiterNotifyWaitAndAck()
    {
        ulong acc = 0;
        for (int i = 0; i < Ops; i++)
        {
            _w.Notify((Set)1);
            acc += (ulong)_w.WaitAndAckAll();
        }
        return acc;
    }

    [Benchmark(Description = "Syncevent/WaiterPingPong")]
    public void WaiterPingPong()
    {
        for (int i = 0; i < Ops; i++)
        {
            _w2.Notify((Set)1);
            _w1.WaitAndAckAll();
        }
    }
}
