using BenchmarkDotNet.Attributes;
using Gvx.Sleep;
using Gvx.Sync;
using AtomicFns = Gvx.AtomicBitops.AtomicBitops;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_sync_test.go. Each op runs 1024 times per invocation,
// as in Go.

[Config(typeof(PortConfig))]
public class AtomicBitopsBench
{
    private const int Ops = 1024;

    private sealed class State
    {
        public AtomicBitops.Uint64 U64;
        public AtomicBitops.Uint32 U32;
        public AtomicBitops.Float64 F64;
        public AtomicBitops.Bool Flag;
    }

    private readonly State _s = new();

    [Benchmark(Description = "AtomicBitops/Uint64Add")]
    public ulong Uint64Add()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.U64.Add(3);
        }
        return _s.U64.Load();
    }

    [Benchmark(Description = "AtomicBitops/Uint32CompareAndSwap")]
    public uint Uint32CompareAndSwap()
    {
        for (uint i = 0; i < Ops; i++)
        {
            _s.U32.CompareAndSwap(i, i + 1);
        }
        _s.U32.Store(0);
        return _s.U32.Load();
    }

    [Benchmark(Description = "AtomicBitops/AndOrUint32")]
    public uint AndOrUint32()
    {
        for (int i = 0; i < Ops; i++)
        {
            AtomicFns.OrUint32(ref _s.U32, 1u << (i & 31));
            AtomicFns.AndUint32(ref _s.U32, ~(1u << (i & 31)));
        }
        return _s.U32.Load();
    }

    [Benchmark(Description = "AtomicBitops/XorUint64")]
    public ulong XorUint64()
    {
        for (int i = 0; i < Ops; i++)
        {
            AtomicFns.XorUint64(ref _s.U64, (ulong)i);
        }
        return _s.U64.Load();
    }

    [Benchmark(Description = "AtomicBitops/Float64Add")]
    public double Float64Add()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.F64.Add(0.5);
        }
        return _s.F64.Load();
    }

    [Benchmark(Description = "AtomicBitops/LoadStore")]
    public ulong LoadStore()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.U64.Store(_s.U64.Load() + 1);
            _s.Flag.Store(!_s.Flag.Load());
        }
        return _s.U64.Load();
    }
}

[Config(typeof(PortConfig))]
public class SyncBench
{
    private const int Ops = 1024;

    private sealed class State
    {
        public SeqCount Seq;
        public (ulong A, ulong B, ulong C, ulong D) Value = (1, 2, 3, 4);
        public Gate Gate;
        public RWMutex RW;
        public CrossGoroutineMutex M;
    }

    private readonly State _s = new();

    [Benchmark(Description = "Sync/SeqCountRead")]
    public int SeqCountRead()
    {
        int n = 0;
        for (int i = 0; i < Ops; i++)
        {
            if (_s.Seq.ReadOk(_s.Seq.BeginRead()))
            {
                n++;
            }
        }
        return n;
    }

    [Benchmark(Description = "Sync/SeqCountWrite")]
    public void SeqCountWrite()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.Seq.BeginWrite();
            _s.Seq.EndWrite();
        }
    }

    [Benchmark(Description = "Sync/SeqAtomicLoad")]
    public ulong SeqAtomicLoad()
    {
        ulong sum = 0;
        for (int i = 0; i < Ops; i++)
        {
            sum += SeqAtomic.Load(ref _s.Seq, ref _s.Value).D;
        }
        return sum;
    }

    [Benchmark(Description = "Sync/GateEnterLeave")]
    public void GateEnterLeave()
    {
        for (int i = 0; i < Ops; i++)
        {
            if (_s.Gate.Enter())
            {
                _s.Gate.Leave();
            }
        }
    }

    [Benchmark(Description = "Sync/RWMutexRLock")]
    public void RWMutexRLock()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.RW.RLock();
            _s.RW.RUnlock();
        }
    }

    [Benchmark(Description = "Sync/RWMutexLock")]
    public void RWMutexLock()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.RW.Lock();
            _s.RW.Unlock();
        }
    }

    [Benchmark(Description = "Sync/CrossGoroutineMutexLock")]
    public void CrossGoroutineMutexLock()
    {
        for (int i = 0; i < Ops; i++)
        {
            _s.M.Lock();
            _s.M.Unlock();
        }
    }
}

[Config(typeof(PortConfig))]
public class SleepBench
{
    private const int Ops = 1024;

    private readonly Sleeper _s = new();
    private readonly Waker _w1 = new();
    private readonly Waker _w2 = new();

    // PingPong state.
    private Sleeper _p1 = null!;
    private Sleeper _p2 = null!;
    private Waker _pw1 = null!;
    private Waker _pw2 = null!;
    private Waker _stop = null!;
    private Thread? _peer;

    [GlobalSetup]
    public void Setup()
    {
        _s.AddWaker(_w1);
        _s.AddWaker(_w2);
    }

    [GlobalSetup(Target = nameof(PingPong))]
    public void SetupPingPong()
    {
        _p1 = new Sleeper();
        _p2 = new Sleeper();
        _pw1 = new Waker();
        _pw2 = new Waker();
        _stop = new Waker();
        _p1.AddWaker(_pw1);
        _p2.AddWaker(_pw2);
        _p2.AddWaker(_stop);
        _peer = new Thread(() =>
        {
            while (_p2.Fetch(true) != _stop)
            {
                _pw1.Assert();
            }
        }) { IsBackground = true };
        _peer.Start();
    }

    [GlobalCleanup(Target = nameof(PingPong))]
    public void CleanupPingPong()
    {
        _stop.Assert();
        _peer!.Join();
        _p1.Done();
        _p2.Done();
    }

    [Benchmark(Description = "Sleep/AssertNonWaiting")]
    public void AssertNonWaiting()
    {
        for (int i = 0; i < Ops; i++)
        {
            _w1.Assert();
        }
    }

    [Benchmark(Description = "Sleep/AssertFetch")]
    public Waker? AssertFetch()
    {
        Waker? w = null;
        for (int i = 0; i < Ops; i++)
        {
            _w1.Assert();
            _w2.Assert();
            w = _s.Fetch(false);
            w = _s.Fetch(false);
        }
        return w;
    }

    [Benchmark(Description = "Sleep/PingPong")]
    public Waker PingPong() => _p1.AssertAndFetch(_pw2);
}
