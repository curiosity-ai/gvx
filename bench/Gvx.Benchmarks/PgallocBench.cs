using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Futex;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sync;
using FxWaiter = Gvx.Sentry.Kernel.Futex.Waiter;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_pgalloc_test.go.

[Config(typeof(PortConfig))]
public class PgallocBench
{
    private MemoryFile _f = null!;
    private FileRange _held;
    private readonly AllocOpts _opts = new() { Kind = MemoryKind.Anonymous };

    [GlobalSetup]
    public void Setup()
    {
        MemutilPkg.CreateMemFD("pgalloc-bench", 0, out long fd);
        if (MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = MemoryLocked.NewMemoryLocked(),
        }, out MemoryFile? f) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile");
        }
        _f = f!;
        _f.Allocate(16 * HostArch.PageSize, _opts, out _held);
    }

    [GlobalCleanup]
    public void Cleanup() => _f.Destroy();

    [Benchmark(Description = "Pgalloc/AllocateDecRef")]
    public ulong AllocateDecRef()
    {
        if (_f.Allocate(4 * HostArch.PageSize, _opts, out FileRange fr) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("Allocate");
        }
        _f.DecRef(fr);
        return fr.Start;
    }

    [Benchmark(Description = "Pgalloc/IncRefDecRef")]
    public void IncRefDecRef()
    {
        _f.IncRef(_held, 0);
        _f.DecRef(_held);
    }

    private sealed class EvictUser : IEvictableMemoryUser
    {
        public long N;

        public void Evict(IContext ctx, EvictableRange er) => N++;
    }

    private readonly EvictUser _evictUser = new();

    // One eviction round: mark a range, start the eviction work item, and
    // wait for it to call Evict.
    [Benchmark(Description = "Pgalloc/EvictOne")]
    public long EvictOne()
    {
        _f.MarkEvictable(_evictUser, new EvictableRange(0, HostArch.PageSize));
        _f.StartEvictions();
        _f.WaitForEvictions();
        return _evictUser.N;
    }
}

[Config(typeof(PortConfig))]
public class FutexBench
{
    private sealed class Target : NoTask, ITarget
    {
        // A map, as in the Go target.
        private readonly Dictionary<ulong, uint> _mem = new() { [0x1000] = 0 };

        public object? Value(object key) => null;

        public Errno SwapUint32(Addr addr, uint value, out uint old)
        {
            old = _mem[addr.Value];
            _mem[addr.Value] = value;
            return Errno.NOERRNO;
        }

        public Errno CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev)
        {
            prev = _mem[addr.Value];
            if (prev == old)
            {
                _mem[addr.Value] = value;
            }
            return Errno.NOERRNO;
        }

        public Errno LoadUint32(Addr addr, out uint value)
        {
            value = _mem[addr.Value];
            return Errno.NOERRNO;
        }

        public Errno GetSharedKey(Addr addr, out Key key)
        {
            key = new Key { Kind = KeyKind.KindSharedPrivate, Offset = addr.Value };
            return Errno.NOERRNO;
        }
    }

    private readonly Target _t = new();
    private readonly Manager _m = Manager.NewManager();
    private readonly FxWaiter _w = FxWaiter.NewWaiter();

    [Benchmark(Description = "Futex/WakeOne")]
    public long WakeOne()
    {
        if (_m.WaitPrepare(_w, _t, new Addr(0x1000), true, 0, ~0u) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("WaitPrepare");
        }
        _m.Wake(_t, new Addr(0x1000), true, ~0u, 1, out long n);
        _m.WaitComplete(_w, _t);
        return n;
    }

    // Two futex words, at 0x1000 and 0x2000, for the ping-pong benchmark.
    private sealed class PingTarget : NoTask, ITarget
    {
        private readonly uint[] _words = new uint[2];

        public object? Value(object key) => null;

        public ref uint Word(Addr addr) => ref _words[(int)(addr.Value / 0x1000) - 1];

        public Errno SwapUint32(Addr addr, uint value, out uint old)
        {
            old = Interlocked.Exchange(ref Word(addr), value);
            return Errno.NOERRNO;
        }

        public Errno CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev)
        {
            prev = Interlocked.CompareExchange(ref Word(addr), value, old);
            return Errno.NOERRNO;
        }

        public Errno LoadUint32(Addr addr, out uint value)
        {
            value = Volatile.Read(ref Word(addr));
            return Errno.NOERRNO;
        }

        public Errno GetSharedKey(Addr addr, out Key key)
        {
            key = new Key { Kind = KeyKind.KindSharedPrivate, Offset = addr.Value };
            return Errno.NOERRNO;
        }
    }

    private readonly PingTarget _pt = new();
    private readonly Manager _pm = Manager.NewManager();
    private readonly FxWaiter _pw = FxWaiter.NewWaiter();
    private readonly Notification _stop = new();
    private readonly Notification _never = new();
    private Thread? _peer;

    [GlobalSetup(Target = nameof(PingPong))]
    public void PingSetup()
    {
        _peer = new Thread(() =>
        {
            FxWaiter w = FxWaiter.NewWaiter();
            while (PingWait(w, 1, _stop))
            {
                PingWake(0);
            }
        })
        { IsBackground = true };
        _peer.Start();
    }

    [GlobalCleanup(Target = nameof(PingPong))]
    public void PingCleanup()
    {
        _stop.Notify();
        PingWake(1);
        _peer!.Join();
    }

    // Twin of Futex/PingPong: one op is 1024 round trips between two
    // threads through futex words; a waiter also waits on an interrupt
    // signal, as Task.Block does.
    [Benchmark(Description = "Futex/PingPong")]
    public void PingPong()
    {
        for (int i = 0; i < 1024; i++)
        {
            PingWake(1);
            PingWait(_pw, 0, _never);
        }
    }

    private void PingWake(int i)
    {
        var addr = new Addr((ulong)(0x1000 * (i + 1)));
        Volatile.Write(ref _pt.Word(addr), 1);
        _pm.Wake(_pt, addr, true, ~0u, 1, out _);
    }

    private bool PingWait(FxWaiter w, int i, Notification stop)
    {
        var addr = new Addr((ulong)(0x1000 * (i + 1)));
        while (Volatile.Read(ref _pt.Word(addr)) == 0)
        {
            if (_pm.WaitPrepare(w, _pt, addr, true, 0, ~0u) != Errno.NOERRNO)
            {
                continue;
            }
            if (Notification.ReceiveAny(w.C, stop, -1) == 1)
            {
                _pm.WaitComplete(w, _pt);
                return false;
            }
            _pm.WaitComplete(w, _pt);
        }
        Volatile.Write(ref _pt.Word(addr), 0);
        return true;
    }
}
