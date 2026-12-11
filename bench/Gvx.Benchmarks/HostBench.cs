// Twins of BenchmarkHost in oracle/bench_host_test.go. Each op moves 64 bytes
// through a pipe or socketpair and back out. Linux only.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Fd;
using System.Runtime.CompilerServices;
using Gvx.Fdnotifier;
using Gvx.Interop;
using Gvx.Sync;
using Gvx.Waiter;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class HostBench
{
    private const int Len = 64;
    private const int OCloexec = 0x80000;

    private readonly byte[] _buf = GC.AllocateArray<byte>(Len, pinned: true);
    private ReadWriter _r = null!;
    private ReadWriter _w = null!;
    private int _pr;
    private int _pw;

    private int _nr;
    private int _nw;

    private int _er;
    private int _ew;
    private readonly byte[] _one = GC.AllocateArray<byte>(1, pinned: true);
    private Notification _ch = null!;
    private int _ar;
    private int _aw;
    private readonly ReadinessWaiter _ready = new();

    [GlobalSetup]
    public void Setup()
    {
        if (Posix.Pipe2(OCloexec | 0x800, out _er, out _ew) < 0)
        {
            throw new InvalidOperationException("pipe2");
        }
        var q = new Queue();
        q.EventRegister(Entry.NewChannelEntry(EventMask.EventIn, out _ch));
        if (Fdnotifier.Fdnotifier.AddFD(_er, q) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("AddFD");
        }
        if (Posix.Pipe2(OCloexec | 0x800, out _ar, out _aw) < 0)
        {
            throw new InvalidOperationException("pipe2");
        }
        var aq = new Queue();
        aq.EventRegister(new Entry(_ready, EventMask.EventIn));
        if (Fdnotifier.Fdnotifier.AddFD(_ar, aq) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("AddFD");
        }
        if (Posix.Pipe2(OCloexec | 0x800, out _nr, out _nw) < 0)
        {
            throw new InvalidOperationException("pipe2");
        }
        if (Posix.Pipe2(OCloexec, out _pr, out _pw) < 0)
        {
            throw new InvalidOperationException("pipe2");
        }
        _r = new ReadWriter(_pr);
        _w = new ReadWriter(_pw);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        Posix.Close(_pr);
        Posix.Close(_pw);
        Posix.Close(_nr);
        Posix.Close(_nw);
        Fdnotifier.Fdnotifier.RemoveFD(_er);
        Posix.Close(_er);
        Posix.Close(_ew);
        Fdnotifier.Fdnotifier.RemoveFD(_ar);
        Posix.Close(_ar);
        Posix.Close(_aw);
    }

    [Benchmark(Description = "Host/FdPipeWriteRead")]
    public long FdPipeWriteRead()
    {
        if (_w.Write(_buf, out long n) != Errno.NOERRNO || _r.Read(_buf, out n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException();
        }
        return n;
    }

    [Benchmark(Description = "Host/RawfileWriteBlockingRead")]
    public long RawfileWriteBlockingRead()
    {
        if (Rawfile.Rawfile.NonBlockingWrite(_nw, _buf) != Errno.NOERRNO || Rawfile.Rawfile.BlockingRead(_nr, _buf, out long n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException();
        }
        return n;
    }

    private const int WakeOps = 1024;

    // The goroutine twin: the waiter awaits a ReadinessWaiter, so the
    // notifier thread runs the continuation inline, as Go resumes the
    // waiting goroutine on the notifier's M. Each invocation runs WakeOps ops.
    [Benchmark(Description = "Host/FdnotifierWakeup", OperationsPerInvoke = WakeOps)]
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    public async ValueTask FdnotifierWakeup()
    {
        for (int i = 0; i < WakeOps; i++)
        {
            Posix.Write(_aw, _one);
            await _ready.WaitAsync();
            Posix.Read(_ar, _one);
        }
    }

    // The locked-thread twin: the waiter blocks its own thread, which the
    // notifier thread must wake.
    [Benchmark(Description = "Host/FdnotifierWakeupLockedThread")]
    public long FdnotifierWakeupLockedThread()
    {
        Posix.Write(_ew, _one);
        _ch.Receive();
        return Posix.Read(_er, _one);
    }
}
