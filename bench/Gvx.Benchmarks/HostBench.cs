// Twins of BenchmarkHost in oracle/bench_host_test.go. Each op moves 64 bytes
// through a pipe or socketpair and back out. Linux only.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Fd;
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

    [Benchmark(Description = "Host/FdnotifierWakeup")]
    public long FdnotifierWakeup()
    {
        Posix.Write(_ew, _one);
        // Go parks the goroutine, and its M spins for work before it sleeps,
        // so the wakeup rarely needs a futex. Spin the same way first.
        var spin = default(SpinWait);
        while (!_ch.TryReceive())
        {
            if (spin.Count >= 100)
            {
                _ch.Receive();
                break;
            }
            spin.SpinOnce(sleep1Threshold: -1);
        }
        return Posix.Read(_er, _one);
    }
}
