// Twins of BenchmarkHost in oracle/bench_host_test.go. Each op moves 64 bytes
// through a pipe or socketpair and back out. Linux only.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Fd;
using Gvx.Interop;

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

    [GlobalSetup]
    public void Setup()
    {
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
}
