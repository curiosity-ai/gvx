// Twins of BenchmarkStateio in oracle/bench_stateio_test.go. The readers read
// /dev/zero and the writers write /dev/null, so the stream never ends. Linux
// only.

using System.Text;
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.State.Stateio;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class StateioBench
{
    private readonly byte[] _buf = GC.AllocateArray<byte>(64 << 10, pinned: true);
    private BufReader _br = null!;
    private BufWriter _bw = null!;

    private static int Open(string path, int flags)
    {
        int fd = Posix.Open(Encoding.UTF8.GetBytes(path + "\0"), flags | 0x80000, 0);
        if (fd < 0)
        {
            throw new InvalidOperationException($"open {path}: {fd}");
        }
        return fd;
    }

    [GlobalSetup]
    public void Setup()
    {
        _br = BufReader.New(new FDReader(Open("/dev/zero", 0), 256 << 10, 1, 4), 1 << 20);
        _bw = BufWriter.New(new FDWriter(Open("/dev/null", 1), 256 << 10, 1, 4), 1 << 20);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _br.Close();
        _bw.Close();
    }

    [Benchmark(Description = "Stateio/BufReader64K")]
    public int BufReader64K()
    {
        if (_br.Read(_buf, out int n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("read");
        }
        return n;
    }

    [Benchmark(Description = "Stateio/BufWriter64K")]
    public int BufWriter64K()
    {
        if (_bw.Write(_buf, out int n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("write");
        }
        return n;
    }
}
