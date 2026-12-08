// Twins of BenchmarkSafecopy, BenchmarkHostfd, and BenchmarkAio in
// oracle/bench_hostio_test.go. File benchmarks use a 64 KiB temporary file in
// the page cache. Linux only.

using BenchmarkDotNet.Attributes;
using Gvx.Aio;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Hostfd;
using Microsoft.Win32.SafeHandles;
using AioFuncs = Gvx.Aio.Aio;
using HF = Gvx.Sentry.Hostfd.Hostfd;
using SC = Gvx.Safecopy.Safecopy;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class HostIOBench
{
    private HostBuffer _mem = null!;
    private nint _p;
    private readonly byte[] _local = new byte[4096];

    private string _dir = null!;
    private SafeFileHandle _file = null!;
    private int _fd;
    private readonly byte[] _buf = new byte[4096];
    private BlockSeq _one;
    private BlockSeq _four;

    private HostBuffer _aioBuf = null!;
    private IQueue _linux = null!;
    private IQueue _go = null!;
    private IQueue _serial = null!;
    private readonly List<Completion> _cs = new(4);

    [GlobalSetup]
    public void Setup()
    {
        _mem = HostBuffer.Allocate(8192, 8);
        _p = _mem.Address;
        _dir = Directory.CreateTempSubdirectory("gvx-hostio-bench-").FullName;
        string path = Path.Combine(_dir, "data");
        File.WriteAllBytes(path, new byte[64 << 10]);
        _file = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite);
        _fd = (int)_file.DangerousGetHandle();
        _one = BlockSeq.Of(Block.FromSafeSlice(_buf));
        _four = BlockSeq.FromSlice([
            Block.FromSafeSlice(_buf, 0, 1024), Block.FromSafeSlice(_buf, 1024, 1024),
            Block.FromSafeSlice(_buf, 2048, 1024), Block.FromSafeSlice(_buf, 3072, 1024),
        ]);
        _aioBuf = HostBuffer.Allocate(4 * 4096);
        if (AioFuncs.NewLinuxQueue(4, out IQueue? q) != Errors.Errno.NOERRNO)
        {
            throw new InvalidOperationException("io_setup");
        }
        _linux = q!;
        _go = GoQueue.New(4);
        _serial = GoQueue.NewSerial(4);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _linux.Destroy();
        _go.Destroy();
        _serial.Destroy();
        _aioBuf.Dispose();
        _file.Dispose();
        _mem.Dispose();
        Directory.Delete(_dir, true);
    }

    [Benchmark(Description = "Safecopy/CopyIn4K")]
    public int CopyIn4K()
    {
        SC.CopyIn(_local, _p, out int n);
        return n;
    }

    [Benchmark(Description = "Safecopy/CopyOut4K")]
    public int CopyOut4K()
    {
        SC.CopyOut(_p, _local, out int n);
        return n;
    }

    [Benchmark(Description = "Safecopy/Copy64")]
    public ulong Copy64()
    {
        SC.Copy(_p + 4096, _p, 64, out ulong n);
        return n;
    }

    [Benchmark(Description = "Safecopy/SwapUint32")]
    public uint SwapUint32()
    {
        SC.SwapUint32(_p, 7, out uint old);
        return old;
    }

    [Benchmark(Description = "Safecopy/CompareAndSwapUint32")]
    public uint CompareAndSwapUint32()
    {
        SC.CompareAndSwapUint32(_p, 7, 7, out uint prev);
        return prev;
    }

    [Benchmark(Description = "Hostfd/Preadv2One4K")]
    public ulong Preadv2One4K()
    {
        HF.Preadv2(_fd, _one, 4096, 0, out ulong n);
        return n;
    }

    [Benchmark(Description = "Hostfd/Preadv2Four1K")]
    public ulong Preadv2Four1K()
    {
        HF.Preadv2(_fd, _four, 4096, 0, out ulong n);
        return n;
    }

    [Benchmark(Description = "Hostfd/Pwritev2Four1K")]
    public ulong Pwritev2Four1K()
    {
        HF.Pwritev2(_fd, _four, 4096, 0, out ulong n);
        return n;
    }

    [Benchmark(Description = "Hostfd/ReadWriterAtFull4K")]
    public ulong ReadWriterAtFull4K()
    {
        ReadWriterAt rw = HF.GetReadWriterAt(_fd, 8192, 0);
        SafememIO.ReadFullToBlocks(ref rw, _four, out ulong n);
        return n;
    }

    private int RunAio(IQueue q)
    {
        for (int i = 0; i < 4; i++)
        {
            AioFuncs.Read(q, (ulong)i, _fd, i * 4096, _aioBuf.Address + i * 4096, 4096);
        }
        _cs.Clear();
        q.Wait(_cs, 4);
        return _cs.Count;
    }

    [Benchmark(Description = "Aio/LinuxQueueRead4x4K")]
    public int LinuxQueueRead4x4K() => RunAio(_linux);

    [Benchmark(Description = "Aio/GoQueueRead4x4K")]
    public int GoQueueRead4x4K() => RunAio(_go);

    [Benchmark(Description = "Aio/SerialGoQueueRead4x4K")]
    public int SerialGoQueueRead4x4K() => RunAio(_serial);
}
