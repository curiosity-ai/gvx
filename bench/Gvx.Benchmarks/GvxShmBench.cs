// C# twin of BenchmarkGvxShm in oracle/bench_gvxshm_test.go. Each op runs
// 1024 times per iteration: MapInternal, then IncRef and DecRef, of one page
// of an imported memfd region.

using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Shm;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class GvxShmBench
{
    private int _fd = -1;
    private ImportedRegion _r = null!;

    [GlobalSetup]
    public void Setup()
    {
        // MFD_ALLOW_SEALING, then F_ADD_SEALS with F_SEAL_SHRINK.
        _fd = Posix.MemfdCreate("gvxshm-bench\0"u8, 2);
        if (_fd < 0 || Posix.Ftruncate(_fd, 16 * 4096) != 0 || Posix.Fcntl(_fd, 1033, 2) != 0)
        {
            throw new InvalidOperationException("memfd");
        }
        _r = new Importer(default).ImportFD(_fd, 0, 16 * 4096, true);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _r.Release();
        Posix.Close(_fd);
    }

    [Benchmark(Description = "GvxShm/MapInternalRefs")]
    public ulong MapInternalRefs()
    {
        ulong n = 0;
        for (int i = 0; i < 1024; i++)
        {
            ulong start = (ulong)(i & 15) * 4096;
            var fr = new FileRange(start, start + 4096);
            if (_r.MapInternal(fr, AccessType.ReadWrite, out BlockSeq bs) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("MapInternal");
            }
            _r.IncRef(fr, 0);
            _r.DecRef(fr);
            n += bs.NumBytes;
        }
        return n;
    }
}
