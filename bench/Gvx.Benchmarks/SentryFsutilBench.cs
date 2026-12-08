using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Fsutil;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Usage;
using MemutilPkg = Gvx.Memutil.Memutil;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_sentryfsutil_test.go.

[Config(typeof(PortConfig))]
public class SentryFsutilBench
{
    private static readonly ulong Pg = HostArch.PageSize;
    private readonly DirtySet _dirty = new();
    private readonly FrameRefSet _frames = new();
    private MmapCachedFile _cached = null!;
    private int _memfd;
    private FileRange _fr;
    private MemoryLocked? _saved;

    [GlobalSetup]
    public void Setup()
    {
        _saved = UsagePkg.MemoryAccounting;
        UsagePkg.MemoryAccounting = MemoryLocked.NewMemoryLocked();
        if (MemutilPkg.CreateMemFD("sentryfsutil-bench", 0, out long fd) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("CreateMemFD");
        }
        _memfd = (int)fd;
        byte[] buf = new byte[HostArch.HugePageSize];
        Posix.Pwrite(_memfd, buf, 0);
        _cached = new MmapCachedFile();
        _cached.SetFD(Posix.Dup(_memfd));
        _fr = new FileRange(Pg, 3 * Pg);
        _cached.IncRef(_fr, 0);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _cached.MappableRelease();
        _cached.DecRef(_fr);
        Posix.Close(_memfd);
        UsagePkg.MemoryAccounting = _saved;
    }

    [Benchmark(Description = "SentryFsutil/DirtyCycle")]
    public void DirtyCycle()
    {
        DirtySet s = _dirty;
        for (ulong i = 0; i < 2; i++)
        {
            s.MarkDirty(new MappableRange(i * 4 * Pg, ((i * 4) + 2) * Pg));
        }
        for (ulong i = 0; i < 2; i++)
        {
            s.KeepDirty(new MappableRange(i * 4 * Pg, ((i * 4) + 1) * Pg));
            s.AllowClean(new MappableRange(i * 4 * Pg, ((i * 4) + 1) * Pg));
            s.MarkClean(new MappableRange(i * 4 * Pg, ((i * 4) + 2) * Pg));
        }
    }

    [Benchmark(Description = "SentryFsutil/FrameRefCycle")]
    public void FrameRefCycle()
    {
        FrameRefSet s = _frames;
        for (ulong i = 0; i < 2; i++)
        {
            s.IncRefAndAccount(new FileRange(i * 4 * Pg, ((i * 4) + 2) * Pg), 1);
        }
        s.IncRefAndAccount(new FileRange(Pg, 6 * Pg), 1);
        s.DecRefAndAccount(new FileRange(Pg, 6 * Pg));
        for (ulong i = 0; i < 2; i++)
        {
            s.DecRefAndAccount(new FileRange(i * 4 * Pg, ((i * 4) + 2) * Pg));
        }
    }

    [Benchmark(Description = "SentryFsutil/CachedMapInternal")]
    public ulong CachedMapInternal()
    {
        _cached.MapInternal(_fr, AccessType.ReadOnly, out BlockSeq ims);
        return ims.NumBytes;
    }
}
