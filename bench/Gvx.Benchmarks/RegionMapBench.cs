using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_hvregions_test.go. Each op runs 1024 times per
// invocation against a backend that accepts every call. The port fills a
// caller-owned run list where Go returns a new slice.

[Config(typeof(PortConfig))]
public class RegionMapBench
{
    private const int Ops = 1024;

    private sealed class Backend : IStage2Backend
    {
        public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable) => null;

        public Exception? UnmapGPA(ulong gpa, ulong size) => null;

        public bool RefusedMemory(Exception err) => false;

        public Exception? AllocCopy(ulong size, out HostBuffer? mem)
        {
            mem = null;
            return null;
        }

        public Exception? FreeCopy(HostBuffer mem) => null;
    }

    private sealed class File : IFile
    {
        public void IncRef(FileRange fr, uint memCgID) => throw new NotImplementedException();

        public void DecRef(FileRange fr) => throw new NotImplementedException();

        public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => throw new NotImplementedException();

        public MemoryType MemoryType() => throw new NotImplementedException();

        public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => throw new NotImplementedException();

        public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => throw new NotImplementedException();

        public Errno DataFD(FileRange fr, out long fd) => throw new NotImplementedException();

        public long FD() => throw new NotImplementedException();
    }

    private static RegionMap NewMap() => new(new Backend(), new RegionMapConfig
    {
        Granule = 4096,
        Base = 0x1_4000_0000,
        Limit = 0x1_4000_0000 + (1UL << 30),
        SeparateReadOnly = true,
    });

    private RegionMap _lookup = null!;
    private readonly File _lookupFile = new();
    private readonly RegionUser _lookupUser = new();
    private readonly HostBlock[] _lookupBlocks = new HostBlock[256];

    private RegionMap _churn = null!;
    private readonly File _churnFile = new();
    private readonly RegionUser _churnUser = new();
    private readonly HostBlock[] _churnBlocks = new HostBlock[64];

    private readonly List<GPARun> _runs = [];

    [GlobalSetup]
    public void Setup()
    {
        _lookup = NewMap();
        for (int i = 0; i < 256; i++)
        {
            ulong host = 0x7f00_0000_0000UL + ((ulong)i * 0x20000);
            if (_lookup.ResolveBlocks(_lookupUser, _lookupFile, [new HostBlock(host, 0x10000)], false, _runs) is { } err)
            {
                throw err;
            }
            _lookupBlocks[i] = new HostBlock(host + ((ulong)(i % 16) * 0x1000), 0x1000);
        }
        _churn = NewMap();
        for (int i = 0; i < 64; i++)
        {
            _churnBlocks[i] = new HostBlock(0x7f00_0000_0000UL + ((ulong)i * 0x3000), 0x1000);
        }
    }

    [Benchmark(Description = "RegionMap/Lookup")]
    public ulong Lookup()
    {
        ulong acc = 0;
        for (int i = 0; i < Ops; i++)
        {
            _lookup.ResolveBlocks(_lookupUser, _lookupFile, new ReadOnlySpan<HostBlock>(in _lookupBlocks[(i * 97) % 256]), false, _runs);
            acc += _runs[0].GPA;
        }
        return acc;
    }

    [Benchmark(Description = "RegionMap/PinChurn")]
    public ulong PinChurn()
    {
        ulong acc = 0;
        for (int i = 0; i < Ops; i++)
        {
            ulong gva = 0x400000UL + ((ulong)(i % 64) * 0x1000);
            if (_churn.ResolvePinnedBlocks(_churnUser, _churnFile, new ReadOnlySpan<HostBlock>(in _churnBlocks[i % 64]), i % 3 == 0, _runs) is { } err)
            {
                throw err;
            }
            ReadOnlySpan<GPARun> runs = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_runs);
            _churnUser.RecordRuns(gva, runs, out List<Region>? acq, out List<Region>? drop);
            _churn.FinishPin(runs, acq, drop);
            acc += runs[0].GPA;
            _churn.ReleaseRegions(_churnUser.ClearRange(gva, gva + 0x1000));
        }
        return acc;
    }
}
