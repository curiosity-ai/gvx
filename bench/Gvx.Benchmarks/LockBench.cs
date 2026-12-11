using BenchmarkDotNet.Attributes;
using Gvx.Sentry.Fsimpl;
using Gvx.Segment;

namespace Gvx.Benchmarks;

// Twins of oracle/bench_lock_test.go. Each op runs 1024 times per
// invocation, as in Go. Owners are boxed once, as Go's small-int interface
// values do not allocate.

[Config(typeof(PortConfig))]
public class LockBench
{
    private const int Ops = 1024;

    private static readonly object[] s_uids = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9];

    private readonly NoTask _ctx = new();
    private readonly Locks _write = new();
    private readonly Locks _shared = new();
    private readonly Locks _test = new();
    private ulong _sink;

    [GlobalSetup]
    public void Setup()
    {
        for (int u = 0; u < 4; u++)
        {
            _shared.LockRegion(_ctx, s_uids[u], u, LockType.ReadLock, new Range<ulong>((ulong)u * 100, ((ulong)u * 100) + 250), block: false);
        }
        _test.LockRegion(_ctx, s_uids[1], 1, LockType.WriteLock, new Range<ulong>(100, 200), block: false);
    }

    [Benchmark(Description = "Lock/WriteLockUnlock")]
    public void WriteLockUnlock()
    {
        var r = new Range<ulong>(0, 4096);
        object uid = s_uids[1];
        for (int i = 0; i < Ops; i++)
        {
            _write.LockRegion(_ctx, uid, 1, LockType.WriteLock, r, block: false);
            _write.UnlockRegion(uid, r);
        }
    }

    [Benchmark(Description = "Lock/SharedReaders")]
    public void SharedReaders()
    {
        var r = new Range<ulong>(50, 400);
        object uid = s_uids[9];
        for (int i = 0; i < Ops; i++)
        {
            _shared.LockRegion(_ctx, uid, 9, LockType.ReadLock, r, block: false);
            _shared.UnlockRegion(uid, r);
        }
    }

    [Benchmark(Description = "Lock/TestConflict")]
    public ulong TestConflict()
    {
        var r = new Range<ulong>(0, Gvx.Sentry.Fsimpl.Lock.LockEOF);
        object uid = s_uids[2];
        for (int i = 0; i < Ops; i++)
        {
            _sink += (ulong)_test.TestRegion(uid, LockType.ReadLock, r).PID;
        }
        return _sink;
    }
}
