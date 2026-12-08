using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Shm;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using FileMode = Gvx.Abi.FileMode;
using MemutilPkg = Gvx.Memutil.Memutil;
using PgallocCtx = Gvx.Sentry.Pgalloc.ContextID;
using ShmCtx = Gvx.Sentry.Kernel.Shm.ContextID;
using ShmRegistry = Gvx.Sentry.Kernel.Shm.Registry;
using ShmSeg = Gvx.Sentry.Kernel.Shm.Shm;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_shm_test.go. Each op runs 1024 times per invocation,
// as in Go.

[Config(typeof(PortConfig))]
public class ShmBench
{
    private MemoryFile _mf = null!;
    private ExtraCtx _ctx = null!;
    private ShmRegistry _reg = null!;
    private int _id;

    private sealed class ExtraCtx(SysvIpcBench.BenchCtx inner, MemoryFile mf) : IContext
    {
        private static readonly object s_mfKey = PgallocCtx.CtxMemoryFile;
        private static readonly object s_devKey = ShmCtx.CtxDeviceID;
        private static readonly object s_dev = 1u;

        public SysvIpcBench.BenchCtx Inner => inner;

        public object? Value(object key) =>
            key.Equals(s_mfKey) ? mf : key.Equals(s_devKey) ? s_dev : inner.Value(key);

        public void Interrupt() => inner.Interrupt();

        public bool Interrupted() => inner.Interrupted();

        public bool Killed() => inner.Killed();

        public bool BlockOn(Gvx.Waiter.IWaitable w, Gvx.Waiter.EventMask mask) => inner.BlockOn(w, mask);

        public Errno Block(Gvx.Sync.Notification c) => inner.Block(c);

        public Errno BlockWithTimeout(Gvx.Sync.Notification c, bool haveTimeout, long timeoutNs, out long remainingNs) =>
            inner.BlockWithTimeout(c, haveTimeout, timeoutNs, out remainingNs);

        public bool BlockWithTimeoutOn(Gvx.Waiter.IWaitable w, Gvx.Waiter.EventMask mask, long timeoutNs, out long remainingNs) =>
            inner.BlockWithTimeoutOn(w, mask, timeoutNs, out remainingNs);

        public void UninterruptibleSleepStart() => inner.UninterruptibleSleepStart();

        public void UninterruptibleSleepFinish() => inner.UninterruptibleSleepFinish();
    }

    [GlobalSetup]
    public void Setup()
    {
        MemutilPkg.CreateMemFD("shm-bench", 0, out long fd);
        if (MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = MemoryLocked.NewMemoryLocked(),
        }, out MemoryFile? mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile");
        }
        _mf = mf!;
        _ctx = new ExtraCtx(SysvIpcBench.BenchCtx.New(), _mf);
        _reg = new ShmRegistry(_ctx.Inner.Creds.UserNamespace);
        if (_reg.FindOrCreate(_ctx, 1, 5, 8192, (FileMode)0x180, false, true, false, out ShmSeg? s) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("shmget");
        }
        _id = s!.ID();
    }

    [GlobalCleanup]
    public void Cleanup() => _mf.Destroy();

    [Benchmark(Description = "Shm/FindStatDecRef")]
    public ulong FindStatDecRef()
    {
        ulong n = 0;
        for (int i = 0; i < 1024; i++)
        {
            ShmSeg f = _reg.FindByID(_id)!;
            if (f.IPCStat(_ctx, out ShmidDS ds) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("stat");
            }
            f.Translate(_ctx, new MappableRange(0, 4096), new MappableRange(0, 8192), AccessType.ReadOnly, out Translation[] ts, out _);
            n += ds.ShmSegsz + (ulong)ts.Length;
            f.DecRef(_ctx);
        }
        return n;
    }
}
