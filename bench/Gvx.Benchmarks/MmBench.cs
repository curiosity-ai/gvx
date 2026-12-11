using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Usage;
using Gvx.Usermem;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using MemutilPkg = Gvx.Memutil.Memutil;
using PlatformContext = Gvx.Sentry.Platform.IContext;

namespace Gvx.Benchmarks;

// Twin of oracle/bench_mm_test.go: a memory manager on a memfd-backed
// MemoryFile and a platform whose address space does nothing.

[Config(typeof(PortConfig))]
public class MmBench
{
    internal sealed class NopPlatform : IPlatform
    {
        public bool SupportsAddressSpaceIO() => false;

        public bool DetectsCPUPreemption() => false;

        public bool HaveGlobalMemoryBarrier() => false;

        public ulong MapUnit() => 0;

        public Addr MinUserAddress() => 0x10000;

        public Addr MaxUserAddress() => 0x7fffffff0000;

        public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
        {
            addressSpace = new NopAddressSpace();
            return null;
        }

        public PlatformContext NewContext(IContext ctx) => throw new NotSupportedException();

        public Exception? PreemptCPU(int cpu) => throw new NotSupportedException();

        public Exception? PreemptAllCPUs() => throw new NotSupportedException();

        public Exception? GlobalMemoryBarrier() => throw new NotSupportedException();

        public ISeccompInfo SeccompInfo() => throw new NotSupportedException();

        public long ConcurrencyCount() => 1;

        public bool HasCPUNumbers() => false;

        public long NumCPUs() => 1;
    }

    internal sealed class NopAddressSpace : IAddressSpace
    {
        public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit) => null;

        public void Unmap(Addr addr, ulong length)
        {
        }

        public void Release()
        {
        }

        public void PreFork()
        {
        }

        public void PostFork()
        {
        }

        public Exception? PrepareForPtrace(IContext ctx, IMemoryManager mm) => null;

        public Exception? UserModifiedGS(IContext ctx, IMemoryManager mm) => null;

        public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

        public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

        public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

        public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

        public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

        public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
    }

    /// <summary>A context with credentials and default limits.</summary>
    internal sealed class Ctx(SysvIpcBench.BenchCtx inner, LimitSet limits) : IContext
    {
        private static readonly object s_limitsKey = LimitsPkg.CtxLimits;

        public object? Value(object key) => ReferenceEquals(key, s_limitsKey) ? limits : inner.Value(key);

        public void Interrupt() => inner.Interrupt();

        public bool Interrupted() => inner.Interrupted();

        public bool Killed() => false;

        public bool BlockOn(Gvx.Waiter.IWaitable w, Gvx.Waiter.EventMask mask) => inner.BlockOn(w, mask);

        public Errno Block(Gvx.Sync.Notification c) => inner.Block(c);

        public Errno BlockWithTimeout(Gvx.Sync.Notification c, bool haveTimeout, long timeoutNs, out long remainingNs) =>
            inner.BlockWithTimeout(c, haveTimeout, timeoutNs, out remainingNs);

        public bool BlockWithTimeoutOn(Gvx.Waiter.IWaitable w, Gvx.Waiter.EventMask mask, long timeoutNs, out long remainingNs) =>
            inner.BlockWithTimeoutOn(w, mask, timeoutNs, out remainingNs);

        public void UninterruptibleSleepStart() => inner.UninterruptibleSleepStart();

        public void UninterruptibleSleepFinish() => inner.UninterruptibleSleepFinish();
    }

    private MemoryFile _mf = null!;
    private MemoryManager _mm = null!;
    private Ctx _ctx = null!;
    private Addr _addr;
    private readonly byte[] _buf = new byte[4096];
    private MMapOpts _opts = null!;
    private MMapOpts _popOpts = null!;

    /// <summary>
    /// Returns a memory manager with a 64-page private anonymous vma whose
    /// pages all have pmas.
    /// </summary>
    internal static (MemoryFile Mf, MemoryManager Mm, Ctx Ctx, Addr Addr) NewSetup()
    {
        MemutilPkg.CreateMemFD("mm-bench", 0, out long fd);
        if (MemoryFile.NewMemoryFile(fd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = MemoryLocked.NewMemoryLocked(),
        }, out MemoryFile? mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile");
        }
        var ctx = new Ctx(SysvIpcBench.BenchCtx.New(), new LimitSet());
        if (MemoryManager.NewMemoryManager(new NopPlatform(), mf!, out MemoryManager? mm) is not null)
        {
            throw new InvalidOperationException("NewMemoryManager");
        }
        mm!.SetLayoutForTest(new MmapLayout(0x10000, 0x7fffffff0000, 0x2aaaaaaab000, 0x7f0000000000, MmapDirection.MmapTopDown, 1));
        if (mm.MMap(ctx, new MMapOpts
        {
            Length = 64 * HostArch.PageSize,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
            Private = true,
        }, out Addr addr) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("MMap");
        }
        if (mm.EnsurePMAsExist(ctx, addr, 64 * (long)HostArch.PageSize, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("EnsurePMAsExist");
        }
        return (mf!, mm, ctx, addr);
    }

    [GlobalSetup]
    public void Setup()
    {
        (_mf, _mm, _ctx, _addr) = NewSetup();
        // PROT_NONE: mmap does not populate, so the benchmark measures the
        // vma path rather than MemoryFile allocation and release.
        _opts = new MMapOpts
        {
            Length = 16 * HostArch.PageSize,
            Perms = AccessType.NoAccess,
            MaxPerms = AccessType.AnyAccess,
            Private = true,
        };
        // Populated read-write pages: mmap allocates from the MemoryFile and
        // munmap frees the pages to the releaser.
        _popOpts = new MMapOpts
        {
            Length = 16 * HostArch.PageSize,
            Perms = AccessType.ReadWrite,
            MaxPerms = AccessType.AnyAccess,
            Private = true,
            PlatformEffect = MMapPlatformEffect.PlatformEffectPopulate,
        };
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _mm.DecUsers(_ctx);
        _mf.Destroy();
    }

    [Benchmark(Description = "Mm/FaultExisting")]
    public void FaultExisting()
    {
        for (int i = 0; i < 64; i++)
        {
            if (_mm.HandleUserFault(_ctx, _addr + (ulong)i * HostArch.PageSize, AccessType.WriteOnly, default) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("fault");
            }
        }
    }

    [Benchmark(Description = "Mm/CopyIn4K")]
    public int CopyIn4K()
    {
        if (_mm.CopyIn(_ctx, _addr + 0x800UL, _buf, default, out int n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("copyin");
        }
        return n;
    }

    [Benchmark(Description = "Mm/CopyOut4K")]
    public int CopyOut4K()
    {
        if (_mm.CopyOut(_ctx, _addr + 0x800UL, _buf, default, out int n) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("copyout");
        }
        return n;
    }

    [Benchmark(Description = "Mm/MMapMUnmap")]
    public void MMapMUnmap()
    {
        if (_mm.MMap(_ctx, _opts, out Addr addr) != Errno.NOERRNO || _mm.MUnmap(_ctx, addr, _opts.Length) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
    }

    [Benchmark(Description = "Mm/MMapPopulateMUnmap")]
    public void MMapPopulateMUnmap()
    {
        if (_mm.MMap(_ctx, _popOpts, out Addr addr) != Errno.NOERRNO || _mm.MUnmap(_ctx, addr, _popOpts.Length) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("mmap");
        }
    }
}
