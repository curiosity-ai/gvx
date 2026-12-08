// Port of pkg/sentry/platform/hvf/vm_darwin.go, regions.go, and
// kernel_darwin_arm64.go: the process-wide VM, its slab allocator of 4 KiB
// table pages, the Stage-2 region map, and the TTBR1 kernel tree.
//
// Go maps slabs with unix.Mmap; the port allocates them with HostBuffer at
// 16 KiB alignment, which hv_vm_map also accepts, so the logic above the
// Stage-2 backend runs on every host.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Hvf;

public static partial class Hvf
{
    internal const ulong HostPageMask = HostPageSize - 1;
    internal const int SlabPagesPerHost = (int)(HostPageSize / PageSize4K);

    // Guest physical layout: slab blocks below hostBaseIPA, Sentry memory above.
    internal const ulong SlabBaseIPA = 0x1_0000_0000;
    internal const ulong HostBaseIPA = 0x2_0000_0000;

    /// <summary>Idle cached private copies of immutable files kept in Stage-2 (defaultMaxIdleCopyBytes).</summary>
    internal const ulong DefaultMaxIdleCopyBytes = 64 << 20;

    internal static readonly Exception ErrPlatformClosed = new("hvf: platform closed");
    internal static readonly Exception ErrHostBlockRejected = new("hvf: hv_vm_map rejected the host memory");
    internal static readonly Exception ErrIPAExhausted = new("hvf: guest physical address space exhausted");
    internal static readonly Exception ErrPageTableReleased = new("hvf: page table released");
    internal static readonly Exception ErrNoAddressSpace = new("hvf: the memory manager has no hvf address space");
    internal static readonly Exception ErrUnsupportedOS = new("hvf: Hypervisor.framework is only available on darwin");
    internal static readonly Exception ErrInterruptedWait = new("hvf: interrupted while waiting for a vCPU");

    /// <summary>A region map over a Stage-2 backend (newRegionMapWithIdleLimit).</summary>
    internal static RegionMap NewRegionMap(IStage2Backend be, ulong granule, ulong @base, ulong limit, ulong maxIdleCopyBytes = DefaultMaxIdleCopyBytes) =>
        new(be, new RegionMapConfig
        {
            Granule = granule,
            Base = @base,
            Limit = limit,
            MaxIdleCopyBytes = maxIdleCopyBytes,
            LogPrefix = "hvf",
            ErrClosed = ErrPlatformClosed,
            ErrExhausted = ErrIPAExhausted,
            ErrRejected = ErrHostBlockRejected,
        });
}

/// <summary>The Stage-2 backend of a real VM (hvBackend).</summary>
[SupportedOSPlatform("macos")]
internal sealed class HvBackend : IStage2Backend
{
    public Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable) =>
        HvCalls.VMMap((nint)host, gpa, size, Hvf.HvMemoryRead | Hvf.HvMemoryWrite | Hvf.HvMemoryExec);

    public Exception? UnmapGPA(ulong gpa, ulong size) => HvCalls.VMUnmap(gpa, size);

    /// <summary>HV_ERROR, which hv_vm_map returns for memory of read-only file descriptors (refusedMemory).</summary>
    public bool RefusedMemory(Exception err) => Hvf.HvCode(err, out uint code) && code == Hvf.HvErrGeneral;

    public Exception? AllocCopy(ulong size, out HostBuffer? mem)
    {
        mem = HostBuffer.Allocate(size, Hvf.HostPageSize);
        return null;
    }

    public Exception? FreeCopy(HostBuffer mem)
    {
        mem.Dispose();
        return null;
    }
}

/// <summary>The CommPage of one vCPU slot (kernelComm).</summary>
internal sealed class KernelComm(nint page, ulong ipa, ulong va)
{
    internal readonly nint Page = page;
    internal readonly ulong IPA = ipa;
    internal readonly ulong VA = va;

    internal ref HvfCommPageData View => ref HostMemory.Ref<HvfCommPageData>(Page);
}

/// <summary>The immutable TTBR1 mapping set (kernelMap).</summary>
internal sealed class KernelMap
{
    internal GuestPageTables? PT;
    internal GuestTableAlloc? Alloc;
    internal KernelComm[] Comm = [];

    internal ulong Ttbr1() => PT!.Ttbr1();

    /// <summary>Maps one global EL1-only page; code is read-only and executable (mapPage).</summary>
    internal void MapPage(ulong va, ulong ipa, bool code)
    {
        AccessType at = code ? new AccessType(true, false, true) : AccessType.ReadWrite;
        PT!.Map(va, Hvf.PageSize4K, at, true, false, ipa);
    }
}

/// <summary>One Hypervisor.framework VM from hv_vm_create to hv_vm_destroy (vmState).</summary>
internal sealed partial class VmState : IPagePool
{
    /// <summary>The exclusive end of the guest physical address space.</summary>
    internal readonly ulong MaxIPA;

    internal readonly Lock Mu = new();
    private bool _closed;

    // Slab allocator for 4 KiB table pages.
    private readonly List<(HostBuffer Mem, ulong IPA)> _slabs = [];
    private HostBuffer? _slabCur;
    private ulong _slabCurIPA;
    private int _slabUsed;
    private ulong _nextSlabIPA;
    private readonly List<(nint Page, ulong IPA)> _freePages = [];
    private int _pagesInUse;

    internal IStage2Backend Stage2;
    internal readonly RegionMap Regions;

    internal readonly KernelMap Kernel = new();
    internal readonly WorkerPool Pool;

    /// <summary>The ID registers of a vCPU with the default configuration.</summary>
    internal IDRegisters FeatureIDs;

    private long _icGen;
    private long _icFlushed;

    // Address spaces that still use slab memory.
    private int _users;
    private bool _destroyed;

    private VmState(IStage2Backend be, uint bits)
    {
        MaxIPA = 1UL << (int)bits;
        _nextSlabIPA = Hvf.SlabBaseIPA;
        Stage2 = be;
        Regions = Hvf.NewRegionMap(be, Hvf.HostPageSize, Hvf.HostBaseIPA, MaxIPA);
        Pool = new WorkerPool();
    }

    /// <summary>A VM state without kernel tables or workers, for tests of the counter logic.</summary>
    internal static VmState NewForTest(IStage2Backend be, uint bits) => new(be, bits);

    /// <summary>Builds the VM state over a backend; tests pass one that counts calls (newVMStateOn).</summary>
    internal static Exception? NewOn(IStage2Backend be, uint bits, int maxVCPUs, out VmState? v)
    {
        v = null;
        if (Hvf.HostBaseIPA >= 1UL << (int)bits)
        {
            return new Exception($"hvf: guest physical address space of {bits} bits is too small");
        }
        VmState vm = new(be, bits);
        int slots = Math.Min(maxVCPUs, Hvf.KernelCommPages);
        if (slots < 1)
        {
            return new Exception($"hvf: the VM allows {maxVCPUs} vCPUs");
        }
        if (vm.InitKernel(slots) is { } err)
        {
            vm.ReleaseSlabs();
            return err;
        }
        vm.Pool.Init(vm, slots);
        v = vm;
        return null;
    }

    /// <summary>Builds the TTBR1 tree with one CommPage per slot (initKernel).</summary>
    private Exception? InitKernel(int slots)
    {
        GuestTableAlloc alloc = new(this, arm64: true);
        if (alloc.Reserve(Hvf.KernelTablePagesCount) is { } err)
        {
            alloc.Drain();
            return err;
        }
        Kernel.Alloc = alloc;
        Kernel.PT = GuestPageTables.New(alloc);
        Kernel.Comm = new KernelComm[slots];

        if (AllocPage(out nint vecPage, out ulong vecIPA) is { } verr)
        {
            return verr;
        }
        Hvf.BuildVectorPage().CopyTo(HostMemory.Span(vecPage, (int)Hvf.PageSize4K));
        Kernel.MapPage(Hvf.KernelVectorVA, vecIPA, true);
        for (int i = 0; i < slots; i++)
        {
            if (AllocPage(out nint page, out ulong ipa) is { } perr)
            {
                return perr;
            }
            ulong va = Hvf.KernelCommBaseVA + (ulong)i * Hvf.KernelCommStride;
            Kernel.MapPage(va, ipa, false);
            Kernel.Comm[i] = new KernelComm(page, ipa, va);
        }
        Kernel.PT.MarkReadOnlyShared();
        return null;
    }

    internal GuestPageTables KernelTables() => Kernel.PT!;

    /// <summary>Registers an address space that uses slab memory (retain).</summary>
    internal Exception? Retain()
    {
        lock (Mu)
        {
            if (_closed)
            {
                return Hvf.ErrPlatformClosed;
            }
            _users++;
            return null;
        }
    }

    /// <summary>Unregisters an address space; frees slabs when the VM is gone and no user remains (release).</summary>
    internal void Release()
    {
        lock (Mu)
        {
            _users--;
            if (_users == 0 && _destroyed)
            {
                ReleaseSlabsLocked();
            }
        }
    }

    private void ReleaseSlabs()
    {
        lock (Mu)
        {
            ReleaseSlabsLocked();
        }
    }

    private void ReleaseSlabsLocked()
    {
        foreach ((HostBuffer mem, _) in _slabs)
        {
            mem.Dispose();
        }
        _slabs.Clear();
        _slabCur = null;
        _freePages.Clear();
    }

    public Exception? AllocPage(out nint page, out ulong gpa)
    {
        lock (Mu)
        {
            page = 0;
            gpa = 0;
            if (_closed)
            {
                return Hvf.ErrPlatformClosed;
            }
            if (_freePages.Count > 0)
            {
                (page, gpa) = _freePages[^1];
                _freePages.RemoveAt(_freePages.Count - 1);
                HostMemory.Span(page, (int)Hvf.PageSize4K).Clear();
                _pagesInUse++;
                return null;
            }
            if (_slabCur is null || _slabUsed == Hvf.SlabPagesPerHost)
            {
                if (NewSlabLocked() is { } err)
                {
                    return err;
                }
            }
            ulong off = (ulong)_slabUsed * Hvf.PageSize4K;
            _slabUsed++;
            _pagesInUse++;
            page = _slabCur!.Address + (nint)off;
            gpa = _slabCurIPA + off;
            return null;
        }
    }

    /// <summary>Maps one more 16 KiB slab block into Stage-2 (newSlabLocked).</summary>
    private Exception? NewSlabLocked()
    {
        if (_nextSlabIPA + Hvf.HostPageSize > Hvf.HostBaseIPA)
        {
            return new Exception("hvf: slab guest physical range exhausted");
        }
        HostBuffer mem = HostBuffer.Allocate(Hvf.HostPageSize, Hvf.HostPageSize);
        ulong ipa = _nextSlabIPA;
        if (Stage2.MapHost((ulong)mem.Address, ipa, Hvf.HostPageSize, true) is { } err)
        {
            mem.Dispose();
            return err;
        }
        _nextSlabIPA += Hvf.HostPageSize;
        _slabs.Add((mem, ipa));
        _slabCur = mem;
        _slabCurIPA = ipa;
        _slabUsed = 0;
        return null;
    }

    public void FreePage(nint page, ulong gpa)
    {
        lock (Mu)
        {
            _pagesInUse--;
            if (_destroyed)
            {
                return;
            }
            _freePages.Add((page, gpa));
        }
    }

    /// <summary>Slab usage for leak tests (slabStats).</summary>
    internal (int Blocks, int PagesInUse) SlabStats()
    {
        lock (Mu)
        {
            return (_slabs.Count, _pagesInUse);
        }
    }

    internal ulong ICGen => (ulong)Interlocked.Read(ref _icGen);

    internal ulong ICFlushed => (ulong)Interlocked.Read(ref _icFlushed);

    internal void BumpICGen() => Interlocked.Increment(ref _icGen);

    /// <summary>Records that an IC IALLUIS covering gen completed (noteICFlushed).</summary>
    internal void NoteICFlushed(ulong gen)
    {
        while (true)
        {
            long cur = Interlocked.Read(ref _icFlushed);
            if (gen <= (ulong)cur)
            {
                return;
            }
            if (Interlocked.CompareExchange(ref _icFlushed, (long)gen, cur) == cur)
            {
                return;
            }
        }
    }

    internal Exception? ResolveMemoryPinned(RegionUser u, IFile f, BlockSeq bs, bool write, out List<GPARun>? segs) =>
        Regions.ResolvePinned(u, f, bs, write, out segs);

    internal void FinishPin(ReadOnlySpan<GPARun> runs, List<Region>? acquired, List<Region>? dropped) =>
        Regions.FinishPin(runs, acquired, dropped);

    internal void ReleaseRegions(List<Region>? dropped) => Regions.ReleaseRegions(dropped);

    internal void ReleaseMemory(RegionUser u) => Regions.Release(u);

    /// <summary>Marks the VM closed and frees resources after destroy; destroy runs the framework call (shutdown).</summary>
    internal Exception? Shutdown(Func<Exception?> destroy)
    {
        lock (Mu)
        {
            _closed = true;
        }
        Regions.MarkClosed();
        if (Pool.Stop() is { } err)
        {
            return err;
        }
        if (destroy() is { } derr)
        {
            return derr;
        }
        Regions.FreeAfterDestroy();
        lock (Mu)
        {
            _destroyed = true;
            if (_users == 0)
            {
                ReleaseSlabsLocked();
            }
        }
        return null;
    }

    /// <summary>The vCPU limit (concurrency).</summary>
    internal int Concurrency() => Pool.Limit();

    /// <summary>Returns after every vCPU that ran guest code has left the guest once (memoryBarrier).</summary>
    internal void MemoryBarrier() => Pool.MemoryBarrier();

    /// <summary>Returns when no vCPU translates through a descriptor valid before the call (quiesce).</summary>
    internal void Quiesce(Stage1Tables pt) => Pool.Quiesce(pt);

    /// <summary>Frees a page table after no vCPU can run it (retire).</summary>
    internal void Retire(Stage1Tables pt)
    {
        pt.MarkDead();
        Pool.Quiesce(pt);
        pt.Release();
    }
}

public static partial class Hvf
{
    /// <summary>The table pages of the kernel tree (kernelTablePages).</summary>
    internal const int KernelTablePagesCount = HV.KernelTablePages;
}
