// Port of pkg/sentry/platform/hvf/stage1.go, stage1_arm64.go, and
// address_space.go: the Stage-1 tables of one address space and the
// platform.AddressSpace over them.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Hvf;

/// <summary>The Stage-1 tree of one address space below TTBR0_EL1 (stage1Tables).</summary>
internal sealed class Stage1Tables
{
    private static long s_nextID;

    internal readonly ulong ID;
    private readonly Lock _mu = new();
    internal readonly GuestPageTables PT;
    internal readonly GuestTableAlloc Alloc;
    private bool _released;

    private long _tlbGen;
    private readonly VmICGen _icGen;
    private int _dead;

    private Stage1Tables(GuestPageTables pt, GuestTableAlloc alloc, VmICGen icGen)
    {
        ID = (ulong)Interlocked.Increment(ref s_nextID);
        PT = pt;
        Alloc = alloc;
        _icGen = icGen;
    }

    internal ulong TlbGen => (ulong)Interlocked.Read(ref _tlbGen);

    internal bool Dead => Volatile.Read(ref _dead) != 0;

    /// <summary>
    /// Creates a tree (newStage1Tables). Executable mappings increment the
    /// shared icGen before tlbGen, so a vCPU that sees the new tlbGen sees the
    /// new icGen too.
    /// </summary>
    internal static Exception? New(IPagePool pages, GuestPageTables kernel, VmICGen? icGen, out Stage1Tables? s)
    {
        s = null;
        GuestTableAlloc alloc = new(pages, arm64: true);
        if (alloc.Reserve(2) is { } err)
        {
            alloc.Drain();
            return err;
        }
        s = new Stage1Tables(GuestPageTables.NewWithUpper(alloc, kernel, Hvf.UserUpperStart), alloc, icGen ?? new VmICGen(null));
        return null;
    }

    /// <summary>The TTBR0_EL1 value with ASID zero (RootIPA).</summary>
    internal ulong RootIPA() => PT.Root();

    internal (ulong Tlb, ulong IC) Generations() => (TlbGen, _icGen.Value);

    internal Exception? MapRange(ulong va, ulong ipa, ulong length, AccessType at, out bool invalidated)
    {
        invalidated = false;
        lock (_mu)
        {
            if (_released)
            {
                return Hvf.ErrPageTableReleased;
            }
            if (Alloc.Reserve(HV.ReserveForMap(length / Hvf.PageSize4K)) is { } err)
            {
                return err;
            }
            bool replaced = PT.Map(va, length, at, false, true, ipa);
            if (at.Execute)
            {
                // Advance icGen before tlbGen (see New).
                _icGen.Bump();
            }
            invalidated = NoteChange(replaced);
            return null;
        }
    }

    internal bool UnmapRange(ulong va, ulong length)
    {
        lock (_mu)
        {
            if (_released || length == 0)
            {
                return false;
            }
            _ = Alloc.Reserve(HV.SplitReserve);
            return NoteChange(PT.Unmap(va, length));
        }
    }

    private bool NoteChange(bool changed)
    {
        if (changed || Alloc.Quarantined() > 0)
        {
            Interlocked.Increment(ref _tlbGen);
            return true;
        }
        return false;
    }

    internal void Recycle()
    {
        lock (_mu)
        {
            Alloc.Recycle();
        }
    }

    internal void MarkDead()
    {
        Volatile.Write(ref _dead, 1);
        Interlocked.Increment(ref _tlbGen);
    }

    internal void Release()
    {
        lock (_mu)
        {
            if (_released)
            {
                return;
            }
            _released = true;
            Alloc.Drain();
        }
    }
}

/// <summary>The VM-wide executable-code generation counter, or a private one (icGen).</summary>
internal sealed class VmICGen(VmState? vm)
{
    private long _own;

    internal ulong Value => vm is not null ? vm.ICGen : (ulong)Interlocked.Read(ref _own);

    internal void Bump()
    {
        if (vm is not null)
        {
            vm.BumpICGen();
        }
        else
        {
            Interlocked.Increment(ref _own);
        }
    }
}

/// <summary>
/// The platform.AddressSpace of the VM (AddressSpace). Stage-1 maps 4 KiB
/// pages with exact permissions over whole host ranges; Stage-2 regions of a
/// memory file stay mapped after Unmap.
/// </summary>
internal sealed class HvfAddressSpace : IAddressSpace
{
    internal readonly VmState VM;
    internal readonly Stage1Tables PT;
    private readonly Lock _mu = new();
    internal readonly RegionUser Regions = new();
    private bool _released;

    private HvfAddressSpace(VmState vm, Stage1Tables pt)
    {
        VM = vm;
        PT = pt;
    }

    internal static Exception? New(VmState vm, out HvfAddressSpace? @as)
    {
        @as = null;
        if (vm.Retain() is { } err)
        {
            return err;
        }
        if (Stage1Tables.New(vm, vm.KernelTables(), new VmICGen(vm), out Stage1Tables? pt) is { } serr)
        {
            vm.Release();
            return serr;
        }
        @as = new HvfAddressSpace(vm, pt!);
        return null;
    }

    /// <summary>Stops every vCPU with a stale translation, then recycles freed tables (settle).</summary>
    private void Settle()
    {
        VM.Quiesce(PT);
        PT.Recycle();
    }

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        ulong length = fr.Length();
        ulong end = addr.Value + length;
        if ((addr.Value & Hvf.PageMask4K) != 0 || (fr.Start & Hvf.PageMask4K) != 0 || (fr.End & Hvf.PageMask4K) != 0 || length == 0 ||
            !at.Any() || end < addr.Value || end > Hvf.MaxUserAddress)
        {
            return new SegmentationFault(addr);
        }
        Errno e = f.MapInternal(fr, new AccessType(true, at.Write, false), out BlockSeq bs);
        if (e != Errno.NOERRNO)
        {
            return new LinuxErrorException(e);
        }
        if (bs.NumBytes != length)
        {
            return new SegmentationFault(addr);
        }

        lock (_mu)
        {
            if (_released)
            {
                return new SegmentationFault(addr);
            }
            if (VM.ResolveMemoryPinned(Regions, f, bs, at.Write, out List<GPARun>? segs) is { } rerr)
            {
                return rerr;
            }
            List<Region>? acquired = null, dropped = null;
            bool invalidated = false;
            // A replaced mapping can leave a stale translation in a running
            // vCPU, so MapFile waits for those vCPUs even when it fails, and
            // only then lets finishPin free regions.
            try
            {
                ulong va = addr.Value;
                if (segs is not null)
                {
                    foreach (GPARun s in segs)
                    {
                        Exception? merr = PT.MapRange(va, s.GPA, s.Size, at, out bool inv);
                        invalidated = invalidated || inv;
                        if (merr is not null)
                        {
                            if (PT.UnmapRange(addr.Value, length))
                            {
                                invalidated = true;
                            }
                            dropped = Regions.ClearRange(addr.Value, end);
                            return merr;
                        }
                        va += s.Size;
                    }
                }
                Regions.RecordRuns(addr.Value, segs is null ? [] : CollectionsMarshal.AsSpan(segs), out acquired, out dropped);
                return null;
            }
            finally
            {
                if (invalidated)
                {
                    Settle();
                }
                VM.FinishPin(segs is null ? [] : CollectionsMarshal.AsSpan(segs), acquired, dropped);
            }
        }
    }

    public void Unmap(Addr addr, ulong length)
    {
        lock (_mu)
        {
            ulong start = addr.Value & ~Hvf.PageMask4K;
            ulong end = (addr.Value + length + Hvf.PageMask4K) & ~Hvf.PageMask4K;
            if (end < start || end > Hvf.MaxUserAddress)
            {
                end = Hvf.MaxUserAddress;
            }
            if (start >= end)
            {
                return;
            }
            if (PT.UnmapRange(start, end - start))
            {
                Settle();
            }
            // No vCPU translates the range now, so a region that only this
            // range named can leave Stage-2.
            VM.ReleaseRegions(Regions.ClearRange(start, end));
        }
    }

    public void Release()
    {
        lock (_mu)
        {
            if (_released)
            {
                return;
            }
            _released = true;
        }
        VM.Retire(PT);
        VM.ReleaseMemory(Regions);
        VM.Release();
    }

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) =>
        NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
}
