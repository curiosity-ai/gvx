// Port of pkg/sentry/mm/vma.go, the vma type of mm.go, and the vma_set.go
// instantiation (Gvx.Segment.SegmentSet with VmaSetFunctions: minimum
// degree 8, gap tracking on).

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Segment;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using VmaGapIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.GapIterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

/// <summary>A virtual memory area (Go: mm.vma). Go copies it by value.</summary>
internal struct Vma
{
    /// <summary>The mapped object, or null for private anonymous memory.</summary>
    public IMappable? Mappable;

    /// <summary>The offset into Mappable of the vma start. Zero when Mappable is null.</summary>
    public ulong Off;

    public AccessType RealPerms;
    public AccessType EffectivePerms;
    public AccessType MaxPerms;
    public bool Private;
    public bool GrowsDown;
    public bool IsStack;
    public bool DontFork;
    public bool DontDump;
    public bool EagerForkCopy;
    public bool Sealed;
    public MLockMode MLockMode;
    public NumaPolicy NumaPolicy;
    public ulong NumaNodemask;

    /// <summary>The identity shown in /proc/[pid]/maps; the vma holds a reference.</summary>
    public IMappingIdentity? Id;

    /// <summary>Overrides the name from Id when not empty.</summary>
    public string Name;

    public NameMut NameMut;

    /// <summary>The start of the last faulting range, accessed atomically.</summary>
    public ulong LastFault;

    /// <summary>Returns a copy that reads LastFault atomically (Go: vma.copy).</summary>
    public Vma Copy()
    {
        Vma v = this;
        v.LastFault = Volatile.Read(ref LastFault);
        return v;
    }

    /// <summary>Reports whether Mappable may be written through this vma (Linux VM_SHARED).</summary>
    public readonly bool CanWriteMappableLocked() => !Private && MaxPerms.Write;

    /// <summary>Reports whether the vma is a private, writable, non-stack data segment.</summary>
    public readonly bool IsPrivateDataLocked() => RealPerms.Write && Private && !GrowsDown;
}

/// <summary>The segment set parameters of the vma set (Go: vmaSetFunctions).</summary>
internal readonly struct VmaSetFunctions : ISetFunctions<ulong, Vma>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static int MinDegree => 8;

    public static bool TrackGaps => true;

    public static void ClearValue(ref Vma vma)
    {
        vma.Mappable = null;
        vma.Id = null;
        vma.Name = "";
        Volatile.Write(ref vma.LastFault, 0);
    }

    public static bool Merge(Range<ulong> ar1, Vma vma1, Range<ulong> ar2, Vma vma2, out Vma merged)
    {
        if (vma1.Mappable != vma2.Mappable ||
            (vma1.Mappable is not null && vma1.Off + ar1.Length() != vma2.Off) ||
            vma1.RealPerms != vma2.RealPerms ||
            vma1.MaxPerms != vma2.MaxPerms ||
            vma1.Private != vma2.Private ||
            vma1.GrowsDown != vma2.GrowsDown ||
            vma1.IsStack != vma2.IsStack ||
            vma1.MLockMode != vma2.MLockMode ||
            vma1.NumaPolicy != vma2.NumaPolicy ||
            vma1.NumaNodemask != vma2.NumaNodemask ||
            vma1.DontFork != vma2.DontFork ||
            vma1.DontDump != vma2.DontDump ||
            vma1.EagerForkCopy != vma2.EagerForkCopy ||
            vma1.Sealed != vma2.Sealed ||
            vma1.Id != vma2.Id ||
            !string.Equals(vma1.Name, vma2.Name, StringComparison.Ordinal) ||
            vma1.NameMut != vma2.NameMut)
        {
            merged = default;
            return false;
        }

        // This is never the final reference, since vma1 holds one on the
        // same identity.
        vma2.Id?.DecRef(Context.Background());

        // Keep a non-zero lastFault of the existing vma (vma2).
        if (vma1.LastFault == 0)
        {
            vma1.LastFault = vma2.LastFault;
        }
        merged = vma1;
        return true;
    }

    public static void Split(Range<ulong> ar, Vma v, ulong split, out Vma v1, out Vma v2)
    {
        v1 = v;
        v2 = v;
        if (v2.Mappable is not null)
        {
            v2.Off += split - ar.Start;
        }
        v2.Id?.IncRef();
    }

    public static string FormatRange(Range<ulong> r) => new AddrRange(r.Start, r.End).ToString();
}

/// <summary>Helpers over vma iterators and address ranges.</summary>
internal static class VmaExtensions
{
    /// <summary>guardBytes, Linux's stack_guard_gap.</summary>
    internal static readonly ulong GuardBytes = 256 * HostArch.PageSize;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static AddrRange AR(this Range<ulong> r) => new(r.Start, r.End);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Range<ulong> R(this AddrRange ar) => new(ar.Start.Value, ar.End.Value);

    public static AddrRange AddrRange(this VmaIterator vseg) => vseg.Range.AR();

    public static AddrRange AddrRange(this VmaGapIterator vgap) => vgap.Range.AR();

    /// <summary>Preconditions: Mappable is not null and the vma contains addr.</summary>
    public static ulong MappableOffsetAt(this VmaIterator vseg, Addr addr) => vseg.ValueRef.Off + (addr.Value - vseg.Start);

    /// <summary>Preconditions: Mappable is not null.</summary>
    public static MappableRange MappableRange(this VmaIterator vseg) => vseg.MappableRangeOf(vseg.AddrRange());

    /// <summary>Preconditions: Mappable is not null and the vma contains ar.</summary>
    public static MappableRange MappableRangeOf(this VmaIterator vseg, AddrRange ar)
    {
        ulong off = vseg.ValueRef.Off;
        ulong vstart = vseg.Start;
        return new MappableRange(off + (ar.Start.Value - vstart), off + (ar.End.Value - vstart));
    }

    /// <summary>Preconditions: Mappable is not null and the vma maps mr.</summary>
    public static AddrRange AddrRangeOf(this VmaIterator vseg, MappableRange mr)
    {
        ulong off = vseg.ValueRef.Off;
        ulong vstart = vseg.Start;
        return new AddrRange(vstart + (mr.Start - off), vstart + (mr.End - off));
    }

    /// <summary>Returns LowerBoundSegment(addr) by scanning forward from vseg.</summary>
    public static VmaIterator SeekNextLowerBound(this VmaIterator vseg, Addr addr)
    {
        while (vseg.Ok && addr.Value >= vseg.End)
        {
            vseg = vseg.NextSegment();
        }
        return vseg;
    }

    /// <summary>The part of the gap where new vmas may go without Unmap or NoReplace.</summary>
    public static AddrRange AvailableRange(this VmaGapIterator vgap)
    {
        AddrRange ar = vgap.AddrRange();
        VmaIterator next = vgap.NextSegment();
        if (!next.Ok || !next.ValueRef.GrowsDown)
        {
            return ar;
        }
        // Exclude guard pages.
        if (ar.Length() < GuardBytes)
        {
            return new AddrRange(ar.Start, ar.Start);
        }
        return ar with { End = ar.End - GuardBytes };
    }
}

/// <summary>Options of findAvailableLocked (Go: findAvailableOpts).</summary>
internal struct FindAvailableOpts
{
    public IMappable? Mappable;
    public ulong Offset;
    public Addr Addr;
    public bool Fixed;
    public bool Unmap;
    public bool NoReplace;
    public bool GrowsDown;
    public bool Stack;
    public bool Map32Bit;
}

public sealed partial class MemoryManager
{
    // The bounds of MAP_32BIT mappings: Linux's MAP32_BASE and MAP32_MAX.
    private const ulong Map32Start = 0x40000000;
    private const ulong Map32End = 0x80000000;

    /// <summary>
    /// Creates a vma for opts. Dropped mapping identities are appended to
    /// droppedIDs; the caller drops them outside mappingMu.
    /// </summary>
    internal Errno CreateVMALocked(IContext ctx, MMapOpts opts, ref List<IMappingIdentity>? droppedIDs, out VmaIterator vseg, out AddrRange ar)
    {
        vseg = default;
        ar = default;
        if (opts.MaxPerms != opts.MaxPerms.Effective())
        {
            throw new InvalidOperationException($"Non-effective MaxPerms {opts.MaxPerms} cannot be enforced");
        }

        // Find a usable range.
        Errno err = FindAvailableLocked(opts.Length, new FindAvailableOpts
        {
            Mappable = opts.Mappable,
            Offset = opts.Offset,
            Addr = opts.Addr,
            Fixed = opts.Fixed,
            Unmap = opts.Unmap,
            NoReplace = opts.NoReplace,
            GrowsDown = opts.GrowsDown,
            Stack = opts.Stack,
            Map32Bit = opts.Map32Bit,
        }, out Addr addr);
        if (err != Errno.NOERRNO)
        {
            // Can't force without opts.Unmap and opts.Fixed.
            if (opts.Force && opts.Unmap && opts.Fixed)
            {
                addr = opts.Addr;
            }
            else
            {
                return err;
            }
        }
        AddrRange nar = addr.ToRange(opts.Length, out _);

        // Check against RLIMIT_AS.
        ulong newUsageAS = _usageAS + opts.Length;
        if (opts.Unmap)
        {
            newUsageAS -= _vmas.SpanRange(nar.R());
        }
        if (newUsageAS > Limit(ctx, LimitType.AS))
        {
            return Errno.ENOMEM;
        }

        if (opts.MLockMode != MLockMode.MLockNone)
        {
            // Check against RLIMIT_MEMLOCK.
            if (!AuthPkg.CredentialsFromContext(ctx).HasRootCapability(Linux.CAP_IPC_LOCK))
            {
                ulong mlockLimit = Limit(ctx, LimitType.MemoryLocked);
                if (mlockLimit == 0)
                {
                    return Errno.EPERM;
                }
                ulong newLockedAS = _lockedAS + opts.Length;
                if (opts.Unmap)
                {
                    newLockedAS -= MlockedBytesRangeLocked(nar);
                }
                if (newLockedAS > mlockLimit)
                {
                    return Errno.EAGAIN;
                }
            }
        }

        // Remove overwritten mappings, as Linux's mmap_region() does.
        VmaGapIterator vgap;
        if (opts.Unmap)
        {
            if (IsSealedLocked(nar))
            {
                return Errno.EPERM;
            }
            vgap = UnmapLocked(ctx, nar, ref droppedIDs);
        }
        else
        {
            vgap = _vmas.FindGap(nar.Start.Value);
        }

        // Inform the Mappable, if any, of the new mapping.
        if (opts.Mappable is not null)
        {
            // The expression for writable is vma.canWriteMappableLocked(),
            // but there is no vma yet.
            err = opts.Mappable.AddMapping(ctx, this, nar, opts.Offset, !opts.Private && opts.MaxPerms.Write);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }

        // Take a reference on the identity before inserting, since merging
        // can drop one.
        opts.MappingIdentity?.IncRef();

        var v = new Vma
        {
            Mappable = opts.Mappable,
            Off = opts.Offset,
            RealPerms = opts.Perms,
            EffectivePerms = opts.Perms.Effective(),
            MaxPerms = opts.MaxPerms,
            Private = opts.Private,
            GrowsDown = opts.GrowsDown,
            IsStack = opts.Stack,
            EagerForkCopy = opts.EagerForkCopy,
            Sealed = opts.Sealed,
            MLockMode = opts.MLockMode,
            NumaPolicy = new NumaPolicy(Linux.MPOL_DEFAULT),
            Id = opts.MappingIdentity,
            Name = opts.Name,
            NameMut = opts.NameMut,
        };

        vseg = _vmas.Insert(vgap, nar.R(), v);
        ReleaseHostBlocksLocked(nar);
        _usageAS += opts.Length;
        if (v.IsPrivateDataLocked())
        {
            _dataAS += opts.Length;
        }
        if (opts.MLockMode != MLockMode.MLockNone)
        {
            _lockedAS += opts.Length;
        }
        ar = nar;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the current limit of type t in ctx.</summary>
    private static ulong Limit(IContext ctx, LimitType t) => LimitsPkg.FromContext(ctx)!.Get(t).Cur;

    /// <summary>Finds an allocatable range (Go: findAvailableLocked).</summary>
    internal Errno FindAvailableLocked(ulong length, FindAvailableOpts opts, out Addr addr)
    {
        AddrRange[]? holes = AddressHoles();
        if (opts.Fixed)
        {
            opts.Map32Bit = false;
        }
        else if (opts.Addr.Value != 0 && IsHostBlockPlatform(holes))
        {
            opts.Addr = opts.Addr.Value & ~0x3fffUL;
        }
        AddrRange allowedAR = ApplicationAddrRange();
        if (opts.Map32Bit)
        {
            allowedAR = allowedAR.Intersect(new AddrRange(Map32Start, Map32End));
        }

        // Does the provided suggestion work?
        AddrRange ar = opts.Addr.ToRange(length, out bool ok);
        if (ok && allowedAR.IsSupersetOf(ar) && !OverlapsHole(ar, holes))
        {
            if (opts.Unmap)
            {
                addr = ar.Start;
                return Errno.NOERRNO;
            }
            VmaGapIterator vgap = _vmas.FindGap(ar.Start.Value);
            if (opts.NoReplace)
            {
                // MAP_FIXED_NOREPLACE fails with EEXIST iff the range overlaps
                // an existing vma; it may map over guard pages.
                if (vgap.Ok && vgap.AddrRange().IsSupersetOf(ar))
                {
                    addr = ar.Start;
                    return Errno.NOERRNO;
                }
                addr = default;
                return Errno.EEXIST;
            }
            // Check for an existing vma or guard page.
            if (vgap.Ok && vgap.AvailableRange().IsSupersetOf(ar))
            {
                addr = ar.Start;
                return Errno.NOERRNO;
            }
        }

        // Fixed mappings accept only the requested address.
        if (opts.Fixed)
        {
            addr = default;
            return Errno.ENOMEM;
        }

        if (opts.Mappable is not null && opts.Mappable.MayUseHugepages())
        {
            // If the mapping spans a whole huge page, match the huge page
            // offset of opts.Offset so that huge pages stay aligned.
            ulong hugeEnd = HostArch.HugePageRoundDown(opts.Offset + length);
            ulong hugeStart = HostArch.HugePageRoundUp(opts.Offset, out bool hok);
            if (hok && hugeStart < hugeEnd)
            {
                ulong paddedLen = length + HostArch.HugePageSize - HostArch.PageSize;
                if (length < paddedLen)
                {
                    ulong hugePaddedLen = HostArch.HugePageRoundUp(paddedLen, out bool pok);
                    if (pok && FindAlignedAvailableLocked(hugePaddedLen, HostArch.HugePageSize, allowedAR, holes, opts, out Addr a) == Errno.NOERRNO)
                    {
                        addr = a + HostArch.HugePageOffset(opts.Offset);
                        return Errno.NOERRNO;
                    }
                }
            }
        }

        // Prefer huge page alignment if length is aligned and the vma can
        // use huge pages.
        ulong alignment = HostArch.PageSize;
        if (HostArch.IsHugePageAligned(length) && opts.Mappable is null && !opts.GrowsDown && !opts.Stack)
        {
            alignment = HostArch.HugePageSize;
        }
        return FindAlignedAvailableLocked(length, alignment, allowedAR, holes, opts, out addr);
    }

    internal AddrRange ApplicationAddrRange() => new(_layout.MinAddr, _layout.MaxAddr);

    private Errno FindAlignedAvailableLocked(ulong length, ulong alignment, AddrRange allowedAR, AddrRange[]? holes, in FindAvailableOpts opts, out Addr addr)
    {
        if (opts.Map32Bit)
        {
            return FindAvoidingHoleLocked(length, alignment, allowedAR, holes, false, out addr);
        }
        if (_layout.DefaultDirection == Arch.MmapDirection.MmapBottomUp)
        {
            return FindAvoidingHoleLocked(length, alignment, new AddrRange(_layout.BottomUpBase, _layout.MaxAddr), holes, false, out addr);
        }
        return FindAvoidingHoleLocked(length, alignment, new AddrRange(_layout.MinAddr, _layout.TopDownBase), holes, true, out addr);
    }

    private Errno FindLowestAvailableLocked(ulong length, ulong alignment, AddrRange bounds, out Addr addr)
    {
        for (VmaGapIterator gap = _vmas.LowerBoundGap(bounds.Start.Value); gap.Ok && gap.Start < bounds.End.Value; gap = gap.NextLargeEnoughGap(length))
        {
            AddrRange gr = gap.AvailableRange().Intersect(bounds);
            if (gr.Length() >= length)
            {
                // Can we shift up to match the alignment?
                ulong offset = gr.Start.Value % alignment;
                if (offset != 0 && gr.Length() >= length + alignment - offset)
                {
                    addr = gr.Start + (alignment - offset);
                    return Errno.NOERRNO;
                }
                // Either aligned perfectly, or can't align it.
                addr = gr.Start;
                return Errno.NOERRNO;
            }
        }
        addr = default;
        return Errno.ENOMEM;
    }

    private Errno FindHighestAvailableLocked(ulong length, ulong alignment, AddrRange bounds, out Addr addr)
    {
        for (VmaGapIterator gap = _vmas.UpperBoundGap(bounds.End.Value); gap.Ok && gap.End > bounds.Start.Value; gap = gap.PrevLargeEnoughGap(length))
        {
            AddrRange gr = gap.AvailableRange().Intersect(bounds);
            if (gr.Length() >= length)
            {
                // Can we shift down to match the alignment?
                Addr start = gr.End - length;
                ulong offset = start.Value % alignment;
                if (offset != 0 && gr.Start <= start - offset)
                {
                    addr = start - offset;
                    return Errno.NOERRNO;
                }
                // Either aligned perfectly, or can't align it.
                addr = start;
                return Errno.NOERRNO;
            }
        }
        addr = default;
        return Errno.ENOMEM;
    }

    internal ulong MlockedBytesRangeLocked(AddrRange ar)
    {
        ulong total = 0;
        for (VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value); vseg.Ok && vseg.Start < ar.End.Value; vseg = vseg.NextSegment())
        {
            if (vseg.ValueRef.MLockMode != MLockMode.MLockNone)
            {
                total += vseg.AddrRange().Intersect(ar).Length();
            }
        }
        return total;
    }

    /// <summary>
    /// Ensures that vmas exist for all addresses in ar and allow access at.
    /// Returns the vma containing ar.Start (unspecified if none), the gap
    /// after the last vma in ar, and an error if only a prefix is covered.
    /// Preconditions: mappingMu is read-locked; ar.Length() != 0.
    /// </summary>
    internal Errno GetVMAsLocked(AddrRange ar, AccessType at, bool ignorePermissions, out VmaIterator vbegin, out VmaGapIterator vgap)
    {
        // Inline LowerBoundSegment to keep the preceding gap.
        (vbegin, vgap) = _vmas.Find(ar.Start.Value);
        if (!vbegin.Ok)
        {
            vbegin = vgap.NextSegment();
        }
        else
        {
            vgap = vbegin.PrevGap();
        }

        Addr addr = ar.Start;
        VmaIterator vseg = vbegin;
        while (vseg.Ok)
        {
            // Loop invariants: vgap = vseg.PrevGap(); addr < vseg.End.
            ref Vma vma = ref vseg.ValueRef;
            if (addr.Value < vseg.Start)
            {
                return Errno.EFAULT;
            }

            AccessType perms = ignorePermissions ? vma.MaxPerms : vma.EffectivePerms;
            if (!perms.SupersetOf(at))
            {
                return Errno.EPERM;
            }

            addr = vseg.End;
            vgap = vseg.NextGap();
            if (addr >= ar.End)
            {
                return Errno.NOERRNO;
            }
            vseg = vgap.NextSegment();
        }

        // Ran out of vmas before ar.End.
        return Errno.EFAULT;
    }

    /// <summary>
    /// Ensures that vmas exist for all addresses in ars. Returns the prefix
    /// of ars that vmas cover, with an error if it is not all of ars.
    /// </summary>
    internal Errno GetVecVMAsLocked(AddrRangeSeq ars, AccessType at, bool ignorePermissions, out AddrRangeSeq covered)
    {
        for (AddrRangeSeq arsit = ars; !arsit.IsEmpty; arsit = arsit.Tail())
        {
            AddrRange ar = arsit.Head();
            if (ar.Length() == 0)
            {
                continue;
            }
            Errno err = GetVMAsLocked(ar, at, ignorePermissions, out _, out VmaGapIterator vend);
            if (err != Errno.NOERRNO)
            {
                covered = TruncatedAddrRangeSeq(ars, arsit, vend.Start);
                return err;
            }
        }
        covered = ars;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Unmaps every address in ar and returns the resulting gap.
    /// Preconditions: ar.Length() != 0 and ar is page-aligned.
    /// </summary>
    internal VmaGapIterator UnmapLocked(IContext ctx, AddrRange ar, ref List<IMappingIdentity>? droppedIDs)
    {
        // AddressSpace mappings and pmas must be invalidated before
        // Mappable.RemoveMapping.
        Invalidate(ar, new InvalidateOpts(InvalidatePrivate: true));
        return RemoveVMAsLocked(ctx, ar, ref droppedIDs);
    }

    /// <summary>
    /// Removes vmas for addresses in ar and returns the resulting gap.
    /// Preconditions: ar.Length() != 0 and ar is page-aligned.
    /// </summary>
    internal VmaGapIterator RemoveVMAsLocked(IContext ctx, AddrRange ar, ref List<IMappingIdentity>? droppedIDs)
    {
        // Inline RemoveRangeWith so that no closure is allocated.
        Range<ulong> r = ar.R();
        var (seg, gap) = _vmas.Find(r.Start);
        if (seg.Ok)
        {
            seg = _vmas.SplitBefore(seg, r.Start);
        }
        else
        {
            seg = gap.NextSegment();
        }
        while (seg.Ok && seg.Start < r.End)
        {
            seg = _vmas.SplitAfter(seg, r.End);
            RemoveVMAAccounting(ctx, seg, ref droppedIDs);
            gap = _vmas.Remove(seg);
            seg = gap.NextSegment();
        }
        return gap;
    }

    private void RemoveVMAAccounting(IContext ctx, VmaIterator vseg, ref List<IMappingIdentity>? droppedIDs)
    {
        AddrRange vmaAR = vseg.AddrRange();
        ref Vma vma = ref vseg.ValueRef;
        vma.Mappable?.RemoveMapping(ctx, this, vmaAR, vma.Off, vma.CanWriteMappableLocked());
        if (vma.Id is not null)
        {
            (droppedIDs ??= []).Add(vma.Id);
        }
        _usageAS -= vmaAR.Length();
        if (vma.IsPrivateDataLocked())
        {
            _dataAS -= vmaAR.Length();
        }
        if (vma.MLockMode != MLockMode.MLockNone)
        {
            _lockedAS -= vmaAR.Length();
        }
    }

    /// <summary>Reports whether any vma overlapping ar is sealed.</summary>
    internal bool IsSealedLocked(AddrRange ar)
    {
        for (VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value); vseg.Ok && vseg.Start < ar.End.Value; vseg = vseg.NextSegment())
        {
            if (vseg.ValueRef.Sealed)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Drops the references on dropped mapping identities.</summary>
    private static void DropIDs(IContext ctx, List<IMappingIdentity>? droppedIDs)
    {
        if (droppedIDs is null)
        {
            return;
        }
        foreach (IMappingIdentity id in droppedIDs)
        {
            id.DecRef(ctx);
        }
    }
}
