// Port of pkg/sentry/mm/syscalls.go and shm.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Futex;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FutexKey = Gvx.Sentry.Kernel.Futex.Key;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using ShmSeg = Gvx.Sentry.Kernel.Shm.Shm;
using VmaGapIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.GapIterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

/// <summary>How MRemap may move a mapping (Go: mm.MRemapMoveMode).</summary>
public enum MRemapMoveMode : long
{
    /// <summary>The mapping may not move.</summary>
    MRemapNoMove,

    /// <summary>The mapping may move if it cannot grow in place.</summary>
    MRemapMayMove,

    /// <summary>The mapping must move to NewAddr.</summary>
    MRemapMustMove,
}

/// <summary>Options of MRemap (Go: mm.MRemapOpts).</summary>
public record struct MRemapOpts(MRemapMoveMode Move, Addr NewAddr);

/// <summary>Options of MLockAll (Go: mm.MLockAllOpts).</summary>
public record struct MLockAllOpts(bool Current, bool Future, MLockMode Mode);

/// <summary>Options of MSync (Go: mm.MSyncOpts).</summary>
public record struct MSyncOpts(bool Sync, bool Invalidate);

public sealed partial class MemoryManager
{
    /// <summary>
    /// Handles an application page fault at addr with access type at and
    /// stack pointer sp. A wrapped BusError (see Memmap.IsBusError) asks for
    /// SIGBUS.
    /// </summary>
    public Errno HandleUserFault(IContext ctx, Addr addr, AccessType at, Addr sp)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        AddrRange ar = addr.RoundDown().ToRange(HostArch.PageSize, out bool ok);
        if (!ok)
        {
            return Errno.EFAULT;
        }

        // Don't bother trying existingPMAsLocked; in most cases, if we did
        // have existing pmas, we wouldn't have faulted.

        // Ensure that we have a usable vma. Here and below, since we are only
        // asking for a single page, there is no possibility of partial
        // success, and any error is immediately fatal.
        _mappingMu.RLock();
        Errno err = GetVMAsLocked(ar, at, false, out VmaIterator vseg, out _);
        if (err != Errno.NOERRNO)
        {
            _mappingMu.RUnlock();
            return err;
        }

        // Ensure that we have a usable pma.
        _activeMu.Lock();
        err = GetPMAsLocked(ctx, vseg, ar, at, true, false, out PmaIterator pseg, out _);
        _mappingMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            _activeMu.Unlock();
            return err;
        }

        // Downgrade to a read-lock on activeMu since we don't need to mutate
        // pmas anymore.
        _activeMu.DowngradeLock();

        // Map the faulted page into the active AddressSpace.
        err = MapASLocked(ctx, pseg, ar, MMapPlatformEffect.PlatformEffectDefault);
        _activeMu.RUnlock();
        return err;
    }

    /// <summary>Establishes a memory mapping and returns its address.</summary>
    public Errno MMap(IContext ctx, MMapOpts opts, out Addr addr)
    {
        // Go copies opts by value; reuse a per-thread copy so mmap does not
        // allocate. A nested MMap on the same thread gets a fresh one.
        MMapOpts copy = t_mmapOpts ?? new MMapOpts();
        t_mmapOpts = null;
        copy.CopyFrom(opts);
        try
        {
            return MMapCopy(ctx, copy, out addr);
        }
        finally
        {
            copy.Mappable = null;
            copy.MappingIdentity = null;
            t_mmapOpts = copy;
        }
    }

    [ThreadStatic]
    private static MMapOpts? t_mmapOpts;

    private Errno MMapCopy(IContext ctx, MMapOpts opts, out Addr addr)
    {
        addr = default;
        if (opts.Length == 0)
        {
            return Errno.EINVAL;
        }
        Addr length = new Addr(opts.Length).RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        opts.Length = length.Value;

        if (opts.Mappable is not null)
        {
            // Offset must be aligned.
            if (new Addr(opts.Offset).RoundDown() != new Addr(opts.Offset))
            {
                return Errno.EINVAL;
            }
            // Offset + length must not overflow.
            if (opts.Offset + opts.Length < opts.Offset)
            {
                return Errno.EOVERFLOW;
            }
        }
        else
        {
            opts.Offset = 0;
        }

        if (opts.Addr.RoundDown() != opts.Addr)
        {
            // MAP_FIXED requires addr to be page-aligned; non-fixed mappings
            // don't.
            if (opts.Fixed)
            {
                Addr end = opts.Addr.AddLength(opts.Length, out bool eok);
                if (!eok || end > _layout.MaxAddr)
                {
                    return Errno.ENOMEM;
                }
                return Errno.EINVAL;
            }
            opts.Addr = opts.Addr.RoundDown();
        }

        if (!opts.MaxPerms.SupersetOf(opts.Perms))
        {
            return Errno.EACCES;
        }
        if (opts.Unmap && !opts.Fixed)
        {
            return Errno.EINVAL;
        }
        if (opts.NoReplace && (!opts.Fixed || opts.Unmap))
        {
            return Errno.EINVAL;
        }
        if (opts.GrowsDown && opts.Mappable is not null)
        {
            return Errno.EINVAL;
        }

        List<IMappingIdentity>? droppedIDs = null;
        try
        {
            _mappingMu.Lock();
            if (opts.MLockMode < _defMLockMode)
            {
                opts.MLockMode = _defMLockMode;
            }
            Errno err = CreateVMALocked(ctx, opts, ref droppedIDs, out VmaIterator vseg, out AddrRange ar);
            if (err != Errno.NOERRNO)
            {
                _mappingMu.Unlock();
                return err;
            }

            // TODO(jamieliu): In Linux, VM_LOCKONFAULT (which may be set on
            // the new vma by mlockall(MCL_FUTURE|MCL_ONFAULT) =>
            // mm_struct::def_flags) appears to effectively disable MAP_POPULATE
            // by unsetting FOLL_POPULATE in mm/util.c:vm_mmap_pgoff() =>
            // mm/gup.c:__mm_populate() => populate_vma_page_range(). Confirm this
            // behavior.
            if (opts.PlatformEffect >= MMapPlatformEffect.PlatformEffectPopulate && opts.RequirePlatformEffect)
            {
                err = PopulateVMA(ctx, vseg, ar, opts.PlatformEffect);
                if (err != Errno.NOERRNO)
                {
                    UnmapLocked(ctx, ar, ref droppedIDs);
                    _mappingMu.Unlock();
                    return err;
                }
                _mappingMu.Unlock();
            }
            else if (opts.PlatformEffect >= MMapPlatformEffect.PlatformEffectPopulate || opts.MLockMode == MLockMode.MLockEager)
            {
                PopulateVMAAndUnlock(ctx, vseg, ar, opts.PlatformEffect);
            }
            else if (opts.Mappable is null && length.Value <= HostArch.HugePageSize)
            {
                // NOTE(b/313934637): Ideally we wouldn't have to special-case
                // this, but nearly all small mappings are used soon after
                // creation, and populating them now avoids page faults.
                PopulateVMAAndUnlock(ctx, vseg, ar, MMapPlatformEffect.PlatformEffectDefault);
            }
            else
            {
                _mappingMu.Unlock();
            }

            addr = ar.Start;
            return Errno.NOERRNO;
        }
        finally
        {
            DropIDs(ctx, droppedIDs);
        }
    }

    /// <summary>
    /// Populates pmas and AddressSpace mappings for the vma at ar.
    /// Preconditions: mappingMu is locked; vseg contains ar.
    /// </summary>
    internal Errno PopulateVMA(IContext ctx, VmaIterator vseg, AddrRange ar, MMapPlatformEffect platformEffect)
    {
        if (!vseg.ValueRef.EffectivePerms.Any())
        {
            // Linux doesn't populate inaccessible pages. See
            // mm/gup.c:populate_vma_page_range.
            return Errno.NOERRNO;
        }

        _activeMu.Lock();
        // Can't populate without an AddressSpace.
        if (_as is null)
        {
            _activeMu.Unlock();
            return Errno.NOERRNO;
        }

        // Pass hostarch.NoAccess to getPMAsLocked so that it doesn't break
        // copy-on-write.
        Errno err = GetPMAsLocked(ctx, vseg, ar, AccessType.NoAccess, platformEffect == MMapPlatformEffect.PlatformEffectCommit, false, out PmaIterator pseg, out _);
        if (err != Errno.NOERRNO)
        {
            _activeMu.Unlock();
            return err;
        }

        // We downgrade to a read lock on activeMu since we don't need to
        // mutate pmas anymore.
        _activeMu.DowngradeLock();
        err = MapASLocked(ctx, pseg, ar, platformEffect);
        _activeMu.RUnlock();
        return err;
    }

    /// <summary>
    /// Like PopulateVMA, but unlocks mappingMu early.
    /// Preconditions: mappingMu is write-locked; vseg contains ar.
    /// </summary>
    private void PopulateVMAAndUnlock(IContext ctx, VmaIterator vseg, AddrRange ar, MMapPlatformEffect platformEffect)
    {
        // Linux doesn't populate inaccessible pages.
        if (!vseg.ValueRef.EffectivePerms.Any())
        {
            _mappingMu.Unlock();
            return;
        }

        _activeMu.Lock();
        // Can't populate without an AddressSpace.
        if (_as is null)
        {
            _activeMu.Unlock();
            _mappingMu.Unlock();
            return;
        }

        // Downgrade mappingMu to a read lock to allow page faults on other
        // vmas to proceed.
        _mappingMu.DowngradeLock();
        Errno err = GetPMAsLocked(ctx, vseg, ar, AccessType.NoAccess, platformEffect == MMapPlatformEffect.PlatformEffectCommit, false, out PmaIterator pseg, out _);
        _mappingMu.RUnlock();
        if (err != Errno.NOERRNO)
        {
            _activeMu.Unlock();
            return;
        }

        _activeMu.DowngradeLock();
        MapASLocked(ctx, pseg, ar, platformEffect);
        _activeMu.RUnlock();
    }

    /// <summary>Allocates a stack vma sized from RLIMIT_STACK and returns its range.</summary>
    public Errno MapStack(IContext ctx, out AddrRange ar)
    {
        ar = default;
        // maxStackSize is the maximum supported process stack size in bytes.
        const ulong maxStackSize = 128 << 20;

        Limit stackSize = LimitsPkg.FromContext(ctx)!.Get(LimitType.Stack);
        Addr r = new Addr(stackSize.Cur).RoundUp(out bool ok);
        ulong sz = r.Value;
        if (!ok)
        {
            // RLIM_INFINITY rounds up to 0.
            sz = maxStackSize;
        }
        else if (sz > maxStackSize)
        {
            Log.Warningf($"Capping stack size from RLIMIT_STACK of {sz} down to {maxStackSize}.");
            sz = maxStackSize;
        }
        else if (sz == 0)
        {
            return Errno.ENOMEM;
        }
        Log.Debugf($"Allocating stack with size of {sz} bytes");

        // Determine the stack's desired location. Unlike Linux, address
        // randomization can't be disabled.
        Addr stackEnd = _layout.MaxAddr - new Addr((ulong)Gvx.Rand.Int63n((long)_layout.MaxStackRand)).RoundDown().Value;
        (stackEnd, sz) = AlignStackToHostBlock(stackEnd, sz);
        if (stackEnd.Value < sz)
        {
            return Errno.ENOMEM;
        }
        Addr stackStart = stackEnd - sz;
        List<IMappingIdentity>? droppedIDs = null;
        _mappingMu.Lock();
        Errno err;
        try
        {
            err = CreateVMALocked(ctx, new MMapOpts
            {
                Length = sz,
                Addr = stackStart,
                Perms = AccessType.ReadWrite,
                MaxPerms = AccessType.AnyAccess,
                Private = true,
                GrowsDown = true,
                MLockMode = _defMLockMode,
                Name = "[stack]",
                NameMut = NameMut.NameMutAnon,
            }, ref droppedIDs, out _, out ar);
        }
        finally
        {
            _mappingMu.Unlock();
        }
        DropIDs(ctx, droppedIDs);
        return err;
    }

    /// <summary>Implements munmap(2).</summary>
    public Errno MUnmap(IContext ctx, Addr addr, ulong length)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        if (addr != addr.RoundDown())
        {
            return Errno.EINVAL;
        }
        if (length == 0)
        {
            return Errno.EINVAL;
        }
        Addr la = new Addr(length).RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        AddrRange ar = addr.ToRange(la.Value, out ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }

        List<IMappingIdentity>? droppedIDs = null;
        _mappingMu.Lock();
        if (IsSealedLocked(ar))
        {
            _mappingMu.Unlock();
            return Errno.EPERM;
        }
        UnmapLocked(ctx, ar, ref droppedIDs);
        _mappingMu.Unlock();
        DropIDs(ctx, droppedIDs);
        return Errno.NOERRNO;
    }

    /// <summary>Implements mremap(2) and returns the new address.</summary>
    public Errno MRemap(IContext ctx, Addr oldAddr, ulong oldSize, ulong newSize, MRemapOpts opts, out Addr result)
    {
        List<IMappingIdentity>? droppedIDs = null;
        try
        {
            return MRemapCore(ctx, oldAddr, oldSize, newSize, opts, ref droppedIDs, out result);
        }
        finally
        {
            DropIDs(ctx, droppedIDs);
        }
    }

    private Errno MRemapCore(IContext ctx, Addr oldAddr, ulong oldSize, ulong newSize, MRemapOpts opts, ref List<IMappingIdentity>? droppedIDs, out Addr result)
    {
        result = default;
        oldAddr = HostArch.UntaggedUserAddr(oldAddr);

        // "Note that old_address has to be page aligned." - mremap(2)
        if (oldAddr.RoundDown() != oldAddr)
        {
            return Errno.EINVAL;
        }

        // Linux treats an old_size that rounds up to 0 as 0, which is
        // otherwise a valid size. However, new_size can't be 0 after
        // rounding.
        oldSize = new Addr(oldSize).RoundUp(out _).Value;
        Addr newSizeAddr = new Addr(newSize).RoundUp(out bool ok);
        if (!ok || newSizeAddr.Value == 0)
        {
            return Errno.EINVAL;
        }
        newSize = newSizeAddr.Value;

        Addr oldEnd = oldAddr.AddLength(oldSize, out ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }

        _mappingMu.Lock();
        try
        {
            // All cases require that a vma exists at oldAddr.
            VmaIterator vseg = _vmas.FindSegment(oldAddr.Value);
            if (!vseg.Ok)
            {
                return Errno.EFAULT;
            }

            if (vseg.ValueRef.Sealed || IsSealedLocked(new AddrRange(oldAddr, oldEnd)))
            {
                return Errno.EPERM;
            }

            // Behavior matrix:
            //
            // Move     | oldSize = 0 | oldSize < newSize | oldSize = newSize | oldSize > newSize
            // ---------+-------------+-------------------+-------------------+------------------
            //   NoMove | ENOMEM [1]  | Grow in-place     | No-op             | Shrink in-place
            //  MayMove | Copy [1]    | Grow in-place or  | No-op             | Shrink in-place
            //          |             |   move            |                   |
            // MustMove | Copy        | Move and grow     | Move              | Shrink and move
            //
            // [1] In-place growth is impossible because the vma at oldAddr
            // already occupies at least part of the destination. Thus the
            // NoMove case always fails and the MayMove case always falls back
            // to copying.

            if (newSize > oldSize && vseg.ValueRef.Mappable is not null)
            {
                // Check that offset+length does not overflow.
                ulong offset = vseg.MappableOffsetAt(oldAddr);
                if (offset + newSize < offset)
                {
                    return Errno.EINVAL;
                }
            }

            // Check against RLIMIT_MEMLOCK.
            if (newSize > oldSize && vseg.ValueRef.MLockMode != MLockMode.MLockNone)
            {
                ulong mlockLimit = Limit(ctx, LimitType.MemoryLocked);
                if (!AuthPkg.CredentialsFromContext(ctx).HasRootCapability(Linux.CAP_IPC_LOCK))
                {
                    ulong newLockedAS = _lockedAS - oldSize + newSize;
                    if (newLockedAS > mlockLimit)
                    {
                        return Errno.EAGAIN;
                    }
                }
            }

            if (opts.Move != MRemapMoveMode.MRemapMustMove)
            {
                // Handle no-ops and in-place shrinking. These cases don't
                // care if [oldAddr, oldEnd) maps to a single vma, or is even
                // mapped at all (aside from oldAddr).
                if (newSize <= oldSize)
                {
                    if (newSize < oldSize)
                    {
                        // If oldAddr+oldSize didn't overflow, oldAddr+newSize
                        // can't either.
                        Addr newEnd = oldAddr + newSize;
                        UnmapLocked(ctx, new AddrRange(newEnd, oldEnd), ref droppedIDs);
                    }
                    result = oldAddr;
                    return Errno.NOERRNO;
                }

                // Handle in-place growing.

                // Check that oldEnd maps to the same vma as oldAddr.
                if (vseg.End < oldEnd.Value)
                {
                    return Errno.EFAULT;
                }
                // "Grow" the existing vma by creating a new mergeable one.
                Vma vma = vseg.ValueRef;
                bool dontfork = vma.DontFork;
                bool dontdump = vma.DontDump;
                ulong newOffset = 0;
                if (vma.Mappable is not null)
                {
                    newOffset = vseg.MappableRange().End;
                }
                MLockMode mlockMode = vma.MLockMode;
                Errno err = CreateVMALocked(ctx, new MMapOpts
                {
                    Length = newSize - oldSize,
                    MappingIdentity = vma.Id,
                    Mappable = vma.Mappable,
                    Offset = newOffset,
                    Addr = oldEnd,
                    Fixed = true,
                    Perms = vma.RealPerms,
                    MaxPerms = vma.MaxPerms,
                    Private = vma.Private,
                    GrowsDown = vma.GrowsDown,
                    Stack = vma.IsStack,
                    EagerForkCopy = vma.EagerForkCopy,
                    MLockMode = vma.MLockMode,
                    Name = vma.Name,
                    NameMut = vma.NameMut,
                }, ref droppedIDs, out VmaIterator gseg, out AddrRange ar);
                if (err == Errno.NOERRNO)
                {
                    if (dontfork || dontdump)
                    {
                        gseg = _vmas.Isolate(gseg, ar.R());
                        ref Vma grown = ref gseg.ValueRef;
                        grown.DontFork = dontfork;
                        grown.DontDump = dontdump;
                        gseg = _vmas.Unisolate(gseg);
                    }
                    if (mlockMode == MLockMode.MLockEager)
                    {
                        PopulateVMA(ctx, gseg, ar, MMapPlatformEffect.PlatformEffectCommit);
                    }
                    result = oldAddr;
                    return Errno.NOERRNO;
                }
                // In-place growth failed. In the MRemapMayMove case, fall
                // through to copying/moving below.
                if (opts.Move == MRemapMoveMode.MRemapNoMove)
                {
                    return err;
                }
            }

            // Find a location for the new mapping.
            AddrRange newAR = default;
            switch (opts.Move)
            {
                case MRemapMoveMode.MRemapMayMove:
                    {
                        ref Vma vma = ref vseg.ValueRef;
                        Errno err = FindAvailableLocked(newSize, new FindAvailableOpts
                        {
                            Mappable = vma.Mappable,
                            Offset = vma.Off + (oldAddr - new Addr(vseg.Start)),
                            GrowsDown = vma.GrowsDown,
                            Stack = vma.IsStack,
                        }, out Addr newAddr);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        newAR = newAddr.ToRange(newSize, out _);
                        break;
                    }

                case MRemapMoveMode.MRemapMustMove:
                    {
                        Addr newAddr = opts.NewAddr;
                        if (newAddr.RoundDown() != newAddr)
                        {
                            return Errno.EINVAL;
                        }
                        newAR = newAddr.ToRange(newSize, out ok);
                        if (!ok)
                        {
                            return Errno.EINVAL;
                        }
                        if (new AddrRange(oldAddr, oldEnd).Overlaps(newAR))
                        {
                            return Errno.EINVAL;
                        }

                        // Check that the new region is valid.
                        ref Vma vma = ref vseg.ValueRef;
                        Errno err = FindAvailableLocked(newSize, new FindAvailableOpts
                        {
                            Mappable = vma.Mappable,
                            Offset = vma.Off + (oldAddr - new Addr(vseg.Start)),
                            Addr = newAddr,
                            Fixed = true,
                            Unmap = true,
                            GrowsDown = vma.GrowsDown,
                            Stack = vma.IsStack,
                        }, out _);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        if (IsSealedLocked(newAR))
                        {
                            return Errno.EPERM;
                        }

                        // Unmap any mappings at the destination.
                        UnmapLocked(ctx, newAR, ref droppedIDs);

                        // If the sizes specify shrinking, unmap everything
                        // between the new and old sizes at the source. Unmapping
                        // before the following checks is correct: compare Linux's
                        // mm/mremap.c:mremap_to() => do_munmap(),
                        // vma_to_resize().
                        if (newSize < oldSize)
                        {
                            Addr oldNewEnd = oldAddr + newSize;
                            UnmapLocked(ctx, new AddrRange(oldNewEnd, oldEnd), ref droppedIDs);
                            oldEnd = oldNewEnd;
                        }

                        // unmapLocked may have invalidated vseg; look it up again.
                        vseg = _vmas.FindSegment(oldAddr.Value);
                        break;
                    }
            }

            var oldAR = new AddrRange(oldAddr, oldEnd);

            // Check that oldEnd maps to the same vma as oldAddr.
            if (!vseg.Ok || vseg.End < oldEnd.Value)
            {
                return Errno.EFAULT;
            }

            // Check against RLIMIT_AS.
            ulong newUsageAS = _usageAS - oldAR.Length() + newAR.Length();
            if (newUsageAS > Limit(ctx, LimitType.AS))
            {
                return Errno.ENOMEM;
            }

            if (vseg.ValueRef.Mappable is { } m)
            {
                // Check that the new mapping can be established.
                Errno err = m.CopyMapping(ctx, this, oldAR, newAR, vseg.MappableOffsetAt(oldAR.Start), vseg.ValueRef.CanWriteMappableLocked());
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }

            if (oldSize == 0)
            {
                // Handle copying.
                //
                // We can't use createVMALocked because it calls
                // Mappable.AddMapping, whereas we've already called
                // Mappable.CopyMapping (which is required at least by
                // special_mappable.SpecialMappable).
                Vma vma = vseg.ValueRef.Copy();
                if (vma.Mappable is not null)
                {
                    vma.Off = vseg.MappableOffsetAt(oldAR.Start);
                }
                vma.Id?.IncRef();
                VmaIterator nseg = _vmas.Insert(_vmas.FindGap(newAR.Start.Value), newAR.R(), vma);
                ReleaseHostBlocksLocked(newAR);
                _usageAS += newAR.Length();
                if (vma.IsPrivateDataLocked())
                {
                    _dataAS += newAR.Length();
                }
                if (vma.MLockMode != MLockMode.MLockNone)
                {
                    _lockedAS += newAR.Length();
                    if (vma.MLockMode == MLockMode.MLockEager)
                    {
                        PopulateVMA(ctx, nseg, newAR, MMapPlatformEffect.PlatformEffectCommit);
                    }
                }
                result = newAR.Start;
                return Errno.NOERRNO;
            }

            // Handle moving.
            //
            // Remove the existing vma before inserting the new one to minimize
            // iterator invalidation. We do this directly (instead of calling
            // removeVMAsLocked) because:
            //
            //	1. We can't drop the reference on vma.id, which will be
            //		transferred to the new vma.
            //
            //	2. We can't call vma.mappable.RemoveMapping, because pmas are
            //		still at oldAR, so calling RemoveMapping could cause us to
            //		miss an invalidation overlapping oldAR.
            vseg = _vmas.Isolate(vseg, oldAR.R());
            Vma mvma = vseg.ValueRef.Copy();
            _vmas.Remove(vseg);
            vseg = _vmas.Insert(_vmas.FindGap(newAR.Start.Value), newAR.R(), mvma);
            ReleaseHostBlocksLocked(newAR);
            _usageAS = _usageAS - oldAR.Length() + newAR.Length();
            if (mvma.IsPrivateDataLocked())
            {
                _dataAS = _dataAS - oldAR.Length() + newAR.Length();
            }
            if (mvma.MLockMode != MLockMode.MLockNone)
            {
                _lockedAS = _lockedAS - oldAR.Length() + newAR.Length();
            }

            // Move pmas. This is technically optional for non-private pmas,
            // which could just go through memmap.Mappable.Translate again, but
            // it's required for private pmas.
            _activeMu.Lock();
            MovePMAsLocked(oldAR, newAR);
            _activeMu.Unlock();

            // Now that pmas have been moved to newAR, we can notify
            // vma.mappable that oldAR is no longer mapped.
            mvma.Mappable?.RemoveMapping(ctx, this, oldAR, mvma.Off, mvma.CanWriteMappableLocked());

            if (mvma.MLockMode == MLockMode.MLockEager)
            {
                PopulateVMA(ctx, vseg, newAR, MMapPlatformEffect.PlatformEffectCommit);
            }

            result = newAR.Start;
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.Unlock();
        }
    }

    /// <summary>Implements mprotect(2).</summary>
    public Errno MProtect(Addr addr, ulong length, AccessType realPerms, bool growsDown)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        if (addr.RoundDown() != addr)
        {
            return Errno.EINVAL;
        }
        if (length == 0)
        {
            return Errno.NOERRNO;
        }
        Addr rlength = new Addr(length).RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        AddrRange ar = addr.ToRange(rlength.Value, out ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        AccessType effectivePerms = realPerms.Effective();

        _mappingMu.Lock();
        try
        {
            // Non-growsDown mprotect requires that all of ar is mapped, and
            // stops at the first non-empty gap. growsDown mprotect requires
            // that the first vma be growsDown, but does not require it to
            // extend all the way to ar.Start; vmas after the first must be
            // contiguous but need not be growsDown, like the non-growsDown
            // case.
            VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value);
            if (!vseg.Ok)
            {
                return Errno.ENOMEM;
            }
            if (growsDown)
            {
                if (!vseg.ValueRef.GrowsDown)
                {
                    return Errno.EINVAL;
                }
                if (ar.End.Value <= vseg.Start)
                {
                    return Errno.ENOMEM;
                }
                ar = ar with { Start = vseg.Start };
            }
            else if (ar.Start.Value < vseg.Start)
            {
                return Errno.ENOMEM;
            }
            if (IsSealedLocked(ar))
            {
                return Errno.EPERM;
            }

            _activeMu.Lock();
            try
            {
                return MProtectLocked(ar, vseg, realPerms, effectivePerms);
            }
            finally
            {
                _vmas.MergeInsideRange(ar.R());
                _vmas.MergeOutsideRange(ar.R());
                _pmas.MergeInsideRange(ar.R());
                _pmas.MergeOutsideRange(ar.R());
                _activeMu.Unlock();
            }
        }
        finally
        {
            _mappingMu.Unlock();
        }
    }

    private Errno MProtectLocked(AddrRange ar, VmaIterator vseg, AccessType realPerms, AccessType effectivePerms)
    {
        if (effectivePerms.Any())
        {
            ReleaseHostBlocksActiveLocked(ar);
        }
        PmaIterator pseg = _pmas.LowerBoundSegment(ar.Start.Value);
        bool didUnmapAS = false;
        while (true)
        {
            // Check for permission validity before splitting vmas, for
            // consistency with Linux.
            if (!vseg.ValueRef.MaxPerms.SupersetOf(effectivePerms))
            {
                return Errno.EACCES;
            }
            vseg = _vmas.Isolate(vseg, ar.R());

            // Update vma permissions.
            ref Vma vma = ref vseg.ValueRef;
            ulong vmaLength = vseg.AddrRange().Length();
            if (vma.IsPrivateDataLocked())
            {
                _dataAS -= vmaLength;
            }

            vma.RealPerms = realPerms;
            vma.EffectivePerms = effectivePerms;
            if (vma.IsPrivateDataLocked())
            {
                _dataAS += vmaLength;
            }

            // Propagate vma permission changes to pmas.
            while (pseg.Ok && pseg.Start < vseg.End)
            {
                if (pseg.AddrRange().Overlaps(vseg.AddrRange()))
                {
                    pseg = _pmas.Isolate(pseg, vseg.Range);
                    ref Pma pma = ref pseg.ValueRef;
                    if (!effectivePerms.SupersetOf(pma.EffectivePerms) && !didUnmapAS)
                    {
                        // Unmap all of ar, not just vseg.Range(), to minimize
                        // host syscalls.
                        UnmapASLocked(ar);
                        didUnmapAS = true;
                    }
                    pma.EffectivePerms = effectivePerms.Intersect(pma.TranslatePerms);
                    if (pma.NeedCOW)
                    {
                        pma.EffectivePerms = pma.EffectivePerms with { Write = false };
                    }
                }
                pseg = pseg.NextSegment();
            }

            // Continue to the next vma.
            if (ar.End.Value <= vseg.End)
            {
                return Errno.NOERRNO;
            }
            vseg = vseg.NextNonEmpty().Seg;
            if (!vseg.Ok)
            {
                return Errno.ENOMEM;
            }
        }
    }

    /// <summary>Sets the brk to an empty range at addr, unmapping any old brk.</summary>
    public void BrkSetup(IContext ctx, Addr addr)
    {
        List<IMappingIdentity>? droppedIDs = null;
        _mappingMu.Lock();
        // Can't defer mm.mappingMu.Unlock(); see below.

        if (_brk.Length() != 0)
        {
            UnmapLocked(ctx, _brk, ref droppedIDs);
        }
        _brk = new AddrRange(addr, addr);
        _mappingMu.Unlock();
        DropIDs(ctx, droppedIDs);
    }

    /// <summary>Implements brk(2); returns the new brk.</summary>
    public Errno Brk(IContext ctx, Addr addr, out Addr result)
    {
        _mappingMu.Lock();
        // Can't defer mm.mappingMu.Unlock(); see below.

        if (addr < _brk.Start)
        {
            result = _brk.End;
            _mappingMu.Unlock();
            return Errno.EINVAL;
        }

        // TODO(gvisor.dev/issue/156): This enforces RLIMIT_DATA, but is
        // slightly more permissive than the usual data limit. In particular,
        // this only limits the size of the heap; a true RLIMIT_DATA limits the
        // size of heap + data + bss. The segment sizes need to be plumbed from
        // the loader package to fully enforce RLIMIT_DATA.
        if (addr - _brk.Start > Limit(ctx, LimitType.Data))
        {
            result = _brk.End;
            _mappingMu.Unlock();
            return Errno.ENOMEM;
        }

        Addr oldbrkpg = _brk.End.RoundUp(out _);
        Addr newbrkpg = addr.RoundUp(out bool ok);
        if (!ok)
        {
            result = _brk.End;
            _mappingMu.Unlock();
            return Errno.EFAULT;
        }

        List<IMappingIdentity>? droppedIDs = null;
        try
        {
            if (oldbrkpg < newbrkpg)
            {
                Errno err = CreateVMALocked(ctx, new MMapOpts
                {
                    Length = newbrkpg - oldbrkpg,
                    Addr = oldbrkpg,
                    Fixed = true,
                    // Compare Linux's
                    // arch/x86/include/asm/page_types.h:VM_DATA_DEFAULT_FLAGS.
                    Perms = AccessType.ReadWrite,
                    MaxPerms = AccessType.AnyAccess,
                    Private = true,
                    // Linux: mm/mmap.c:sys_brk() => do_brk_flags() includes
                    // mm->def_flags.
                    MLockMode = _defMLockMode,
                    Name = "[heap]",
                    NameMut = NameMut.NameMutAnon,
                }, ref droppedIDs, out VmaIterator vseg, out AddrRange ar);
                if (err != Errno.NOERRNO)
                {
                    result = _brk.End;
                    _mappingMu.Unlock();
                    return err;
                }
                _brk = _brk with { End = addr };
                if (_defMLockMode == MLockMode.MLockEager)
                {
                    PopulateVMAAndUnlock(ctx, vseg, ar, MMapPlatformEffect.PlatformEffectCommit);
                }
                else
                {
                    _mappingMu.Unlock();
                }
            }
            else
            {
                if (newbrkpg < oldbrkpg)
                {
                    UnmapLocked(ctx, new AddrRange(newbrkpg, oldbrkpg), ref droppedIDs);
                }
                _brk = _brk with { End = addr };
                _mappingMu.Unlock();
            }
            result = addr;
            return Errno.NOERRNO;
        }
        finally
        {
            DropIDs(ctx, droppedIDs);
        }
    }

    /// <summary>Implements mlock(2), munlock(2), and mlock2(2).</summary>
    public Errno MLock(IContext ctx, Addr addr, ulong length, MLockMode mode)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        // "addr is rounded down to the nearest page boundary." - mlock(2)
        Addr la = new Addr(length + addr.PageOffset()).RoundUp(out _);
        AddrRange ar = addr.RoundDown().ToRange(la.Value, out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }

        _mappingMu.Lock();
        // Can't defer mm.mappingMu.Unlock(); see below.

        if (mode != MLockMode.MLockNone)
        {
            // Check against RLIMIT_MEMLOCK.
            if (!AuthPkg.CredentialsFromContext(ctx).HasRootCapability(Linux.CAP_IPC_LOCK))
            {
                ulong mlockLimit = Limit(ctx, LimitType.MemoryLocked);
                if (mlockLimit == 0)
                {
                    _mappingMu.Unlock();
                    return Errno.EPERM;
                }
                ulong newLockedAS = _lockedAS + ar.Length() - MlockedBytesRangeLocked(ar);
                if (newLockedAS > mlockLimit)
                {
                    _mappingMu.Unlock();
                    return Errno.ENOMEM;
                }
            }
        }

        // Check this after RLIMIT_MEMLOCK for consistency with Linux.
        if (ar.Length() == 0)
        {
            _mappingMu.Unlock();
            return Errno.NOERRNO;
        }

        // Apply the new mlock mode to vmas.
        bool unmapped = false;
        VmaIterator vseg = _vmas.FindSegment(ar.Start.Value);
        while (true)
        {
            if (!vseg.Ok)
            {
                unmapped = true;
                break;
            }
            vseg = _vmas.Isolate(vseg, ar.R());
            ref Vma vma = ref vseg.ValueRef;
            MLockMode prevMode = vma.MLockMode;
            vma.MLockMode = mode;
            if (mode != MLockMode.MLockNone && prevMode == MLockMode.MLockNone)
            {
                _lockedAS += vseg.AddrRange().Length();
            }
            else if (mode == MLockMode.MLockNone && prevMode != MLockMode.MLockNone)
            {
                _lockedAS -= vseg.AddrRange().Length();
            }
            if (ar.End.Value <= vseg.End)
            {
                break;
            }
            vseg = vseg.NextNonEmpty().Seg;
        }
        _vmas.MergeInsideRange(ar.R());
        _vmas.MergeOutsideRange(ar.R());
        if (unmapped)
        {
            _mappingMu.Unlock();
            return Errno.ENOMEM;
        }

        if (mode == MLockMode.MLockEager)
        {
            // Ensure that we have usable pmas. Since we didn't return ENOMEM
            // above, ar must be fully covered by vmas, so we can just use
            // NextSegment below.
            _activeMu.Lock();
            _mappingMu.DowngradeLock();
            for (vseg = _vmas.FindSegment(ar.Start.Value); vseg.Ok && vseg.Start < ar.End.Value; vseg = vseg.NextSegment())
            {
                if (!vseg.ValueRef.EffectivePerms.Any())
                {
                    // Linux: mm/gup.c:__get_user_pages() returns EFAULT in this
                    // case, which is converted to ENOMEM by mlock.
                    _activeMu.Unlock();
                    _mappingMu.RUnlock();
                    return Errno.ENOMEM;
                }
                Errno err = GetPMAsLocked(ctx, vseg, vseg.AddrRange().Intersect(ar), AccessType.NoAccess, true, false, out _, out _);
                if (err != Errno.NOERRNO)
                {
                    _activeMu.Unlock();
                    _mappingMu.RUnlock();
                    // Linux: mm/mlock.c:__mlock_posix_error_return()
                    if (err == Errno.EFAULT)
                    {
                        return Errno.ENOMEM;
                    }
                    if (err == Errno.ENOMEM)
                    {
                        return Errno.EAGAIN;
                    }
                    return err;
                }
            }

            // Map pmas into the active AddressSpace, if we have one.
            _mappingMu.RUnlock();
            if (_as is not null)
            {
                _activeMu.DowngradeLock();
                Errno err = MapASLocked(ctx, _pmas.LowerBoundSegment(ar.Start.Value), ar, MMapPlatformEffect.PlatformEffectCommit);
                _activeMu.RUnlock();
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                _activeMu.Unlock();
            }
        }
        else
        {
            _mappingMu.Unlock();
        }

        return Errno.NOERRNO;
    }

    /// <summary>Implements mlockall(2) and munlockall(2).</summary>
    public Errno MLockAll(IContext ctx, MLockAllOpts opts)
    {
        if (!opts.Current && !opts.Future)
        {
            return Errno.EINVAL;
        }

        _mappingMu.Lock();
        // Can't defer mm.mappingMu.Unlock(); see below.

        if (opts.Current)
        {
            if (opts.Mode != MLockMode.MLockNone)
            {
                // Check against RLIMIT_MEMLOCK.
                if (!AuthPkg.CredentialsFromContext(ctx).HasRootCapability(Linux.CAP_IPC_LOCK))
                {
                    ulong mlockLimit = Limit(ctx, LimitType.MemoryLocked);
                    if (mlockLimit == 0)
                    {
                        _mappingMu.Unlock();
                        return Errno.EPERM;
                    }
                    if (_vmas.Span() > mlockLimit)
                    {
                        _mappingMu.Unlock();
                        return Errno.ENOMEM;
                    }
                }
            }
            for (VmaIterator vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
            {
                ref Vma vma = ref vseg.ValueRef;
                MLockMode prevMode = vma.MLockMode;
                vma.MLockMode = opts.Mode;
                if (opts.Mode != MLockMode.MLockNone && prevMode == MLockMode.MLockNone)
                {
                    _lockedAS += vseg.AddrRange().Length();
                }
                else if (opts.Mode == MLockMode.MLockNone && prevMode != MLockMode.MLockNone)
                {
                    _lockedAS -= vseg.AddrRange().Length();
                }
            }
        }

        if (opts.Future)
        {
            _defMLockMode = opts.Mode;
        }

        if (opts.Current && opts.Mode == MLockMode.MLockEager)
        {
            // Linux: mm/mlock.c:sys_mlockall() => include/linux/mm.h:mm_populate()
            // ignores the return value of __mm_populate(), so all errors below
            // are ignored.
            //
            // Try to get usable pmas.
            _activeMu.Lock();
            _mappingMu.DowngradeLock();
            for (VmaIterator vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
            {
                if (vseg.ValueRef.EffectivePerms.Any())
                {
                    GetPMAsLocked(ctx, vseg, vseg.AddrRange(), AccessType.NoAccess, true, false, out _, out _);
                }
            }

            // Map all pmas into the active AddressSpace, if we have one.
            _mappingMu.RUnlock();
            if (_as is not null)
            {
                _activeMu.DowngradeLock();
                MapASLocked(ctx, _pmas.FirstSegment(), ApplicationAddrRange(), MMapPlatformEffect.PlatformEffectCommit);
                _activeMu.RUnlock();
            }
            else
            {
                _activeMu.Unlock();
            }
        }
        else
        {
            _mappingMu.Unlock();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Implements get_mempolicy(2) with MPOL_F_ADDR.</summary>
    public Errno NumaPolicy(Addr addr, out NumaPolicy policy, out ulong nodemask)
    {
        _mappingMu.RLock();
        try
        {
            VmaIterator vseg = _vmas.FindSegment(addr.Value);
            if (!vseg.Ok)
            {
                policy = default;
                nodemask = 0;
                return Errno.EFAULT;
            }
            ref Vma vma = ref vseg.ValueRef;
            policy = vma.NumaPolicy;
            nodemask = vma.NumaNodemask;
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Implements mbind(2).</summary>
    public Errno SetNumaPolicy(Addr addr, ulong length, NumaPolicy policy, ulong nodemask)
    {
        if (!addr.IsPageAligned())
        {
            return Errno.EINVAL;
        }
        // Linux allows this to overflow.
        Addr la = new Addr(length).RoundUp(out _);
        AddrRange ar = addr.ToRange(la.Value, out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        if (ar.Length() == 0)
        {
            return Errno.NOERRNO;
        }

        _mappingMu.Lock();
        try
        {
            VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value);
            Addr lastEnd = ar.Start;
            while (true)
            {
                if (!vseg.Ok || lastEnd.Value < vseg.Start)
                {
                    // "EFAULT: ... there was an unmapped hole in the specified
                    // memory range specified [sic] by addr and len." - mbind(2)
                    return Errno.EFAULT;
                }
                vseg = _vmas.Isolate(vseg, ar.R());
                ref Vma vma = ref vseg.ValueRef;
                vma.NumaPolicy = policy;
                vma.NumaNodemask = nodemask;
                lastEnd = vseg.End;
                if (ar.End <= lastEnd)
                {
                    return Errno.NOERRNO;
                }
                vseg = vseg.NextNonEmpty().Seg;
            }
        }
        finally
        {
            _vmas.MergeInsideRange(ar.R());
            _vmas.MergeOutsideRange(ar.R());
            _mappingMu.Unlock();
        }
    }

    private static Errno MadviseAddrRange(Addr addr, ulong length, out AddrRange ar)
    {
        ar = default;
        if (!addr.IsPageAligned())
        {
            return Errno.EINVAL;
        }
        ulong lengthRounded = HostArch.PageRoundUp(length, out bool ok);
        if (!ok)
        {
            return Errno.EINVAL;
        }
        ar = addr.ToRange(lengthRounded, out ok);
        if (!ok)
        {
            ar = default;
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Implements semantics similar to Linux's MADV_DONTNEED.</summary>
    public Errno Decommit(Addr addr, ulong length)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        Errno err = MadviseAddrRange(addr, length, out AddrRange ar);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (length == 0)
        {
            return Errno.NOERRNO;
        }

        _mappingMu.RLock();
        try
        {
            if (IsSealedLocked(ar))
            {
                return Errno.EPERM;
            }
            _activeMu.Lock();
            try
            {
                return DecommitLocked(ar);
            }
            finally
            {
                _activeMu.Unlock();
            }
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    private Errno DecommitLocked(AddrRange ar)
    {
        // This is invalidateLocked(invalidatePrivate=true,
        // invalidateShared=true), with the additional wrinkle that we must
        // refuse to invalidate pmas under mlocked vmas.
        bool didUnmapAS = false;
        PmaIterator pseg = _pmas.LowerBoundSegment(ar.Start.Value);
        VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value);
        if (!vseg.Ok)
        {
            return Errno.ENOMEM;
        }
        bool hadvgap = ar.Start.Value < vseg.Start;
        while (vseg.Ok && vseg.Start < ar.End.Value)
        {
            ref Vma vma = ref vseg.ValueRef;
            if (vma.MLockMode != MLockMode.MLockNone)
            {
                return Errno.EINVAL;
            }
            AddrRange vsegAR = vseg.AddrRange().Intersect(ar);
            while (pseg.Ok && pseg.Start < vsegAR.End.Value)
            {
                ref Pma pma = ref pseg.ValueRef;
                if (vma.Mappable is null && pma.Huge && !IsPMACopyOnWriteLocked(vseg, pseg))
                {
                    AddrRange psegAR = pseg.AddrRange().Intersect(vsegAR);
                    if (!psegAR.IsHugePageAligned())
                    {
                        Addr firstHugeStart = psegAR.Start.HugeRoundDown();
                        Addr firstHugeEnd = firstHugeStart + HostArch.HugePageSize;
                        Addr lastWholeHugeEnd = psegAR.End.HugeRoundDown();
                        if (firstHugeStart != psegAR.Start)
                        {
                            // psegAR.Start is not hugepage-aligned.
                            if (psegAR.End <= firstHugeEnd)
                            {
                                // All of psegAR falls within a single huge
                                // page.
                                _mf.Decommit(pseg.FileRangeOf(psegAR));
                                pseg = pseg.NextSegment();
                                continue;
                            }
                            if (firstHugeEnd == lastWholeHugeEnd && lastWholeHugeEnd != psegAR.End)
                            {
                                // psegAR spans two huge pages, neither of which
                                // is entirely covered.
                                _mf.Decommit(pseg.FileRangeOf(psegAR));
                                pseg = pseg.NextSegment();
                                continue;
                            }
                            _mf.Decommit(pseg.FileRangeOf(new AddrRange(psegAR.Start, firstHugeEnd)));
                            psegAR = psegAR with { Start = firstHugeEnd };
                        }
                        if (psegAR.Start < lastWholeHugeEnd)
                        {
                            // Invalidate the whole huge pages in [psegAR.Start,
                            // lastWholeHugeEnd).
                            pseg = _pmas.Isolate(pseg, new AddrRange(psegAR.Start, lastWholeHugeEnd).R());
                            pma = ref pseg.ValueRef;
                            if (!didUnmapAS)
                            {
                                // Unmap all of ar, not just pseg.Range(), to
                                // minimize host syscalls. AddressSpace mappings
                                // must be removed before pma.file.DecRef().
                                UnmapASLocked(ar);
                                didUnmapAS = true;
                            }
                            pma.File!.DecRef(pseg.FileRange());
                            RemoveRSSLocked(pseg.AddrRange());
                            pseg = _pmas.Remove(pseg).NextSegment();
                        }
                        if (lastWholeHugeEnd != psegAR.End)
                        {
                            _mf.Decommit(pseg.FileRangeOf(new AddrRange(lastWholeHugeEnd, psegAR.End)));
                            pseg = pseg.NextSegment();
                        }
                        continue;
                    }
                }
                pseg = _pmas.Isolate(pseg, vsegAR.R());
                pma = ref pseg.ValueRef;
                if (!didUnmapAS)
                {
                    // Unmap all of ar, not just pseg.Range(), to minimize host
                    // syscalls. AddressSpace mappings must be removed before
                    // pma.file.DecRef().
                    UnmapASLocked(ar);
                    didUnmapAS = true;
                }
                pma.File!.DecRef(pseg.FileRange());
                RemoveRSSLocked(pseg.AddrRange());
                pseg = _pmas.Remove(pseg).NextSegment();
            }
            if (ar.End.Value <= vseg.End)
            {
                break;
            }
            VmaGapIterator vgap = vseg.NextGap();
            if (!vgap.IsEmpty)
            {
                hadvgap = true;
            }
            vseg = vgap.NextSegment();
        }

        if (hadvgap)
        {
            return Errno.ENOMEM;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Mutates the vmas of a madvise range (Go: the callback of madviseMutateVMAs).</summary>
    private interface IVmaMutator
    {
        Errno Mutate(ref Vma vma);
    }

    private Errno MadviseMutateVMAs<TMutator>(Addr addr, ulong length, TMutator f)
        where TMutator : IVmaMutator
    {
        Errno err = MadviseAddrRange(addr, length, out AddrRange ar);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (length == 0)
        {
            return Errno.NOERRNO;
        }

        _mappingMu.Lock();
        try
        {
            if (IsSealedLocked(ar))
            {
                return Errno.EPERM;
            }
            VmaIterator vseg = _vmas.LowerBoundSegmentSplitBefore(ar.Start.Value);
            if (!vseg.Ok)
            {
                return Errno.ENOMEM;
            }
            bool hadvgap = ar.Start.Value < vseg.Start;
            while (vseg.Start < ar.End.Value)
            {
                vseg = _vmas.SplitAfter(vseg, ar.End.Value);
                err = f.Mutate(ref vseg.ValueRef);
                vseg = _vmas.MergePrev(vseg);
                if (err != Errno.NOERRNO)
                {
                    _vmas.MergeNext(vseg);
                    return err;
                }
                if (ar.End.Value <= vseg.End)
                {
                    _vmas.MergeNext(vseg);
                    break;
                }
                VmaGapIterator vgap = vseg.NextGap();
                if (!vgap.IsEmpty)
                {
                    hadvgap = true;
                }
                vseg = vgap.NextSegment();
                if (!vseg.Ok)
                {
                    return Errno.ENOMEM;
                }
            }
            if (hadvgap)
            {
                return Errno.ENOMEM;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.Unlock();
        }
    }

    private readonly struct DontForkMutator(bool dontfork) : IVmaMutator
    {
        public Errno Mutate(ref Vma vma)
        {
            vma.DontFork = dontfork;
            return Errno.NOERRNO;
        }
    }

    private readonly struct DontDumpMutator(bool dontdump) : IVmaMutator
    {
        public Errno Mutate(ref Vma vma)
        {
            vma.DontDump = dontdump;
            return Errno.NOERRNO;
        }
    }

    private readonly struct AnonNameMutator(string name, bool nameIsNil) : IVmaMutator
    {
        public Errno Mutate(ref Vma vma)
        {
            if (vma.NameMut == NameMut.NameMutDisallowed)
            {
                return Errno.EBADF;
            }
            if (nameIsNil)
            {
                vma.Name = "";
                return Errno.NOERRNO;
            }
            vma.Name = vma.NameMut switch
            {
                NameMut.NameMutAnon => "[anon:" + name + "]",
                NameMut.NameMutAnonShmem => "[anon_shmem:" + name + "]",
                _ => throw new InvalidOperationException($"unknown memmap.NameMut: {(byte)vma.NameMut}"),
            };
            return Errno.NOERRNO;
        }
    }

    /// <summary>Implements MADV_DONTFORK and MADV_DOFORK.</summary>
    public Errno SetDontFork(Addr addr, ulong length, bool dontfork)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        return MadviseMutateVMAs(addr, length, new DontForkMutator(dontfork));
    }

    /// <summary>Implements MADV_DONTDUMP and MADV_DODUMP.</summary>
    public Errno SetDontDump(Addr addr, ulong length, bool dontdump)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        return MadviseMutateVMAs(addr, length, new DontDumpMutator(dontdump));
    }

    /// <summary>Implements prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME). name holds Go string bytes.</summary>
    public Errno SetVMAAnonName(Addr addr, ulong length, string name, bool nameIsNil)
    {
        // Linux: mm/madvise.c:madvise_set_anon_name() => is_valid_name_char()
        foreach (char c in name)
        {
            if (c <= 0x1f || c >= 0x7f || c == '\\' || c == '`' || c == '$' || c == '[' || c == ']')
            {
                return Errno.EINVAL;
            }
        }
        return MadviseMutateVMAs(addr, length, new AnonNameMutator(name, nameIsNil));
    }

    /// <summary>Implements msync(2).</summary>
    public Errno MSync(IContext ctx, Addr addr, ulong length, MSyncOpts opts)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        if (addr != addr.RoundDown())
        {
            return Errno.EINVAL;
        }
        if (length == 0)
        {
            return Errno.NOERRNO;
        }
        Addr la = new Addr(length).RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        AddrRange ar = addr.ToRange(la.Value, out ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }

        // Can't defer mm.mappingMu.RUnlock(); see below.
        _mappingMu.RLock();
        VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value);
        if (!vseg.Ok)
        {
            _mappingMu.RUnlock();
            return Errno.ENOMEM;
        }
        bool unmapped = false;
        Addr lastEnd = ar.Start;
        while (true)
        {
            if (!vseg.Ok)
            {
                _mappingMu.RUnlock();
                unmapped = true;
                break;
            }
            if (lastEnd.Value < vseg.Start)
            {
                unmapped = true;
            }
            lastEnd = vseg.End;
            ref Vma vma = ref vseg.ValueRef;
            if (opts.Invalidate && vma.MLockMode != MLockMode.MLockNone)
            {
                _mappingMu.RUnlock();
                return Errno.EBUSY;
            }
            // It's only possible to have dirtied the Mappable through a shared
            // mapping. Don't check if the mapping is writable, because mprotect
            // may have changed this, and also because Linux doesn't.
            IMappingIdentity? id = vma.Id;
            if (opts.Sync && id is not null && vma.Mappable is not null && !vma.Private)
            {
                // We can't call memmap.MappingIdentity.Msync while holding
                // mm.mappingMu since it may take fs locks that precede it in
                // the lock order.
                id.IncRef();
                MappableRange mr = vseg.MappableRangeOf(vseg.AddrRange().Intersect(ar));
                _mappingMu.RUnlock();
                Errno err = id.Msync(ctx, mr);
                id.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (lastEnd >= ar.End)
                {
                    break;
                }
                _mappingMu.RLock();
                vseg = _vmas.LowerBoundSegment(lastEnd.Value);
            }
            else
            {
                if (lastEnd >= ar.End)
                {
                    _mappingMu.RUnlock();
                    break;
                }
                vseg = vseg.NextSegment();
            }
        }

        if (unmapped)
        {
            return Errno.ENOMEM;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns the key of a shared futex at addr.</summary>
    public Errno GetSharedFutexKey(IContext ctx, Addr addr, out FutexKey key)
    {
        key = default;
        AddrRange ar = addr.ToRange(4, out bool ok); // sizeof(int32).
        if (!ok)
        {
            return Errno.EFAULT;
        }

        _mappingMu.RLock();
        try
        {
            Errno err = GetVMAsLocked(ar, AccessType.ReadOnly, false, out VmaIterator vseg, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ref Vma vma = ref vseg.ValueRef;

            if (vma.Private)
            {
                key = new FutexKey { Kind = KeyKind.KindSharedPrivate, Offset = addr.Value };
                return Errno.NOERRNO;
            }

            vma.Id?.IncRef();
            key = new FutexKey
            {
                Kind = KeyKind.KindSharedMappable,
                Mappable = vma.Mappable,
                MappingIdentity = vma.Id,
                Offset = vseg.MappableOffsetAt(addr),
            };
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Returns the size of the address space in bytes.</summary>
    public ulong VirtualMemorySize()
    {
        _mappingMu.RLock();
        try
        {
            return _usageAS;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Returns the mapped bytes in ar.</summary>
    public ulong VirtualMemorySizeRange(AddrRange ar)
    {
        _mappingMu.RLock();
        try
        {
            return _vmas.SpanRange(ar.R());
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Returns the resident set size in bytes.</summary>
    public ulong ResidentSetSize()
    {
        _activeMu.RLock();
        try
        {
            return _curRSS;
        }
        finally
        {
            _activeMu.RUnlock();
        }
    }

    /// <summary>Returns the maximum resident set size in bytes.</summary>
    public ulong MaxResidentSetSize()
    {
        _activeMu.RLock();
        try
        {
            return _maxRSS;
        }
        finally
        {
            _activeMu.RUnlock();
        }
    }

    /// <summary>Returns the size of private data segments in bytes.</summary>
    public ulong VirtualDataSize()
    {
        _mappingMu.RLock();
        try
        {
            return _dataAS;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Enables private membarrier commands.</summary>
    public void EnableMembarrierPrivate() => _membarrierPrivateEnabled.Store(1);

    /// <summary>Reports whether private membarrier commands are enabled.</summary>
    public bool IsMembarrierPrivateEnabled() => _membarrierPrivateEnabled.Load() != 0;

    /// <summary>Enables RSEQ membarrier commands.</summary>
    public void EnableMembarrierRSeq() => _membarrierRSeqEnabled.Store(1);

    /// <summary>Reports whether RSEQ membarrier commands are enabled.</summary>
    public bool IsMembarrierRSeqEnabled() => _membarrierRSeqEnabled.Load() != 0;

    /// <summary>
    /// Finds a vma named name that starts in ar and returns its start and
    /// offset. Go returns a formatted error when none matches; the port
    /// returns ENOENT.
    /// </summary>
    public Errno FindVMAByName(AddrRange ar, string name, out Addr addr, out ulong offset)
    {
        _mappingMu.RLock();
        try
        {
            for (VmaIterator vseg = _vmas.LowerBoundSegment(ar.Start.Value); vseg.Ok; vseg = vseg.NextSegment())
            {
                Addr start = vseg.Start;
                if (!ar.Contains(start))
                {
                    break;
                }
                ref Vma vma = ref vseg.ValueRef;
                if (string.Equals(vma.Name, name, StringComparison.Ordinal))
                {
                    addr = start;
                    offset = vma.Off;
                    return Errno.NOERRNO;
                }
            }
            addr = default;
            offset = 0;
            return Errno.ENOENT;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>Returns the range of the vma containing addr.</summary>
    public Errno FindVMARange(Addr addr, out AddrRange ar)
    {
        _mappingMu.RLock();
        try
        {
            VmaIterator vseg = _vmas.FindSegment(addr.Value);
            if (!vseg.Ok)
            {
                ar = default;
                return Errno.EFAULT;
            }
            ar = vseg.AddrRange();
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    // shm.go

    /// <summary>Detaches the shm segment attached at addr (shmdt(2)).</summary>
    public Errno DetachShm(IContext ctx, Addr addr)
    {
        if (addr != addr.RoundDown())
        {
            return Errno.EINVAL;
        }

        List<IMappingIdentity>? droppedIDs = null;
        _mappingMu.Lock();
        try
        {
            ShmSeg? detached = null;
            // Find the first vma containing addr: Linux detaches the first
            // segment it finds at or after addr whose offset matches.
            VmaIterator vseg = _vmas.LowerBoundSegment(addr.Value);
            while (vseg.Ok)
            {
                ref Vma vma = ref vseg.ValueRef;
                if (vma.Mappable is ShmSeg shm && vseg.Start >= addr.Value && vseg.Start - addr.Value == vma.Off)
                {
                    detached = shm;
                    VmaGapIterator vgap = UnmapLocked(ctx, vseg.AddrRange(), ref droppedIDs);
                    vseg = vgap.NextSegment();
                    break;
                }
                vseg = vseg.NextSegment();
            }

            if (detached is null)
            {
                // There is no shared memory segment attached at addr.
                return Errno.EINVAL;
            }

            // Remove all vmas that could have been created by the same attach.
            Addr end = addr + detached.EffectiveSize();
            while (vseg.Ok && vseg.End <= end.Value)
            {
                ref Vma vma = ref vseg.ValueRef;
                if (vma.Mappable == detached && vseg.Start - addr.Value == vma.Off)
                {
                    VmaGapIterator vgap = UnmapLocked(ctx, vseg.AddrRange(), ref droppedIDs);
                    vseg = vgap.NextSegment();
                }
                else
                {
                    vseg = vseg.NextSegment();
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            _mappingMu.Unlock();
            DropIDs(ctx, droppedIDs);
        }
    }
}
