// Port of pkg/sentry/mm/lifecycle.go.

using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using PmaGapIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.GapIterator;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

public sealed partial class MemoryManager
{
    /// <summary>
    /// Splits pseg so that it lies within one vma, seeking vseg forward to
    /// that vma. Returns both.
    /// </summary>
    private (PmaIterator Pseg, VmaIterator Vseg) IsolatePMAToVMALocked(PmaIterator pseg, VmaIterator vseg)
    {
        vseg = vseg.SeekNextLowerBound(pseg.Start);
        return (_pmas.Isolate(pseg, vseg.Range), vseg);
    }

    /// <summary>Releases what a failed Fork gave the new memory manager.</summary>
    private void AbortForkLocked(IContext ctx, ref List<IMappingIdentity>? droppedIDs)
    {
        for (PmaIterator pseg = _pmas.FirstSegment(); pseg.Ok; pseg = pseg.NextSegment())
        {
            pseg.ValueRef.File!.DecRef(pseg.FileRange());
        }
        _pmas.RemoveAll();
        RemoveVMAsLocked(ctx, ApplicationAddrRange(), ref droppedIDs);
        _as!.Release();
    }

    /// <summary>Creates a copy of mm with one user, as fork(2) does.</summary>
    public Exception? Fork(IContext ctx, out MemoryManager? result)
    {
        result = null;
        _activeMu.RLock();
        bool syscallPatchingDisabled = _syscallPatchingDisabled;
        _activeMu.RUnlock();

        Exception? asErr = _p.NewAddressSpace(new AddressSpaceOptions(syscallPatchingDisabled), out IAddressSpace? addressSpace);
        if (asErr is not null)
        {
            return asErr;
        }

        AddressSpace()!.PreFork();
        List<IMappingIdentity>? droppedIDs = null;
        try
        {
            lock (_metadataMu)
            {
                _mappingMu.RLock();
                try
                {
                    Errno err = ForkLocked(ctx, addressSpace!, syscallPatchingDisabled, ref droppedIDs, out result);
                    return err == Errno.NOERRNO ? null : new LinuxErrorException(err);
                }
                finally
                {
                    _mappingMu.RUnlock();
                }
            }
        }
        finally
        {
            DropIDs(ctx, droppedIDs);
            AddressSpace()!.PostFork();
        }
    }

    private Errno ForkLocked(IContext ctx, IAddressSpace addressSpace, bool syscallPatchingDisabled, ref List<IMappingIdentity>? droppedIDs, out MemoryManager? result)
    {
        result = null;
        var mm2 = new MemoryManager(_p, _mf, _haveASIO, addressSpace)
        {
            _layout = _layout,
            _brk = _brk,
            _usageAS = _usageAS,
            _dataAS = _dataAS,
            // "The child does not inherit its parent's memory locks
            // (mlock(2), mlockall(2))." - fork(2). So lockedAS is 0 and
            // defMLockMode is MLockNone, which are the zero values.
            _captureInvalidations = true,
            _argv = _argv,
            _envv = _envv,
            _auxv = [.. _auxv],
            // IncRef'd below, once we know that there isn't an error.
            _executable = _executable,
            _userNS = _userNS,
            _vdsoSigReturnAddr = _vdsoSigReturnAddr,
        };
        mm2._dumpability.Store(_dumpability.Load());

        // Copy vmas.
        bool dontforks = false;
        var eagerForkARs = new List<AddrRange>();
        var dstvgap = mm2._vmas.FirstGap();
        for (VmaIterator srcvseg = _vmas.FirstSegment(); srcvseg.Ok; srcvseg = srcvseg.NextSegment())
        {
            Vma vma = srcvseg.ValueRef.Copy(); // copy, not alias
            AddrRange vmaAR = srcvseg.AddrRange();

            if (vma.DontFork)
            {
                ulong length = vmaAR.Length();
                mm2._usageAS -= length;
                if (vma.IsPrivateDataLocked())
                {
                    mm2._dataAS -= length;
                }
                dontforks = true;
                continue;
            }
            if (vma.EagerForkCopy)
            {
                eagerForkARs.Add(vmaAR);
            }

            // Inform the Mappable, if any, of the new mapping.
            if (vma.Mappable is not null)
            {
                Errno err = vma.Mappable.AddMapping(ctx, mm2, vmaAR, vma.Off, vma.CanWriteMappableLocked());
                if (err != Errno.NOERRNO)
                {
                    mm2.RemoveVMAsLocked(ctx, mm2.ApplicationAddrRange(), ref droppedIDs);
                    addressSpace.Release();
                    return err;
                }
            }
            vma.Id?.IncRef();
            vma.MLockMode = MLockMode.MLockNone;
            dstvgap = mm2._vmas.Insert(dstvgap, vmaAR.R(), vma).NextGap();
            // We don't need to update mm2.usageAS since we copied it from mm
            // above.
        }

        // Copy pmas. We have to lock mm.activeMu for writing to make existing
        // private pmas copy-on-write. We also have to lock mm2.activeMu since
        // after copying vmas above, memmap.Mappables may call mm2.Invalidate.
        // We only copy private pmas, since in the common case where fork(2) is
        // immediately followed by execve(2), copying non-private pmas that can
        // be regenerated by calling memmap.Mappable.Translate is a waste of
        // time. (Linux does the same; compare kernel/fork.c:dup_mmap() =>
        // mm/memory.c:copy_page_range().)
        _activeMu.Lock();
        mm2._activeMu.Lock();
        AddrRange unmapAR = default;
        try
        {
            mm2._syscallPatchingDisabled = syscallPatchingDisabled;
            Errno err = ForkPMAsLocked(ctx, mm2, dontforks, eagerForkARs, ref unmapAR, ref droppedIDs);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            // Replay any invalidations that occurred during the copy.
            mm2._captureInvalidations = false;
            if (mm2._capturedInvalidations is { } captured)
            {
                foreach (var (ar, opts) in captured)
                {
                    mm2.InvalidateLocked(ar, opts.InvalidatePrivate, true);
                }
            }
            mm2._capturedInvalidations = null;
        }
        finally
        {
            if (unmapAR.Length() != 0)
            {
                UnmapASLocked(unmapAR);
            }
            mm2._activeMu.Unlock();
            if (dontforks || _hasPinned)
            {
                _pmas.MergeInsideRange(ApplicationAddrRange().R());
            }
            _activeMu.Unlock();
        }

        if (mm2._executable is not null)
        {
            mm2._executable.IncRef();
            mm2._executable.DenyWriteAccess();
        }
        result = mm2;
        return Errno.NOERRNO;
    }

    private Errno ForkPMAsLocked(IContext ctx, MemoryManager mm2, bool dontforks, List<AddrRange> eagerForkARs, ref AddrRange unmapAR, ref List<IMappingIdentity>? droppedIDs)
    {
        VmaIterator srcvseg = _vmas.FirstSegment();
        PmaGapIterator dstpgap = mm2._pmas.FirstGap();
        uint memCgID = MemoryFile.MemoryCgroupIDFromContext(ctx);
        int eagerIdx = 0;
        for (PmaIterator srcpseg = _pmas.FirstSegment(); srcpseg.Ok; srcpseg = srcpseg.NextSegment())
        {
            if (!srcpseg.ValueRef.Private)
            {
                continue;
            }

            while (eagerIdx < eagerForkARs.Count && eagerForkARs[eagerIdx].End.Value <= srcpseg.Start)
            {
                eagerIdx++;
            }

            bool eager = eagerIdx < eagerForkARs.Count && eagerForkARs[eagerIdx].Overlaps(srcpseg.AddrRange());
            if (dontforks || eager)
            {
                // This pma may be mapped by vmas for which dontfork or
                // eagerForkCopy differ, so isolate it to a single vma.
                (srcpseg, srcvseg) = IsolatePMAToVMALocked(srcpseg, srcvseg);
                ref Vma srcvma = ref srcvseg.ValueRef;
                if (srcvma.DontFork)
                {
                    continue;
                }
                if (srcvma.EagerForkCopy)
                {
                    Errno err = ForkCopyPMALocked(mm2, srcpseg, ref dstpgap, memCgID);
                    if (err != Errno.NOERRNO)
                    {
                        mm2.AbortForkLocked(ctx, ref droppedIDs);
                        return err;
                    }
                    continue;
                }
            }

            // If the pma is pinned, it cannot be copy-on-write, so copy the
            // shared parts eagerly.
            if (_hasPinned && !srcpseg.ValueRef.NeedCOW)
            {
                if (_mf.FirstSharedRange(srcpseg.FileRange(), out FileRange sfr))
                {
                    ulong off = srcpseg.ValueRef.Off;
                    var sar = new AddrRange(srcpseg.Start + (sfr.Start - off), srcpseg.Start + (sfr.End - off));
                    if (sar.Start.Value > srcpseg.Start)
                    {
                        // Treat the unshared prefix normally; the shared part
                        // is copied when the loop reaches it.
                        srcpseg = _pmas.Isolate(srcpseg, new AddrRange(srcpseg.Start, sar.Start).R());
                    }
                    else
                    {
                        srcpseg = _pmas.Isolate(srcpseg, sar.R());
                        Errno err = ForkCopyPMALocked(mm2, srcpseg, ref dstpgap, memCgID);
                        if (err != Errno.NOERRNO)
                        {
                            mm2.AbortForkLocked(ctx, ref droppedIDs);
                            return err;
                        }
                        continue;
                    }
                }
            }

            ref Pma pma = ref srcpseg.ValueRef;
            // Inform the parent that its pma is copy-on-write: unmap it from
            // the AddressSpace if it is writable.
            if (!pma.NeedCOW)
            {
                pma.NeedCOW = true;
                if (pma.EffectivePerms.Write)
                {
                    // We don't want to unmap the whole address space, even
                    // though doing so would reduce calls to unmapASLocked(),
                    // because mm will most likely continue to be used after
                    // the fork, so unmapping pmas unnecessarily will result in
                    // extra page faults.
                    if (unmapAR.End.Value == srcpseg.Start)
                    {
                        unmapAR = unmapAR with { End = srcpseg.End };
                    }
                    else
                    {
                        if (unmapAR.Length() != 0)
                        {
                            UnmapASLocked(unmapAR);
                        }
                        unmapAR = srcpseg.AddrRange();
                    }
                    pma.EffectivePerms = pma.EffectivePerms with { Write = false };
                }
                pma.MaxPerms = pma.MaxPerms with { Write = false };
            }
            FileRange fr = srcpseg.FileRange();
            _mf.IncRef(fr, memCgID);
            AddrRange addrRange = srcpseg.AddrRange();
            mm2.AddRSSLocked(addrRange);
            dstpgap = mm2._pmas.Insert(dstpgap, addrRange.R(), pma).NextGap();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Copies a private pma into mm2 instead of sharing it copy-on-write.</summary>
    private Errno ForkCopyPMALocked(MemoryManager mm2, PmaIterator srcpseg, ref PmaGapIterator dstpgap, uint memCgID)
    {
        AddrRange copyAR = srcpseg.AddrRange();
        Errno err = srcpseg.GetInternalMappingsLocked(copyAR, out BlockSeq ims);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var reader = new BlockSeqReaderFunc(ims);
        bool huge = _mf.HugepagesEnabled() && copyAR.IsHugePageAligned();
        err = _mf.Allocate(copyAR.Length(), new AllocOpts
        {
            Kind = MemoryKind.Anonymous,
            MemCgID = memCgID,
            Mode = AllocationMode.AllocateAndWritePopulate,
            Huge = huge,
            ReaderFunc = reader.ReadToBlocks,
        }, out FileRange fr);
        if (err != Errno.NOERRNO)
        {
            if (err == GoErr.SafecopyBus)
            {
                // Compare Linux's mm/memory.c:copy_present_page() =>
                // copy_mc_user_highpage().
                err = Errno.EHWPOISON;
            }
            if (fr.Length() != 0)
            {
                _mf.DecRef(fr);
            }
            return err;
        }
        Pma newpma = srcpseg.Value;
        newpma.Off = fr.Start;
        newpma.Huge = huge;
        newpma.InternalMappings = default;
        mm2.AddRSSLocked(copyAR);
        dstpgap = mm2._pmas.Insert(dstpgap, copyAR.R(), newpma).NextGap();
        return Errno.NOERRNO;
    }

    /// <summary>Adds a user unless the count already reached zero; returns whether it did.</summary>
    public bool IncUsers()
    {
        while (true)
        {
            int users = _users.Load();
            if (users == 0)
            {
                return false;
            }
            if (_users.CompareAndSwap(users, users + 1))
            {
                return true;
            }
        }
    }

    /// <summary>Drops a user; the last one releases the address space and every mapping.</summary>
    public void DecUsers(IContext ctx)
    {
        int users = _users.Add(-1);
        if (users > 0)
        {
            return;
        }
        if (users < 0)
        {
            throw new InvalidOperationException($"Invalid MemoryManager.users: {users}");
        }

        DestroyAIOManager(ctx);

        FileDescription? exe;
        lock (_metadataMu)
        {
            exe = _executable;
            _executable = null;
        }
        if (exe is not null)
        {
            exe.AllowWriteAccess();
            exe.DecRef(ctx);
        }

        _activeMu.Lock();
        // Sanity check.
        if (_as is not null)
        {
            _as.Release();
            _as = null;
        }
        _activeMu.Unlock();

        List<IMappingIdentity>? droppedIDs = null;
        _mappingMu.Lock();
        // If mm is being dropped before mm.SetMmapLayout was called,
        // mm.applicationAddrRange() will be empty.
        AddrRange appAR = ApplicationAddrRange();
        if (appAR.Length() != 0)
        {
            UnmapLocked(ctx, appAR, ref droppedIDs);
        }
        _mappingMu.Unlock();
        DropIDs(ctx, droppedIDs);
    }
}
