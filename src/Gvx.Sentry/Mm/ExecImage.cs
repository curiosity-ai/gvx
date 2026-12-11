// Port of pkg/sentry/mm/gvx_exec_image_xplat.go.

using System.Buffers;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Secio;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

public sealed partial class MemoryManager
{
    private const ulong HostBlockSize = 0x4000;

    /// <summary>Reports what backs addr (platform.ExecImageProvider).</summary>
    public ExecImage ExecImageAt(IContext ctx, Addr addr)
    {
        _mappingMu.RLock();
        VmaIterator vseg = _vmas.FindSegment(addr.Value);
        if (!vseg.Ok)
        {
            _mappingMu.RUnlock();
            return new ExecImage { Kind = MappingKind.MappingUnmapped };
        }
        ref Vma vma = ref vseg.ValueRef;
        if (vma.Mappable is null)
        {
            _mappingMu.RUnlock();
            return new ExecImage { Kind = MappingKind.MappingAnonymous };
        }
        if (vma.Id is not FileDescription fd)
        {
            _mappingMu.RUnlock();
            return new ExecImage { Kind = MappingKind.MappingSpecial };
        }
        fd.IncRef();
        ulong offset = vma.Off + (addr.Value - vseg.Start);
        _mappingMu.RUnlock();
        return new ExecImage
        {
            Kind = MappingKind.MappingFile,
            Device = fd.DeviceID(),
            Inode = fd.InodeID(),
            Offset = offset,
            File = new FileReaderAt(ctx, fd),
            Release = () => fd.DecRef(ctx),
        };
    }

    /// <summary>Reports whether any vma overlaps ar.</summary>
    public bool HasMappingIn(AddrRange ar)
    {
        _mappingMu.RLock();
        try
        {
            VmaIterator seg = _vmas.LowerBoundSegment(ar.Start.Value);
            return seg.Ok && seg.Start < ar.End.Value;
        }
        finally
        {
            _mappingMu.RUnlock();
        }
    }

    /// <summary>
    /// Maps the readable page at addr into the address space, coalescing a
    /// private host block when it can (platform.SubBlockPopulator).
    /// </summary>
    public bool PopulateSubBlock(IContext ctx, Addr addr)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        AddrRange ar = addr.RoundDown().ToRange(HostArch.PageSize, out bool ok);
        if (!ok)
        {
            return false;
        }
        _mappingMu.RLock();
        VmaIterator vseg = _vmas.FindSegment(ar.Start.Value);
        if (!vseg.Ok)
        {
            _mappingMu.RUnlock();
            return false;
        }
        ref Vma vma = ref vseg.ValueRef;
        if (!vma.EffectivePerms.Read && !vma.EffectivePerms.Execute)
        {
            _mappingMu.RUnlock();
            return false;
        }
        AccessType at = AccessType.ReadOnly;
        if (!vma.EffectivePerms.Read)
        {
            at = AccessType.ExecuteOnly;
        }
        else if (vma.Mappable is not null && vma.Private && vma.EffectivePerms.Write && !vma.EffectivePerms.Execute)
        {
            at = vma.EffectivePerms;
        }
        _activeMu.Lock();
        Errno err = GetPMAsLocked(ctx, vseg, ar, at, false, false, out PmaIterator pseg, out _);
        if (err != Errno.NOERRNO)
        {
            _activeMu.Unlock();
            _mappingMu.RUnlock();
            return false;
        }
        Addr blockStart = ar.Start.Value & ~(HostBlockSize - 1);
        var blockAR = new AddrRange(blockStart, blockStart + HostBlockSize);
        bool coalesced = CoalescePrivateBlockLocked(ctx, blockAR, out List<FileRange>? oldFRs);
        _mappingMu.RUnlock();
        _activeMu.DowngradeLock();
        if (coalesced)
        {
            err = MapASLocked(ctx, _pmas.LowerBoundSegment(blockAR.Start.Value), blockAR, MMapPlatformEffect.PlatformEffectPopulate);
        }
        else
        {
            err = MapASLocked(ctx, pseg, ar, MMapPlatformEffect.PlatformEffectPopulate);
        }
        _activeMu.RUnlock();
        if (oldFRs is not null)
        {
            foreach (FileRange oldFR in oldFRs)
            {
                _mf.DecRef(oldFR);
            }
        }
        return err == Errno.NOERRNO;
    }

    /// <summary>
    /// Moves the private writable pages of blockAR into one aligned host
    /// block of the MemoryFile. Returns the replaced ranges, which the caller
    /// releases once the old mappings are gone.
    /// </summary>
    private bool CoalescePrivateBlockLocked(IContext ctx, AddrRange blockAR, out List<FileRange>? oldFRs)
    {
        oldFRs = null;
        IHostBlockOwner? owner = _as as IHostBlockOwner;
        byte present = 0;
        bool alreadyAligned = true;
        ulong firstOff = 0;
        ulong pageSize = HostArch.PageSize;
        for (PmaIterator seg = _pmas.LowerBoundSegment(blockAR.Start.Value); seg.Ok && seg.Start < blockAR.End.Value; seg = seg.NextSegment())
        {
            ref Pma pma = ref seg.ValueRef;
            if (!ReferenceEquals(pma.File, _mf) || !pma.Private || pma.NeedCOW || !pma.EffectivePerms.Read || !pma.EffectivePerms.Write || pma.EffectivePerms.Execute)
            {
                return false;
            }
            AddrRange sub = seg.AddrRange().Intersect(blockAR);
            for (Addr p = sub.Start; p < sub.End; p += pageSize)
            {
                ulong i = (p - blockAR.Start) / pageSize;
                ulong off = pma.Off + (p.Value - seg.Start);
                if (present == 0)
                {
                    firstOff = off - i * pageSize;
                    alreadyAligned = off >= i * pageSize && firstOff % HostBlockSize == 0;
                }
                else if (off != firstOff + i * pageSize)
                {
                    alreadyAligned = false;
                }
                present |= (byte)(1 << (int)i);
            }
            if (seg.GetInternalMappingsLocked(sub, out _) != Errno.NOERRNO)
            {
                return false;
            }
        }
        byte allPages = (byte)((1 << (int)(HostBlockSize / pageSize)) - 1);
        if (present == 0)
        {
            return false;
        }
        byte spare = (byte)(allPages & ~present);
        if (spare != 0)
        {
            if (owner is null)
            {
                return false;
            }
            for (ulong i = 0; i < HostBlockSize / pageSize; i++)
            {
                if ((spare & (1 << (int)i)) == 0)
                {
                    continue;
                }
                VmaIterator vseg = _vmas.FindSegment(blockAR.Start.Value + i * pageSize);
                if (vseg.Ok && vseg.ValueRef.EffectivePerms.Any())
                {
                    return false;
                }
            }
        }
        if (alreadyAligned && spare == 0)
        {
            return true;
        }
        Errno err = _mf.AllocateAligned(HostBlockSize, HostBlockSize, new AllocOpts
        {
            Kind = MemoryKind.Anonymous,
            MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx),
            Mode = AllocationMode.AllocateAndWritePopulate,
        }, out FileRange fr);
        if (err != Errno.NOERRNO)
        {
            return false;
        }
        err = _mf.MapInternal(fr, AccessType.WriteOnly, out BlockSeq dsts);
        if (err != Errno.NOERRNO)
        {
            _mf.DecRef(fr);
            return false;
        }
        UnmapASLocked(blockAR);
        for (PmaIterator seg = _pmas.LowerBoundSegment(blockAR.Start.Value); seg.Ok && seg.Start < blockAR.End.Value; seg = seg.NextSegment())
        {
            AddrRange subAR = seg.AddrRange().Intersect(blockAR);
            if (InternalMappingsLocked(seg, subAR, out BlockSeq srcs) != Errno.NOERRNO)
            {
                _mf.DecRef(fr);
                return false;
            }
            BlockSeq subDsts = dsts.DropFirst64(subAR.Start - blockAR.Start).TakeFirst64(subAR.Length());
            if (BlockSeq.CopySeq(subDsts, srcs, out _) != Errno.NOERRNO)
            {
                _mf.DecRef(fr);
                return false;
            }
        }
        if (spare != 0)
        {
            owner!.AdoptHostBlock(blockAR.Start, _mf, fr, spare);
        }
        oldFRs = [];
        for (PmaIterator seg = _pmas.LowerBoundSegment(blockAR.Start.Value); seg.Ok && seg.Start < blockAR.End.Value; seg = seg.NextSegment())
        {
            PmaIterator iseg = _pmas.Isolate(seg, blockAR.R());
            oldFRs.Add(iseg.FileRange());
            ref Pma pma = ref iseg.ValueRef;
            pma.Off = fr.Start + (iseg.Start - blockAR.Start.Value);
            pma.InternalMappings = default;
            PmaIterator cur = iseg;
            PmaIterator prev = cur.PrevSegment();
            if (prev.Ok)
            {
                PmaIterator merged = _pmas.Merge(prev, cur);
                if (merged.Ok)
                {
                    cur = merged;
                }
            }
            if (cur.End == blockAR.End.Value)
            {
                PmaIterator next = cur.NextSegment();
                if (next.Ok)
                {
                    PmaIterator merged = _pmas.Merge(cur, next);
                    if (merged.Ok)
                    {
                        cur = merged;
                    }
                }
                break;
            }
            seg = cur;
        }
        return true;
    }

    /// <summary>Reads a file description at absolute offsets (Go: fileReaderAt).</summary>
    private sealed class FileReaderAt(IContext ctx, FileDescription fd) : IReaderAt
    {
        public Errno ReadAt(Span<byte> dst, long off, out int n)
        {
            int total = 0;
            byte[] buf = ArrayPool<byte>.Shared.Rent(Math.Max(dst.Length, 1));
            try
            {
                while (total < dst.Length)
                {
                    int want = dst.Length - total;
                    Errno err = fd.PRead(ctx, new IOSequence(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(0, (ulong)want)), default), off + total, default, out long rn);
                    buf.AsSpan(0, (int)rn).CopyTo(dst[total..]);
                    total += (int)rn;
                    if (err != Errno.NOERRNO)
                    {
                        n = total;
                        return err == GoErr.EOF ? GoErr.EOF : err;
                    }
                    if (rn == 0)
                    {
                        n = total;
                        return GoErr.EOF;
                    }
                }
                n = total;
                return Errno.NOERRNO;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }
    }
}
