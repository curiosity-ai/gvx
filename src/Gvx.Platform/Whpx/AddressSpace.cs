// Port of pkg/sentry/platform/whpx/address_space.go: an address space with
// its own guest page tables over reference-counted Stage-2 regions.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Whpx;

/// <summary>A file that supplies explicit 64-bit host addresses; unit tests use it (hostBlockFile).</summary>
internal interface IHostBlockFile
{
    Exception? HostBlocks(FileRange fr, AccessType at, out HostBlock[] blocks);
}

/// <summary>
/// The platform.AddressSpace of the partition (AddressSpace). MapFile installs
/// 4 KiB or 2 MiB Stage-1 leaves over Stage-2 GPA runs of each file.
/// </summary>
internal sealed class WhpxAddressSpace : IAddressSpace
{
    internal readonly WhpxPlatform P;
    internal readonly ulong ID;
    internal readonly GuestTableAlloc Alloc;
    internal GuestPageTables? PT;

    // Mu guards PT, Regions, and Released. It comes before the region map lock.
    internal readonly Lock Mu = new();
    internal readonly RegionUser Regions = new();
    private bool _released;

    private long _gen;
    private int _dead;

    private WhpxAddressSpace(WhpxPlatform p)
    {
        P = p;
        ID = p.NextASID();
        Alloc = new GuestTableAlloc(p.Pool!, p.Arm64);
    }

    /// <summary>The invalidation count; a processor flushes its TLB when its copy differs.</summary>
    internal ulong Gen => (ulong)Interlocked.Read(ref _gen);

    /// <summary>Set after Release; a Switch on a released address space fails.</summary>
    internal bool Dead => Volatile.Read(ref _dead) != 0;

    internal static Exception? New(WhpxPlatform p, out WhpxAddressSpace? asOut)
    {
        asOut = null;
        WhpxAddressSpace @as = new(p);
        p.TablesMu.EnterReadLock();
        try
        {
            if (p.TablesFreed)
            {
                return Whpx.ErrClosed;
            }
            if (@as.Alloc.Reserve(2) is { } err)
            {
                @as.Alloc.Drain();
                return new WrappedError("whpx: reserve page tables: " + err.Message, err);
            }
            @as.PT = GuestPageTables.NewWithUpper(@as.Alloc, p.Kernel!.PT, p.Kernel.Layout.Base);
        }
        finally
        {
            p.TablesMu.ExitReadLock();
        }
        asOut = @as;
        return null;
    }

    /// <summary>The root register value: CR3 on amd64, TTBR0_EL1 on arm64 (rootValue).</summary>
    internal ulong RootValue() => PT!.Root();

    internal void AddActive(Vcpu v) => Volatile.Write(ref v.CurAS, this);

    internal void RemoveActive(Vcpu v) => Volatile.Write(ref v.CurAS, null);

    /// <summary>Makes every processor of this address space drop cached translations, then recycles freed tables (invalidate).</summary>
    private void Invalidate()
    {
        Interlocked.Increment(ref _gen);
        List<Vcpu> vps = [];
        lock (P.Mu)
        {
            foreach (Vcpu v in P.VPs)
            {
                if (Volatile.Read(ref v.CurAS) == this)
                {
                    vps.Add(v);
                }
            }
        }
        foreach (Vcpu v in vps)
        {
            v.KickAndWait();
        }
        Alloc.Recycle();
    }

    /// <summary>Whether [addr, addr+length) is a page-aligned user range (checkRange).</summary>
    private Exception? CheckRange(Addr addr, ulong length)
    {
        ulong end = addr.Value + length;
        if ((addr.Value & Whpx.PageMask) != 0 || length == 0 || (length & Whpx.PageMask) != 0 || end < addr.Value || end > P.MaxUser())
        {
            return new SegmentationFault(addr);
        }
        return null;
    }

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        if ((fr.Start & Whpx.PageMask) != 0 || (fr.End & Whpx.PageMask) != 0 || !at.Any())
        {
            return new SegmentationFault(addr);
        }
        if (CheckRange(addr, fr.Length()) is { } rerr)
        {
            return rerr;
        }
        bool hostWrite = at.Write || f is IChunkedFile;
        AccessType hostAT = new(true, hostWrite, false);

        HostBlock[] blocks;
        if (f is IHostBlockFile hf)
        {
            if (hf.HostBlocks(fr, hostAT, out blocks) is { } herr)
            {
                return herr;
            }
            ulong total = 0;
            foreach (HostBlock b in blocks)
            {
                total += b.Len;
            }
            if (total != fr.Length())
            {
                return new Exception($"whpx: hostBlocks returned {total} bytes for a range of {fr.Length()} bytes");
            }
        }
        else
        {
            Errno e = f.MapInternal(fr, hostAT, out BlockSeq mapped);
            if (e != Errno.NOERRNO)
            {
                return new LinuxErrorException(e);
            }
            if (mapped.NumBytes != fr.Length())
            {
                return new Exception($"whpx: MapInternal returned {mapped.NumBytes} bytes for a range of {fr.Length()} bytes");
            }
            blocks = HV.HostBlocksFromSeq(mapped);
        }

        lock (Mu)
        {
            if (_released)
            {
                return new SegmentationFault(addr);
            }
            if (P.Mem!.ResolvePinnedBlocks(Regions, f, blocks, hostWrite, out List<GPARun>? runs) is { } err)
            {
                return err;
            }
            ReadOnlySpan<GPARun> rs = runs is null ? [] : CollectionsMarshal.AsSpan(runs);
            if (InstallLocked(addr, runs, at) is { } ierr)
            {
                P.Mem.FinishPin(rs, null, null);
                return ierr;
            }
            Regions.RecordRuns(addr.Value, rs, out List<Region>? acquired, out List<Region>? dropped);
            P.Mem.FinishPin(rs, acquired, dropped);
            return null;
        }
    }

    /// <summary>Maps a page-aligned host range at addr without a memmap.File; tests use it (mapHost).</summary>
    internal Exception? MapHost(Addr addr, nint data, ulong length, AccessType at)
    {
        if (CheckRange(addr, length) is { } rerr)
        {
            return rerr;
        }
        lock (Mu)
        {
            if (_released)
            {
                return new SegmentationFault(addr);
            }
            if (P.Mem!.ResolveRaw(Regions, data, length, at.Write, out List<GPARun>? runs) is { } err)
            {
                return err;
            }
            return InstallLocked(addr, runs, at);
        }
    }

    /// <summary>Writes the page-table entries of runs under Mu; an overwrite flushes active processors (installLocked).</summary>
    private Exception? InstallLocked(Addr addr, List<GPARun>? runs, AccessType at)
    {
        P.TablesMu.EnterReadLock();
        try
        {
            if (P.TablesFreed)
            {
                return Whpx.ErrClosed;
            }
            if (Alloc.Reserve(WhpxRuns.ReserveForRuns(runs)) is { } err)
            {
                return new WrappedError("whpx: reserve page tables: " + err.Message, err);
            }
            bool replaced = false;
            ulong va = addr.Value;
            if (runs is not null)
            {
                foreach (GPARun r in runs)
                {
                    if (PT!.Map(va, r.Size, at, false, true, r.GPA))
                    {
                        replaced = true;
                    }
                    va += r.Size;
                }
            }
            if (at.Execute)
            {
                P.BumpICGen();
            }
            if (replaced || Alloc.Quarantined() > 0)
            {
                Invalidate();
            }
            return null;
        }
        finally
        {
            P.TablesMu.ExitReadLock();
        }
    }

    public void Unmap(Addr addr, ulong length)
    {
        List<Region>? dropped;
        lock (Mu)
        {
            if (_released)
            {
                return;
            }
            ulong start = addr.Value & ~Whpx.PageMask;
            ulong end = (addr.Value + length + Whpx.PageMask) & ~Whpx.PageMask;
            if (end < start || end > P.MaxUser())
            {
                end = P.MaxUser();
            }
            if (end <= start)
            {
                return;
            }
            P.TablesMu.EnterReadLock();
            try
            {
                if (P.TablesFreed)
                {
                    return;
                }
                if (Alloc.Reserve(HV.SplitReserve) is { } err)
                {
                    Log.Warningf($"whpx: {err.Message}");
                    throw new InvalidOperationException($"whpx: cannot reserve page tables to unmap guest memory: {err.Message}");
                }
                bool removed = PT!.Unmap(start, end - start);
                if (removed || Alloc.Quarantined() > 0)
                {
                    Invalidate();
                }
            }
            finally
            {
                P.TablesMu.ExitReadLock();
            }
            dropped = Regions.ClearRange(start, end);
            P.Mem!.ReleaseRegions(dropped);
        }
    }

    public void Release()
    {
        lock (Mu)
        {
            if (_released)
            {
                return;
            }
            _released = true;
            Volatile.Write(ref _dead, 1);
            P.TablesMu.EnterReadLock();
            try
            {
                if (!P.TablesFreed)
                {
                    Invalidate();
                    ForgetIdleRoots();
                    Alloc.Drain();
                }
            }
            finally
            {
                P.TablesMu.ExitReadLock();
            }
            P.Mem!.Release(Regions);
        }
    }

    /// <summary>Invalidates the state of every idle processor that still names this address space (forgetIdleRoots).</summary>
    private void ForgetIdleRoots()
    {
        lock (P.Mu)
        {
            foreach (Vcpu v in P.VPs)
            {
                if (!v.Busy && v.St.AsID == ID)
                {
                    v.St.Invalidate();
                }
            }
        }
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
