// Port of pkg/sentry/platform/systrap/fastisland_windows.go and newIslandAt
// of platform_windows.go: the trampoline islands of an address space, the
// slots in them, the retire and reclaim of freed slots, and the placement
// of a new island near a site.

using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>A slot that a patched block occupies (Go: winSlotRef).</summary>
[SupportedOSPlatform("windows")]
public readonly record struct WinSlotRef(Island Isl, uint Off, uint Size);

/// <summary>Writes a slot into buf at the guest address slotVA; throws when it cannot.</summary>
public delegate void SlotEncoder(Span<byte> buf, ulong slotVA);

/// <summary>One page of trampoline slots (Go: island).</summary>
[SupportedOSPlatform("windows")]
public sealed class Island(ulong @base, PrivPage page)
{
    public readonly ulong Base = @base;
    public readonly PrivPage Page = page;
    public readonly SlotArena Arena = new();
}

[SupportedOSPlatform("windows")]
public sealed partial class WinAddressSpace
{
    /// <summary>The error of an allocation that waits on quarantined slots (Go: errSlotsQuarantined).</summary>
    public static readonly Exception ErrSlotsQuarantined = new("the freed trampoline slots are still in use by threads");

    /// <summary>The bound of the attempts to encode one slot (Go: maxInstallSlotAttempts).</summary>
    private const int MaxInstallSlotAttempts = 30;

    /// <summary>The rejects after which an island is skipped (Go: maxPerIslandRejects).</summary>
    private const int MaxPerIslandRejects = 10;

    // retireSlotsLocked moves slots to the quarantine of their islands (Go: retireSlotsLocked).
    internal void RetireSlotsLocked(List<WinSlotRef>? refs)
    {
        if (refs is null || refs.Count == 0)
        {
            return;
        }
        ulong at = Epochs.Retire();
        IslandsMu.Lock();
        try
        {
            foreach (WinSlotRef r in refs)
            {
                r.Isl.Arena.Retire(r.Off, r.Size, at);
            }
        }
        finally
        {
            IslandsMu.Unlock();
        }
    }

    // discardSlotRefs frees slots that no stub ever saw (Go: discardSlotRefs).
    internal void DiscardSlotRefs(List<WinSlotRef>? refs)
    {
        if (refs is null || refs.Count == 0)
        {
            return;
        }
        IslandsMu.Lock();
        try
        {
            foreach (WinSlotRef r in refs)
            {
                r.Isl.Arena.Discard(r.Off, r.Size);
            }
        }
        finally
        {
            IslandsMu.Unlock();
        }
    }

    // pinSlotLocked pins the slot that holds pc in reader (Go: pinSlotLocked).
    internal void PinSlotLocked(EpochReader? reader, ulong pc)
    {
        if (reader is null)
        {
            return;
        }
        ulong pin = 0;
        IslandsMu.RLock();
        try
        {
            if (Islands.TryGetValue(WinEngine.BlockRound(pc), out Island? isl) && isl.Arena.Containing((uint)(pc - isl.Base), out _, out uint off))
            {
                pin = isl.Base + off;
            }
        }
        finally
        {
            IslandsMu.RUnlock();
        }
        if (pin != 0)
        {
            reader.SetPin(pin);
        }
    }

    private int QuarantineUnitsLocked()
    {
        IslandsMu.RLock();
        try
        {
            int n = 0;
            foreach (Island isl in Islands.Values)
            {
                n += isl.Arena.QuarantineUnits;
            }
            return n;
        }
        finally
        {
            IslandsMu.RUnlock();
        }
    }

    private int ReclaimSlotsLocked()
    {
        if (QuarantineUnitsLocked() == 0)
        {
            return 0;
        }
        EpochSnapshot snap = Epochs.Snapshot();
        IslandsMu.Lock();
        try
        {
            int freed = 0;
            foreach (Island isl in Islands.Values)
            {
                freed += isl.Arena.Reclaim(isl.Base, snap);
            }
            return freed;
        }
        finally
        {
            IslandsMu.Unlock();
        }
    }

    // islandRange reports whether [va, va+n) is the mapping of an island; throws for an overlap (Go: islandRange).
    internal bool IslandRange(ulong va, ulong n)
    {
        lock (Mu)
        {
            if (Reserved.Contains(va) && n == WinEngine.BlockSize)
            {
                return true;
            }
            IslandsMu.RLock();
            try
            {
                foreach (ulong b in Islands.Keys)
                {
                    if (b < va + n && va < b + WinEngine.BlockSize)
                    {
                        if (va == b && n == WinEngine.BlockSize)
                        {
                            return true;
                        }
                        throw new Exception($"mapping [{WinNt.Hex(va)}, {WinNt.Hex(va + n)}) overlaps the trampoline island at {WinNt.Hex(b)}");
                    }
                }
                return false;
            }
            finally
            {
                IslandsMu.RUnlock();
            }
        }
    }

    internal void DropIslandsLocked(ulong start, ulong end)
    {
        var pages = new List<PrivPage>();
        IslandsMu.Lock();
        try
        {
            foreach ((ulong b, Island isl) in Islands.ToList())
            {
                if (b < end && start < b + WinEngine.BlockSize)
                {
                    Islands.Remove(b);
                    pages.Add(isl.Page);
                }
            }
        }
        finally
        {
            IslandsMu.Unlock();
        }
        foreach (PrivPage pg in pages)
        {
            P.Priv.Release(pg);
        }
    }

    internal void ReleaseIslandsLocked()
    {
        var pages = new List<PrivPage>();
        IslandsMu.Lock();
        try
        {
            foreach (Island isl in Islands.Values)
            {
                pages.Add(isl.Page);
            }
            Islands.Clear();
        }
        finally
        {
            IslandsMu.Unlock();
        }
        foreach (PrivPage pg in pages)
        {
            P.Priv.Release(pg);
        }
    }

    /// <summary>The slot that starts at pc (Go: slotStart).</summary>
    internal bool SlotStart(ulong pc, out IslandSlot s)
    {
        IslandsMu.RLock();
        try
        {
            s = default;
            return Islands.TryGetValue(WinEngine.BlockRound(pc), out Island? isl) && isl.Arena.Lookup((uint)(pc - isl.Base), out s);
        }
        finally
        {
            IslandsMu.RUnlock();
        }
    }

    /// <summary>The slot that contains pc and its address (Go: slotContaining).</summary>
    internal bool SlotContaining(ulong pc, out IslandSlot s, out ulong slotVA)
    {
        IslandsMu.RLock();
        try
        {
            s = default;
            slotVA = 0;
            if (!Islands.TryGetValue(WinEngine.BlockRound(pc), out Island? isl) || !isl.Arena.Containing((uint)(pc - isl.Base), out s, out uint off))
            {
                return false;
            }
            slotVA = isl.Base + off;
            return true;
        }
        finally
        {
            IslandsMu.RUnlock();
        }
    }

    /// <summary>The site of the slot whose tail is at tail (Go: slotAtTail).</summary>
    internal bool SlotAtTail(ulong tail, out ulong site)
    {
        bool ok = SlotStart(tail - WinArch.SlotTailOffset, out IslandSlot s);
        site = s.Site;
        return ok;
    }

    // guestPageOK reports whether a page at va lies in a guest window (Go: guestPageOK).
    private bool GuestPageOK(ulong va) =>
        va >= P.UserMin && va + WinEngine.BlockSize <= P.UserMax && P.Layout.Contains(va, WinEngine.BlockSize);

    /// <summary>Encodes a slot with encode in an island near the site (Go: installSlot).</summary>
    internal bool InstallSlot(TaskContext ctx, IMemoryManager mm, IslandSlot rec, SlotEncoder encode, out ulong slotVA, out WinSlotRef sref, out Exception? err)
    {
        ulong site = rec.Site;
        uint size = rec.Size;
        var rejected = new List<WinSlotRef>();
        Dictionary<Island, int>? rejects = null;
        HashSet<Island>? skip = null;
        slotVA = 0;
        sref = default;
        err = null;
        try
        {
            void NoteReject(WinSlotRef r)
            {
                rejected.Add(r);
                rejects ??= [];
                rejects[r.Isl] = rejects.GetValueOrDefault(r.Isl) + 1;
                if (rejects[r.Isl] >= MaxPerIslandRejects)
                {
                    skip ??= [];
                    skip.Add(r.Isl);
                }
            }
            Exception? lastErr = null;
            for (int attempt = 0; attempt < MaxInstallSlotAttempts; attempt++)
            {
                Island isl;
                uint off;
                try
                {
                    (isl, off) = AllocSlotExcluding(ctx, mm, site, size, skip);
                }
                catch (Exception e)
                {
                    err = e;
                    return false;
                }
                var r = new WinSlotRef(isl, off, size);
                ulong va = isl.Base + off;
                try
                {
                    encode(isl.Page.Bytes().Slice((int)off, (int)size), va);
                }
                catch (Exception e)
                {
                    WinArch.InitIslandBytes(isl.Page.Bytes().Slice((int)off, (int)size));
                    NoteReject(r);
                    lastErr = e;
                    continue;
                }
                if (!WinArch.SlotSeamSafe(isl.Page.Bytes(), off, size))
                {
                    WinArch.InitIslandBytes(isl.Page.Bytes().Slice((int)off, (int)size));
                    NoteReject(r);
                    lastErr = new Exception("island slot forms a raw kernel opcode");
                    continue;
                }
                IslandsMu.Lock();
                try
                {
                    isl.Arena.Record(off, rec);
                }
                finally
                {
                    IslandsMu.Unlock();
                }
                try
                {
                    WinNt.FlushInstructionCache(Sp.Proc, va, size);
                }
                catch (Exception e)
                {
                    DiscardSlotRefs([r]);
                    err = e;
                    return false;
                }
                slotVA = va;
                sref = r;
                return true;
            }
            err = lastErr;
            return false;
        }
        finally
        {
            DiscardSlotRefs(rejected);
        }
    }

    private (Island, uint) AllocSlotExcluding(TaskContext ctx, IMemoryManager mm, ulong site, uint size, HashSet<Island>? skip)
    {
        for (int i = 0; i < 3; i++)
        {
            bool ok, full;
            Island? isl;
            uint off;
            lock (Mu)
            {
                ok = AllocNearLocked(site, size, skip, out isl, out off);
                if (!ok && ReclaimSlotsLocked() > 0)
                {
                    ok = AllocNearLocked(site, size, skip, out isl, out off);
                }
                full = QuarantineUnitsLocked() >= SlotArena.QuarantineLimit;
            }
            if (ok)
            {
                return (isl!, off);
            }
            if (full)
            {
                throw ErrSlotsQuarantined;
            }
            NewIsland(ctx, mm, site);
        }
        throw new Exception("no trampoline island has room");
    }

    private bool AllocNearLocked(ulong site, uint size, HashSet<Island>? skip, out Island? isl, out uint off)
    {
        IslandsMu.Lock();
        try
        {
            foreach (Island i in Islands.Values)
            {
                if (skip is not null && skip.Contains(i))
                {
                    continue;
                }
                if (WinEngine.AbsDiff(i.Base, site) < WinEngine.IslandReach && WinArch.IslandBaseSafe(site, i.Base) && i.Arena.Alloc(size, out off))
                {
                    isl = i;
                    return true;
                }
            }
            isl = null;
            off = 0;
            return false;
        }
        finally
        {
            IslandsMu.Unlock();
        }
    }

    private void NewIsland(TaskContext ctx, IMemoryManager mm, ulong near)
    {
        ulong nearPage = WinEngine.BlockRound(near);
        NewIslandAt(ctx, mm, near, cand => (cand, GuestPageOK(cand) && WinArch.IslandBaseSafeForPage(nearPage, cand)));
    }

    // newIslandAt maps an island at a random page within reach of near (Go: newIslandAt).
    internal void NewIslandAt(TaskContext ctx, IMemoryManager mm, ulong near, Func<ulong, (ulong, bool)> candToStub)
    {
        Exception? lastErr = null;
        ulong roomBelow = 0;
        ulong lowest = P.UserMin + WinEngine.IslandMinOffset + WinEngine.BlockSize;
        if (near > lowest)
        {
            roomBelow = near - P.UserMin - WinEngine.IslandMinOffset;
        }
        for (int i = 0; i < 128; i++)
        {
            bool below = roomBelow != 0 && (i < 64 || Random.Shared.Next(2) == 0);
            ulong span = WinEngine.IslandReach - (2 * WinEngine.IslandMinOffset);
            if (below)
            {
                span = Math.Min(span, roomBelow);
            }
            ulong off = ((ulong)Random.Shared.NextInt64((long)span) + WinEngine.IslandMinOffset) & ~(WinEngine.BlockSize - 1);
            ulong cand = below ? near - off : near + off;
            cand = WinEngine.BlockRound(cand);
            (ulong stubCand, bool ok) = candToStub(cand);
            if (!ok)
            {
                continue;
            }
            lock (Mu)
            {
                bool hasIsland;
                IslandsMu.RLock();
                try
                {
                    hasIsland = Islands.ContainsKey(stubCand);
                }
                finally
                {
                    IslandsMu.RUnlock();
                }
                if (Reserved.Contains(stubCand) || hasIsland || Released)
                {
                    continue;
                }
                Reserved.Add(stubCand);
            }
            Errno merr = mm.MMap(ctx, new MMapOpts
            {
                Length = WinEngine.BlockSize,
                Addr = new Addr(cand),
                Fixed = true,
                NoReplace = true,
                Private = true,
                Name = "[systrap]",
                Sealed = true,
                Perms = AccessType.ReadExecute,
                MaxPerms = AccessType.ReadExecute,
            }, out _);
            if (merr != Errno.NOERRNO)
            {
                DropReservation(stubCand);
                lastErr = new LinuxErrorException(merr);
                continue;
            }
            InstallIsland(stubCand);
            return;
        }
        lastErr ??= new LinuxErrorException(Errno.ENOMEM);
        throw WinErrors.Wrap("find an address within 120MiB for a trampoline island", lastErr);
    }

    // installIsland maps a fresh island page at b (Go: installIsland).
    internal void InstallIsland(ulong b)
    {
        PrivPage pg;
        try
        {
            pg = P.Priv.Alloc();
        }
        catch (Exception)
        {
            DropReservation(b);
            throw;
        }
        WinArch.InitIslandBytes(pg.Bytes());
        lock (Mu)
        {
            Reserved.Remove(b);
            if (Released)
            {
                P.Priv.Release(pg);
                throw WinPlatform.ErrAddressSpaceReleased;
            }
            try
            {
                Win.Map(b, WinEngine.BlockSize, pg.Chunk.Ref, pg.Off, ViewProt.ReadExec);
            }
            catch (Exception e)
            {
                P.Priv.Release(pg);
                throw MapErr(e);
            }
            IslandsMu.Lock();
            try
            {
                Islands[b] = new Island(b, pg);
            }
            finally
            {
                IslandsMu.Unlock();
            }
            WinNt.FlushInstructionCache(Sp.Proc, b, WinEngine.BlockSize);
        }
    }
}
