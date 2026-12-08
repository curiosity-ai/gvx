// Port of pkg/sentry/platform/systrap/islandslot_xplat.go,
// islandarena_xplat.go, and windowlayout_xplat.go: the trampoline slot
// records, the slot allocator of one island page with its quarantine, the
// epoch tracking of the threads that can be inside a slot, and the window
// layout of a stub.

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>One trampoline slot of the Windows engine (Go: islandSlot).</summary>
public record struct IslandSlot
{
    /// <summary>The address of the patched instruction.</summary>
    public ulong Site;

    /// <summary>The size of the slot in bytes.</summary>
    public uint Size;

    /// <summary>The address of the JMP or the branch that enters the slot.</summary>
    public ulong JmpVA;

    /// <summary>The guest address where the tail of the slot continues, or 0.</summary>
    public ulong Resume;

    /// <summary>The offset of each relocated instruction of a pre-window slot, or null.</summary>
    public byte[]? Insn;

    /// <summary>The record of a slot that a patched instruction at site enters directly (Go: plainSlot).</summary>
    public static IslandSlot Plain(ulong site, uint size) => new() { Site = site, Size = size, JmpVA = site };

    /// <summary>Reports whether the slot at slotVA holds pc (Go: contains).</summary>
    public readonly bool Contains(ulong slotVA, ulong pc) => pc >= slotVA && pc - slotVA < Size;

    /// <summary>
    /// Translates pc in the slot at slotVA to the original guest address of
    /// the same instruction (Go: guestPC). False when pc does not start a
    /// relocated instruction of a pre-window slot.
    /// </summary>
    public readonly bool GuestPC(ulong slotVA, ulong pc, out ulong guest)
    {
        guest = 0;
        if (Insn is null || Insn.Length == 0 || !Contains(slotVA, pc))
        {
            return false;
        }
        ulong rel = pc - slotVA;
        foreach (byte off in Insn)
        {
            if (off == rel)
            {
                guest = JmpVA + rel;
                return true;
            }
        }
        return false;
    }
}

/// <summary>A slot that its block freed (Go: quarantinedSlot).</summary>
public record struct QuarantinedSlot(IslandSlot Rec, ulong RetiredAt);

/// <summary>The allocation state of the slots in one island page (Go: slotArena).</summary>
public sealed class SlotArena
{
    /// <summary>The allocation quantum in bytes (Go: winSlotUnit).</summary>
    public const uint SlotUnit = 16;

    /// <summary>The size of an island page (Go: winIslandBytes).</summary>
    public const int IslandBytes = 4096;

    /// <summary>The number of units of an island page (Go: winIslandUnits).</summary>
    public const int IslandUnits = IslandBytes / (int)SlotUnit;

    /// <summary>The units that the freed slots of an address space can hold back (Go: winQuarantineLimit).</summary>
    public const int QuarantineLimit = 16 * IslandUnits;

    private readonly ulong[] _used = new ulong[IslandUnits / 64];

    /// <summary>The live records by slot offset.</summary>
    public Dictionary<uint, IslandSlot>? Live { get; private set; }

    /// <summary>The quarantined slots by offset.</summary>
    public Dictionary<uint, QuarantinedSlot>? Quarantine { get; private set; }

    /// <summary>The number of units that the quarantine holds.</summary>
    public int QuarantineUnits { get; private set; }

    /// <summary>The used bit words.</summary>
    public ReadOnlySpan<ulong> Used => _used;

    /// <summary>The number of units of size bytes (Go: slotUnits).</summary>
    public static int SlotUnits(uint size) => (int)((size + SlotUnit - 1) / SlotUnit);

    /// <summary>Reserves a contiguous run of size bytes and returns its offset (Go: alloc).</summary>
    public bool Alloc(uint size, out uint off)
    {
        off = 0;
        int need = SlotUnits(size);
        if (need <= 0 || need > IslandUnits)
        {
            return false;
        }
        int run = 0, start = 0;
        for (int u = 0; u < IslandUnits; u++)
        {
            if ((_used[u / 64] & (1UL << (u % 64))) != 0)
            {
                run = 0;
                start = u + 1;
                continue;
            }
            run++;
            if (run == need)
            {
                SetUnits(start, need, true);
                off = (uint)(start * SlotUnit);
                return true;
            }
        }
        return false;
    }

    private void SetUnits(int start, int count, bool used)
    {
        for (int k = start; k < start + count && k < IslandUnits; k++)
        {
            if (used)
            {
                _used[k / 64] |= 1UL << (k % 64);
            }
            else
            {
                _used[k / 64] &= ~(1UL << (k % 64));
            }
        }
    }

    /// <summary>Makes rec the live record of the slot at off (Go: record).</summary>
    public void Record(uint off, IslandSlot rec)
    {
        Live ??= [];
        Live[off] = rec;
    }

    /// <summary>Frees a slot that no thread can have entered (Go: discard).</summary>
    public void Discard(uint off, uint size)
    {
        Live?.Remove(off);
        SetUnits((int)(off / SlotUnit), SlotUnits(size), false);
    }

    /// <summary>Moves the live slot at off to the quarantine (Go: retire).</summary>
    public void Retire(uint off, uint size, ulong retiredAt)
    {
        if (Live is null || !Live.TryGetValue(off, out IslandSlot rec))
        {
            // No record means that no block published the slot.
            Discard(off, size);
            return;
        }
        Live.Remove(off);
        Quarantine ??= [];
        Quarantine[off] = new QuarantinedSlot(rec, retiredAt);
        QuarantineUnits += SlotUnits(size);
    }

    /// <summary>Frees every quarantined slot that snap allows; returns the units freed (Go: reclaim).</summary>
    public int Reclaim(ulong @base, in EpochSnapshot snap)
    {
        int freed = 0;
        if (Quarantine is null)
        {
            return 0;
        }
        List<uint>? done = null;
        foreach (var (off, q) in Quarantine)
        {
            if (!snap.Allows(q.RetiredAt, @base + off))
            {
                continue;
            }
            int n = SlotUnits(q.Rec.Size);
            SetUnits((int)(off / SlotUnit), n, false);
            QuarantineUnits -= n;
            freed += n;
            (done ??= []).Add(off);
        }
        if (done is not null)
        {
            foreach (uint off in done)
            {
                Quarantine.Remove(off);
            }
        }
        return freed;
    }

    /// <summary>The record of the slot at off, live or quarantined (Go: lookup).</summary>
    public bool Lookup(uint off, out IslandSlot s)
    {
        if (Live is not null && Live.TryGetValue(off, out s))
        {
            return true;
        }
        if (Quarantine is not null && Quarantine.TryGetValue(off, out QuarantinedSlot q))
        {
            s = q.Rec;
            return true;
        }
        s = default;
        return false;
    }

    /// <summary>The slot that holds the byte at rel and its offset (Go: containing).</summary>
    public bool Containing(uint rel, out IslandSlot s, out uint off)
    {
        if (Live is not null)
        {
            foreach (var (o, ls) in Live)
            {
                if (rel >= o && rel < o + ls.Size)
                {
                    s = ls;
                    off = o;
                    return true;
                }
            }
        }
        if (Quarantine is not null)
        {
            foreach (var (o, q) in Quarantine)
            {
                if (rel >= o && rel < o + q.Rec.Size)
                {
                    s = q.Rec;
                    off = o;
                    return true;
                }
            }
        }
        s = default;
        off = 0;
        return false;
    }

    /// <summary>Calls fn with the resume address of each slot that has one (Go: resumes).</summary>
    public void Resumes(Action<ulong> fn)
    {
        if (Live is not null)
        {
            foreach (IslandSlot s in Live.Values)
            {
                if (s.Resume != 0)
                {
                    fn(s.Resume);
                }
            }
        }
        if (Quarantine is not null)
        {
            foreach (QuarantinedSlot q in Quarantine.Values)
            {
                if (q.Rec.Resume != 0)
                {
                    fn(q.Rec.Resume);
                }
            }
        }
    }
}

/// <summary>The frees of slots in one address space and the threads they wait for (Go: slotEpochs).</summary>
public sealed class SlotEpochs
{
    /// <summary>The epoch of a reader that cannot be inside a slot (Go: readerOffline).</summary>
    public const ulong ReaderOffline = ulong.MaxValue;

    private ulong _cur = 1;
    private readonly Lock _mu = new();
    private readonly List<EpochReader> _readers = [];

    /// <summary>The current epoch.</summary>
    public ulong Current => Volatile.Read(ref _cur);

    /// <summary>Starts a new epoch and returns it (Go: retire).</summary>
    public ulong Retire() => Interlocked.Increment(ref _cur);

    /// <summary>Registers a thread that starts offline (Go: newReader).</summary>
    public EpochReader NewReader()
    {
        var r = new EpochReader(this);
        lock (_mu)
        {
            _readers.Add(r);
        }
        return r;
    }

    /// <summary>Reads every reader, the epoch before the pin (Go: snapshot).</summary>
    public EpochSnapshot Snapshot()
    {
        lock (_mu)
        {
            ulong oldest = ReaderOffline;
            var pins = new List<ulong>(_readers.Count);
            foreach (EpochReader r in _readers)
            {
                ulong ep = r.Epoch;
                if (ep < oldest)
                {
                    oldest = ep;
                }
                ulong p = r.Pin;
                if (p != 0)
                {
                    pins.Add(p);
                }
            }
            return new EpochSnapshot(oldest, pins);
        }
    }
}

/// <summary>The quiescence state of one guest thread (Go: epochReader).</summary>
public sealed class EpochReader
{
    private readonly SlotEpochs _eps;
    private ulong _epoch = SlotEpochs.ReaderOffline;
    private ulong _pin;

    internal EpochReader(SlotEpochs eps) => _eps = eps;

    /// <summary>The epoch, or ReaderOffline.</summary>
    public ulong Epoch => Volatile.Read(ref _epoch);

    /// <summary>The address of the slot that the thread can still execute, or 0.</summary>
    public ulong Pin => Volatile.Read(ref _pin);

    /// <summary>Marks the thread as able to run guest code (Go: goOnline).</summary>
    public void GoOnline() => Volatile.Write(ref _epoch, _eps.Current);

    /// <summary>Marks the thread as offline except for the slot at pin (Go: goOffline).</summary>
    public void GoOffline(ulong pin)
    {
        Volatile.Write(ref _pin, pin);
        Volatile.Write(ref _epoch, SlotEpochs.ReaderOffline);
    }

    /// <summary>Makes the thread hold the slot at va (Go: setPin).</summary>
    public void SetPin(ulong va) => Volatile.Write(ref _pin, va);

    /// <summary>Drops the slot that the thread can execute (Go: clearPin).</summary>
    public void ClearPin() => Volatile.Write(ref _pin, 0);
}

/// <summary>The state of every reader at one time (Go: epochSnapshot).</summary>
public readonly record struct EpochSnapshot(ulong Oldest, List<ulong> Pins)
{
    /// <summary>Reports whether the slot at va, retired at retiredAt, can be reused (Go: allows).</summary>
    public bool Allows(ulong retiredAt, ulong va) => Oldest >= retiredAt && !Pins.Contains(va);
}

/// <summary>One window of the guest address space (Go: guestRange).</summary>
public readonly record struct GuestRange(string Name, ulong Base, ulong Limit);

/// <summary>The windows that every stub of a platform reserves, ascending (Go: windowLayout).</summary>
public sealed class WindowLayout(IReadOnlyList<GuestRange> windows)
{
    /// <summary>The windows.</summary>
    public IReadOnlyList<GuestRange> Windows { get; } = windows;

    /// <summary>The lowest guest address (Go: min).</summary>
    public ulong Min() => Windows[0].Base;

    /// <summary>Reports whether [va, va+size) lies in one window (Go: contains).</summary>
    public bool Contains(ulong va, ulong size)
    {
        foreach (GuestRange w in Windows)
        {
            if (va >= w.Base && size <= w.Limit - w.Base && va <= w.Limit - size)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The gaps between the windows (Go: holes).</summary>
    public List<AddrRange> Holes()
    {
        var o = new List<AddrRange>();
        for (int i = 1; i < Windows.Count; i++)
        {
            if (Windows[i - 1].Limit < Windows[i].Base)
            {
                o.Add(new AddrRange(new Addr(Windows[i - 1].Limit), new Addr(Windows[i].Base)));
            }
        }
        return o;
    }
}
