// Port of pkg/sentry/vfs/mount_unsafe.go: the mount key and the lock-free
// readable mount hash table.
//
// Go stores the table as a raw array of (pointer, hash) slots read with
// atomic loads under a SeqCount. The port keeps an array of slot structs.
// Readers load each slot field with Volatile reads and retry when the
// SeqCount changed, so a torn slot is never used. Hashes come from
// RuntimeHelpers.GetHashCode of the parent Mount and point Dentry mixed with
// a random seed, as Go mixes pointer bits with a random seed.

using System.Runtime.CompilerServices;
using Gvx.Sync;

namespace Gvx.Sentry.Vfs;

/// <summary>A hash table of Mounts keyed by (parent mount, mount point dentry).</summary>
internal sealed class MountTable
{
    private struct Slot
    {
        public Mount? Value;
        public ulong Hash;
    }

    private const int SizeOrderBits = 6;
    private const ulong SizeOrderMask = (1 << SizeOrderBits) - 1;
    private const ulong SizeOrderOne = 1;
    private const int SizeLenLSB = SizeOrderBits;
    private const ulong SizeLenOne = 1UL << SizeLenLSB;
    private const ulong SizeLenNegOne = ~SizeOrderMask;
    private const int InitOrder = 2;
    private const int InitCap = 1 << InitOrder;
    private const ulong MaxLoadNum = 13;
    private const ulong MaxLoadDen = 16;

    private static readonly ulong s_seed = (ulong)Random.Shared.NextInt64();

    // Seq protects Size and Slots and every slot. Mutators also hold mountMu.
    public SeqCount Seq;

    // Size holds the table order in its low 6 bits and the count above them.
    private ulong _size = InitOrder;
    private Slot[] _slots = new Slot[InitCap];

    internal static ulong HashOf(Mount? parent, Dentry? point)
    {
        ulong h = (ulong)(uint)RuntimeHelpers.GetHashCode(parent) * 0x9E3779B97F4A7C15UL;
        h ^= ((ulong)(uint)RuntimeHelpers.GetHashCode(point) + s_seed) * 0xC2B2AE3D27D4EB4FUL;
        h ^= h >> 29;
        return h;
    }

    /// <summary>Returns the Mount mounted at point in parent, or null. Safe without mountMu.</summary>
    public Mount? Lookup(Mount parent, Dentry point)
    {
        ulong hash = HashOf(parent, point);
        while (true)
        {
            SeqCountEpoch epoch = Seq.BeginRead();
            ulong size = Volatile.Read(ref _size);
            Slot[] slots = Volatile.Read(ref _slots);
            if (!Seq.ReadOk(epoch))
            {
                continue;
            }
            ulong tcap = 1UL << (int)(size & SizeOrderMask);
            ulong mask = tcap - 1;
            if ((ulong)slots.Length != tcap)
            {
                // A concurrent resize published new slots; the epoch check
                // above raced with it. Retry.
                continue;
            }
            ulong off = hash & mask;
            bool retry = false;
            while (true)
            {
                ref Slot slot = ref slots[off];
                Mount? value = Volatile.Read(ref slot.Value);
                ulong slotHash = Volatile.Read(ref slot.Hash);
                if (!Seq.ReadOk(epoch))
                {
                    retry = true;
                    break;
                }
                if (value is null)
                {
                    return null;
                }
                if (slotHash == hash)
                {
                    Mount? kp = value.ParentRaw;
                    Dentry? kd = value.PointRaw;
                    if (!Seq.ReadOk(epoch))
                    {
                        retry = true;
                        break;
                    }
                    if (ReferenceEquals(kp, parent) && ReferenceEquals(kd, point))
                    {
                        return value;
                    }
                }
                off = (off + 1) & mask;
            }
            if (!retry)
            {
                return null;
            }
        }
    }

    /// <summary>Calls f on every Mount until it returns false. Requires mountMu.</summary>
    public IEnumerable<Mount> Range()
    {
        Slot[] slots = _slots;
        foreach (Slot s in slots)
        {
            if (s.Value is not null)
            {
                yield return s.Value;
            }
        }
    }

    /// <summary>Inserts mount. Requires mountMu and that the key is set.</summary>
    public void Insert(Mount mount)
    {
        Seq.BeginWrite();
        InsertSeqed(mount);
        Seq.EndWrite();
    }

    /// <summary>Inserts mount inside a SeqCount write section.</summary>
    public void InsertSeqed(Mount mount)
    {
        ulong hash = HashOf(mount.ParentRaw, mount.PointRaw);
        ulong tlen = _size >> SizeLenLSB;
        int order = (int)(_size & SizeOrderMask);
        ulong tcap = 1UL << order;
        if ((tlen + 1) * MaxLoadDen <= MaxLoadNum << order)
        {
            Volatile.Write(ref _size, _size + SizeLenOne);
            InsertLocked(_slots, tcap, mount, hash);
            return;
        }
        int newOrder = order + 1;
        if ((ulong)newOrder > SizeOrderMask)
        {
            throw new InvalidOperationException("mount table size overflow");
        }
        ulong newCap = 1UL << newOrder;
        var newSlots = new Slot[newCap];
        foreach (Slot old in _slots)
        {
            if (old.Value is not null)
            {
                InsertLocked(newSlots, newCap, old.Value, old.Hash);
            }
        }
        InsertLocked(newSlots, newCap, mount, hash);
        Volatile.Write(ref _size, _size + (SizeLenOne | SizeOrderOne));
        Volatile.Write(ref _slots, newSlots);
    }

    private static void InsertLocked(Slot[] slots, ulong cap, Mount value, ulong hash)
    {
        ulong mask = cap - 1;
        ulong off = hash & mask;
        ulong disp = 0;
        while (true)
        {
            ref Slot slot = ref slots[off];
            Mount? slotValue = slot.Value;
            if (slotValue is null)
            {
                Volatile.Write(ref slot.Value, value);
                Volatile.Write(ref slot.Hash, hash);
                return;
            }
            // Robin Hood: displace the slot whose element is closer to home.
            ulong slotHash = slot.Hash;
            ulong slotDisp = (off - slotHash) & mask;
            if (disp > slotDisp)
            {
                Volatile.Write(ref slot.Value, value);
                Volatile.Write(ref slot.Hash, hash);
                value = slotValue;
                hash = slotHash;
                disp = slotDisp;
            }
            off = (off + 1) & mask;
            disp++;
        }
    }

    /// <summary>Removes mount. Requires mountMu.</summary>
    public void Remove(Mount mount)
    {
        Seq.BeginWrite();
        RemoveSeqed(mount);
        Seq.EndWrite();
    }

    /// <summary>Removes mount inside a SeqCount write section.</summary>
    public void RemoveSeqed(Mount mount)
    {
        ulong hash = HashOf(mount.ParentRaw, mount.PointRaw);
        ulong tcap = 1UL << (int)(_size & SizeOrderMask);
        ulong mask = tcap - 1;
        Slot[] slots = _slots;
        ulong off = hash & mask;
        while (true)
        {
            ref Slot slot = ref slots[off];
            if (ReferenceEquals(slot.Value, mount))
            {
                // Backward-shift deletion.
                while (true)
                {
                    ulong nextOff = (off + 1) & mask;
                    ref Slot next = ref slots[nextOff];
                    Mount? nextValue = next.Value;
                    if (nextValue is null)
                    {
                        break;
                    }
                    ulong nextHash = next.Hash;
                    if (nextOff == (nextHash & mask))
                    {
                        break;
                    }
                    Volatile.Write(ref slots[off].Value, nextValue);
                    Volatile.Write(ref slots[off].Hash, nextHash);
                    off = nextOff;
                }
                Volatile.Write(ref slots[off].Value, null);
                Volatile.Write(ref _size, _size + SizeLenNegOne);
                return;
            }
            if (slot.Value is null)
            {
                throw new InvalidOperationException("mountTable.Remove() called on missing Mount");
            }
            off = (off + 1) & mask;
        }
    }
}
