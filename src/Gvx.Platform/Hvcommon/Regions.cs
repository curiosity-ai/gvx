// Port of pkg/sentry/platform/hvcommon/regions.go: RegionMap assigns guest
// physical addresses (GPAs) to host memory of memmap.Files and counts
// references to each Stage-2 mapping across AddressSpaces.
//
// Go iterates its owner map and a RegionUser's region sets in random order.
// The port walks owners in insertion order and Release walks regions in GPA
// order; both are orders Go can produce (see docs/port/divergences.md).

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.Platform.Hvcommon;

/// <summary>
/// The hypervisor boundary for Stage-2 GPA or IPA mappings and for private
/// copies of read-only host pages (Stage2Backend). Methods return a Go error
/// value: null on success.
/// </summary>
public interface IStage2Backend
{
    /// <summary>Maps size bytes of host memory at gpa. host and size are multiples of the granule.</summary>
    Exception? MapHost(ulong host, ulong gpa, ulong size, bool writable);

    /// <summary>Removes the Stage-2 mapping at gpa.</summary>
    Exception? UnmapGPA(ulong gpa, ulong size);

    /// <summary>Reports whether err means the hypervisor refuses this host memory, so a private copy may serve reads.</summary>
    bool RefusedMemory(Exception err);

    /// <summary>Returns zeroed host memory for a private read-only copy.</summary>
    Exception? AllocCopy(ulong size, out HostBuffer? mem);

    /// <summary>Releases memory from AllocCopy.</summary>
    Exception? FreeCopy(HostBuffer mem);
}

/// <summary>
/// One contiguous host virtual range (HostBlock). Go's Slice field holds the
/// backing bytes; here the first SliceLen bytes at Addr are readable host
/// memory, and SliceLen is 0 when the private-copy fallback must not read.
/// </summary>
public readonly record struct HostBlock(ulong Addr, ulong Len, ulong SliceLen = 0);

/// <summary>A free guest physical interval [Start, End) (GPAFreeSpan).</summary>
public record struct GPAFreeSpan(ulong Start, ulong End);

/// <summary>Configures a RegionMap for one partition or VM (RegionMapConfig).</summary>
public sealed class RegionMapConfig
{
    public ulong Granule { get; init; }

    public ulong Base { get; init; }

    public ulong Limit { get; init; }

    public bool SeparateReadOnly { get; init; }

    /// <summary>
    /// Bounds the host bytes that idle private copies of immutable files
    /// retain. Zero disables the cache.
    /// </summary>
    public ulong MaxIdleCopyBytes { get; init; }

    public string? LogPrefix { get; init; }

    public Exception? ErrClosed { get; init; }

    public Exception? ErrExhausted { get; init; }

    public Exception? ErrRejected { get; init; }
}

/// <summary>One Stage-2 mapping of the host range [Host, Host+Size) at GPA (Region).</summary>
public sealed class Region
{
    internal OwnerRegions? Owner;
    internal ulong HostAddr;
    internal ulong SizeBytes;
    internal ulong Gpa;
    internal bool Writable;
    internal HostBuffer? CopiedMem;
    internal bool[]? Filled;
    internal long Refs;

    internal Region? IdlePrev;
    internal Region? IdleNext;
    internal bool InIdle;

    /// <summary>The start of the mapped host range.</summary>
    public ulong Host => HostAddr;

    /// <summary>The length of the Stage-2 region in bytes.</summary>
    public ulong Size => SizeBytes;

    /// <summary>The guest physical address of the region.</summary>
    public ulong GPA => Gpa;

    /// <summary>The private read-only copy, or null for a direct mapping.</summary>
    public HostBuffer? Copied => CopiedMem;

    /// <summary>Whether the region was mapped writable.</summary>
    public bool WritableForTest => Writable;

    /// <summary>The reference count.</summary>
    public long RefsForTest => Refs;

    /// <summary>Whether the region waits in the idle copy cache.</summary>
    public bool InIdleForTest => InIdle;

    /// <summary>The filled flag of each 4K page of a private copy, or null.</summary>
    public bool[]? FilledForTest => Filled;

    internal ulong End
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => HostAddr + SizeBytes;
    }

    internal bool Persistent => Owner is not null && Owner.Persistent;

    /// <summary>Copies the unfilled pages of [first, first+len) that the region covers into the copy.</summary>
    internal void Fill(ulong first, ulong len)
    {
        if (len == 0)
        {
            return;
        }
        ulong lo = Math.Max(first, HostAddr);
        ulong hi = Math.Min(first + len, End);
        for (ulong p = lo; p < hi; p += Hvcommon.PageSize4K)
        {
            ulong i = (p - HostAddr) / Hvcommon.PageSize4K;
            if (Filled![i])
            {
                continue;
            }
            int n = (int)Math.Min(Hvcommon.PageSize4K, len - (p - first));
            Span<byte> dst = CopiedMem!.Span(p - HostAddr, (int)Hvcommon.PageSize4K);
            HostMemory.Span((nint)p, n).CopyTo(dst);
            Filled[i] = true;
        }
    }
}

/// <summary>The regions of one memmap.File (ownerRegions).</summary>
internal sealed class OwnerRegions(IFile? key)
{
    public readonly IFile? Key = key;
    public readonly List<Region> RW = [];
    public readonly List<Region> RO = [];
    public bool Persistent;
    public bool CacheReadOnly;
    public ulong ChunkTotal;
    public bool Stored;

    // InUse counts resolveBlocks calls that hold this owner, so that
    // evictIdleLocked cannot detach it mid-resolve.
    public long InUse;

    // Insertion order of RegionMap's owner map.
    public OwnerRegions? OrderPrev;
    public OwnerRegions? OrderNext;
    public bool Linked;

    public bool Empty => RW.Count == 0 && RO.Count == 0;
}

/// <summary>A snapshot of one owner's state for tests.</summary>
public sealed record OwnerSnapshot(IFile? Key, bool Persistent, bool CacheReadOnly, ulong ChunkTotal, long InUse, bool Stored, Region[] RW, Region[] RO);

/// <summary>The sorted region list helpers of regions.go (regionList).</summary>
internal static class RegionList
{
    /// <summary>The first index whose region ends after addr.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int SearchEnd(List<Region> l, ulong addr)
    {
        int lo = 0, hi = l.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (l[mid].End > addr)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        return lo;
    }

    public static Region? Find(List<Region> l, ulong addr)
    {
        int i = SearchEnd(l, addr);
        if (i < l.Count && l[i].HostAddr <= addr)
        {
            return l[i];
        }
        return null;
    }

    public static bool Covers(List<Region> l, ulong start, ulong end)
    {
        int i = SearchEnd(l, start);
        ulong cur = start;
        for (; cur < end; i++)
        {
            if (i >= l.Count || l[i].HostAddr > cur)
            {
                return false;
            }
            cur = l[i].End;
        }
        return true;
    }

    /// <summary>Replaces out with the uncovered intervals of [start, end).</summary>
    public static void Gaps(List<Region> l, ulong start, ulong end, List<(ulong Start, ulong End)> output)
    {
        output.Clear();
        int i = SearchEnd(l, start);
        ulong cur = start;
        for (; i < l.Count && l[i].HostAddr < end; i++)
        {
            Region r = l[i];
            if (r.HostAddr > cur)
            {
                output.Add((cur, r.HostAddr));
            }
            cur = Math.Max(cur, r.End);
        }
        if (cur < end)
        {
            output.Add((cur, end));
        }
    }

    public static void Insert(List<Region> l, Region r)
    {
        int lo = 0, hi = l.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (l[mid].HostAddr >= r.HostAddr)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        l.Insert(lo, r);
    }

    public static void Remove(List<Region> l, Region r)
    {
        for (int i = 0; i < l.Count; i++)
        {
            if (ReferenceEquals(l[i], r))
            {
                l.RemoveAt(i);
                return;
            }
        }
    }
}

/// <summary>One guest virtual extent [Start, End) backed by a region (gvaExtent).</summary>
public record struct GvaExtent(ulong Start, ulong End, Region Region);

/// <summary>
/// The Stage-2 regions that one AddressSpace references (RegionUser).
/// Callers serialize access under the AddressSpace lock.
/// </summary>
public sealed class RegionUser
{
    private HashSet<Region>? _set;
    private Region? _last;
    private readonly List<GvaExtent> _extents = [];
    private Dictionary<Region, long>? _extCounts;

    /// <summary>The region of the last Resolve lookup.</summary>
    public Region? LastForTest => _last;

    /// <summary>The regions that non-pinned Resolve calls bound to this user.</summary>
    public IReadOnlyCollection<Region> SetForTest => (IReadOnlyCollection<Region>?)_set ?? [];

    /// <summary>The GVA extent table.</summary>
    public IReadOnlyList<GvaExtent> ExtentsForTest => _extents;

    /// <summary>The number of extents that reference each region.</summary>
    public IReadOnlyDictionary<Region, long> ExtCountsForTest => (IReadOnlyDictionary<Region, long>?)_extCounts ?? new Dictionary<Region, long>();

    internal HashSet<Region>? Set => _set;

    internal Dictionary<Region, long>? ExtCounts => _extCounts;

    internal bool Use(Region r)
    {
        if (ReferenceEquals(_last, r))
        {
            return false;
        }
        _last = r;
        _set ??= [];
        return _set.Add(r);
    }

    private bool IncExt(Region r)
    {
        _extCounts ??= [];
        _extCounts.TryGetValue(r, out long c);
        _extCounts[r] = c + 1;
        return c == 0;
    }

    private void DecExt(Region r, ref List<Region>? dropped)
    {
        long c = -1;
        if (_extCounts is not null && _extCounts.TryGetValue(r, out long v))
        {
            c = v - 1;
        }
        if (c == 0)
        {
            _extCounts!.Remove(r);
            (dropped ??= new List<Region>(1)).Add(r);
            return;
        }
        // Go stores into a nil map here and panics; the counts exist whenever
        // an extent does.
        _extCounts![r] = c;
    }

    private int SearchExtentEnd(ulong start)
    {
        int lo = 0, hi = _extents.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (_extents[mid].End > start)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        return lo;
    }

    private int SearchExtentStart(ulong va)
    {
        int lo = 0, hi = _extents.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (_extents[mid].Start >= va)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        return lo;
    }

    /// <summary>
    /// Removes the extents that overlap [start, end) and returns the regions
    /// whose extent count dropped to zero, or null (ClearRange).
    /// </summary>
    public List<Region>? ClearRange(ulong start, ulong end)
    {
        if (start >= end || _extents.Count == 0)
        {
            return null;
        }
        int lo = SearchExtentEnd(start);
        if (lo == _extents.Count || _extents[lo].Start >= end)
        {
            return null;
        }
        Span<GvaExtent> ext = CollectionsMarshal.AsSpan(_extents);
        GvaExtent e = ext[lo];
        if (e.Start < start && end < e.End)
        {
            ext[lo].End = start;
            _extents.Insert(lo + 1, new GvaExtent(end, e.End, e.Region));
            IncExt(e.Region);
            return null;
        }
        if (ext[lo].Start < start)
        {
            ext[lo].End = start;
            lo++;
        }
        List<Region>? dropped = null;
        int hi = lo;
        while (hi < ext.Length && ext[hi].End <= end)
        {
            DecExt(ext[hi].Region, ref dropped);
            hi++;
        }
        if (hi < ext.Length && ext[hi].Start < end)
        {
            ext[hi].Start = end;
        }
        if (lo < hi)
        {
            _extents.RemoveRange(lo, hi - lo);
        }
        return dropped;
    }

    /// <summary>
    /// Records runs at [addr, addr+size(runs)) in the extent table and
    /// returns the newly acquired and newly dropped regions (RecordRuns).
    /// </summary>
    public void RecordRuns(ulong addr, ReadOnlySpan<GPARun> runs, out List<Region>? acquired, out List<Region>? dropped)
    {
        acquired = null;
        ulong total = 0;
        bool hasTracked = false;
        foreach (GPARun r in runs)
        {
            total += r.Size;
            if (r.TrackedRegion is not null)
            {
                hasTracked = true;
            }
        }
        if (total == 0)
        {
            dropped = null;
            return;
        }
        dropped = ClearRange(addr, addr + total);
        if (!hasTracked)
        {
            return;
        }
        ulong va = addr;
        foreach (GPARun run in runs)
        {
            ulong nextVA = va + run.Size;
            Region? r = run.TrackedRegion;
            if (r is not null)
            {
                int i = SearchExtentStart(va);
                Span<GvaExtent> ext = CollectionsMarshal.AsSpan(_extents);
                bool leftMatch = i > 0 && ext[i - 1].End == va && ReferenceEquals(ext[i - 1].Region, r);
                bool rightMatch = i < ext.Length && ext[i].Start == nextVA && ReferenceEquals(ext[i].Region, r);
                if (leftMatch && rightMatch)
                {
                    ext[i - 1].End = ext[i].End;
                    _extents.RemoveAt(i);
                    _extCounts![r]--;
                }
                else if (leftMatch)
                {
                    ext[i - 1].End = nextVA;
                }
                else if (rightMatch)
                {
                    ext[i].Start = va;
                }
                else
                {
                    _extents.Insert(i, new GvaExtent(va, nextVA, r));
                    if (IncExt(r))
                    {
                        (acquired ??= new List<Region>(1)).Add(r);
                    }
                }
            }
            va = nextVA;
        }
    }

    internal void ClearAll()
    {
        _set?.Clear();
        _extCounts?.Clear();
        _extents.Clear();
        _last = null;
    }
}

/// <summary>
/// Assigns guest physical addresses to host ranges of memmap.Files and
/// counts references to Stage-2 mappings across AddressSpaces (RegionMap).
/// </summary>
public sealed class RegionMap
{
    private const ulong LargePageAlign = 2 << 20;

    private readonly ulong _granule;
    private readonly ulong _limit;
    private readonly bool _separateReadOnly;
    private readonly ulong _maxIdleCopyBytes;
    private readonly string _logPrefix;
    private readonly Exception _errClosed;
    private readonly Exception _errExhausted;
    private readonly Exception? _errRejected;

    private readonly Lock _mu = new();
    private IStage2Backend _be;
    private bool _closed;
    private readonly Dictionary<IFile, OwnerRegions> _owners = new(ReferenceEqualityComparer.Instance);
    private OwnerRegions? _orderHead;
    private OwnerRegions? _orderTail;
    private readonly List<OwnerRegions> _unowned = [];
    private readonly List<GPAFreeSpan> _free = [];
    private ulong _next;
    private long _count;
    private ulong _idleCopyBytes;
    private Region? _idleHead; // Least recently used idle copy.
    private Region? _idleTail; // Most recently used idle copy.

    // Scratch lists that resolveBlocks reuses under _mu.
    private readonly List<Region> _tempPins = [];
    private readonly List<Region> _pinned = [];
    private readonly List<(ulong Start, ulong End)> _gapsA = [];
    private readonly List<(ulong Start, ulong End)> _gapsB = [];
    private readonly List<(ulong Start, ulong End)> _gapsC = [];

    /// <summary>Creates a RegionMap over be (NewRegionMap).</summary>
    public RegionMap(IStage2Backend be, RegionMapConfig cfg)
    {
        string prefix = string.IsNullOrEmpty(cfg.LogPrefix) ? "hvcommon" : cfg.LogPrefix;
        _be = be;
        _granule = cfg.Granule;
        _limit = cfg.Limit;
        _separateReadOnly = cfg.SeparateReadOnly;
        _maxIdleCopyBytes = cfg.MaxIdleCopyBytes;
        _logPrefix = prefix;
        _errClosed = cfg.ErrClosed ?? new Exception(prefix + ": platform closed");
        _errExhausted = cfg.ErrExhausted ?? new Exception(prefix + ": guest physical address space exhausted");
        _errRejected = cfg.ErrRejected;
        _next = cfg.Base;
    }

    private static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Swaps the Stage-2 backend, for tests.</summary>
    public void SetBackend(IStage2Backend be)
    {
        lock (_mu)
        {
            _be = be;
        }
    }

    private void LinkOwner(OwnerRegions o)
    {
        o.OrderPrev = _orderTail;
        o.OrderNext = null;
        if (_orderTail is not null)
        {
            _orderTail.OrderNext = o;
        }
        else
        {
            _orderHead = o;
        }
        _orderTail = o;
        o.Linked = true;
    }

    private void UnlinkOwner(OwnerRegions o)
    {
        if (!o.Linked)
        {
            return;
        }
        if (o.OrderPrev is not null)
        {
            o.OrderPrev.OrderNext = o.OrderNext;
        }
        else
        {
            _orderHead = o.OrderNext;
        }
        if (o.OrderNext is not null)
        {
            o.OrderNext.OrderPrev = o.OrderPrev;
        }
        else
        {
            _orderTail = o.OrderPrev;
        }
        o.OrderPrev = o.OrderNext = null;
        o.Linked = false;
    }

    private OwnerRegions[] OwnersInOrder()
    {
        var out_ = new OwnerRegions[_owners.Count];
        int i = 0;
        for (OwnerRegions? o = _orderHead; o is not null; o = o.OrderNext)
        {
            out_[i++] = o;
        }
        return out_;
    }

    private void ClearOwners()
    {
        for (OwnerRegions? o = _orderHead; o is not null;)
        {
            OwnerRegions? n = o.OrderNext;
            o.OrderPrev = o.OrderNext = null;
            o.Linked = false;
            o = n;
        }
        _orderHead = _orderTail = null;
        _owners.Clear();
    }

    private OwnerRegions OwnerLocked(IFile? f)
    {
        // Go keeps files of non-comparable dynamic types out of the map too;
        // every C# reference is comparable.
        if (f is null)
        {
            var u = new OwnerRegions(null);
            _unowned.Add(u);
            return u;
        }
        ref OwnerRegions? slot = ref CollectionsMarshal.GetValueRefOrAddDefault(_owners, f, out bool exists);
        if (!exists)
        {
            slot = new OwnerRegions(f)
            {
                Persistent = f is IChunkedFile,
                CacheReadOnly = f is IImmutableReadOnlyFile im && im.ImmutableReadOnly(),
                Stored = true,
            };
            LinkOwner(slot);
        }
        return slot!;
    }

    /// <summary>Maps the blocks of bs into Stage-2 and binds every used region to u until Release (Resolve).</summary>
    public Exception? Resolve(RegionUser? u, IFile? f, BlockSeq bs, bool write, List<GPARun> runs)
    {
        int n = bs.NumBlocks();
        Span<HostBlock> blocks = n <= 16 ? stackalloc HostBlock[16] : new HostBlock[n];
        int k = Hvcommon.HostBlocksFromSeq(bs, blocks);
        return ResolveBlocksInto(u, f, blocks[..k], write, false, runs);
    }

    /// <summary>Resolve that returns a new run list, or null with the error.</summary>
    public Exception? Resolve(RegionUser? u, IFile? f, BlockSeq bs, bool write, out List<GPARun>? runs) =>
        Fresh(out runs, l => Resolve(u, f, bs, write, l));

    /// <summary>Resolves explicit host blocks and binds used regions to u until Release (ResolveBlocks).</summary>
    public Exception? ResolveBlocks(RegionUser? u, IFile? f, ReadOnlySpan<HostBlock> blocks, bool write, List<GPARun> runs) =>
        ResolveBlocksInto(u, f, blocks, write, false, runs);

    /// <summary>ResolveBlocks that returns a new run list, or null with the error.</summary>
    public Exception? ResolveBlocks(RegionUser? u, IFile? f, ReadOnlySpan<HostBlock> blocks, bool write, out List<GPARun>? runs)
    {
        var l = new List<GPARun>();
        Exception? err = ResolveBlocksInto(u, f, blocks, write, false, l);
        runs = err is null ? l : null;
        return err;
    }

    /// <summary>
    /// Resolves bs for range-tracked mappings (ResolvePinned). Persistent
    /// regions attach to u now; other regions come back pinned in runs until
    /// FinishPin transfers or drops the pins.
    /// </summary>
    public Exception? ResolvePinned(RegionUser? u, IFile? f, BlockSeq bs, bool write, List<GPARun> runs)
    {
        int n = bs.NumBlocks();
        Span<HostBlock> blocks = n <= 16 ? stackalloc HostBlock[16] : new HostBlock[n];
        int k = Hvcommon.HostBlocksFromSeq(bs, blocks);
        return ResolveBlocksInto(u, f, blocks[..k], write, true, runs);
    }

    /// <summary>ResolvePinned that returns a new run list, or null with the error.</summary>
    public Exception? ResolvePinned(RegionUser? u, IFile? f, BlockSeq bs, bool write, out List<GPARun>? runs) =>
        Fresh(out runs, l => ResolvePinned(u, f, bs, write, l));

    /// <summary>Resolves explicit host blocks with temporary pins on non-persistent regions (ResolvePinnedBlocks).</summary>
    public Exception? ResolvePinnedBlocks(RegionUser? u, IFile? f, ReadOnlySpan<HostBlock> blocks, bool write, List<GPARun> runs) =>
        ResolveBlocksInto(u, f, blocks, write, true, runs);

    /// <summary>ResolvePinnedBlocks that returns a new run list, or null with the error.</summary>
    public Exception? ResolvePinnedBlocks(RegionUser? u, IFile? f, ReadOnlySpan<HostBlock> blocks, bool write, out List<GPARun>? runs)
    {
        var l = new List<GPARun>();
        Exception? err = ResolveBlocksInto(u, f, blocks, write, true, l);
        runs = err is null ? l : null;
        return err;
    }

    private delegate Exception? FillRuns(List<GPARun> runs);

    private static Exception? Fresh(out List<GPARun>? runs, FillRuns fill)
    {
        var l = new List<GPARun>();
        Exception? err = fill(l);
        runs = err is null ? l : null;
        return err;
    }

    private Exception? ResolveBlocksInto(RegionUser? u, IFile? f, ReadOnlySpan<HostBlock> blocks, bool write, bool pinEphemeral, List<GPARun> runs)
    {
        runs.Clear();
        foreach (HostBlock b in blocks)
        {
            if (b.Len == 0)
            {
                continue;
            }
            if ((b.Addr & Hvcommon.PageMask4K) != 0 || (b.Len & Hvcommon.PageMask4K) != 0)
            {
                return Unaligned(b);
            }
        }
        lock (_mu)
        {
            if (_closed)
            {
                return _errClosed;
            }
            OwnerRegions o = OwnerLocked(f);
            o.InUse++;
            List<Region> tempPins = _tempPins;
            tempPins.Clear();
            try
            {
                if (_separateReadOnly && o.Persistent)
                {
                    write = true;
                }
                List<Region> pinned = _pinned;
                pinned.Clear();
                bool committed = false;
                try
                {
                    foreach (HostBlock b in blocks)
                    {
                        if (b.Len == 0)
                        {
                            continue;
                        }
                        if (CoverLocked(o, f, b, write) is { } err)
                        {
                            return err;
                        }
                        for (ulong off = 0; off < b.Len;)
                        {
                            ulong cur = b.Addr + off;
                            Region? r = FindLocked(o, cur, write);
                            if (r is null)
                            {
                                return NoRegion(cur);
                            }
                            if (write && r.CopiedMem is not null)
                            {
                                return CopyWrite();
                            }
                            ulong take = Math.Min(b.Len - off, r.End - cur);
                            if (r.CopiedMem is not null && (long)b.SliceLen >= (long)(off + take))
                            {
                                r.Fill(b.Addr + off, take);
                            }
                            ulong gpa = r.Gpa + (cur - r.HostAddr);
                            if (pinEphemeral && !r.Persistent)
                            {
                                int prevLen = runs.Count;
                                Hvcommon.AppendRegionRun(runs, gpa, take, r);
                                if (runs.Count > prevLen)
                                {
                                    IncRefLocked(r);
                                    pinned.Add(r);
                                }
                            }
                            else
                            {
                                if (u is not null && u.Use(r))
                                {
                                    IncRefLocked(r);
                                }
                                Hvcommon.AppendGPARun(runs, gpa, take);
                            }
                            off += take;
                        }
                    }
                    committed = true;
                    return null;
                }
                finally
                {
                    if (!committed)
                    {
                        foreach (Region r in pinned)
                        {
                            DecRefLocked(r);
                        }
                        runs.Clear();
                    }
                    pinned.Clear();
                }
            }
            finally
            {
                foreach (Region r in tempPins)
                {
                    DecRefLocked(r);
                }
                tempPins.Clear();
                o.InUse--;
                CleanupOwnerLocked(o);
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Exception Unaligned(HostBlock b) =>
        new($"{_logPrefix}: host block {Hex(b.Addr)}+{Hex(b.Len)} is not 4KB aligned");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Exception NoRegion(ulong cur) =>
        new($"{_logPrefix}: host address {Hex(cur)} has no Stage-2 region");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private Exception CopyWrite() =>
        new WrappedError($"{ErrorChain.W(_errRejected)}: the memory is a private copy of read-only memory", _errRejected);

    /// <summary>
    /// Applies the acquired and dropped extent references and releases the
    /// temporary pins that ResolvePinned placed on runs (FinishPin).
    /// </summary>
    public void FinishPin(ReadOnlySpan<GPARun> runs, List<Region>? acquired, List<Region>? dropped)
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            if (acquired is not null)
            {
                foreach (Region r in acquired)
                {
                    IncRefLocked(r);
                }
            }
            if (dropped is not null)
            {
                foreach (Region r in dropped)
                {
                    DecRefLocked(r);
                }
            }
            foreach (GPARun run in runs)
            {
                if (run.TrackedRegion is not null)
                {
                    DecRefLocked(run.TrackedRegion);
                }
            }
        }
    }

    /// <summary>Drops the references of regions that ClearRange returned (ReleaseRegions).</summary>
    public void ReleaseRegions(List<Region>? dropped)
    {
        if (dropped is null || dropped.Count == 0)
        {
            return;
        }
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            foreach (Region r in dropped)
            {
                DecRefLocked(r);
            }
        }
    }

    private Region? FindLocked(OwnerRegions o, ulong addr, bool write)
    {
        if (RegionList.Find(o.RW, addr) is { } r)
        {
            return r;
        }
        if (!_separateReadOnly || write)
        {
            return null;
        }
        return RegionList.Find(o.RO, addr);
    }

    private void PinOverlappingLocked(List<Region> list, ulong start, ulong end)
    {
        for (int i = RegionList.SearchEnd(list, start); i < list.Count && list[i].HostAddr < end; i++)
        {
            Region r = list[i];
            IncRefLocked(r);
            _tempPins.Add(r);
        }
    }

    private Exception? CoverLocked(OwnerRegions o, IFile? f, HostBlock b, bool write)
    {
        (ulong start, ulong end) = RoundOut(b.Addr, b.Addr + b.Len);
        // Pin regions that overlap [start, end) so that evictIdleLocked during
        // gap allocation cannot evict them from under this call.
        PinOverlappingLocked(o.RW, start, end);
        if (!_separateReadOnly || write)
        {
            if (RegionList.Covers(o.RW, start, end))
            {
                return null;
            }
            if (f is IChunkedFile cf && o.Persistent)
            {
                RegisterChunksLocked(o, cf);
                PinOverlappingLocked(o.RW, start, end);
                if (RegionList.Covers(o.RW, start, end))
                {
                    return null;
                }
            }
            bool mapWrite = write || !_separateReadOnly;
            List<(ulong Start, ulong End)> gaps = _gapsA;
            RegionList.Gaps(o.RW, start, end, gaps);
            foreach ((ulong gs, ulong ge) in gaps)
            {
                if (AddLocked(o, o.RW, b.Addr, b.SliceLen, gs, ge, write, mapWrite, out Region? r) is { } err)
                {
                    return err;
                }
                IncRefLocked(r!);
                _tempPins.Add(r!);
            }
            return null;
        }

        PinOverlappingLocked(o.RO, start, end);
        List<(ulong Start, ulong End)> rwGaps = _gapsA;
        RegionList.Gaps(o.RW, start, end, rwGaps);
        foreach ((ulong rs, ulong re) in rwGaps)
        {
            List<(ulong Start, ulong End)> gaps = _gapsB;
            RegionList.Gaps(o.RO, rs, re, gaps);
            foreach ((ulong gs, ulong ge) in gaps)
            {
                if (AddLocked(o, o.RO, b.Addr, b.SliceLen, gs, ge, false, false, out Region? r) is { } err)
                {
                    return err;
                }
                IncRefLocked(r!);
                _tempPins.Add(r!);
            }
        }
        return null;
    }

    private (ulong, ulong) RoundOut(ulong start, ulong end)
    {
        ulong mask = _granule - 1;
        return (start & ~mask, (end + mask) & ~mask);
    }

    private void RegisterChunksLocked(OwnerRegions o, IChunkedFile cf)
    {
        ulong total = cf.TotalSize();
        if (total == 0 || total == o.ChunkTotal)
        {
            return;
        }
        if (o.ChunkTotal == 0)
        {
            EvictIdleLocked();
        }
        o.ChunkTotal = total;
        if (cf.MapInternal(new FileRange(0, total), AccessType.ReadWrite, out BlockSeq bs) != Errno.NOERRNO)
        {
            return;
        }
        for (; !bs.IsEmpty; bs = bs.Tail())
        {
            Block chunk = bs.Head();
            if (chunk.Len == 0)
            {
                continue;
            }
            ulong chunkBase = (ulong)chunk.Addr;
            (ulong start, ulong end) = RoundOut(chunkBase, chunkBase + (ulong)chunk.Len);
            List<(ulong Start, ulong End)> gaps = _gapsC;
            RegionList.Gaps(o.RW, start, end, gaps);
            foreach ((ulong gs, ulong ge) in gaps)
            {
                if (AddLocked(o, o.RW, chunkBase, (ulong)chunk.Len, gs, ge, true, true, out _) is { } err)
                {
                    WarnMapChunk(gs, ge, err);
                    break;
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnMapChunk(ulong start, ulong end, Exception err) =>
        Log.Warningf($"{_logPrefix}: map the memory file range {Hex(start)}-{Hex(end)}: {err.Message}");

    private Exception? AddLocked(OwnerRegions o, List<Region> list, ulong sliceAddr, ulong sliceLen, ulong start, ulong end, bool reqWrite, bool mapWrite, out Region? region)
    {
        region = null;
        if (end <= start)
        {
            return new Exception($"{_logPrefix}: invalid host range {Hex(start)}-{Hex(end)}");
        }
        ulong size = end - start;
        ulong align = _granule;
        if (size >= LargePageAlign && (start & (LargePageAlign - 1)) == 0)
        {
            align = LargePageAlign;
        }
        if (AllocGPALocked(size, align, out ulong gpa) is { } aerr)
        {
            return aerr;
        }
        var r = new Region { Owner = o, HostAddr = start, SizeBytes = size, Gpa = gpa, Writable = mapWrite };
        if (_be.MapHost(start, gpa, size, mapWrite) is { } err)
        {
            if (reqWrite || !_be.RefusedMemory(err))
            {
                FreeGPALocked(gpa, size);
                if (_errRejected is not null)
                {
                    return new WrappedError($"{_errRejected.Message}: {err.Message}", _errRejected, err);
                }
                return new WrappedError($"{_logPrefix}: map host range {Hex(start)}-{Hex(end)} at {Hex(gpa)}: {err.Message}", err);
            }
            if (CopyLocked(r, sliceAddr, sliceLen) is { } cerr)
            {
                FreeGPALocked(gpa, size);
                return cerr;
            }
        }
        RegionList.Insert(list, r);
        _count++;
        region = r;
        return null;
    }

    private Exception? CopyLocked(Region r, ulong sliceAddr, ulong sliceLen)
    {
        if (_be.AllocCopy(r.SizeBytes, out HostBuffer? mem) is { } err)
        {
            return new WrappedError($"{_logPrefix}: allocate a private copy of read-only memory: {err.Message}", err);
        }
        r.CopiedMem = mem;
        r.Filled = new bool[r.SizeBytes / Hvcommon.PageSize4K];
        r.Fill(sliceAddr, sliceLen);
        if (_be.MapHost((ulong)mem!.Address, r.Gpa, r.SizeBytes, true) is { } merr)
        {
            r.CopiedMem = null;
            r.Filled = null;
            return ErrorChain.Join(merr, _be.FreeCopy(mem));
        }
        return null;
    }

    /// <summary>Allocates a granule-aligned GPA span, for tests (AllocGPAForTest).</summary>
    public Exception? AllocGPAForTest(ulong size, out ulong gpa)
    {
        lock (_mu)
        {
            return AllocGPALocked(size, _granule, out gpa);
        }
    }

    /// <summary>Releases a GPA span, for tests (FreeGPAForTest).</summary>
    public void FreeGPAForTest(ulong start, ulong size)
    {
        lock (_mu)
        {
            FreeGPALocked(start, size);
        }
    }

    /// <summary>Returns a copy of the free list and the bump cursor (AllocatorStateForTest).</summary>
    public (GPAFreeSpan[] Free, ulong Next) AllocatorStateForTest()
    {
        lock (_mu)
        {
            return (_free.ToArray(), _next);
        }
    }

    private bool TryAllocLocked(ulong size, ulong align, out ulong gpa)
    {
        Span<GPAFreeSpan> free = CollectionsMarshal.AsSpan(_free);
        for (int i = 0; i < free.Length; i++)
        {
            GPAFreeSpan s = free[i];
            ulong a = (s.Start + align - 1) & ~(align - 1);
            if (a < s.Start || a + size < a || a + size > s.End)
            {
                continue;
            }
            bool left = a > s.Start;
            bool right = a + size < s.End;
            if (!left && !right)
            {
                _free.RemoveAt(i);
            }
            else if (left && !right)
            {
                free[i].End = a;
            }
            else if (!left && right)
            {
                free[i].Start = a + size;
            }
            else
            {
                free[i].End = a;
                _free.Insert(i + 1, new GPAFreeSpan(a + size, s.End));
            }
            gpa = a;
            return true;
        }
        ulong aligned = (_next + align - 1) & ~(align - 1);
        if (aligned < _next || aligned + size < aligned || aligned + size > _limit)
        {
            gpa = 0;
            return false;
        }
        if (aligned > _next)
        {
            _free.Add(new GPAFreeSpan(_next, aligned));
        }
        _next = aligned + size;
        gpa = aligned;
        return true;
    }

    private Exception? AllocGPALocked(ulong size, ulong align, out ulong gpa)
    {
        while (true)
        {
            if (TryAllocLocked(size, align, out gpa))
            {
                return null;
            }
            if (align > _granule && TryAllocLocked(size, _granule, out gpa))
            {
                return null;
            }
            if (!EvictIdleLocked())
            {
                gpa = 0;
                return _errExhausted;
            }
        }
    }

    private void FreeGPALocked(ulong start, ulong size)
    {
        ulong end = start + size;
        int lo = 0, hi = _free.Count;
        while (lo < hi)
        {
            int mid = (int)((uint)(lo + hi) >> 1);
            if (_free[mid].Start >= start)
            {
                hi = mid;
            }
            else
            {
                lo = mid + 1;
            }
        }
        int i = lo;
        _free.Insert(i, new GPAFreeSpan(start, end));
        Span<GPAFreeSpan> free = CollectionsMarshal.AsSpan(_free);
        if (i + 1 < free.Length && free[i].End == free[i + 1].Start)
        {
            free[i].End = free[i + 1].End;
            _free.RemoveAt(i + 1);
            free = CollectionsMarshal.AsSpan(_free);
        }
        if (i > 0 && free[i - 1].End == free[i].Start)
        {
            free[i - 1].End = free[i].End;
            _free.RemoveAt(i);
            free = CollectionsMarshal.AsSpan(_free);
            i--;
        }
        if (free[i].End == _next)
        {
            _next = free[i].Start;
            _free.RemoveAt(i);
        }
    }

    private void IncRefLocked(Region r)
    {
        if (r.InIdle)
        {
            UnidleLocked(r);
        }
        r.Refs++;
    }

    private bool CanCacheIdleLocked(Region r) =>
        _maxIdleCopyBytes > 0 &&
        r.CopiedMem is not null &&
        r.Owner is not null &&
        r.Owner.CacheReadOnly &&
        r.SizeBytes <= _maxIdleCopyBytes;

    private void MarkIdleLocked(Region r)
    {
        if (r.InIdle)
        {
            return;
        }
        r.InIdle = true;
        r.IdlePrev = _idleTail;
        r.IdleNext = null;
        if (_idleTail is not null)
        {
            _idleTail.IdleNext = r;
        }
        else
        {
            _idleHead = r;
        }
        _idleTail = r;
        _idleCopyBytes += r.SizeBytes;
        while (_idleCopyBytes > _maxIdleCopyBytes && _idleHead is not null)
        {
            DropLocked(_idleHead);
        }
    }

    private void UnidleLocked(Region r)
    {
        if (!r.InIdle)
        {
            return;
        }
        if (r.IdlePrev is not null)
        {
            r.IdlePrev.IdleNext = r.IdleNext;
        }
        else
        {
            _idleHead = r.IdleNext;
        }
        if (r.IdleNext is not null)
        {
            r.IdleNext.IdlePrev = r.IdlePrev;
        }
        else
        {
            _idleTail = r.IdlePrev;
        }
        r.IdlePrev = null;
        r.IdleNext = null;
        r.InIdle = false;
        _idleCopyBytes -= r.SizeBytes;
    }

    private void DecRefLocked(Region r)
    {
        r.Refs--;
        if (r.Refs == 0 && !r.Persistent && !_closed)
        {
            if (CanCacheIdleLocked(r))
            {
                MarkIdleLocked(r);
                return;
            }
            DropLocked(r);
        }
    }

    private void CleanupOwnerLocked(OwnerRegions o)
    {
        if (!o.Empty || o.InUse > 0)
        {
            return;
        }
        if (o.Stored)
        {
            // Go deletes the key, even when the map now holds a newer owner
            // for the same file (after FreeAfterDestroy).
            if (_owners.Remove(o.Key!, out OwnerRegions? cur))
            {
                UnlinkOwner(cur);
            }
            o.Stored = false;
        }
        else
        {
            for (int i = 0; i < _unowned.Count; i++)
            {
                if (ReferenceEquals(_unowned[i], o))
                {
                    _unowned.RemoveAt(i);
                    break;
                }
            }
        }
    }

    private void DropLocked(Region r)
    {
        UnidleLocked(r);
        OwnerRegions o = r.Owner!;
        if (r.Writable || !_separateReadOnly)
        {
            RegionList.Remove(o.RW, r);
        }
        else
        {
            RegionList.Remove(o.RO, r);
        }
        o.ChunkTotal = 0;
        _count--;
        CleanupOwnerLocked(o);
        if (_be.UnmapGPA(r.Gpa, r.SizeBytes) is { } err)
        {
            WarnUnmap(r.Gpa, err);
            return;
        }
        FreeGPALocked(r.Gpa, r.SizeBytes);
        if (r.CopiedMem is not null)
        {
            if (_be.FreeCopy(r.CopiedMem) is { } ferr)
            {
                WarnFreeCopy(ferr);
            }
            r.CopiedMem = null;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnUnmap(ulong gpa, Exception err) =>
        Log.Warningf($"{_logPrefix}: unmap guest physical range {Hex(gpa)}: {err.Message}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnFreeCopy(Exception err) =>
        Log.Warningf($"{_logPrefix}: free a private copy: {err.Message}");

    private bool EvictIdleLocked()
    {
        long before = _count;
        foreach (OwnerRegions o in OwnersInOrder())
        {
            foreach (Region r in o.RW.ToArray())
            {
                if (r.Refs == 0)
                {
                    DropLocked(r);
                }
            }
            foreach (Region r in o.RO.ToArray())
            {
                if (r.Refs == 0)
                {
                    DropLocked(r);
                }
            }
        }
        return _count < before;
    }

    /// <summary>Unmaps and frees every unreferenced region, idle cached copies included (EvictIdle).</summary>
    public void EvictIdle()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            EvictIdleLocked();
        }
    }

    /// <summary>
    /// Drops every reference that u holds, after no vCPU runs u's page tables
    /// (Release). Regions left without references unmap now unless the idle
    /// copy cache takes them.
    /// </summary>
    public void Release(RegionUser u)
    {
        lock (_mu)
        {
            if (u.Set is { Count: > 0 } set)
            {
                foreach (Region r in ByGPA(set))
                {
                    DecRefLocked(r);
                }
            }
            if (u.ExtCounts is { Count: > 0 } counts)
            {
                foreach (Region r in ByGPA(counts.Keys))
                {
                    DecRefLocked(r);
                }
            }
            u.ClearAll();
        }
    }

    private static Region[] ByGPA(IEnumerable<Region> regions)
    {
        Region[] a = regions.ToArray();
        Array.Sort(a, static (x, y) => x.Gpa.CompareTo(y.Gpa));
        return a;
    }

    /// <summary>Rejects later Resolve calls once VM destruction tears down Stage-2 in one call (MarkClosed).</summary>
    public void MarkClosed()
    {
        lock (_mu)
        {
            _closed = true;
        }
    }

    /// <summary>Releases private read-only copies after VM destruction (FreeAfterDestroy).</summary>
    public void FreeAfterDestroy()
    {
        lock (_mu)
        {
            foreach (OwnerRegions o in OwnersInOrder())
            {
                FreeList(o.RW);
                FreeList(o.RO);
            }
            foreach (OwnerRegions o in _unowned)
            {
                FreeList(o.RW);
                FreeList(o.RO);
            }
            ResetLocked();
        }

        void FreeList(List<Region> list)
        {
            foreach (Region r in list)
            {
                if (r.CopiedMem is not null)
                {
                    if (_be.FreeCopy(r.CopiedMem) is { } err)
                    {
                        WarnFreeCopy(err);
                    }
                    r.CopiedMem = null;
                }
            }
        }
    }

    private void ResetLocked()
    {
        ClearOwners();
        _unowned.Clear();
        _free.Clear();
        _count = 0;
        _idleHead = null;
        _idleTail = null;
        _idleCopyBytes = 0;
    }

    /// <summary>Marks the map closed and unmaps every region before partition deletion (Close).</summary>
    public Exception? Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return null;
            }
            _closed = true;
            Exception? errs = null;
            foreach (OwnerRegions o in OwnersInOrder())
            {
                UnmapList(o.RW);
                UnmapList(o.RO);
            }
            foreach (OwnerRegions o in _unowned)
            {
                UnmapList(o.RW);
                UnmapList(o.RO);
            }
            ResetLocked();
            return errs;

            void UnmapList(List<Region> list)
            {
                foreach (Region r in list)
                {
                    if (_be.UnmapGPA(r.Gpa, r.SizeBytes) is { } err)
                    {
                        errs = ErrorChain.Join(errs, err);
                    }
                    if (r.CopiedMem is not null)
                    {
                        errs = ErrorChain.Join(errs, _be.FreeCopy(r.CopiedMem));
                        r.CopiedMem = null;
                    }
                }
            }
        }
    }

    /// <summary>The host bytes that idle cached copies retain (IdleCopyBytes).</summary>
    public ulong IdleCopyBytes()
    {
        lock (_mu)
        {
            return _idleCopyBytes;
        }
    }

    /// <summary>The number of active regions (RegionCount).</summary>
    public long RegionCount()
    {
        lock (_mu)
        {
            return _count;
        }
    }

    /// <summary>The number of regions backed by a private copy (CopyCount).</summary>
    public long CopyCount()
    {
        lock (_mu)
        {
            long n = 0;
            foreach (OwnerRegions o in OwnersInOrder())
            {
                n += Count(o.RW) + Count(o.RO);
            }
            foreach (OwnerRegions o in _unowned)
            {
                n += Count(o.RW) + Count(o.RO);
            }
            return n;
        }

        static long Count(List<Region> list)
        {
            long n = 0;
            foreach (Region r in list)
            {
                if (r.CopiedMem is not null)
                {
                    n++;
                }
            }
            return n;
        }
    }

    /// <summary>A snapshot of the regions that f owns (RegionsOfForTest).</summary>
    public Region[]? RegionsOfForTest(IFile? f)
    {
        lock (_mu)
        {
            if (f is null || !_owners.TryGetValue(f, out OwnerRegions? o))
            {
                return null;
            }
            return [.. o.RW, .. o.RO];
        }
    }

    /// <summary>Snapshots of the owners in the owner map, then the unowned ones.</summary>
    public (OwnerSnapshot[] Stored, OwnerSnapshot[] Unowned) OwnersForTest()
    {
        lock (_mu)
        {
            return (OwnersInOrder().Select(Snap).ToArray(), _unowned.Select(Snap).ToArray());
        }

        static OwnerSnapshot Snap(OwnerRegions o) =>
            new(o.Key, o.Persistent, o.CacheReadOnly, o.ChunkTotal, o.InUse, o.Stored, [.. o.RW], [.. o.RO]);
    }

    /// <summary>The idle copy LRU, least recently used first.</summary>
    public Region[] IdleOrderForTest()
    {
        lock (_mu)
        {
            var l = new List<Region>();
            for (Region? r = _idleHead; r is not null; r = r.IdleNext)
            {
                l.Add(r);
            }
            return [.. l];
        }
    }

    /// <summary>Whether Close or MarkClosed ran.</summary>
    public bool ClosedForTest
    {
        get
        {
            lock (_mu)
            {
                return _closed;
            }
        }
    }
}

/// <summary>A contiguous range of guest physical memory (GPARun).</summary>
public struct GPARun
{
    public ulong GPA;
    public ulong Size;

    // The region that a pinned resolve holds a temporary reference on.
    internal Region? TrackedRegion;

    public GPARun(ulong gpa, ulong size)
    {
        GPA = gpa;
        Size = size;
    }

    /// <summary>The pinned region of the run, or null.</summary>
    public readonly Region? RegionForTest => TrackedRegion;
}

public static partial class Hvcommon
{
    /// <summary>Appends a range to runs, merging it into the last run when contiguous (AppendGPARun).</summary>
    public static List<GPARun> AppendGPARun(List<GPARun> runs, ulong gpa, ulong size) =>
        AppendRegionRun(runs, gpa, size, null);

    internal static List<GPARun> AppendRegionRun(List<GPARun> runs, ulong gpa, ulong size, Region? r)
    {
        int n = runs.Count;
        if (n > 0)
        {
            ref GPARun last = ref CollectionsMarshal.AsSpan(runs)[n - 1];
            if (last.GPA + last.Size == gpa && ReferenceEquals(last.TrackedRegion, r))
            {
                last.Size += size;
                return runs;
            }
        }
        runs.Add(new GPARun(gpa, size) { TrackedRegion = r });
        return runs;
    }

    /// <summary>An upper bound on the page table pages that mapping all runs can allocate (ReserveForRuns).</summary>
    public static long ReserveForRuns(ReadOnlySpan<GPARun> runs)
    {
        long n = 0;
        foreach (GPARun r in runs)
        {
            n += SplitReserve + ReserveForMap(r.Size / PageSize4K);
        }
        return n;
    }

    /// <summary>
    /// Converts the non-empty blocks of bs into HostBlock values
    /// (HostBlocksFromSeq). Blocks must be host-pointer blocks: an array
    /// block has no stable address and throws.
    /// </summary>
    public static HostBlock[] HostBlocksFromSeq(BlockSeq bs)
    {
        if (bs.IsEmpty)
        {
            return [];
        }
        var out_ = new HostBlock[bs.NumBlocks()];
        int n = HostBlocksFromSeq(bs, out_);
        return n == out_.Length ? out_ : out_[..n];
    }

    /// <summary>Writes the non-empty blocks of bs into dst and returns their count.</summary>
    public static int HostBlocksFromSeq(BlockSeq bs, Span<HostBlock> dst)
    {
        int n = 0;
        for (; !bs.IsEmpty; bs = bs.Tail())
        {
            Block b = bs.Head();
            if (b.Len == 0)
            {
                continue;
            }
            ulong addr = (ulong)b.Addr;
            dst[n++] = new HostBlock(addr, (ulong)b.Len, (ulong)b.Len);
        }
        return n;
    }
}
