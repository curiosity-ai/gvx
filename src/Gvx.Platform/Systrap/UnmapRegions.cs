// Port of the pure parts of pkg/sentry/platform/systrap/unmap_regions_xplat.go:
// the split of a refused munmap into sealed host pages, and the range
// arithmetic of the sealed holes. The subprocess calls stay with the Linux
// engine.

using Gvx.Errors;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>A range [Start, End) of a stub address space (Go: mapsRegion).</summary>
public record struct MapsRegion(ulong Start, ulong End);

/// <summary>The sealed-hole logic of unmap_regions_xplat.go.</summary>
public static class UnmapRegions
{
    /// <summary>The result of an unmap call of a dead stub (Go: errDeadSubprocess).</summary>
    public const Errno DeadSubprocess = (Errno)(GoErr.Base + 0x5301);

    private static readonly Lock s_mu = new();
    private static List<MapsRegion> s_sealed = [];

    /// <summary>A copy of the ranges that the host kernel refuses to unmap (Go: sealedHoles).</summary>
    public static List<MapsRegion> SealedHoles()
    {
        lock (s_mu)
        {
            return [.. s_sealed];
        }
    }

    /// <summary>Records a sealed hole (the recordHole callback of Go's unmapSegment).</summary>
    public static void RecordSealedHole(MapsRegion hole)
    {
        lock (s_mu)
        {
            s_sealed = AddRange(s_sealed, hole);
        }
    }

    /// <summary>
    /// Unmaps r with one call; on EPERM it splits r in halves of whole units
    /// until it finds the sealed host pages and records them (Go:
    /// unmapSegmentWith). Any other failure throws, as Go panics.
    /// </summary>
    public static void UnmapSegmentWith(MapsRegion r, ulong unit, Func<ulong, ulong, Errno> unmap, Action<MapsRegion> recordHole)
    {
        Errno err = unmap(r.Start, r.End - r.Start);
        if (err == Errno.NOERRNO || err == DeadSubprocess)
        {
            return;
        }
        if (err == Errno.EPERM && r.End - r.Start > unit)
        {
            ulong half = ((r.End - r.Start) / 2) & ~(unit - 1);
            if (half == 0)
            {
                half = unit;
            }
            ulong mid = r.Start + half;
            if (mid >= r.End)
            {
                recordHole(r);
                return;
            }
            UnmapSegmentWith(new MapsRegion(r.Start, mid), unit, unmap, recordHole);
            UnmapSegmentWith(new MapsRegion(mid, r.End), unit, unmap, recordHole);
            return;
        }
        if (err == Errno.EPERM)
        {
            recordHole(r);
            return;
        }
        throw new InvalidOperationException($"munmap({r.Start:x}, {r.End - r.Start:x})) failed: {err.Message()}");
    }

    /// <summary>
    /// Reports whether err is EPERM from the upper-range munmap sweep of
    /// forkStub (Go: isForkStubSealedSweep).
    /// </summary>
    public static bool IsForkStubSealedSweep(ReadOnlySpan<ulong> args, Errno err, ulong stubROMapEnd, ulong maximumUserAddress) =>
        err == Errno.EPERM && args.Length >= 2 && args[0] == stubROMapEnd && args[1] == maximumUserAddress - stubROMapEnd;

    /// <summary>The parts of r that no hole covers; holes are sorted and disjoint (Go: subtractRanges).</summary>
    public static List<MapsRegion> SubtractRanges(MapsRegion r, IReadOnlyList<MapsRegion> holes)
    {
        var parts = new List<MapsRegion>();
        foreach (MapsRegion h in holes)
        {
            if (h.End <= r.Start || h.Start >= r.End)
            {
                continue;
            }
            if (h.Start > r.Start)
            {
                parts.Add(new MapsRegion(r.Start, h.Start));
            }
            r.Start = Math.Max(r.Start, h.End);
        }
        if (r.Start < r.End)
        {
            parts.Add(r);
        }
        return parts;
    }

    /// <summary>Adds r to the sorted ranges and joins ranges that touch or overlap (Go: addRange).</summary>
    public static List<MapsRegion> AddRange(List<MapsRegion> ranges, MapsRegion r)
    {
        var all = new List<MapsRegion>(ranges) { r };
        all.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        var joined = new List<MapsRegion> { all[0] };
        for (int i = 1; i < all.Count; i++)
        {
            MapsRegion next = all[i];
            MapsRegion last = joined[^1];
            if (next.Start <= last.End)
            {
                last.End = Math.Max(last.End, next.End);
                joined[^1] = last;
                continue;
            }
            joined.Add(next);
        }
        return joined;
    }
}
