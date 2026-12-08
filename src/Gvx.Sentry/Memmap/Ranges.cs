// Port of pkg/sentry/memmap/file_range.go and mappable_range.go (instances
// of the segment Range template) plus their String methods in memmap.go.

using Gvx.Segment;

namespace Gvx.Sentry.Memmap;

/// <summary>A range of offsets into a File (Go: memmap.FileRange).</summary>
public record struct FileRange(ulong Start, ulong End)
{
    public readonly bool WellFormed() => Start <= End;

    public readonly ulong Length() => End - Start;

    public readonly bool Contains(ulong x) => Start <= x && x < End;

    public readonly bool Overlaps(FileRange r2) => Start < r2.End && r2.Start < End;

    public readonly bool IsSupersetOf(FileRange r2) => Start <= r2.Start && End >= r2.End;

    public readonly FileRange Intersect(FileRange r2)
    {
        FileRange r = this;
        if (r.Start < r2.Start)
        {
            r.Start = r2.Start;
        }
        if (r.End > r2.End)
        {
            r.End = r2.End;
        }
        if (r.End < r.Start)
        {
            r.End = r.Start;
        }
        return r;
    }

    public readonly bool CanSplitAt(ulong x) => Contains(x) && Start < x;

    /// <summary>Formats as "[%#x, %#x)".</summary>
    public override readonly string ToString() => $"[{Memmap.Hex(Start)}, {Memmap.Hex(End)})";

    public static implicit operator Range<ulong>(FileRange r) => new(r.Start, r.End);

    public static implicit operator FileRange(Range<ulong> r) => new(r.Start, r.End);
}

/// <summary>A range of offsets into a Mappable (Go: memmap.MappableRange).</summary>
public record struct MappableRange(ulong Start, ulong End)
{
    public readonly bool WellFormed() => Start <= End;

    public readonly ulong Length() => End - Start;

    public readonly bool Contains(ulong x) => Start <= x && x < End;

    public readonly bool Overlaps(MappableRange r2) => Start < r2.End && r2.Start < End;

    public readonly bool IsSupersetOf(MappableRange r2) => Start <= r2.Start && End >= r2.End;

    public readonly MappableRange Intersect(MappableRange r2)
    {
        MappableRange r = this;
        if (r.Start < r2.Start)
        {
            r.Start = r2.Start;
        }
        if (r.End > r2.End)
        {
            r.End = r2.End;
        }
        if (r.End < r.Start)
        {
            r.End = r.Start;
        }
        return r;
    }

    public readonly bool CanSplitAt(ulong x) => Contains(x) && Start < x;

    /// <summary>Formats as "[%#x, %#x)".</summary>
    public override readonly string ToString() => $"[{Memmap.Hex(Start)}, {Memmap.Hex(End)})";

    public static implicit operator Range<ulong>(MappableRange r) => new(r.Start, r.End);

    public static implicit operator MappableRange(Range<ulong> r) => new(r.Start, r.End);
}
