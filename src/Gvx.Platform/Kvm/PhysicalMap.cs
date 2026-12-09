// Port of pkg/sentry/platform/kvm/physical_map.go, physical_map_amd64.go,
// virtual_map.go, bluepill_fault.go (calculateBluepillFault), and the parsing
// and span helpers of mmap_defer_amd64_nocgo_xplat.go. The guest physical
// address space mirrors the host process: every host virtual region outside
// the special regions gets a physical region whose offset within a fault
// block equals its virtual offset.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Errors;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Sentry.Platform.Kvm;

/// <summary>A region of host virtual memory (region).</summary>
public record struct KvmRegion(ulong Virtual, ulong Length);

/// <summary>A region outside guest memory, or an MMIO region (specialVirtualRegion).</summary>
public record struct SpecialVirtualRegion(KvmRegion Region, string Filename, bool Mmio)
{
    public readonly ulong Virtual => Region.Virtual;

    public readonly ulong Length => Region.Length;
}

/// <summary>A region of guest physical memory (physicalRegion).</summary>
public record struct PhysicalRegion(KvmRegion Region, ulong Physical, bool Mmio = false, bool ReadOnly = false)
{
    public readonly ulong Virtual => Region.Virtual;

    public readonly ulong Length => Region.Length;
}

/// <summary>A line of /proc/self/maps (virtualRegion).</summary>
public record struct VirtualRegion(KvmRegion Region, AccessType AccessType, bool Shared, ulong Offset, string Filename)
{
    public readonly ulong Virtual => Region.Virtual;

    public readonly ulong Length => Region.Length;
}

/// <summary>An intersection of a host range and a physical region (physicalSpan).</summary>
public record struct PhysicalSpan(ulong Virtual, ulong Physical, ulong Length);

/// <summary>A /proc/self/maps region with its physical spans (validatedRegion).</summary>
public sealed record ValidatedRegion(AccessType AccessType, List<PhysicalSpan> Spans);

public static partial class Kvm
{
    // physical_map_amd64.go.
    internal const ulong ReservedMemory = 0x100000000;
    internal const ulong DefaultAddressSpaceSize = 1UL << 47;
    internal const bool ExtendedAddressSpaceAllowed = false;

    /// <summary>The guest physical regions (physicalRegions), set once by PhysicalInit.</summary>
    internal static PhysicalRegion[] PhysicalRegions = [];

    /// <summary>The fault block size and mask (bluepill_fault.go).</summary>
    internal static ulong FaultBlockSize = 8UL << 30;
    internal static ulong FaultBlockMask = ~((8UL << 30) - 1);

    // physical_map_amd64.go: regions above the default address space.
    internal static List<KvmRegion> RegionsInExtendedSpace = [];

    // virtual_map.go.
    internal static bool ExcludeVvarRegion;

    // \s in Go's RE2 is [\t\n\f\r ].
    private static readonly Regex MapsLine = new(
        @"([0-9a-f]+)-([0-9a-f]+) ([r-][w-][x-][sp]) ([0-9a-f]+) [0-9a-f]{2,3}:[0-9a-f]{2,} [0-9]+[\t\n\f\r ]+(.*)",
        RegexOptions.CultureInvariant);

    internal static bool ExcludeVirtualRegion(in VirtualRegion r) =>
        ExcludeVvarRegion && (r.Filename.StartsWith("[vvar", StringComparison.Ordinal) || r.Filename.StartsWith("[vdso", StringComparison.Ordinal));

    internal static bool MmioVirtualRegion(in VirtualRegion r) => r.Virtual == IoeventfdMapping;

    private static VirtualRegion RegionOf(Match m, ulong start, ulong end, ulong offset)
    {
        string perm = m.Groups[3].Value;
        return new VirtualRegion(
            new KvmRegion(start, end - start),
            new AccessType(perm[0] == 'r', perm[1] == 'w', perm[2] == 'x'),
            perm[3] == 's',
            offset,
            m.Groups[5].Value);
    }

    private static string Latin1(ReadOnlySpan<byte> b) => Encoding.Latin1.GetString(b);

    /// <summary>
    /// Calls fn for each region of /proc/self/maps until it returns true
    /// (applyVirtualRegions). Lines keep their newline, as Go's ReadBytes does.
    /// </summary>
    internal static Exception? ApplyVirtualRegions(Func<VirtualRegion, bool> fn)
    {
        byte[] data = Host.ReadMaps();
        int pos = 0;
        while (pos < data.Length)
        {
            int nl = Array.IndexOf(data, (byte)'\n', pos);
            int end = nl < 0 ? data.Length : nl + 1;
            string line = Latin1(data.AsSpan(pos, end - pos));
            pos = end;
            Match m = MapsLine.Match(line);
            if (!m.Success)
            {
                return new Exception($"badly formed line: {line}");
            }
            if (!ulong.TryParse(m.Groups[1].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong start))
            {
                return new Exception($"bad start address: {line}");
            }
            if (!ulong.TryParse(m.Groups[2].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong stop))
            {
                return new Exception($"bad end address: {line}");
            }
            if (!ulong.TryParse(m.Groups[4].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong offset))
            {
                return new Exception($"bad offset: {line}");
            }
            if (fn(RegionOf(m, start, stop, offset)))
            {
                break;
            }
        }
        return null;
    }

    /// <summary>Returns the first region whose name starts with name (findRegionStartingWith).</summary>
    internal static Exception? FindRegionStartingWith(string name, out KvmRegion r)
    {
        KvmRegion found = default;
        bool ok = false;
        Exception? err = ApplyVirtualRegions(vr =>
        {
            if (vr.Filename.StartsWith(name, StringComparison.Ordinal))
            {
                found = vr.Region;
                ok = true;
                return true;
            }
            return false;
        });
        r = default;
        if (err is not null)
        {
            return err;
        }
        if (!ok)
        {
            return new Exception($"region {name} not found");
        }
        r = found;
        return null;
    }

    /// <summary>Parses /proc/self/maps text (parseVirtualRegions).</summary>
    internal static Exception? ParseVirtualRegions(ReadOnlySpan<byte> data, out List<VirtualRegion> regions)
    {
        regions = [];
        while (data.Length > 0)
        {
            ReadOnlySpan<byte> lineBytes;
            int idx = data.IndexOf((byte)'\n');
            if (idx >= 0)
            {
                lineBytes = data[..(idx + 1)];
                data = data[(idx + 1)..];
            }
            else
            {
                lineBytes = data;
                data = default;
            }
            string line = Latin1(lineBytes);
            Match m = MapsLine.Match(line);
            if (!m.Success)
            {
                return new Exception($"badly formed /proc/self/maps line: {Gvx.GoText.Quote(line)}");
            }
            ulong start = ulong.Parse(m.Groups[1].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            ulong end = ulong.Parse(m.Groups[2].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            if (end < start)
            {
                return new Exception($"inverted range in {Gvx.GoText.Quote(line)}");
            }
            ulong offset = ulong.Parse(m.Groups[4].ValueSpan, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
            regions.Add(RegionOf(m, start, end, offset));
        }
        return null;
    }

    /// <summary>
    /// Reserves host address space until the rest fits in the guest physical
    /// space, and returns the regions outside guest memory (fillAddressSpace).
    /// </summary>
    internal static List<SpecialVirtualRegion> FillAddressSpace()
    {
        var specialRegions = new List<SpecialVirtualRegion>();
        ulong vSize = R0.UserspaceSize;
        ulong pSize = 1UL << (int)R0.PhysicalAddressBits;
        pSize -= ReservedMemory;
        Exception? err = ApplyVirtualRegions(vr =>
        {
            if (ExcludeVirtualRegion(vr))
            {
                specialRegions.Add(new SpecialVirtualRegion(vr.Region, vr.Filename, false));
                vSize -= vr.Length;
                Gvx.Log.Infof($"excluded: virtual [{vr.Virtual:x},{vr.Virtual + vr.Length:x})");
            }
            else if (MmioVirtualRegion(vr))
            {
                specialRegions.Add(new SpecialVirtualRegion(vr.Region, vr.Filename, true));
                Gvx.Log.Infof($"mmio: virtual [{vr.Virtual:x},{vr.Virtual + vr.Length:x})");
            }
            else
            {
                ArchSpecialRegion(vr);
            }
            return false;
        });
        if (err is not null)
        {
            throw new InvalidOperationException($"error parsing /proc/self/maps: {err.Message}");
        }
        (vSize, List<SpecialVirtualRegion> archRegions) = ArchSpecialRegions(vSize);
        specialRegions.AddRange(archRegions);
        if (vSize < pSize)
        {
            return specialRegions;
        }
        ulong pageMask = Gvx.HostArch.PageSize - 1;
        ulong want = vSize - pSize + FaultBlockSize;
        ulong required = (want + pageMask) & ~pageMask;
        if (required < want)
        {
            throw new InvalidOperationException($"overflow for vSize ({vSize:x}) - pSize ({pSize:x}) + faultBlockSize ({FaultBlockSize:x})");
        }
        ulong current = required;
        ulong filled = 0;
        ulong suggestedAddr = 0;
        if (ExtendedAddressSpaceAllowed && R0.VirtualAddressBits > 48)
        {
            suggestedAddr = R0.UserspaceSize - Gvx.HostArch.PageSize;
        }
        Errno lastMmapErrno = Errno.NOERRNO;
        while (filled < required && current > 0)
        {
            const int protNone = 0, mapAnonPrivNoreserve = 0x20 | 0x02 | 0x4000;
            ulong addr = Host.Mmap(suggestedAddr, current, protNone, mapAnonPrivNoreserve, 0, 0, out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                if (current == Gvx.HostArch.PageSize)
                {
                    current = 0;
                    lastMmapErrno = errno;
                    break;
                }
                current = ((current >> 1) + pageMask) & ~pageMask;
                continue;
            }
            filled += current;
            for (int i = 0; i < specialRegions.Count; i++)
            {
                SpecialVirtualRegion s = specialRegions[i];
                if (s.Mmio)
                {
                    continue;
                }
                if (s.Virtual == addr + current)
                {
                    specialRegions[i] = s with { Region = new KvmRegion(addr, s.Length + current) };
                    addr = 0;
                    break;
                }
                if (s.Virtual + s.Length == addr)
                {
                    specialRegions[i] = s with { Region = new KvmRegion(s.Virtual, s.Length + current) };
                    addr = 0;
                    break;
                }
            }
            if (addr != 0)
            {
                specialRegions.Add(new SpecialVirtualRegion(new KvmRegion(addr, current), "[anon]", false));
                if (filled != required)
                {
                    required += FaultBlockSize;
                }
            }
        }
        if (current == 0)
        {
            Gvx.Log.Warningf($"Filling address space failed (VirtualAddressBits={R0.VirtualAddressBits} PhysicalAddressBits={R0.PhysicalAddressBits} vSize={vSize:x} pSize={pSize:x} faultBlockSize={FaultBlockSize:x} required={required:x} filled={filled:x}); last mmap errno: {(int)lastMmapErrno}; VMAs:");
            _ = ApplyVirtualRegions(vr =>
            {
                Gvx.Log.Warningf($"{vr.Virtual:x}-{vr.Virtual + vr.Length:x} {vr.AccessType}{(vr.Shared ? "s" : "p")} {vr.Offset:x8} {vr.Filename}");
                return false;
            });
            throw new InvalidOperationException("filling address space failed");
        }
        GoSort.Slice(specialRegions, static (a, b) => a.Virtual < b.Virtual);
        foreach (SpecialVirtualRegion r in specialRegions)
        {
            Gvx.Log.Infof($"special region {r.Filename}: virtual [{r.Virtual:x},{r.Virtual + r.Length:x})");
        }
        return specialRegions;
    }

    /// <summary>Assigns physical regions to the gaps between special regions (computePhysicalRegions).</summary>
    internal static PhysicalRegion[] ComputePhysicalRegions(List<SpecialVirtualRegion> specialRegions)
    {
        var physicalRegions = new List<PhysicalRegion>();
        ulong physical = ReservedMemory;
        void AddValidRegion(ulong @virtual, ulong length, bool mmio)
        {
            if (length == 0)
            {
                return;
            }
            if (@virtual == 0)
            {
                @virtual += Gvx.HostArch.PageSize;
                length -= Gvx.HostArch.PageSize;
            }
            ulong end = @virtual + length;
            if (end > R0.MaximumUserAddress)
            {
                length -= end - R0.MaximumUserAddress;
            }
            if (length == 0)
            {
                return;
            }
            ulong offset = @virtual & ~FaultBlockMask;
            if ((physical & ~FaultBlockMask) != offset)
            {
                ulong newPhysical = (physical & FaultBlockMask) + offset;
                if (newPhysical > physical)
                {
                    physical = newPhysical;
                }
                else
                {
                    physical = ((physical + FaultBlockSize) & FaultBlockMask) + offset;
                }
            }
            physicalRegions.Add(new PhysicalRegion(new KvmRegion(@virtual, length), physical, mmio));
            physical += length;
        }
        ulong lastSpecialEnd = 0;
        foreach (SpecialVirtualRegion r in specialRegions)
        {
            AddValidRegion(lastSpecialEnd, r.Virtual - lastSpecialEnd, false);
            if (r.Mmio)
            {
                AddValidRegion(r.Virtual, r.Length, true);
            }
            lastSpecialEnd = r.Virtual + r.Length;
        }
        AddValidRegion(lastSpecialEnd, R0.MaximumUserAddress - lastSpecialEnd, false);
        foreach (PhysicalRegion r in physicalRegions)
        {
            Gvx.Log.Infof($"physicalRegion: virtual [{r.Virtual:x},{r.Virtual + r.Length:x}) => physical [{r.Physical:x},{r.Physical + r.Length:x})");
        }
        return [.. physicalRegions];
    }

    /// <summary>Computes the physical regions of this process (physicalInit).</summary>
    internal static void PhysicalInit() => PhysicalRegions = ComputePhysicalRegions(FillAddressSpace());

    /// <summary>Translates a host virtual address (translateToPhysical).</summary>
    internal static bool TranslateToPhysical(ulong @virtual, out ulong physical, out ulong length)
    {
        foreach (PhysicalRegion pr in PhysicalRegions)
        {
            if (pr.Virtual <= @virtual && @virtual < pr.Virtual + pr.Length)
            {
                physical = pr.Physical + (@virtual - pr.Virtual);
                length = pr.Length - (@virtual - pr.Virtual);
                return true;
            }
        }
        physical = 0;
        length = 0;
        return false;
    }

    /// <summary>
    /// Returns the fault block of a physical address and its region, or -1
    /// (calculateBluepillFault).
    /// </summary>
    internal static int CalculateBluepillFault(ulong physical, out ulong virtualStart, out ulong physicalStart, out ulong length)
    {
        ulong alignedPhysical = physical & ~(Gvx.HostArch.PageSize - 1);
        PhysicalRegion[] regions = PhysicalRegions;
        for (int i = 0; i < regions.Length; i++)
        {
            PhysicalRegion pr = regions[i];
            ulong end = pr.Physical + pr.Length;
            if (physical < pr.Physical || physical >= end)
            {
                continue;
            }
            physicalStart = pr.Physical + ((alignedPhysical - pr.Physical) & FaultBlockMask);
            virtualStart = pr.Virtual + (physicalStart - pr.Physical);
            ulong physicalEnd = physicalStart + FaultBlockSize;
            if (physicalEnd > end)
            {
                physicalEnd = end;
            }
            length = physicalEnd - physicalStart;
            return i;
        }
        virtualStart = physicalStart = length = 0;
        return -1;
    }

    // physical_map_amd64.go.
    private static (ulong, List<SpecialVirtualRegion>) ArchSpecialRegions(ulong vSize)
    {
        var specialRegions = new List<SpecialVirtualRegion>();
        if (ExtendedAddressSpaceAllowed || vSize <= DefaultAddressSpaceSize)
        {
            return (vSize, specialRegions);
        }
        var regions = new List<KvmRegion>(RegionsInExtendedSpace) { new(R0.MaximumUserAddress, 0) };
        ulong start = DefaultAddressSpaceSize - Gvx.HostArch.PageSize;
        foreach (KvmRegion vr in regions)
        {
            if (start > vr.Virtual)
            {
                throw new InvalidOperationException($"start({start:x}) is greater than next({vr.Virtual:x})");
            }
            if (start < vr.Virtual)
            {
                var r = new KvmRegion(start, vr.Virtual - start);
                specialRegions.Add(new SpecialVirtualRegion(r, "[extended]", false));
                vSize -= r.Length;
                Gvx.Log.Infof($"excluded: virtual [{r.Virtual:x},{r.Virtual + r.Length:x})");
            }
            start = vr.Virtual + vr.Length;
        }
        return (vSize, specialRegions);
    }

    private static void ArchSpecialRegion(in VirtualRegion vr)
    {
        if (ExtendedAddressSpaceAllowed || vr.Virtual + vr.Length <= DefaultAddressSpaceSize || vr.Filename == "[vsyscall]")
        {
            return;
        }
        Gvx.Log.Warningf($"[{vr.Virtual:x}-{vr.Virtual + vr.Length:x}]({vr.Filename}) is outside of the default virtual address space");
        RegionsInExtendedSpace.Add(vr.Region);
    }

    /// <summary>The intersections of vr with the non-MMIO regions (physicalIntersections).</summary>
    internal static List<PhysicalSpan> PhysicalIntersections(KvmRegion vr, PhysicalRegion[] regions)
    {
        var @out = new List<PhysicalSpan>();
        if (vr.Length == 0)
        {
            return @out;
        }
        ulong vrStart = vr.Virtual;
        ulong vrEnd = vr.Virtual + vr.Length;
        if (vrEnd < vrStart)
        {
            vrEnd = ulong.MaxValue;
        }
        foreach (PhysicalRegion pr in regions)
        {
            if (pr.Mmio || pr.Length == 0)
            {
                continue;
            }
            ulong prStart = pr.Virtual;
            ulong prEnd = pr.Virtual + pr.Length;
            ulong lo = Math.Max(vrStart, prStart);
            ulong hi = Math.Min(vrEnd, prEnd);
            if (lo < hi)
            {
                @out.Add(new PhysicalSpan(lo, pr.Physical + (lo - prStart), hi - lo));
            }
        }
        return @out;
    }
}
