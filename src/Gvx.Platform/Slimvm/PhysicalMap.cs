// Port of pkg/sentry/platform/slimvm/physical_map.go and bluepill_fault.go:
// the map from host virtual addresses (the Sentry's address space) to guest
// physical addresses. Guest physical memory starts above reservedMemory;
// address space the host cannot back is filled with PROT_NONE mappings.

using Gvx.Errors;
using R0 = Gvx.Ring0.Amd64.Ring0;

namespace Gvx.Sentry.Platform.Slimvm;

/// <summary>A host virtual range (region).</summary>
public readonly record struct SlimvmRegion(ulong Virtual, ulong Length);

/// <summary>A host virtual range and its guest physical start (physicalRegion).</summary>
public readonly record struct SlimvmPhysicalRegion(ulong Virtual, ulong Length, ulong Physical);

public static partial class Slimvm
{
    private const ulong PageSize = 4096;
    private const ulong HugePageSize = 2 << 20;
    private const ulong JumboPageSize = 1 << 30;
    private const ulong JumboPageMask = ~(JumboPageSize - 1);

    /// <summary>The physical regions (physicalRegions).</summary>
    internal static SlimvmPhysicalRegion[] PhysicalRegions = [];

    // hostarch.Addr.RoundUp.
    private static bool RoundUp(ulong v, out ulong r)
    {
        r = (v + PageSize - 1) & ~(PageSize - 1);
        return r >= v;
    }

    /// <summary>
    /// Fills the user address space the guest cannot reach with PROT_NONE
    /// mappings and returns them, sorted (fillAddressSpace).
    /// </summary>
    internal static List<SlimvmRegion> FillAddressSpace()
    {
        var excludedRegions = new List<SlimvmRegion>();
        ulong vSize = R0.UserspaceSize;
        ulong pSize = R0.PhysicalAddressBits >= 64 ? 0 : 1UL << (int)R0.PhysicalAddressBits;
        pSize -= SlimvmConst.ReservedMemory;
        if (vSize < pSize)
        {
            return excludedRegions;
        }
        if (!RoundUp(vSize - pSize + HugePageSize, out ulong required))
        {
            throw new InvalidOperationException($"overflow for vSize ({vSize:x}) - pSize ({pSize:x}) + HugePageSize({HugePageSize:x})");
        }
        ulong current = required;
        for (ulong filled = 0; filled < required && current > 0;)
        {
            const int protNone = 0, mapAnonPrivateNoreserve = 0x20 | 0x02 | 0x4000;
            ulong addr = Host.Mmap(0, current, protNone, mapAnonPrivateNoreserve, 0, 0, out Errno errno);
            if (errno != Errno.NOERRNO)
            {
                if (current == PageSize)
                {
                    current = 0;
                    continue;
                }
                RoundUp(current >> 1, out current);
                continue;
            }
            filled += current;
            excludedRegions.Add(new SlimvmRegion(addr, current));
            if (filled != required)
            {
                required += HugePageSize;
            }
        }
        if (current == 0)
        {
            throw new InvalidOperationException("filling address space failed");
        }
        // The addresses are distinct, so the order has no ties.
        excludedRegions.Sort((a, b) => a.Virtual.CompareTo(b.Virtual));
        foreach (SlimvmRegion r in excludedRegions)
        {
            Gvx.Log.Infof($"region: virtual [{r.Virtual:x},{r.Virtual + r.Length:x})");
        }
        return excludedRegions;
    }

    /// <summary>Assigns guest physical addresses to the gaps between excluded regions (computePhysicalRegions).</summary>
    internal static SlimvmPhysicalRegion[] ComputePhysicalRegions(List<SlimvmRegion> excludedRegions)
    {
        var physicalRegions = new List<SlimvmPhysicalRegion>();
        ulong physical = SlimvmConst.ReservedMemory;
        void AddValidRegion(ulong @virtual, ulong length)
        {
            if (length == 0)
            {
                return;
            }
            if (@virtual == 0)
            {
                @virtual += PageSize;
                length -= PageSize;
            }
            ulong maxUser = R0.MaximumUserAddress;
            if (@virtual + length is var end && end > maxUser)
            {
                length -= end - maxUser;
            }
            if (length == 0)
            {
                return;
            }
            ulong offset = @virtual & ~JumboPageMask;
            if ((physical & ~JumboPageMask) != offset)
            {
                ulong newPhysical = (physical & JumboPageMask) + offset;
                physical = newPhysical > physical ? newPhysical : ((physical + JumboPageSize) & JumboPageMask) + offset;
            }
            physicalRegions.Add(new SlimvmPhysicalRegion(@virtual, length, physical));
            physical += length;
        }
        ulong lastExcludedEnd = 0;
        foreach (SlimvmRegion r in excludedRegions)
        {
            AddValidRegion(lastExcludedEnd, r.Virtual - lastExcludedEnd);
            lastExcludedEnd = r.Virtual + r.Length;
        }
        AddValidRegion(lastExcludedEnd, R0.MaximumUserAddress - lastExcludedEnd);
        foreach (SlimvmPhysicalRegion r in physicalRegions)
        {
            Gvx.Log.Infof($"physicalRegion: virtual [{r.Virtual:x},{r.Virtual + r.Length:x}) => physical [{r.Physical:x},{r.Physical + r.Length:x})");
        }
        return [.. physicalRegions];
    }

    /// <summary>Computes the physical regions (physicalInit).</summary>
    internal static void PhysicalInit() => PhysicalRegions = ComputePhysicalRegions(FillAddressSpace());

    /// <summary>Translates a host virtual address (translateToPhysical).</summary>
    internal static bool TranslateToPhysical(ulong @virtual, out ulong physical, out ulong length)
    {
        foreach (SlimvmPhysicalRegion pr in PhysicalRegions)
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
    /// The host block that backs a guest physical address
    /// (calculateBluepillFault). Like Go, the block runs from the page of
    /// physical for the region's length, bounded by the region's end.
    /// </summary>
    internal static bool CalculateBluepillFault(ulong physical, out ulong virtualStart, out ulong physicalStart, out ulong length)
    {
        ulong alignedPhysical = physical & ~(PageSize - 1);
        foreach (SlimvmPhysicalRegion pr in PhysicalRegions)
        {
            ulong end = pr.Physical + pr.Length;
            if (physical < pr.Physical || physical >= end)
            {
                continue;
            }
            physicalStart = alignedPhysical;
            if (physicalStart < pr.Physical)
            {
                physicalStart = pr.Physical;
            }
            virtualStart = pr.Virtual + (physicalStart - pr.Physical);
            ulong physicalEnd = physicalStart + pr.Length;
            if (physicalEnd > end)
            {
                physicalEnd = end;
            }
            length = physicalEnd - physicalStart;
            return true;
        }
        virtualStart = physicalStart = length = 0;
        return false;
    }
}
