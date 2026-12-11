// Port of pkg/cpuid/cpuid_arm64.go, pkg/cpuid/features_arm64.go, and the
// FeatureSet methods of pkg/cpuid/cpuid.go for arm64. The Feature constants,
// HWCAP bits, and the allFeatures table are generated into
// Generated/Arm64.g.cs.

using System.Buffers;
using System.Runtime.CompilerServices;
using System.Text;
using static Gvx.Cpuid.Arm64.Cpuid;

namespace Gvx.Cpuid.Arm64;

/// <summary>Methods of <see cref="Feature"/>.</summary>
public static class FeatureExtensions
{
    /// <summary>The short display name of f, or "[0x..?]" (Go <c>Feature.String</c>).</summary>
    public static string Name(this Feature f) => Table.Name((long)f);

    /// <summary>The allFeatures table of arm64.</summary>
    internal static readonly FeatureTable Table = BuildTable();

    private static FeatureTable BuildTable()
    {
        var all = new (long, string, bool)[AllFeatureInfo.Length];
        for (int i = 0; i < all.Length; i++)
        {
            all[i] = ((long)AllFeatureInfo[i].Feature, AllFeatureInfo[i].Name, AllFeatureInfo[i].ShouldAppear);
        }
        // Go archFlagOrder visits Feature(0) through Feature(len(allFeatures)-1).
        return new FeatureTable(all, static _ =>
        {
            var order = new long[AllFeatureInfo.Length];
            for (int i = 0; i < order.Length; i++)
            {
                order[i] = i;
            }
            return order;
        });
    }
}

/// <summary>
/// The arm64 feature set: the HWCAP bits of the auxiliary vector and the
/// /proc/cpuinfo signature fields (Go <c>cpuid.FeatureSet</c> on arm64).
/// </summary>
public readonly partial struct FeatureSet
{
    internal readonly HwCap HwCap;
    internal readonly double CpuFreqMHzValue;
    internal readonly ulong CpuImplHex;
    internal readonly ulong CpuArchDec;
    internal readonly ulong CpuVarHex;
    internal readonly ulong CpuPartHex;
    internal readonly ulong CpuRevDec;

    internal FeatureSet(HwCap hwCap, double cpuFreqMHz = 0, ulong cpuImplHex = 0, ulong cpuArchDec = 0, ulong cpuVarHex = 0, ulong cpuPartHex = 0, ulong cpuRevDec = 0)
    {
        HwCap = hwCap;
        CpuFreqMHzValue = cpuFreqMHz;
        CpuImplHex = cpuImplHex;
        CpuArchDec = cpuArchDec;
        CpuVarHex = cpuVarHex;
        CpuPartHex = cpuPartHex;
        CpuRevDec = cpuRevDec;
    }

    internal FeatureSet WithHwCap(HwCap hwCap) =>
        new(hwCap, CpuFreqMHzValue, CpuImplHex, CpuArchDec, CpuVarHex, CpuPartHex, CpuRevDec);

    /// <summary>Part of the processor signature.</summary>
    public byte CPUImplementer() => (byte)CpuImplHex;

    /// <summary>Part of the processor signature.</summary>
    public byte CPUArchitecture() => (byte)CpuArchDec;

    /// <summary>Part of the processor signature.</summary>
    public byte CPUVariant() => (byte)CpuVarHex;

    /// <summary>Part of the processor signature.</summary>
    public ushort CPUPartnum() => (ushort)CpuPartHex;

    /// <summary>Part of the processor signature.</summary>
    public byte CPURevision() => (byte)CpuRevDec;

    /// <summary>
    /// The bytes needed to save the extended state (32 128-bit NEON registers,
    /// FPSR, and FPCR) and its alignment.
    /// </summary>
    public (ulong Size, ulong Align) ExtendedStateSize() => (528, 16);

    /// <summary>Checks for the presence of a feature.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool HasFeature(Feature feature)
    {
        long f = (long)feature;
        if ((ulong)f >= 64)
        {
            if (f < 0)
            {
                ThrowNegativeShift();
            }
            return false; // Go shifts a uint64 by 64 or more to zero.
        }
        return (HwCap.HwCap1 & (1UL << (int)f)) != 0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowNegativeShift() => throw new OverflowException("negative shift amount");

    /// <summary>Reports whether address pointer authentication is supported (HWCAP_PACA).</summary>
    public bool HasPointerAuth() => (HwCap.HwCap1 & HWCAP_PACA) != 0;

    /// <summary>The CPU frequency to report in /proc/cpuinfo.</summary>
    public double CPUFreqMHz() => CpuFreqMHzValue;

    /// <summary>
    /// Writes the /proc/cpuinfo section of one CPU. freqMHz is reported as the
    /// BogoMIPS value.
    /// </summary>
    public void WriteCPUInfoTo(ulong cpu, ulong numCPU, double freqMHz, Stream w)
    {
        var b = new ArrayBufferWriter<byte>(512);
        WriteCPUInfoTo(cpu, numCPU, freqMHz, b);
        w.Write(b.WrittenSpan);
    }

    /// <summary>Writes the /proc/cpuinfo section of one CPU into b.</summary>
    public void WriteCPUInfoTo(ulong cpu, ulong numCPU, double freqMHz, IBufferWriter<byte> b)
    {
        _ = numCPU;
        // List only the features that apps are given in AT_HWCAP and
        // AT_HWCAP2, as Linux derives both from the same elf_hwcap.
        FeatureSet allowed = WithHwCap(new HwCap(AllowedHWCap1(), AllowedHWCap2()));
        var sb = new StringBuilder(256);
        sb.Append("processor\t: ").Append(cpu).Append('\n');
        sb.Append("BogoMIPS\t: ").Append(GoText.FormatFixed(freqMHz, 2)).Append('\n');
        sb.Append("Features\t\t: ").Append(allowed.FlagString()).Append('\n');
        sb.Append("CPU implementer\t: 0x").Append(CpuImplHex.ToString("x", null)).Append('\n');
        sb.Append("CPU architecture\t: ").Append(CpuArchDec).Append('\n');
        sb.Append("CPU variant\t: 0x").Append(CpuVarHex.ToString("x", null)).Append('\n');
        sb.Append("CPU part\t: 0x").Append(CpuPartHex.ToString("x", null)).Append('\n');
        sb.Append("CPU revision\t: ").Append(CpuRevDec).Append('\n');
        sb.Append('\n'); // The /proc/cpuinfo file ends with an extra newline.
        string s = sb.ToString();
        int n = Encoding.UTF8.GetBytes(s, b.GetSpan(Encoding.UTF8.GetByteCount(s)));
        b.Advance(n);
    }

    /// <summary>
    /// The HWCAP bits that the guest may depend on: those whose instructions
    /// keep no state that gVisor does not restore after a context switch.
    /// </summary>
    public ulong AllowedHWCap1()
    {
        const ulong allowed = HWCAP_AES | HWCAP_ASIMD | HWCAP_ASIMDDP | HWCAP_ASIMDFHM | HWCAP_ASIMDHP |
            HWCAP_ASIMDRDM | HWCAP_ATOMICS | HWCAP_CRC32 | HWCAP_DCPOP | HWCAP_DIT | HWCAP_EVTSTRM |
            HWCAP_FCMA | HWCAP_FLAGM | HWCAP_FP | HWCAP_FPHP | HWCAP_ILRCPC | HWCAP_JSCVT | HWCAP_LRCPC |
            HWCAP_PMULL | HWCAP_SHA1 | HWCAP_SHA2 | HWCAP_SHA3 | HWCAP_SHA512 | HWCAP_SM3 | HWCAP_SM4 |
            HWCAP_USCAT;
        return HwCap.HwCap1 & allowed;
    }

    /// <summary>
    /// The HWCAP2 bits that the guest may depend on. SVE and MTE are not safe:
    /// they have registers or tags of their own.
    /// </summary>
    public ulong AllowedHWCap2()
    {
        const ulong allowed = HWCAP2_BF16 | HWCAP2_DCPODP | HWCAP2_DGH | HWCAP2_FLAGM2 | HWCAP2_FRINT | HWCAP2_I8MM;
        return HwCap.HwCap2 & allowed;
    }

    /// <summary>Returns fs unchanged; arm64 has no FSGSBASE.</summary>
    public FeatureSet UnsetFSGSBASE() => this;

    /// <summary>Returns fs unchanged.</summary>
    public FeatureSet Fixed() => this;

    /// <summary>Always fails: arm64 has no equivalent of Static.Remove.</summary>
    public FeatureSet Intersect(IReadOnlySet<Feature> allowedFeatures, out Exception? err)
    {
        _ = allowedFeatures;
        err = new NotSupportedException("FeatureSet intersection is not supported on ARM64");
        return default;
    }

    // Common functions of cpuid.go.

    /// <summary>The features present in fs and absent in other, or null when there are none.</summary>
    public HashSet<Feature>? Subtract(FeatureSet other)
    {
        HashSet<Feature>? left = null;
        foreach (var e in AllFeatureInfo)
        {
            if (HasFeature(e.Feature) && !other.HasFeature(e.Feature))
            {
                (left ??= []).Add(e.Feature);
            }
        }
        return left;
    }

    /// <summary>The supported CPU flags as /proc/cpuinfo prints them.</summary>
    public string FlagString()
    {
        var sb = new StringBuilder(256);
        foreach (long f in FeatureExtensions.Table.FlagOrder)
        {
            if (HasFeature((Feature)f) && FeatureExtensions.Table.ShouldAppear(f))
            {
                if (sb.Length > 0)
                {
                    sb.Append(' ');
                }
                sb.Append(FeatureExtensions.Table.Name(f));
            }
        }
        return sb.ToString();
    }

    /// <summary>The saved fields of the feature set, in Go's order (cpuid_arm64_state_autogen.go).</summary>
    public (ulong HwCap1, ulong HwCap2, double CpuFreqMHz, ulong CpuImplHex, ulong CpuArchDec, ulong CpuVarHex, ulong CpuPartHex, ulong CpuRevDec) SaveState() =>
        (HwCap.HwCap1, HwCap.HwCap2, CpuFreqMHzValue, CpuImplHex, CpuArchDec, CpuVarHex, CpuPartHex, CpuRevDec);

    /// <summary>Restores a feature set saved by <see cref="SaveState"/>.</summary>
    public static FeatureSet FromState(ulong hwCap1, ulong hwCap2, double cpuFreqMHz, ulong cpuImplHex, ulong cpuArchDec, ulong cpuVarHex, ulong cpuPartHex, ulong cpuRevDec) =>
        new(new HwCap(hwCap1, hwCap2), cpuFreqMHz, cpuImplHex, cpuArchDec, cpuVarHex, cpuPartHex, cpuRevDec);

    /// <summary>The names of all features present in fs, in the order of AllFeatures.</summary>
    public string[] FeatureNames()
    {
        var names = new List<string>();
        foreach (long f in FeatureExtensions.Table.FlagOrder)
        {
            if (HasFeature((Feature)f))
            {
                names.Add(FeatureExtensions.Table.Name(f));
            }
        }
        return [.. names];
    }

    /// <summary>The features of fs as 32-bit blocks: feature f sets bit f%32 of block f/32.</summary>
    public uint[] FeatureMask()
    {
        var blocks = new uint[FeatureExtensions.Table.NumBlocks];
        foreach (var e in AllFeatureInfo)
        {
            if (HasFeature(e.Feature))
            {
                FeatureTable.SetBit(blocks, (long)e.Feature);
            }
        }
        return blocks;
    }

    /// <summary>The feature mask as comma-separated "0x%08x" blocks.</summary>
    public string FeatureMaskString() => FeatureTable.FormatMask(FeatureMask());

    /// <summary>Returns null if fs is a subset of the host feature set.</summary>
    public IncompatibleException? CheckHostCompatible() => CheckCompatible(Cpuid.HostFeatureSet());

    internal IncompatibleException? CheckCompatible(FeatureSet hfs)
    {
        HashSet<Feature>? diff = Subtract(hfs);
        if (diff is not null && diff.Count > 0)
        {
            return new IncompatibleException("missing features: " + FeatureExtensions.Table.FormatFeatureMap(diff.Select(static f => (long)f)));
        }
        return null;
    }
}
