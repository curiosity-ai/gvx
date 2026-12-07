// Port of pkg/cpuid/hwcap_xplat_arm64.go and pkg/cpuid/cpuinfo_xplat_arm64.go
// (decodeMIDR, bogoMIPS, setCPUInfo).

using static Gvx.Cpuid.Arm64.Cpuid;

namespace Gvx.Cpuid.Arm64;

/// <summary>
/// The values that a guest reads at EL0 from the ID registers whose fields
/// report the features of AT_HWCAP and AT_HWCAP2.
/// </summary>
public readonly record struct GuestIDRegisters(ulong PFR0, ulong ISAR0, ulong ISAR1, ulong MMFR2);

/// <summary>Feature names (FEAT_*) and the HWCAP bits they imply.</summary>
internal static class IdRegisters
{
    /// <summary>Maps host features to AT_HWCAP bits, after arch/arm64/kernel/cpufeature.c.</summary>
    internal static readonly (string Feature, ulong Bit)[] Hwcap1Entries =
    [
        ("FEAT_FP", HWCAP_FP),
        ("FEAT_AdvSIMD", HWCAP_ASIMD),
        ("FEAT_FP16", HWCAP_FPHP),
        ("FEAT_FP16", HWCAP_ASIMDHP),
        ("FEAT_AES", HWCAP_AES),
        ("FEAT_PMULL", HWCAP_PMULL),
        ("FEAT_SHA1", HWCAP_SHA1),
        ("FEAT_SHA256", HWCAP_SHA2),
        ("FEAT_CRC32", HWCAP_CRC32),
        ("FEAT_LSE", HWCAP_ATOMICS),
        ("FEAT_DIT", HWCAP_DIT),
        ("FEAT_RDM", HWCAP_ASIMDRDM),
        ("FEAT_JSCVT", HWCAP_JSCVT),
        ("FEAT_FCMA", HWCAP_FCMA),
        ("FEAT_LRCPC", HWCAP_LRCPC),
        ("FEAT_LRCPC2", HWCAP_ILRCPC),
        ("FEAT_DPB", HWCAP_DCPOP),
        ("FEAT_SHA3", HWCAP_SHA3),
        ("FEAT_SM3", HWCAP_SM3),
        ("FEAT_SM4", HWCAP_SM4),
        ("FEAT_DotProd", HWCAP_ASIMDDP),
        ("FEAT_SHA512", HWCAP_SHA512),
        ("FEAT_FHM", HWCAP_ASIMDFHM),
        ("FEAT_FlagM", HWCAP_FLAGM),
        ("FEAT_SB", HWCAP_SB),
        ("FEAT_LSE2", HWCAP_USCAT),
    ];

    /// <summary>Maps host features to AT_HWCAP2 bits.</summary>
    internal static readonly (string Feature, ulong Bit)[] Hwcap2Entries =
    [
        ("FEAT_DPB2", HWCAP2_DCPODP),
        ("FEAT_FlagM2", HWCAP2_FLAGM2),
        ("FEAT_FRINTTS", HWCAP2_FRINT),
        ("FEAT_I8MM", HWCAP2_I8MM),
        ("FEAT_BF16", HWCAP2_BF16),
    ];

    /// <summary>
    /// Sets a feature when the 4-bit field at Shift of register Reg is at
    /// least Min. Reg indexes PFR0, ISAR0, ISAR1, MMFR2.
    /// </summary>
    private static readonly (int Reg, int Shift, ulong Min, string Feature)[] s_idFieldRules =
    [
        ((int)idRegPFR0, 48, 1, "FEAT_DIT"),

        ((int)idRegISAR0, 4, 1, "FEAT_AES"),
        ((int)idRegISAR0, 4, 2, "FEAT_PMULL"),
        ((int)idRegISAR0, 8, 1, "FEAT_SHA1"),
        ((int)idRegISAR0, 12, 1, "FEAT_SHA256"),
        ((int)idRegISAR0, 12, 2, "FEAT_SHA512"),
        ((int)idRegISAR0, 16, 1, "FEAT_CRC32"),
        ((int)idRegISAR0, 20, 2, "FEAT_LSE"),
        ((int)idRegISAR0, 28, 1, "FEAT_RDM"),
        ((int)idRegISAR0, 32, 1, "FEAT_SHA3"),
        ((int)idRegISAR0, 36, 1, "FEAT_SM3"),
        ((int)idRegISAR0, 40, 1, "FEAT_SM4"),
        ((int)idRegISAR0, 44, 1, "FEAT_DotProd"),
        ((int)idRegISAR0, 48, 1, "FEAT_FHM"),
        ((int)idRegISAR0, 52, 1, "FEAT_FlagM"),
        ((int)idRegISAR0, 52, 2, "FEAT_FlagM2"),

        ((int)idRegISAR1, 0, 1, "FEAT_DPB"),
        ((int)idRegISAR1, 0, 2, "FEAT_DPB2"),
        ((int)idRegISAR1, 12, 1, "FEAT_JSCVT"),
        ((int)idRegISAR1, 16, 1, "FEAT_FCMA"),
        ((int)idRegISAR1, 20, 1, "FEAT_LRCPC"),
        ((int)idRegISAR1, 20, 2, "FEAT_LRCPC2"),
        ((int)idRegISAR1, 32, 1, "FEAT_FRINTTS"),
        ((int)idRegISAR1, 36, 1, "FEAT_SB"),
        ((int)idRegISAR1, 44, 1, "FEAT_BF16"),
        ((int)idRegISAR1, 52, 1, "FEAT_I8MM"),

        ((int)idRegMMFR2, 32, 1, "FEAT_LSE2"),
    ];

    /// <summary>The AT_HWCAP and AT_HWCAP2 bits that the reported features imply.</summary>
    internal static HwCap HwcapFromFeatures(IReadOnlySet<string> features)
    {
        ulong c1 = 0, c2 = 0;
        foreach (var e in Hwcap1Entries)
        {
            if (features.Contains(e.Feature))
            {
                c1 |= e.Bit;
            }
        }
        foreach (var e in Hwcap2Entries)
        {
            if (features.Contains(e.Feature))
            {
                c2 |= e.Bit;
            }
        }
        return new HwCap(c1, c2);
    }

    /// <summary>The 4-bit field of an ID register that starts at shift.</summary>
    internal static ulong IdField(ulong reg, int shift) => (reg >> shift) & 0xf;

    /// <summary>
    /// The features that the ID register values report. The floating-point
    /// and Advanced SIMD fields use 0b1111 for absent; the others use zero.
    /// </summary>
    internal static HashSet<string> FeaturesFromIDRegisters(GuestIDRegisters r)
    {
        ReadOnlySpan<ulong> regs = [r.PFR0, r.ISAR0, r.ISAR1, r.MMFR2];
        var features = new HashSet<string>(StringComparer.Ordinal);
        ulong fp = IdField(r.PFR0, 16);
        ulong simd = IdField(r.PFR0, 20);
        if (fp != 0xf)
        {
            features.Add("FEAT_FP");
        }
        if (simd != 0xf)
        {
            features.Add("FEAT_AdvSIMD");
        }
        if (fp == 1 && simd == 1)
        {
            features.Add("FEAT_FP16");
        }
        foreach (var rule in s_idFieldRules)
        {
            if (IdField(regs[rule.Reg], rule.Shift) >= rule.Min)
            {
                features.Add(rule.Feature);
            }
        }
        return features;
    }

    /// <summary>The MIDR_EL1 fields that /proc/cpuinfo lists.</summary>
    internal static (ulong Implementer, ulong Variant, ulong Part, ulong Revision) DecodeMIDR(ulong midr) =>
        ((midr >> 24) & 0xff, (midr >> 20) & 0xf, (midr >> 4) & 0xfff, midr & 0xf);

    /// <summary>The BogoMIPS value that Linux prints for a system counter of cntfrq Hz.</summary>
    internal static double BogoMIPS(ulong cntfrq) => 2 * (double)cntfrq / 1e6;

    /// <summary>The "CPU architecture" value that Linux prints for every Armv8 core.</summary>
    internal const ulong CpuArchitectureArmv8 = 8;

    /// <summary>The /proc/cpuinfo fields of a MIDR_EL1 value and a counter frequency (Go <c>setCPUInfo</c>).</summary>
    internal static FeatureSet SetCPUInfo(FeatureSet fs, ulong midr, ulong cntfrq)
    {
        var f = DecodeMIDR(midr);
        return new FeatureSet(fs.HwCap, BogoMIPS(cntfrq), f.Implementer, CpuArchitectureArmv8, f.Variant, f.Part, f.Revision);
    }
}

public readonly partial struct FeatureSet
{
    /// <summary>
    /// Returns fs without the HWCAP bits of the features that regs does not
    /// report. Bits that no rule derives from an ID register stay as they are.
    /// </summary>
    public FeatureSet RestrictToGuestIDRegisters(GuestIDRegisters regs)
    {
        HwCap guest = IdRegisters.HwcapFromFeatures(IdRegisters.FeaturesFromIDRegisters(regs));
        ulong derived1 = 0, derived2 = 0;
        foreach (var e in IdRegisters.Hwcap1Entries)
        {
            derived1 |= e.Bit;
        }
        foreach (var e in IdRegisters.Hwcap2Entries)
        {
            derived2 |= e.Bit;
        }
        return WithHwCap(new HwCap(HwCap.HwCap1 & (guest.HwCap1 | ~derived1), HwCap.HwCap2 & (guest.HwCap2 | ~derived2)));
    }
}
