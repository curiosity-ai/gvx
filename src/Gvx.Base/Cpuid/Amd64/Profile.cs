// Port of pkg/cpuid/profile_xplat.go and pkg/cpuid/profile_xplat_amd64.go.

using static Gvx.Cpuid.Amd64.Cpuid;
using static Gvx.Cpuid.Amd64.Feature;

namespace Gvx.Cpuid.Amd64;

/// <summary>
/// A named baseline of CPU features: one x86-64 psABI microarchitecture level
/// and the extensions of its processor generation (Go <c>cpuid.Profile</c>).
/// A default value is the empty profile.
/// </summary>
public readonly struct Profile
{
    private readonly string? _name;

    /// <summary>The features of the profile. A profile requires each and keeps no other feature bit.</summary>
    internal readonly Feature[] Required;

    /// <summary>The XCR0 bits of the state components that the level uses; zero hides XSAVE.</summary>
    internal readonly ulong Xcr0;

    internal Profile(string name, Feature[] required, ulong xcr0)
    {
        _name = name;
        Required = required;
        Xcr0 = xcr0;
    }

    /// <summary>The name that selects the profile, such as "x86-64-v2".</summary>
    public string Name() => _name ?? "";

    // The extensions of Intel Westmere (2010) and AMD Bulldozer (2011).
    private static readonly Feature[] s_x8664V2Generation = [X86FeaturePCLMULDQ, X86FeatureAES, X86FeatureRDTSCP];

    // The extensions of Intel Haswell (2013) and AMD Zen (2017).
    private static readonly Feature[] s_x8664V3Generation = [X86FeatureRDRAND];

    internal static readonly Feature[] X8664V1 =
    [
        X86FeatureFPU, X86FeatureTSC, X86FeatureCX8, X86FeatureCMOV, X86FeatureCLFSH, X86FeatureMMX,
        X86FeatureFXSR, X86FeatureSSE, X86FeatureSSE2, X86FeatureSYSCALL, X86FeatureNX, X86FeatureLM,
    ];

    internal static readonly Feature[] X8664V2 =
    [
        .. X8664V1,
        X86FeatureSSE3, X86FeatureSSSE3, X86FeatureCX16, X86FeatureSSE4_1, X86FeatureSSE4_2,
        X86FeaturePOPCNT, X86FeatureLAHF64,
        .. s_x8664V2Generation,
    ];

    internal static readonly Feature[] X8664V3 =
    [
        .. X8664V2,
        X86FeatureFMA, X86FeatureMOVBE, X86FeatureXSAVE, X86FeatureOSXSAVE, X86FeatureAVX,
        X86FeatureF16C, X86FeatureBMI1, X86FeatureAVX2, X86FeatureBMI2, X86FeatureLZCNT,
        .. s_x8664V3Generation,
    ];

    /// <summary>The profiles of amd64 from the smallest baseline to the largest.</summary>
    internal static readonly Profile[] All =
    [
        new("x86-64-v2", X8664V2, 0),
        new("x86-64-v3", X8664V3, XSAVEFeatureX87 | XSAVEFeatureSSE | XSAVEFeatureAVX),
    ];
}

public static partial class Cpuid
{
    /// <summary>
    /// The profile that name selects. PortableProfileName selects the first
    /// entry of ProfileNames.
    /// </summary>
    public static bool LookupProfile(string name, out Profile profile)
    {
        if (name == PortableProfileName)
        {
            profile = Profile.All[0];
            return true;
        }
        foreach (Profile p in Profile.All)
        {
            if (p.Name() == name)
            {
                profile = p;
                return true;
            }
        }
        profile = default;
        return false;
    }

    /// <summary>The profile names, from the smallest baseline to the largest.</summary>
    public static string[] ProfileNames() => Array.ConvertAll(Profile.All, static p => p.Name());
}

public readonly partial struct FeatureSet
{
    /// <summary>
    /// Returns a copy of fs that reports only the required features of p.
    /// Sets err to an ArgumentException for the empty profile and to a
    /// <see cref="ProfileException"/> when fs lacks a required feature.
    /// </summary>
    public FeatureSet RestrictToProfile(Profile p, out Exception? err)
    {
        FeatureSet fs = this;
        if (p.Name().Length == 0)
        {
            err = new ArgumentException("empty CPU profile");
            return default;
        }
        var missing = new List<string>();
        foreach (Feature f in p.Required)
        {
            if (!fs.HasFeature(f))
            {
                missing.Add(f.Name());
            }
        }
        if (missing.Count > 0)
        {
            err = new ProfileException(p.Name(), [.. missing]);
            return default;
        }
        ulong xcr0 = p.Xcr0;
        ulong absent = xcr0 & ~fs.ValidXCR0Mask();
        if (absent != 0)
        {
            err = new ProfileException(p.Name(), [$"XCR0 bits 0x{absent:x}"]);
            return default;
        }
        FeatureSet @base = xcr0 != 0 ? fs.RestrictXSAVE(xcr0) : fs;
        Static s = @base.ToStatic();
        ClearFeatureBits(s);
        foreach (Feature f in p.Required)
        {
            s.Add(f);
        }
        KeepXSAVEComponents(s, xcr0);
        err = null;
        return s.ToFeatureSet().WithHwCap(fs.HwCap);
    }

    /// <summary>
    /// Clears each register of s that reports feature bits, including bits
    /// that have no Feature.
    /// </summary>
    private static void ClearFeatureBits(Static s)
    {
        var @in = new In((uint)featureInfo);
        Out o = s[@in];
        o.Ecx = 0;
        o.Edx = 0;
        s[@in] = o;

        // Each register of leaf 7 reports features, except for EAX of
        // sub-leaf 0, which holds the number of the highest sub-leaf.
        s[new In((uint)extendedFeatureInfo)] = default;
        s.Delete(In.Of(extendedFeatureInfoSub));

        @in = new In((uint)extendedFeatures);
        o = s[@in];
        o.Ecx = 0;
        o.Edx = 0;
        s[@in] = o;

        // EBX of the address size leaf reports AMD extensions such as CLZERO.
        @in = new In((uint)addressSizes);
        o = s[@in];
        o.Ebx = 0;
        s[@in] = o;
    }

    /// <summary>Deletes each sub-leaf of leaf 0xD that xcr0 does not describe.</summary>
    private static void KeepXSAVEComponents(Static s, ulong xcr0)
    {
        var doomed = new List<In>();
        foreach (var kv in s)
        {
            In @in = kv.Key;
            if (@in.Eax != (uint)xSaveInfo)
            {
                continue;
            }
            // Go shifts by ECX; a count of 64 or more yields zero.
            bool component = @in.Ecx >= 2 && @in.Ecx < 64 && (xcr0 & (1UL << (int)@in.Ecx)) != 0;
            if (xcr0 == 0 || (@in.Ecx != 0 && !component))
            {
                doomed.Add(@in);
            }
        }
        foreach (In @in in doomed)
        {
            s.Delete(@in);
        }
    }
}
