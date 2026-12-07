// Port of pkg/cpuid/native_arm64.go, pkg/cpuid/profile_xplat.go,
// pkg/cpuid/profile_xplat_arm64.go, and the arm64 package-level functions of
// pkg/cpuid/cpuid.go.

using System.Diagnostics;
using System.Numerics;
using System.Runtime.Intrinsics.Arm;
using System.Text;

namespace Gvx.Cpuid.Arm64;

/// <summary>
/// A named baseline of AT_HWCAP bits (Go <c>cpuid.Profile</c> on arm64). A
/// default value is the empty profile.
/// </summary>
public readonly struct Profile
{
    private readonly string? _name;

    /// <summary>The AT_HWCAP bits of the profile. A profile requires every bit and keeps no other.</summary>
    internal readonly ulong HwCap1;

    internal Profile(string name, ulong hwCap1)
    {
        _name = name;
        HwCap1 = hwCap1;
    }

    /// <summary>The name that selects the profile, such as "armv8.1".</summary>
    public string Name() => _name ?? "";

    /// <summary>The profiles of arm64 from the smallest baseline to the largest.</summary>
    internal static readonly Profile[] All =
    [
        new("armv8.0", Cpuid.armv80HWCap1),
        new("armv8.1", Cpuid.armv81HWCap1),
        new("armv8.2", Cpuid.armv82HWCap1),
    ];
}

public readonly partial struct FeatureSet
{
    /// <summary>
    /// Returns a copy of fs that keeps only the AT_HWCAP bits of p and no
    /// AT_HWCAP2 bit. Sets err to an ArgumentException for the empty profile
    /// and to a <see cref="ProfileException"/> when fs lacks a required bit.
    /// </summary>
    public FeatureSet RestrictToProfile(Profile p, out Exception? err)
    {
        if (p.Name().Length == 0)
        {
            err = new ArgumentException("empty CPU profile");
            return default;
        }
        ulong absent = p.HwCap1 & ~HwCap.HwCap1;
        if (absent != 0)
        {
            err = new ProfileException(p.Name(), HwCap1Names(absent));
            return default;
        }
        err = null;
        return WithHwCap(new HwCap(HwCap.HwCap1 & p.HwCap1, 0));
    }

    /// <summary>The /proc/cpuinfo names of the AT_HWCAP bits in mask, lowest first.</summary>
    private static string[] HwCap1Names(ulong mask)
    {
        var names = new List<string>();
        for (; mask != 0; mask &= mask - 1)
        {
            names.Add(((Feature)BitOperations.TrailingZeroCount(mask)).Name());
        }
        return [.. names];
    }
}

public static partial class Cpuid
{
    /// <summary>The context key of the FeatureSet (Go <c>cpuid.CtxFeatureSet</c>).</summary>
    public static readonly object CtxFeatureSet = new();

    /// <summary>Selects the profile with the smallest baseline: armv8.0.</summary>
    public const string PortableProfileName = "portable";

    private static readonly Lock s_initLock = new();
    private static bool s_initialized;
    private static FeatureSet s_hostFeatureSet;

    /// <summary>
    /// Initializes the host feature set. Must be called before HostFeatureSet.
    /// </summary>
    public static void Initialize()
    {
        lock (s_initLock)
        {
            if (s_initialized)
            {
                return;
            }
            FeatureSet fs = default;
            if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
            {
                if (OperatingSystem.IsLinux())
                {
                    fs = ParseCPUInfoFile("/proc/cpuinfo", fs);
                }
                fs = fs.WithHwCap(HostHwCap.Read());
            }
            else
            {
                // Go reads MIDR_EL1 as the hypervisor backend serves it and
                // CNTFRQ_EL0 directly; .NET can read neither (see
                // docs/port/divergences.md).
                ulong midr = OperatingSystem.IsMacOS() ? 0x610f0000UL : 0x410fd030UL;
                ulong cntfrq = OperatingSystem.IsWindows() ? (ulong)Stopwatch.Frequency : 24_000_000UL;
                fs = IdRegisters.SetCPUInfo(fs, midr, cntfrq).WithHwCap(IdRegisters.HwcapFromFeatures(IntrinsicFeatures()));
            }
            s_hostFeatureSet = fs;
            s_initialized = true;
        }
    }

    /// <summary>
    /// The FEAT_* names that the .NET Arm intrinsics report. Hosts without
    /// /proc/self/auxv use them instead of sysctl or the Windows registry.
    /// </summary>
    internal static HashSet<string> IntrinsicFeatures()
    {
        var f = new HashSet<string>(StringComparer.Ordinal);
        if (AdvSimd.IsSupported)
        {
            f.Add("FEAT_FP");
            f.Add("FEAT_AdvSIMD");
        }
        if (Aes.IsSupported)
        {
            f.Add("FEAT_AES");
            f.Add("FEAT_PMULL");
        }
        if (Sha1.IsSupported)
        {
            f.Add("FEAT_SHA1");
        }
        if (Sha256.IsSupported)
        {
            f.Add("FEAT_SHA256");
        }
        if (Crc32.IsSupported)
        {
            f.Add("FEAT_CRC32");
        }
        if (Rdm.IsSupported)
        {
            f.Add("FEAT_RDM");
        }
        if (Dp.IsSupported)
        {
            f.Add("FEAT_DotProd");
        }
        return f;
    }

    /// <summary>The host feature set (Go <c>HostFeatureSet</c>).</summary>
    public static FeatureSet HostFeatureSet() => s_hostFeatureSet;

    /// <summary>The FeatureSet stored in ctx, or a default value (Go <c>FromContext</c>).</summary>
    public static FeatureSet FromContext(IContext ctx) =>
        ctx.Value(CtxFeatureSet) is FeatureSet fs ? fs : default;

    /// <summary>
    /// Fills the /proc/cpuinfo fields of fs from a host /proc/cpuinfo file
    /// (Go <c>initCPUInfo</c>). A field keeps its value when its line is
    /// absent and becomes zero when its value does not parse.
    /// </summary>
    internal static FeatureSet ParseCPUInfoFile(string path, FeatureSet fs)
    {
        string text;
        try
        {
            text = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Leave everything at 0, nothing can be done.
            Log.Warningf($"Could not read /proc/cpuinfo: {e.Message}");
            return fs;
        }
        double freq = fs.CpuFreqMHzValue;
        ulong impl = fs.CpuImplHex, arch = fs.CpuArchDec, variant = fs.CpuVarHex, part = fs.CpuPartHex, rev = fs.CpuRevDec;
        foreach (string line in text.Split('\n'))
        {
            if (line.Contains("BogoMIPS", StringComparison.Ordinal))
            {
                string[] split = line.Split(':');
                if (split.Length < 2)
                {
                    Log.Warningf($"Could not read /proc/cpuinfo: malformed BogoMIPS");
                    continue;
                }
                // If there was a problem, leave cpuFreqMHz as 0.
                if (!GoText.TryParseFloat(split[1].Trim(), out freq, out string? err))
                {
                    freq = 0;
                    Log.Warningf($"Could not parse BogoMIPS value {split[1]}: {err}");
                }
            }
            else if (!ParseField(line, "CPU implementer", ref impl) &&
                !ParseField(line, "CPU architecture", ref arch) &&
                !ParseField(line, "CPU variant", ref variant) &&
                !ParseField(line, "CPU part", ref part))
            {
                ParseField(line, "CPU revision", ref rev);
            }
        }
        return new FeatureSet(fs.HwCap, freq, impl, arch, variant, part, rev);
    }

    /// <summary>
    /// Parses one "name: value" line with strconv.ParseUint(value, 0, 64).
    /// Returns whether line names the field.
    /// </summary>
    private static bool ParseField(string line, string name, ref ulong value)
    {
        if (!line.Contains(name, StringComparison.Ordinal))
        {
            return false;
        }
        string[] split = line.Split(':');
        if (split.Length < 2)
        {
            Log.Warningf($"Could not read /proc/cpuinfo: malformed {name}");
            return true;
        }
        // If there was a problem, leave the value as 0.
        if (!GoText.TryParseUint(split[1].Trim(), out value, out string? err))
        {
            value = 0;
            Log.Warningf($"Could not parse {name} value {split[1]}: {err}");
        }
        return true;
    }

    /// <summary>The Feature associated with a display name (Go <c>FeatureFromString</c>).</summary>
    public static bool FeatureFromString(string s, out Feature feature)
    {
        bool ok = FeatureExtensions.Table.TryFromString(s, out long f);
        feature = (Feature)f;
        return ok;
    }

    /// <summary>Every feature, in /proc/cpuinfo order (Go <c>AllFeatures</c>).</summary>
    public static Feature[] AllFeatures() => Array.ConvertAll(FeatureExtensions.Table.FlagOrder, static f => (Feature)f);

    /// <summary>
    /// Parses feature names into block bitmasks in the layout of
    /// FeatureSet.FeatureMask. Returns null and sets err for an unknown name.
    /// </summary>
    public static uint[]? FeatureMaskFromNames(IEnumerable<string>? names, out Exception? err) =>
        FeatureExtensions.Table.MaskFromNames(names, out err);

    /// <summary>Like FeatureMaskFromNames, formatted as FeatureSet.FeatureMaskString.</summary>
    public static string FeatureMaskStringFromNames(IEnumerable<string>? names, out Exception? err)
    {
        uint[]? blocks = FeatureMaskFromNames(names, out err);
        return blocks is null ? "" : FeatureTable.FormatMask(blocks);
    }

    /// <summary>The number of 32-bit feature blocks.</summary>
    internal static int NumBlocks => FeatureExtensions.Table.NumBlocks;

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
