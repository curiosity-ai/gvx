// Port of pkg/gvx/cpu_profile.go: CPUProfile, ParseCPUProfile, and
// restrictToCPUProfile.

using Amd64Cpuid = Gvx.Cpuid.Amd64.Cpuid;
using Amd64FeatureSet = Gvx.Cpuid.Amd64.FeatureSet;
using Arm64Cpuid = Gvx.Cpuid.Arm64.Cpuid;
using Arm64FeatureSet = Gvx.Cpuid.Arm64.FeatureSet;

namespace Gvx.Sdk;

/// <summary>The CPU feature sets that the Sentry reports to the guest (Go: CPUProfile).</summary>
public static class CPUProfile
{
    /// <summary>Every feature that the backend supports on the host. The default.</summary>
    public const string Host = "host";

    /// <summary>The smallest baseline of the host architecture.</summary>
    public const string Portable = Amd64Cpuid.PortableProfileName;

    /// <summary>The x86-64-v2 level with AES, PCLMULQDQ, and RDTSCP.</summary>
    public const string X8664V2 = "x86-64-v2";

    /// <summary>The x86-64-v3 level.</summary>
    public const string X8664V3 = "x86-64-v3";

    /// <summary>The Armv8.0 baseline.</summary>
    public const string ARMv80 = "armv8.0";

    /// <summary>The Armv8.1 baseline.</summary>
    public const string ARMv81 = "armv8.1";

    /// <summary>The Armv8.2 baseline.</summary>
    public const string ARMv82 = "armv8.2";
}

public static partial class GvxSdk
{
    /// <summary>ParseCPUProfile: the profile that s names on the host architecture.</summary>
    public static string ParseCPUProfile(string s) => ParseCPUProfile(s, HostFiles.Goarch);

    /// <summary>ParseCPUProfile for the given architecture ("amd64" or "arm64").</summary>
    internal static string ParseCPUProfile(string s, string arch)
    {
        string name = GoText.TrimSpace(s).ToLowerInvariant();
        if (name.Length == 0 || name == CPUProfile.Host)
        {
            return CPUProfile.Host;
        }
        bool found = arch == "arm64" ? Arm64Cpuid.LookupProfile(name, out _) : Amd64Cpuid.LookupProfile(name, out _);
        if (!found)
        {
            string[] profiles = arch == "arm64" ? Arm64Cpuid.ProfileNames() : Amd64Cpuid.ProfileNames();
            string names = string.Join(", ", [CPUProfile.Host, CPUProfile.Portable, .. profiles]);
            throw GvxErrors.Errorf($"gvx: invalid configuration: unsupported CPU profile {GoText.Quote(s)} on {arch} (want {names})", GvxErrors.ErrInvalidConfig);
        }
        return name;
    }

    /// <summary>restrictToCPUProfile on amd64: the features of fs that profile keeps.</summary>
    internal static Amd64FeatureSet RestrictToCPUProfile(Amd64FeatureSet fs, string profile)
    {
        profile = ParseCPUProfile(profile, "amd64");
        if (profile == CPUProfile.Host)
        {
            return fs;
        }
        Amd64Cpuid.LookupProfile(profile, out Gvx.Cpuid.Amd64.Profile baseline);
        Amd64FeatureSet restricted = fs.RestrictToProfile(baseline, out Exception? err);
        if (err is not null)
        {
            throw ProfileUnsatisfied(err);
        }
        return restricted;
    }

    /// <summary>restrictToCPUProfile on arm64: the features of fs that profile keeps.</summary>
    internal static Arm64FeatureSet RestrictToCPUProfile(Arm64FeatureSet fs, string profile)
    {
        profile = ParseCPUProfile(profile, "arm64");
        if (profile == CPUProfile.Host)
        {
            return fs;
        }
        Arm64Cpuid.LookupProfile(profile, out Gvx.Cpuid.Arm64.Profile baseline);
        Arm64FeatureSet restricted = fs.RestrictToProfile(baseline, out Exception? err);
        if (err is not null)
        {
            throw ProfileUnsatisfied(err);
        }
        return restricted;
    }

    private static GvxException ProfileUnsatisfied(Exception err) =>
        GvxErrors.Errorf($"gvx: invalid configuration: the host or backend does not satisfy the requested CPU profile: {err.Message}", GvxErrors.ErrInvalidConfig, err);

    /// <summary>restrictToCPUProfile(cpuid.HostFeatureSet(), profile) for its error only.</summary>
    internal static void CheckHostCPUProfile(string profile)
    {
        if (HostFiles.Goarch == "arm64")
        {
            RestrictToCPUProfile(Arm64Cpuid.HostFeatureSet(), profile);
        }
        else
        {
            RestrictToCPUProfile(Amd64Cpuid.HostFeatureSet(), profile);
        }
    }
}
