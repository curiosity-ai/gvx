// Port of the architecture-independent parts of pkg/cpuid/cpuid.go,
// pkg/cpuid/hwcap_xplat.go, and pkg/cpuid/profile_xplat.go.

using System.Buffers.Binary;
using System.Text;

namespace Gvx.Cpuid;

/// <summary>
/// The HWCAP bits of the ELF auxiliary vector (Go <c>cpuid.hwCap</c>).
/// </summary>
internal readonly record struct HwCap(ulong HwCap1, ulong HwCap2);

/// <summary>An incompatible feature set (Go <c>cpuid.ErrIncompatible</c>).</summary>
public sealed class IncompatibleException(string reason) : Exception("incompatible FeatureSet: " + reason)
{
    /// <summary>The reason without the common prefix.</summary>
    public string Reason { get; } = reason;
}

/// <summary>
/// The features that a profile requires and a FeatureSet lacks (Go
/// <c>cpuid.ProfileError</c>).
/// </summary>
public sealed class ProfileException(string profile, string[] missing)
    : Exception($"CPU profile {profile} requires absent features: {string.Join(' ', missing)}")
{
    /// <summary>The name of the profile.</summary>
    public string Profile { get; } = profile;

    /// <summary>The absent features by their /proc/cpuinfo names.</summary>
    public IReadOnlyList<string> Missing { get; } = missing;
}

/// <summary>
/// The allFeatures map of one architecture and the helpers of cpuid.go that
/// read it. Features are held as <see cref="long"/> so that both architecture
/// enums share the code.
/// </summary>
internal sealed class FeatureTable
{
    private readonly string?[] _names;
    private readonly bool[] _appear;
    private readonly Dictionary<string, long> _reverse = new(StringComparer.Ordinal);

    /// <summary>Every feature in the order of archFlagOrder (Go <c>AllFeatures</c>).</summary>
    internal readonly long[] FlagOrder;

    /// <summary>The number of 32-bit feature blocks that cover every feature.</summary>
    internal readonly int NumBlocks;

    internal FeatureTable(ReadOnlySpan<(long Feature, string Name, bool ShouldAppear)> all, Func<FeatureTable, long[]> flagOrder)
    {
        long max = 0;
        foreach (var e in all)
        {
            max = Math.Max(max, e.Feature);
        }
        _names = new string?[max + 1];
        _appear = new bool[max + 1];
        foreach (var e in all)
        {
            _names[e.Feature] = e.Name;
            _appear[e.Feature] = e.ShouldAppear;
            if (e.Name.Length != 0 && !_reverse.TryAdd(e.Name, e.Feature))
            {
                throw new InvalidOperationException($"feature {e.Name} has conflicting values (0x{_reverse[e.Name]:x} vs 0x{e.Feature:x})");
            }
        }
        NumBlocks = (int)(max / 32) + 1;
        FlagOrder = flagOrder(this);
    }

    /// <summary>Reports whether f is a key of allFeatures.</summary>
    internal bool Contains(long f) => (ulong)f < (ulong)_names.Length && _names[f] is not null;

    internal bool ShouldAppear(long f) => Contains(f) && _appear[f];

    /// <summary>Go <c>Feature.String</c>.</summary>
    internal string Name(long f) => Contains(f) ? _names[f]! : UnknownName(f);

    private static string UnknownName(long f) =>
        f < 0 ? $"[0x-{(ulong)-f:x}?]" : $"[0x{f:x}?]";

    /// <summary>Go <c>FeatureFromString</c>.</summary>
    internal bool TryFromString(string s, out long feature) => _reverse.TryGetValue(s, out feature);

    /// <summary>
    /// Go <c>FeatureMaskFromNames</c>. Returns null and sets err when a name
    /// is unknown.
    /// </summary>
    internal uint[]? MaskFromNames(IEnumerable<string>? names, out Exception? err)
    {
        var blocks = new uint[NumBlocks];
        if (names is not null)
        {
            foreach (string name in names)
            {
                if (name.Length == 0)
                {
                    continue;
                }
                if (!TryFromString(name, out long f))
                {
                    err = new FormatException($"unknown CPU feature {GoText.Quote(name)}");
                    return null;
                }
                SetBit(blocks, f);
            }
        }
        err = null;
        return blocks;
    }

    internal static void SetBit(uint[] blocks, long f) => blocks[(int)(f / 32)] |= 1u << (int)(f % 32);

    /// <summary>Go <c>formatFeatureMask</c>: "0x%08x" blocks joined by commas.</summary>
    internal static string FormatMask(uint[] blocks)
    {
        var sb = new StringBuilder(blocks.Length * 11);
        for (int i = 0; i < blocks.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            sb.Append("0x").Append(blocks[i].ToString("x8", System.Globalization.CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    /// <summary>
    /// Formats a Subtract result the way Go prints a map[Feature]struct{}
    /// with %v: keys in numeric order, each followed by ":{}".
    /// </summary>
    internal string FormatFeatureMap(IEnumerable<long> features)
    {
        var sorted = features.ToArray();
        Array.Sort(sorted);
        var sb = new StringBuilder("map[");
        for (int i = 0; i < sorted.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(Name(sorted[i])).Append(":{}");
        }
        return sb.Append(']').ToString();
    }
}

/// <summary>Host HWCAP probing shared by both architectures.</summary>
internal static class HostHwCap
{
    /// <summary>
    /// Parses an auxiliary vector of 64-bit tag and value pairs (Go
    /// <c>readHWCap</c> after reading the file). A trailing partial pair is
    /// ignored.
    /// </summary>
    internal static HwCap Parse(ReadOnlySpan<byte> auxv)
    {
        ulong hwCap1 = 0, hwCap2 = 0;
        int l = auxv.Length / 16;
        for (int i = 0; i < l; i++)
        {
            ulong tag = BinaryPrimitives.ReadUInt64LittleEndian(auxv[(i * 16)..]);
            ulong val = BinaryPrimitives.ReadUInt64LittleEndian(auxv[(i * 16 + 8)..]);
            switch (tag)
            {
                case Amd64.Cpuid._AT_HWCAP:
                    hwCap1 = val;
                    break;
                case Amd64.Cpuid._AT_HWCAP2:
                    hwCap2 = val;
                    break;
            }
            if (hwCap1 != 0 && hwCap2 != 0)
            {
                break;
            }
        }
        return new HwCap(hwCap1, hwCap2);
    }

    /// <summary>
    /// Go <c>readHWCap</c> on Linux and Android: reads and parses the
    /// auxiliary vector at path. Returns false and sets err when the file
    /// cannot be read.
    /// </summary>
    internal static bool TryRead(string path, out HwCap c, out string? err)
    {
        byte[] auxv;
        try
        {
            auxv = File.ReadAllBytes(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            c = default;
            err = $"failed to read file {path}: {e.Message}";
            return false;
        }
        c = Parse(auxv);
        err = null;
        return true;
    }

    /// <summary>
    /// Go <c>initHWCap</c>: the HWCAP bits of this process, or zero with a
    /// warning when the host has no auxiliary vector file.
    /// </summary>
    internal static HwCap Read()
    {
        if (!OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid())
        {
            return default;
        }
        if (!TryRead("/proc/self/auxv", out HwCap c, out string? err))
        {
            Log.Warningf($"cpuid HWCap not initialized: {err}");
        }
        return c;
    }
}
