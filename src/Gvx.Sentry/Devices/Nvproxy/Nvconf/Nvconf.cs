// Port of pkg/sentry/devices/nvproxy/nvconf/caps.go, version.go,
// hostsettings.go, and hostdriver_stub_xplat.go.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Seccomp;

namespace Gvx.Sentry.Devices.Nvproxy.Nvconf;

/// <summary>A set of NVIDIA driver capabilities as a bitmask (Go <c>nvconf.DriverCaps</c>).</summary>
public readonly record struct DriverCaps(ushort Value)
{
    // These correspond to capabilities of nvidia-container-toolkit.
    public static readonly DriverCaps CapCompute = new(1 << 0);
    public static readonly DriverCaps CapDisplay = new(1 << 1);
    public static readonly DriverCaps CapGraphics = new(1 << 2);
    public static readonly DriverCaps CapNGX = new(1 << 3);
    public static readonly DriverCaps CapUtility = new(1 << 4);
    public static readonly DriverCaps CapVideo = new(1 << 5);
    public static readonly DriverCaps CapCompat32 = new(1 << 6);

    // Privileged capabilities that "all" does not cover.

    /// <summary>NV_RM_CAP_SYS_FABRIC_IMEX_MGMT.</summary>
    public static readonly DriverCaps CapFabricIMEXManagement = new(1 << 7);

    /// <summary>GPU hardware performance counter access.</summary>
    public static readonly DriverCaps CapProfiling = new(1 << 8);

    /// <summary>GPUDirect RDMA: exporting GPU memory to a dma-buf fd.</summary>
    public static readonly DriverCaps CapRDMA = new(1 << 9);

    internal const int NumValidCaps = 10;

    /// <summary>The name that stands for all capabilities.</summary>
    public const string AllCapabilitiesName = "all";

    /// <summary>Every valid capability.</summary>
    public static readonly DriverCaps ValidCapabilities = new((1 << NumValidCaps) - 1);

    /// <summary>The capabilities that "all" enables; privileged ones are left out.</summary>
    public static readonly DriverCaps AllContainerDriverCaps = CapCompute | CapUtility | CapGraphics | CapVideo | CapNGX;

    /// <summary>The capabilities that nvproxy supports.</summary>
    public static readonly DriverCaps SupportedDriverCaps = AllContainerDriverCaps | CapFabricIMEXManagement | CapProfiling | CapRDMA;

    /// <summary>The capabilities enabled without other configuration.</summary>
    public static readonly DriverCaps DefaultDriverCaps = CapCompute | CapUtility;

    public static DriverCaps operator |(DriverCaps a, DriverCaps b) => new((ushort)(a.Value | b.Value));

    public static DriverCaps operator &(DriverCaps a, DriverCaps b) => new((ushort)(a.Value & b.Value));

    /// <summary>The name of one capability; throws for anything else.</summary>
    internal string IndividualString() => Value switch
    {
        1 << 0 => "compute",
        1 << 1 => "display",
        1 << 2 => "graphics",
        1 << 3 => "ngx",
        1 << 4 => "utility",
        1 << 5 => "video",
        1 << 6 => "compat32",
        1 << 7 => "fabric-imex-mgmt",
        1 << 8 => "profiling",
        1 << 9 => "rdma",
        _ => throw new InvalidOperationException($"capability has no string mapping: {Value:x}"),
    };

    /// <summary>
    /// The nvidia-container-cli flag of one capability. Privileged
    /// capabilities have none, since nvproxy handles them itself.
    /// </summary>
    internal bool TryIndividualNVIDIAFlag(out string flag)
    {
        if (Value is (1 << 0) or (1 << 1) or (1 << 2) or (1 << 3) or (1 << 4) or (1 << 5) or (1 << 6))
        {
            flag = "--" + IndividualString();
            return true;
        }
        flag = "";
        return false;
    }

    /// <summary>The comma-separated names of the capabilities, in bit order.</summary>
    public override string ToString()
    {
        if (Value == 0)
        {
            return "";
        }
        var sb = new StringBuilder();
        for (int i = 0; i < NumValidCaps; i++)
        {
            var cap = new DriverCaps((ushort)(1 << i));
            if ((Value & cap.Value) != 0)
            {
                if (sb.Length > 0)
                {
                    sb.Append(',');
                }
                sb.Append(cap.IndividualString());
            }
        }
        return sb.ToString();
    }

    /// <summary>The nvidia-container-cli flags that enable the set; null for an empty set.</summary>
    public string[]? NVIDIAFlags()
    {
        if (Value == 0)
        {
            return null;
        }
        var caps = new List<string>(NumValidCaps);
        for (int i = 0; i < NumValidCaps; i++)
        {
            var cap = new DriverCaps((ushort)(1 << i));
            if ((Value & cap.Value) != 0 && cap.TryIndividualNVIDIAFlag(out string flag))
            {
                caps.Add(flag);
            }
        }
        return [.. caps];
    }
}

/// <summary>An NVIDIA driver patch release (Go <c>nvconf.DriverVersion</c>).</summary>
public readonly record struct DriverVersion(long Major, long Minor, long Patch)
{
    /// <summary>Formats as Go's "%02d.%02d.%02d".</summary>
    public override string ToString() => $"{Pad2(Major)}.{Pad2(Minor)}.{Pad2(Patch)}";

    private static string Pad2(long v) =>
        v < 0 ? "-" + ((ulong)-v).ToString(CultureInfo.InvariantCulture) : v.ToString("00", CultureInfo.InvariantCulture);

    /// <summary>
    /// Reports whether v is more recent than other on the same branch. Equal
    /// versions count as greater, as in Go.
    /// </summary>
    public bool IsGreaterThan(DriverVersion other)
    {
        if (Major != other.Major)
        {
            return Major > other.Major;
        }
        if (Minor != other.Minor)
        {
            return Minor > other.Minor;
        }
        if (Patch != other.Patch)
        {
            return Patch > other.Patch;
        }
        return true;
    }
}

/// <summary>
/// Properties of the host NVIDIA driver that must be read before filters are
/// installed or the root changes (Go <c>nvconf.HostSettings</c>).
/// </summary>
public sealed class HostSettings
{
    /// <summary>The contents of /proc/driver/nvidia/params.</summary>
    public string ProcDriverNvidiaParams = "";

    /// <summary>Whether fabric-imex-mgmt is advertised, and its device minor.</summary>
    public bool HaveFabricIMEXManagement;

    public uint FabricIMEXManagementDevMinor;

    /// <summary>Whether mncc-mgmt is advertised, and its device minor.</summary>
    public bool HaveMNCCManagement;

    public uint MNCCManagementDevMinor;

    /// <summary>
    /// The number of IMEX channels in the params (NVreg_ImexChannelCount), or
    /// 0 when absent or unparsable.
    /// </summary>
    public uint IMEXChannelCount()
    {
        Match m = Nvconf.ImexChannelCountRe().Match(ProcDriverNvidiaParams);
        if (!m.Success)
        {
            return 0;
        }
        if (!uint.TryParse(m.Groups[1].ValueSpan, NumberStyles.None, CultureInfo.InvariantCulture, out uint n))
        {
            Log.Warningf($"Failed to parse ImexChannelCount {m.Groups[1].Value}: strconv.ParseUint: parsing {GoFmt.Quote(m.Groups[1].Value)}: value out of range");
            return 0;
        }
        return n;
    }
}

/// <summary>Arguments of <see cref="Nvconf.GetHostSettings"/>.</summary>
public record struct HostSettingsOptions(bool WantFabricIMEXManagement);

/// <summary>Package-level members of nvconf.</summary>
public static partial class Nvconf
{
    [GeneratedRegex("ImexChannelCount: ([0-9]+)", RegexOptions.CultureInvariant)]
    internal static partial Regex ImexChannelCountRe();

    [GeneratedRegex("DeviceFileMinor: ([0-9]+)", RegexOptions.CultureInvariant)]
    private static partial Regex MinorRe();

    /// <summary>The directory that holds driver/nvidia; tests point it elsewhere.</summary>
    internal static string ProcRoot = "/proc";

    /// <summary>
    /// Parses comma-separated capability names. hasAll reports whether "all"
    /// appeared; it is not expanded. Throws with Go's message for an unknown name.
    /// </summary>
    public static DriverCaps DriverCapsFromString(string commaSeparatedCaps, out bool hasAll)
    {
        ushort cs = 0;
        hasAll = false;
        foreach (string raw in commaSeparatedCaps.Split(','))
        {
            string capName = GoTrimSpace(raw);
            if (capName.Length == 0)
            {
                continue;
            }
            if (capName == DriverCaps.AllCapabilitiesName)
            {
                hasAll = true;
                continue;
            }
            if (!TryIndividualCapabilityFromString(capName, out DriverCaps cap))
            {
                hasAll = false;
                throw new FormatException($"invalid capability: {GoFmt.Quote(capName)}");
            }
            cs |= cap.Value;
        }
        return new DriverCaps(cs);
    }

    private static bool TryIndividualCapabilityFromString(string capName, out DriverCaps cap)
    {
        for (int i = 0; i < DriverCaps.NumValidCaps; i++)
        {
            cap = new DriverCaps((ushort)(1 << i));
            if (cap.ToString() == capName)
            {
                return true;
            }
        }
        cap = default;
        return false;
    }

    /// <summary>Go strings.TrimSpace.</summary>
    internal static string GoTrimSpace(string s) => s.Trim(s_spaces);

    // unicode.IsSpace: ASCII spaces, NEL, NBSP, and the Zs, Zl, and Zp runes.
    private static readonly char[] s_spaces = Array.ConvertAll(
        new int[] { 0x20, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x85, 0xa0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
            0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000 },
        c => (char)c);

    /// <summary>The most commonly used capability sets, sorted.</summary>
    public static DriverCaps[] PopularCapabilitySets() =>
    [
        .. new HashSet<DriverCaps>
        {
            DriverCaps.DefaultDriverCaps,
            DriverCaps.DefaultDriverCaps | DriverCaps.CapGraphics,
            DriverCaps.DefaultDriverCaps | DriverCaps.CapVideo,
            DriverCaps.AllContainerDriverCaps,
            DriverCaps.AllContainerDriverCaps | DriverCaps.CapProfiling,
        }.OrderBy(c => c.Value),
    ];

    /// <summary>
    /// Parses "major.minor[.patch]". Throws with Go's message on a bad format.
    /// </summary>
    public static DriverVersion DriverVersionFrom(string version)
    {
        string[] parts = version.Split('.');
        if (parts.Length is < 2 or > 3)
        {
            throw new FormatException($"invalid format of version string {GoFmt.Quote(version)}");
        }
        long major = Atoi(parts[0], "major", version);
        long minor = Atoi(parts[1], "minor", version);
        long patch = parts.Length == 3 ? Atoi(parts[2], "patch", version) : 0;
        return new DriverVersion(major, minor, patch);
    }

    private static long Atoi(string s, string what, string version)
    {
        if (TryGoAtoi(s, out long v, out string err))
        {
            return v;
        }
        throw new FormatException($"invalid format for {what} version {GoFmt.Quote(version)}: {err}");
    }

    /// <summary>Go strconv.Atoi on 64-bit hosts, with its error text.</summary>
    internal static bool TryGoAtoi(string s, out long v, out string err)
    {
        v = 0;
        err = "";
        ReadOnlySpan<char> d = s;
        bool neg = false;
        if (d.Length > 0 && (d[0] == '+' || d[0] == '-'))
        {
            neg = d[0] == '-';
            d = d[1..];
        }
        if (d.Length == 0)
        {
            err = $"strconv.Atoi: parsing {GoFmt.Quote(s)}: invalid syntax";
            return false;
        }
        // strconv.ParseUint stops at the first bad digit or the first overflow.
        const ulong cutoff = ulong.MaxValue / 10 + 1;
        ulong n = 0;
        foreach (char c in d)
        {
            if (c is < '0' or > '9')
            {
                err = $"strconv.Atoi: parsing {GoFmt.Quote(s)}: invalid syntax";
                return false;
            }
            ulong n1 = n * 10 + (ulong)(c - '0');
            if (n >= cutoff || n1 < n * 10)
            {
                return RangeError(s, neg, out v, out err);
            }
            n = n1;
        }
        if ((!neg && n >= 1UL << 63) || (neg && n > 1UL << 63))
        {
            return RangeError(s, neg, out v, out err);
        }
        v = neg ? (long)(0 - n) : (long)n;
        return true;
    }

    private static bool RangeError(string s, bool neg, out long v, out string err)
    {
        v = neg ? long.MinValue : long.MaxValue;
        err = $"strconv.Atoi: parsing {GoFmt.Quote(s)}: value out of range";
        return false;
    }

    /// <summary>
    /// Reports that host driver probing is disabled. Go builds it only on Linux
    /// with the nvproxy build tag; the port follows the default build.
    /// </summary>
    public static bool TryHostDriverVersion(out string version, out string error)
    {
        version = "";
        error = "nvproxy host driver is disabled in this build";
        return false;
    }

    /// <summary>
    /// Reads the host settings from /proc/driver/nvidia. Throws with Go's
    /// message when a required file is missing or malformed.
    /// </summary>
    public static HostSettings GetHostSettings(HostSettingsOptions opts)
    {
        var settings = new HostSettings();
        string paramsPath = "/proc/driver/nvidia/params";
        settings.ProcDriverNvidiaParams = Encoding.UTF8.GetString(ReadProc(paramsPath, out string? err) ??
            throw new IOException($"failed to read {paramsPath}: {err}"));

        if (opts.WantFabricIMEXManagement)
        {
            string imexPath = "/proc/driver/nvidia/capabilities/fabric-imex-mgmt";
            byte[] fabric = ReadProc(imexPath, out err) ?? throw new IOException($"failed to read {imexPath}: {err}");
            settings.FabricIMEXManagementDevMinor = ParseMinor(fabric, imexPath);
            settings.HaveFabricIMEXManagement = true;

            string mnccPath = "/proc/driver/nvidia/capabilities/mncc-mgmt";
            byte[]? mncc = ReadProc(mnccPath, out err);
            if (mncc is not null)
            {
                settings.MNCCManagementDevMinor = ParseMinor(mncc, mnccPath);
                settings.HaveMNCCManagement = true;
            }
            else if (!err!.EndsWith(": no such file or directory", StringComparison.Ordinal))
            {
                throw new IOException($"failed to read {mnccPath}: {err}");
            }
        }
        return settings;
    }

    private static uint ParseMinor(byte[] data, string path)
    {
        Match m = MinorRe().Match(Encoding.Latin1.GetString(data));
        if (!m.Success)
        {
            throw new FormatException($"failed to find DeviceFileMinor in {path}");
        }
        string digits = m.Groups[1].Value;
        if (!uint.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out uint minor))
        {
            throw new FormatException($"failed to parse DeviceFileMinor {digits}: strconv.ParseUint: parsing {GoFmt.Quote(digits)}: value out of range");
        }
        return minor;
    }

    /// <summary>Reads a file under ProcRoot; on failure returns null and Go's os error text.</summary>
    private static byte[]? ReadProc(string path, out string? err)
    {
        string real = ProcRoot + path["/proc".Length..];
        try
        {
            err = null;
            return File.ReadAllBytes(real);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            err = $"open {path}: no such file or directory";
        }
        catch (UnauthorizedAccessException)
        {
            err = $"open {path}: permission denied";
        }
        catch (IOException e)
        {
            err = $"read {path}: {e.Message}";
        }
        return null;
    }
}
