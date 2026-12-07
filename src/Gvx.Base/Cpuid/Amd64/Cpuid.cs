// Port of the package-level functions of pkg/cpuid/cpuid.go,
// pkg/cpuid/cpuid_amd64.go, and pkg/cpuid/native_amd64.go for amd64 hosts.

using System.Text;

namespace Gvx.Cpuid.Amd64;

/// <summary>
/// The XSAVE area sizes that Go reads with native CPUID at package
/// initialization (xsaveSize, maxXsaveSize, and the AMX component sizes).
/// </summary>
internal readonly record struct XsaveSizes(uint Size, uint MaxSize, uint TileCfgSize, uint TileDataSize, uint TileDataOffset);

/// <summary>Host XSAVE sizes, with a per-thread override for tests.</summary>
internal static class HostXsave
{
    private static readonly XsaveSizes s_host = Probe();

    [ThreadStatic]
    private static XsaveSizes? t_override;

    internal static XsaveSizes Current => t_override ?? s_host;

    internal static XsaveSizes Host => s_host;

    private static XsaveSizes Probe()
    {
        Out l0 = Native.Raw(new In((uint)Cpuid.xSaveInfo));
        Out cfg = Native.Raw(new In((uint)Cpuid.xSaveInfo, (uint)Cpuid.amxTileCfgComponent));
        Out data = Native.Raw(new In((uint)Cpuid.xSaveInfo, (uint)Cpuid.amxTileDataComponent));
        return new XsaveSizes(l0.Ebx, l0.Ecx, cfg.Eax, data.Eax, data.Ebx);
    }

    /// <summary>Replaces the host sizes on this thread until the result is disposed.</summary>
    internal static IDisposable Override(XsaveSizes sizes)
    {
        XsaveSizes? old = t_override;
        t_override = sizes;
        return new Restore(old);
    }

    private sealed class Restore(XsaveSizes? old) : IDisposable
    {
        public void Dispose() => t_override = old;
    }

    /// <summary>
    /// Approximates XGETBV(0), which .NET cannot execute. CPUID leaf 0xD
    /// sub-leaf 0 EBX is the XSAVE area size for the components that XCR0
    /// enables, so a component counts as enabled when it ends within that
    /// size. This is exact for the last component, which is all that
    /// AMXExtendedStateSize reads (see docs/port/divergences.md).
    /// </summary>
    internal static ulong Xcr0()
    {
        if ((Native.Raw(new In((uint)Cpuid.featureInfo)).Ecx & (1u << 27)) == 0)
        {
            return 0; // No OSXSAVE: XGETBV would fault.
        }
        Out l0 = Native.Raw(new In((uint)Cpuid.xSaveInfo));
        ulong supported = (ulong)l0.Edx << 32 | l0.Eax;
        ulong xcr0 = supported & 3;
        for (int i = 2; i < 63; i++)
        {
            if ((supported & (1UL << i)) == 0)
            {
                continue;
            }
            Out c = Native.Raw(new In((uint)Cpuid.xSaveInfo, (uint)i));
            if (c.Eax != 0 && (ulong)c.Ebx + c.Eax <= l0.Ebx)
            {
                xcr0 |= 1UL << i;
            }
        }
        return xcr0;
    }
}

public static partial class Cpuid
{
    /// <summary>The context key of the FeatureSet (Go <c>cpuid.CtxFeatureSet</c>).</summary>
    public static readonly object CtxFeatureSet = new();

    /// <summary>Selects the profile with the smallest baseline: x86-64-v2.</summary>
    public const string PortableProfileName = "portable";

    private static readonly Lock s_initLock = new();
    private static bool s_initialized;
    private static FeatureSet s_hostFeatureSet;

    /// <summary>The native CPU frequency read from /proc/cpuinfo.</summary>
    internal static double CpuFreqMHz;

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
            FeatureSet host = new FeatureSet(new Native()).Fixed();
            // Go tries /proc/cpuinfo on every OS and warns where it is absent.
            ReadMaxCPUFreq("/proc/cpuinfo", ref CpuFreqMHz);
            s_hostFeatureSet = host.WithHwCap(ReadHostHwCap());
            s_initialized = true;
        }
    }

    /// <summary>Go <c>initHWCap</c> for amd64 hosts.</summary>
    private static HwCap ReadHostHwCap()
    {
        if (OperatingSystem.IsLinux() || OperatingSystem.IsAndroid())
        {
            return HostHwCap.Read();
        }
        string goos = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" :
            OperatingSystem.IsFreeBSD() ? "freebsd" : "unknown";
        Log.Warningf($"cpuid HWCap not initialized: no HWCAP source for {goos}");
        return default;
    }

    /// <summary>The host feature set (Go <c>HostFeatureSet</c>).</summary>
    public static FeatureSet HostFeatureSet() => s_hostFeatureSet;

    /// <summary>The FeatureSet stored in ctx, or a default value (Go <c>FromContext</c>).</summary>
    public static FeatureSet FromContext(IContext ctx) =>
        ctx.Value(CtxFeatureSet) is FeatureSet fs ? fs : default;

    /// <summary>
    /// Reads the "cpu MHz" line of a /proc/cpuinfo file (Go
    /// <c>readMaxCPUFreq</c>). freq changes only when a value parses.
    /// </summary>
    internal static void ReadMaxCPUFreq(string path, ref double freq)
    {
        string text;
        try
        {
            text = File.ReadAllText(path, Encoding.UTF8);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Leave it as 0... the VDSO bails out in the same way.
            Log.Warningf($"Could not open /proc/cpuinfo: {e.Message}");
            return;
        }
        foreach (string line in ScanLines(text))
        {
            if (!line.Contains("cpu MHz", StringComparison.Ordinal))
            {
                continue;
            }
            string[] split = line.Split(':');
            if (split.Length < 2)
            {
                Log.Warningf($"Could not parse /proc/cpuinfo: malformed cpu MHz line: {GoText.Quote(line)}");
                return;
            }
            string mhz = split[1].Trim();
            if (!GoText.TryParseFloat(mhz, out double f, out string? err))
            {
                Log.Warningf($"Could not parse cpu MHz value {GoText.Quote(mhz)}: {err}");
                return;
            }
            freq = f;
            return;
        }
        Log.Warningf($"Could not parse /proc/cpuinfo, it is empty or does not contain cpu MHz");
    }

    /// <summary>The lines of text as bufio.ScanLines yields them: one trailing \r dropped.</summary>
    private static IEnumerable<string> ScanLines(string text)
    {
        int start = 0;
        while (start < text.Length)
        {
            int nl = text.IndexOf('\n', start);
            int end = nl < 0 ? text.Length : nl;
            string line = text[start..end];
            if (line.EndsWith('\r'))
            {
                line = line[..^1];
            }
            yield return line;
            start = end + 1;
        }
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
}
