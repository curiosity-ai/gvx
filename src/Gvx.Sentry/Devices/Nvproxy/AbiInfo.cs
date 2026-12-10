// Port of the DriverABIInfo part of pkg/sentry/devices/nvproxy/version.go:
// DriverABIInfo, IoctlInfo, DriverStruct, and SupportedIoctls. Go builds the
// tables of each version from its parent's in getInfo; the port replays the
// per-version deltas that oracle/nvabiinfo generates from Go's tables
// (Generated/AbiInfo.g.cs). Only tools read these tables.

using System.Globalization;
using Gvx.Abi.Nvgpu;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;

namespace Gvx.Sentry.Devices.Nvproxy;

/// <summary>A driver struct name and the nvproxy type of it, if any (Go: DriverStruct).</summary>
/// <param name="Name">The struct name in the driver.</param>
/// <param name="Type">The nvgpu struct type, or null when nvproxy has none.</param>
public readonly record struct DriverStruct(string Name, Type? Type);

/// <summary>An ioctl of the NVIDIA driver and the structs it uses (Go: IoctlInfo).</summary>
/// <param name="Name">The driver's name of the ioctl, control command, or allocation class.</param>
/// <param name="Structs">The structs the ioctl uses.</param>
public sealed record IoctlInfo(string Name, DriverStruct[] Structs);

/// <summary>The structs and ioctls of a driver ABI (Go: DriverABIInfo).</summary>
public sealed class DriverABIInfo
{
    public Dictionary<uint, IoctlInfo> FrontendInfos { get; } = [];

    public Dictionary<uint, IoctlInfo> UvmInfos { get; } = [];

    public Dictionary<uint, IoctlInfo> ControlInfos { get; } = [];

    public Dictionary<ClassID, IoctlInfo> AllocationInfos { get; } = [];

    public Dictionary<string, ulong> UvmConstants { get; } = new(StringComparer.Ordinal);
}

public static partial class Nvproxy
{
    /// <summary>
    /// Returns the DriverABIInfo of version, which describes the ioctls nvproxy
    /// supports at it (Go: SupportedIoctls). Returns false for an unknown
    /// version.
    /// </summary>
    public static bool SupportedIoctls(DriverVersion version, out DriverABIInfo? info)
    {
        info = null;
        if (!Abis().ContainsKey(version))
        {
            return false;
        }
        // Replay the deltas up to version.
        var cur = new Dictionary<string, string>(StringComparer.Ordinal);
        bool found = false;
        foreach (string line in s_abiInfoData)
        {
            if (line.StartsWith("v ", StringComparison.Ordinal))
            {
                if (found)
                {
                    break;
                }
                found = Nvconf.Nvconf.DriverVersionFrom(line[2..]) == version;
                continue;
            }
            int sp = line.IndexOf(' ', StringComparison.Ordinal);
            if (line[0] == '-')
            {
                cur.Remove(line[1..]);
                continue;
            }
            int sp2 = line.IndexOf(' ', sp + 1);
            cur[line[1..sp2]] = line[(sp2 + 1)..];
        }
        if (!found)
        {
            return false;
        }
        info = new DriverABIInfo();
        foreach ((string key, string value) in cur)
        {
            int sp = key.IndexOf(' ', StringComparison.Ordinal);
            string kind = key[..sp];
            string id = key[(sp + 1)..];
            if (kind == "const")
            {
                info.UvmConstants[id] = ulong.Parse(value, CultureInfo.InvariantCulture);
                continue;
            }
            uint n = uint.Parse(id, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            string[] fields = value.Split(' ');
            string name = fields[0];
            var structs = new DriverStruct[fields.Length - 1];
            for (int i = 1; i < fields.Length; i++)
            {
                string f = fields[i];
                int eq = f.IndexOf('=', StringComparison.Ordinal);
                string t = f[(eq + 1)..];
                structs[i - 1] = new DriverStruct(f[..eq], t == "-" ? null : AbiInfoType(t) ?? throw new InvalidOperationException($"unknown nvgpu type {t}"));
            }
            var ii = new IoctlInfo(name, structs);
            switch (kind)
            {
                case "fe":
                    info.FrontendInfos[n] = ii;
                    break;
                case "uvm":
                    info.UvmInfos[n] = ii;
                    break;
                case "ctrl":
                    info.ControlInfos[n] = ii;
                    break;
                default:
                    info.AllocationInfos[new ClassID(n)] = ii;
                    break;
            }
        }
        return true;
    }
}
