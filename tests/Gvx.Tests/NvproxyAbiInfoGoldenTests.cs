// Tests nvproxy.SupportedIoctls (DriverABIInfo) against
// tests/golden/nvabiinfo/abiinfo.txt (oracle/nvabiinfo): the digest of every
// version's tables and the latest version's tables in full.

using System.Globalization;
using System.Text;
using Gvx.Sentry.Devices.Nvproxy;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using NvproxyPkg = Gvx.Sentry.Devices.Nvproxy.Nvproxy;

namespace Gvx.Tests;

public sealed class NvproxyAbiInfoGoldenTests
{
    // The canonical lines of a version's tables (Go lines).
    private static SortedDictionary<string, string> Lines(DriverVersion v)
    {
        Assert.True(NvproxyPkg.SupportedIoctls(v, out DriverABIInfo? info));
        var m = new SortedDictionary<string, string>(StringComparer.Ordinal);
        void Add(string kind, uint key, IoctlInfo ii)
        {
            var sb = new StringBuilder(ii.Name);
            foreach (DriverStruct s in ii.Structs)
            {
                sb.Append(' ').Append(s.Name).Append('=').Append(s.Type?.Name ?? "-");
            }
            m[$"{kind} {key:x8}"] = sb.ToString();
        }
        foreach (var (k, ii) in info!.FrontendInfos)
        {
            Add("fe", k, ii);
        }
        foreach (var (k, ii) in info.UvmInfos)
        {
            Add("uvm", k, ii);
        }
        foreach (var (k, ii) in info.ControlInfos)
        {
            Add("ctrl", k, ii);
        }
        foreach (var (k, ii) in info.AllocationInfos)
        {
            Add("alloc", k.Value, ii);
        }
        foreach (var (k, c) in info.UvmConstants)
        {
            m["const " + k] = c.ToString(CultureInfo.InvariantCulture);
        }
        return m;
    }

    [Fact]
    public void TablesMatchGo()
    {
        NvproxyPkg.Init();
        var got = new List<string>();
        foreach (DriverVersion v in NvproxyPkg.Abis().Keys.OrderBy(v => v.Major).ThenBy(v => v.Minor).ThenBy(v => v.Patch))
        {
            var m = Lines(v);
            ulong h = 14695981039346656037UL;
            foreach (var (k, val) in m)
            {
                foreach (byte b in Encoding.UTF8.GetBytes($"{k} {val}\n"))
                {
                    h ^= b;
                    h *= 1099511628211UL;
                }
            }
            got.Add($"version {v} entries={m.Count} fnv={h:x16}");
        }
        DriverVersion latest = NvproxyPkg.LatestDriver();
        got.Add($"latest {latest}");
        foreach (var (k, val) in Lines(latest))
        {
            got.Add($"{k} {val}");
        }
        Assert.Equal(Golden.Lines("nvabiinfo", "abiinfo.txt"), got);
        Assert.False(NvproxyPkg.SupportedIoctls(new DriverVersion(1, 2, 3), out _));
    }
}
