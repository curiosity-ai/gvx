// Replays tests/golden/nvconf, produced by oracle/golden_nvconf.go.

using System.Globalization;
using Gvx.Sentry.Devices.Nvproxy.Nvconf;
using NvconfPkg = Gvx.Sentry.Devices.Nvproxy.Nvconf.Nvconf;

namespace Gvx.Tests;

public sealed class NvconfGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void MatchesGo()
    {
        var parsed = new List<DriverVersion>();
        int n = 0;
        foreach (string line in Golden.Lines("nvconf", "nvconf.txt"))
        {
            List<string> f = GoTokens.Split(line);
            switch (f[0])
            {
                case "const":
                    Assert.Equal(string.Join(' ', f[1..]), $"{DriverCaps.ValidCapabilities.Value} {DriverCaps.SupportedDriverCaps.Value} {DriverCaps.AllContainerDriverCaps.Value} {DriverCaps.DefaultDriverCaps.Value}");
                    break;
                case "caps":
                {
                    var dc = new DriverCaps(ushort.Parse(f[1], CultureInfo.InvariantCulture));
                    Assert.Equal(f[2], dc.ToString());
                    if (f[3] is "true" or "false")
                    {
                        Assert.Equal(f[3] == "true", dc.NVIDIAFlags() is null);
                    }
                    else
                    {
                        Assert.Equal(f[3], string.Join(' ', dc.NVIDIAFlags() ?? []));
                    }
                    break;
                }
                case "parse":
                {
                    string got;
                    try
                    {
                        DriverCaps c = NvconfPkg.DriverCapsFromString(f[1], out bool all);
                        got = $"{c.Value} {B(all)} <nil>";
                    }
                    catch (FormatException e)
                    {
                        got = $"0 false {e.Message}";
                    }
                    Assert.Equal($"{f[2]} {f[3]} {f[4]}", got);
                    break;
                }
                case "popular":
                    Assert.Contains(NvconfPkg.PopularCapabilitySets(), c => c.Value.ToString(CultureInfo.InvariantCulture) == f[1]);
                    break;
                case "version":
                {
                    string got;
                    try
                    {
                        DriverVersion v = NvconfPkg.DriverVersionFrom(f[1]);
                        parsed.Add(v);
                        got = $"{v} <nil>";
                    }
                    catch (FormatException e)
                    {
                        got = $"{default(DriverVersion)} {e.Message}";
                    }
                    Assert.Equal($"{f[2]} {f[3]}", got);
                    if (f[1] == "1_0.1")
                    {
                        parsed.AddRange([new(535, 104, 5), new(535, 104, 6), new(535, 105, 0)]);
                    }
                    break;
                }
                case "cmp":
                {
                    DriverVersion a = parsed[int.Parse(f[1], CultureInfo.InvariantCulture)];
                    DriverVersion b = parsed[int.Parse(f[2], CultureInfo.InvariantCulture)];
                    Assert.Equal($"{f[3]} {f[4]}", $"{B(a.Equals(b))} {B(a.IsGreaterThan(b))}");
                    break;
                }
                case "imex":
                    Assert.Equal(uint.Parse(f[2], CultureInfo.InvariantCulture), new HostSettings { ProcDriverNvidiaParams = f[1] }.IMEXChannelCount());
                    break;
                default:
                    throw new InvalidOperationException(line);
            }
            n++;
        }
        Assert.Equal(5, NvconfPkg.PopularCapabilitySets().Length);
        Assert.True(n > 400);
    }

    [Fact]
    public void HostProbing()
    {
        Assert.False(NvconfPkg.TryHostDriverVersion(out _, out string err));
        Assert.Equal("nvproxy host driver is disabled in this build", err);

        string dir = Directory.CreateTempSubdirectory().FullName;
        string saved = NvconfPkg.ProcRoot;
        try
        {
            NvconfPkg.ProcRoot = dir;
            var e = Assert.Throws<IOException>(() => NvconfPkg.GetHostSettings(default));
            Assert.Equal("failed to read /proc/driver/nvidia/params: open /proc/driver/nvidia/params: no such file or directory", e.Message);

            Directory.CreateDirectory(Path.Combine(dir, "driver/nvidia/capabilities"));
            File.WriteAllText(Path.Combine(dir, "driver/nvidia/params"), "ImexChannelCount: 16\n");
            HostSettings s = NvconfPkg.GetHostSettings(default);
            Assert.Equal(16u, s.IMEXChannelCount());
            Assert.False(s.HaveFabricIMEXManagement);

            File.WriteAllText(Path.Combine(dir, "driver/nvidia/capabilities/fabric-imex-mgmt"), "DeviceFileMinor: 9\n");
            s = NvconfPkg.GetHostSettings(new(true));
            Assert.True(s.HaveFabricIMEXManagement);
            Assert.Equal(9u, s.FabricIMEXManagementDevMinor);
            Assert.False(s.HaveMNCCManagement);

            File.WriteAllText(Path.Combine(dir, "driver/nvidia/capabilities/mncc-mgmt"), "nothing");
            var f = Assert.Throws<FormatException>(() => NvconfPkg.GetHostSettings(new(true)));
            Assert.Equal("failed to find DeviceFileMinor in /proc/driver/nvidia/capabilities/mncc-mgmt", f.Message);
        }
        finally
        {
            NvconfPkg.ProcRoot = saved;
            Directory.Delete(dir, true);
        }
    }
}
