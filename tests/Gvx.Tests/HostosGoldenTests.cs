// Differential tests for Gvx.Hostos (Go: pkg/hostos) against
// tests/golden/hostos/vectors.txt.

using System.Globalization;
using Gvx.Hostos;

namespace Gvx.Tests;

public sealed class HostosGoldenTests
{
    [Fact]
    public void Vectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("hostos", "vectors.txt"))
        {
            n++;
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "meminfo":
                {
                    int bar = line.IndexOf(" | ", StringComparison.Ordinal);
                    byte[] input = Convert.FromHexString(line[8..bar]);
                    string want = line[(bar + 3)..];
                    string got = Hostos.Hostos.TryParseTotalSystemMemory(input, out ulong mem, out string? err)
                        ? $"ok {mem}"
                        : $"err {err}";
                    Assert.Equal(want, got);
                    break;
                }
                case "version":
                {
                    var v = new Hostos.Version(f[1] == "-" ? "" : f[1]);
                    long major = long.Parse(f[2], CultureInfo.InvariantCulture);
                    long minor = long.Parse(f[3], CultureInfo.InvariantCulture);
                    string got = $"{(v.AtLeast(major, minor) ? "true" : "false")} {(v.LessThan(major, minor) ? "true" : "false")} {v}";
                    Assert.Equal(string.Join(' ', f[4..]), got);
                    break;
                }
                case "release":
                {
                    int bar = line.IndexOf(" | ", StringComparison.Ordinal);
                    byte[] input = Convert.FromHexString(line[8..bar]);
                    string want = line[(bar + 3)..];
                    var (v, err) = Hostos.Hostos.ParseRelease(input);
                    Assert.Equal(want, err is null ? v.ToString() : $"err {err}");
                    break;
                }
                default:
                    Assert.Fail(line);
                    break;
            }
        }
        Assert.True(n > 100);
    }

    [Fact]
    public void LiveHost()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "reads uname and /proc/meminfo");
        Hostos.Version v = Hostos.Hostos.KernelVersion();
        string osrelease = File.ReadAllText("/proc/sys/kernel/osrelease").Trim();
        Assert.StartsWith(v.ToString(), osrelease, StringComparison.Ordinal);
        Assert.True(v.AtLeast(3, 0));
        ulong mem = Hostos.Hostos.TotalSystemMemory();
        Assert.True(mem > 0);
    }
}
