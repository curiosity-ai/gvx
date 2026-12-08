// Replays tests/golden/mitigate, produced by oracle/golden_mitigate.go.

using System.Globalization;
using Gvx.Runsc.Mitigate;
using MitigatePkg = Gvx.Runsc.Mitigate.Mitigate;

namespace Gvx.Tests;

public sealed class MitigateGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static readonly MockCPU[] s_mocks =
        [MockCPU.CascadeLake2, MockCPU.CascadeLake4, MockCPU.Haswell2, MockCPU.Haswell2core, MockCPU.AMD2, MockCPU.AMD8, MockCPU.Empty];

    /// <summary>Sorts the bugs line, whose order follows Go map iteration.</summary>
    private static string Sorted(string s) => string.Join("\n", s.Split('\n').Select(l =>
        l.StartsWith("bugs: ", StringComparison.Ordinal)
            ? "bugs: " + string.Join(' ', l["bugs: ".Length..].Split(' ').Order(StringComparer.Ordinal))
            : l));

    [Fact]
    public void MatchesGo()
    {
        string[] lines = Golden.Lines("mitigate", "cpusets.txt");
        CPUSet? set = null;
        int cpu = 0;
        foreach (string line in lines)
        {
            List<string> f = GoTokens.Split(line);
            switch (f[0])
            {
                case "mock":
                {
                    MockCPU m = s_mocks[int.Parse(f[1], CultureInfo.InvariantCulture)];
                    CPUSet s = m.MakeCPUSet();
                    Assert.Equal($"{f[2]} {f[3]} {f[4]} {f[5]}", $"{m.NumCPUs()} {s.Count} {B(s.IsVulnerable())} {Sorted(s.ToString())}");
                    break;
                }
                case "text":
                    try
                    {
                        set = MitigatePkg.NewCPUSet(f[1]);
                    }
                    catch (FormatException e)
                    {
                        set = null;
                        _lastError = e.Message;
                    }
                    cpu = 0;
                    break;
                case "err":
                    Assert.Null(set);
                    Assert.Equal(f[1], _lastError);
                    break;
                case "set":
                    Assert.Equal($"{f[1]} {f[2]}", $"{set!.Count} {B(set.IsVulnerable())}");
                    break;
                case "cpu":
                {
                    CPU c = set![cpu++];
                    string sim = string.Join(',', set.Select(o => B(c.SimilarTo(o))));
                    Assert.Equal($"{f[1]} {f[2]} {f[3]}", $"{B(c.IsVulnerable())} {sim} {Sorted(c.ToString())}");
                    break;
                }
                default:
                    throw new InvalidOperationException(line);
            }
        }
    }

    private string? _lastError;
}
