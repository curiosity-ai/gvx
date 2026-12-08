// Replays tests/golden/netbe_specs/specs.txt (oracle/golden_netbe_specs.go):
// the publish specification parsers of pkg/netbackend/port_forwarder.go.

using System.Text;
using Gvx.Errors;
using NB = Gvx.Netbackend.Netbackend;
using PortForwardRule = Gvx.Netbackend.PortForwardRule;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Tests;

public sealed class NetbackendSpecsGoldenTests
{
    private static string Err(GoError? e) => e is null ? "ok" : "err " + GoText.Quote(e.Message);

    private static string Rules(IEnumerable<PortForwardRule> rules)
    {
        var b = new StringBuilder();
        foreach (PortForwardRule r in rules)
        {
            b.Append($" {{{r.Proto}|{r.HostIP}|{r.HostPort}|{r.GuestIP}|{r.GuestPort}|{r.HostSocket}|{r.GuestSocket}}}");
        }
        return b.ToString();
    }

    private static string B(bool b) => b ? "true" : "false";

    [Fact]
    public void Specs()
    {
        TuningValues small = default(TuningValues).Set("net.forward.max_port_range", "4");
        var mismatches = new List<string>();
        foreach (string line in Golden.Lines("netbe_specs", "specs.txt"))
        {
            string[] f = line.Split(' ');
            string s = Encoding.UTF8.GetString(Convert.FromHexString(f[1]));
            string got;
            switch (f[0])
            {
                case "specs":
                {
                    bool single = f[3] == "true", strict = f[4] == "true";
                    GoError? err = NB.ParsePortForwardSpecs(s, single, strict, f[2] == "small" ? small : default, out PortForwardRule[] rules);
                    got = $"specs {f[1]} {f[2]} {B(single)} {B(strict)} -> {(err is null ? "ok" + Rules(rules) : Err(err))}";
                    break;
                }
                case "spec":
                {
                    bool single = f[2] == "true", strict = f[3] == "true";
                    GoError? err = NB.ParsePortForwardSpec(s, single, strict, out PortForwardRule rule);
                    got = $"spec {f[1]} {B(single)} {B(strict)} -> {(err is null ? "ok" + Rules([rule]) : Err(err))}";
                    break;
                }
                default:
                    got = $"unixpath {f[1]} -> {Err(NB.ValidateGuestUnixSocketPath(s))}";
                    break;
            }
            if (got != line)
            {
                mismatches.Add($"want {line}\ngot  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, $"{mismatches.Count} mismatches\n{string.Join("\n", mismatches.Take(12))}");
    }
}
