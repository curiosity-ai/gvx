// Replays tests/golden/tuning, produced by oracle/golden_tuning.go.

using System.Text;
using Gvx.Tuning;
using TuningPkg = Gvx.Tuning.Tuning;

namespace Gvx.Tests;

public sealed class TuningGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Action a)
    {
        try
        {
            a();
            return "<nil>";
        }
        catch (TuningException e)
        {
            return e.Message;
        }
    }

    private static string Dump(Values v)
    {
        var parts = new List<string>();
        foreach (Entry e in TuningPkg.Entries())
        {
            v.TryGet(e.Name, out long n);
            if (n != e.Default)
            {
                parts.Add($"{e.Name}={n}");
            }
        }
        return string.Join(' ', parts);
    }

    [Fact]
    public void MatchesGo()
    {
        Entry[] entries = TuningPkg.Entries();
        int entry = 0;
        foreach (string line in Golden.Lines("tuning", "tuning.txt"))
        {
            List<string> f = GoTokens.Split(line);
            switch (f[0])
            {
                case "table":
                    Assert.Equal(f[1], TuningPkg.MarkdownTable());
                    break;
                case "entry":
                {
                    Entry e = entries[entry++];
                    Assert.Equal(string.Join('|', f[1..]), string.Join('|', e.Name, (long)e.Kind, e.Default, e.Min, e.Max, e.Unit,
                        B(e.Mutable), e.DefaultText(), e.RangeText(), e.Kind.String(), B(TuningPkg.IsMutable(e.Name))));
                    break;
                }
                case "kind":
                    Assert.Equal($"{f[1]} {f[2]}", $"{((Kind)0).String()} {((Kind)9).String()}");
                    break;
                case "set":
                {
                    Values v = default;
                    string err = Err(() => v = default(Values).Set(f[1], f[2]));
                    v.TryGet(f[1], out long got);
                    Assert.Equal($"{f[3]} {f[4]}", $"{err} {got}");
                    break;
                }
                case "with":
                    break;
                case "prefix":
                {
                    Values v = default(Values).WithInt(TuningPkg.NATMTU, 9000);
                    Assert.Equal(string.Join(' ', f[1..]), $"{B(v.HasPrefix("net."))} {B(v.HasPrefix("oci."))} {B(default(Values).HasPrefix(""))}");
                    break;
                }
                case "lookup":
                    Assert.Equal(string.Join(' ', f[1..]),
                        $"{B(default(Values).TryGet("nope", out _))} {B(TuningPkg.TryLookup("net.nat.mtu", out _))} {B(TuningPkg.TryLookup("nope", out _))}");
                    break;
                case "parse":
                    break;
                case "json":
                {
                    Values v = TuningPkg.ParseJSON(Encoding.UTF8.GetBytes(f[1]), out TuningException? e);
                    string err = e?.Message ?? "<nil>";
                    if (f[2].StartsWith("tuning: want a JSON object of key and value pairs: invalid character", StringComparison.Ordinal))
                    {
                        // Other syntax errors carry the .NET reader's text (docs/port/divergences.md).
                        Assert.StartsWith("tuning: want a JSON object of key and value pairs: ", err, StringComparison.Ordinal);
                    }
                    else
                    {
                        Assert.Equal(f[2], err);
                    }
                    Assert.Equal(f[3], Dump(v));
                    break;
                }
                case "format":
                {
                    string durations = string.Join(' ', entries[2].Format(90 * 60_000_000_000L), entries[2].Format(3_600_000_000_000L),
                        entries[2].Format(0), entries[2].Format(61 * 60_000_000_000L));
                    Assert.Equal($"{f[1]} {f[2]} {f[3]} {f[4]}",
                        $"{entries[0].Format(-3)} {durations} {entries[21].Format((3L << 40) + 1)} {entries[21].Format(5L << 30)}");
                    break;
                }
                default:
                    throw new InvalidOperationException(line);
            }
        }
        Assert.Equal(entries.Length, entry);
    }

    [Fact]
    public void WithAndParseMatchGo()
    {
        string[] lines = Golden.Lines("tuning", "tuning.txt");
        string Line(string prefix) => lines.First(l => l.StartsWith(prefix, StringComparison.Ordinal));
        Values v = default(Values).WithInt(TuningPkg.NATMTU, 9000);
        Assert.Equal(Line("with mtu "), $"with mtu \"<nil>\" {v.Int(TuningPkg.NATMTU)}");
        string err = Err(() => v.WithInt(TuningPkg.NATMTU, 1));
        Assert.Equal(Line("with mtu1 "), $"with mtu1 {Cpuid.GoText.Quote(err)} {v.Int(TuningPkg.NATMTU)} {v.Int(TuningPkg.NATMTU)}");
        err = Err(() => v.WithDuration(TuningPkg.DNSTimeout, 2 * 3_600_000_000_000L));
        Assert.Equal(Line("with dns "), $"with dns {Cpuid.GoText.Quote(err)} {v.Duration(TuningPkg.DNSTimeout)}");
        Values v2 = v.WithDuration(TuningPkg.DNSTimeout, 30_000_000_000L);
        Assert.Equal(Line("with dns30 "), $"with dns30 \"<nil>\" {v2.Duration(TuningPkg.DNSTimeout)}");
        err = Err(() => v.WithSize(TuningPkg.ControlMaxFrameBytes, 3));
        Assert.Equal(Line("with frame "), $"with frame {Cpuid.GoText.Quote(err)} {v.Size(TuningPkg.ControlMaxFrameBytes)}");

        Dictionary<string, string>[] maps =
        [
            [],
            new() { ["net.nat.mtu"] = "9000", ["net.dns.timeout"] = "1s" },
            new() { ["net.nat.mtu"] = "1", ["nope"] = "2", ["kernel.log_buf_len"] = "1x", ["net.dns.timeout"] = "2s" },
        ];
        string[] want = [.. lines.Where(l => l.StartsWith("parse ", StringComparison.Ordinal))];
        for (int i = 0; i < maps.Length; i++)
        {
            Values p = TuningPkg.Parse(maps[i], out TuningException? pe);
            string e = pe?.Message ?? "<nil>";
            Assert.Equal(want[i], $"parse {Cpuid.GoText.Quote(e)} {Cpuid.GoText.Quote(Dump(p))}");
        }
        Assert.Equal(1500L, default(Values).Int(TuningPkg.NATMTU));
        Assert.True(TuningPkg.IsMutable("net.dns.timeout"));
        Assert.False(TuningPkg.IsMutable("nope"));
    }
}
