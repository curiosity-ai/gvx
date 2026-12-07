// Replays tests/golden/log, produced by oracle/golden_log.go from pkg/log.

using System.Text;
using System.Text.RegularExpressions;

namespace Gvx.Tests;

[Collection(CpuidLogCollection.Name)]
public sealed partial class LogGoldenTests
{
    private static string GoQuote(string s) => "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    private static string Err(Action a)
    {
        try
        {
            a();
            return "nil";
        }
        catch (FormatException e)
        {
            return GoQuote(e.Message);
        }
    }

    private static DateTimeOffset Time(string sec, string nsec, string zone) =>
        DateTimeOffset.FromUnixTimeSeconds(long.Parse(sec))
            .AddTicks(long.Parse(nsec) / 100)
            .ToOffset(TimeSpan.FromSeconds(int.Parse(zone)));

    private static string Msg(string hex) => Encoding.UTF8.GetString(Convert.FromHexString(hex));

    [GeneratedRegex(@"^.{22}\s*(-?\d+) (\S+):(\d+)\] ", RegexOptions.Singleline)]
    private static partial Regex GoogleHeader();

    [GeneratedRegex("\"(?:msg|log)\":\"([^:\"]+):(\\d+)\\] ")]
    private static partial Regex JsonCaller();

    /// <summary>A stream that throws on the writes its script marks.</summary>
    private sealed class ScriptedStream(bool[] script) : MemoryStream
    {
        private int _calls;

        public override void Write(ReadOnlySpan<byte> buffer)
        {
            bool fail = _calls < script.Length && script[_calls];
            _calls++;
            if (fail)
            {
                throw new IOException("scripted failure");
            }
            base.Write(buffer);
        }
    }

    [Fact]
    public void MatchesGo()
    {
        int count = 0;
        foreach (var line in Golden.Lines("log", "vectors.txt"))
        {
            var f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "lv":
                {
                    var l = (LogLevel)uint.Parse(f[1]);
                    string json = "";
                    string err = Err(() => json = LogFormat.LevelJson(l));
                    got = $"lv {f[1]} {Convert.ToHexStringLower(Encoding.UTF8.GetBytes(Log.LevelString(l)))} {Convert.ToHexStringLower(Encoding.UTF8.GetBytes(json))} {err}";
                    break;
                }
                case "lu":
                {
                    var l = (LogLevel)7;
                    var input = Convert.FromHexString(f[1]);
                    string err = Err(() => l = LogFormat.ParseLevelJson(input));
                    got = $"lu {f[1]} {(uint)l} {err}";
                    break;
                }
                case "g":
                case "j":
                case "k":
                {
                    var lvl = (LogLevel)uint.Parse(f[1]);
                    var ts = Time(f[2], f[3], f[4]);
                    string msg = Msg(f[5]);
                    string want = Msg(f[6]);
                    var stream = new MemoryStream();
                    var w = new LogWriter(stream);
                    if (f[0] == "g")
                    {
                        var m = GoogleHeader().Match(want);
                        Assert.True(m.Success, want);
                        new GoogleEmitter(w).Emit(lvl, ts, msg, "/x/" + m.Groups[2].Value, int.Parse(m.Groups[3].Value), int.Parse(m.Groups[1].Value));
                    }
                    else
                    {
                        var m = JsonCaller().Match(want);
                        Assert.True(m.Success, want);
                        IEmitter e = f[0] == "j" ? new JsonEmitter(w) : new K8sJsonEmitter(w);
                        e.Emit(lvl, ts, msg, "/x/" + m.Groups[1].Value, int.Parse(m.Groups[2].Value));
                    }
                    got = $"{string.Join(' ', f[..6])} {Convert.ToHexStringLower(stream.ToArray())}";
                    break;
                }
                case "w":
                {
                    var script = f[1].Select(c => c == '1').ToArray();
                    var stream = new ScriptedStream(script);
                    var w = new LogWriter(stream);
                    var sb = new StringBuilder($"w {f[1]}");
                    for (int i = 2; f[i] != "="; i++)
                    {
                        string chunk = f[i].Split(':')[0];
                        int n = w.Write(Convert.FromHexString(chunk), out bool failed);
                        sb.Append($" {chunk}:{n}:{(failed ? "true" : "false")}");
                    }
                    got = sb.Append($" = {Convert.ToHexStringLower(stream.ToArray())}").ToString();
                    break;
                }
                case "r":
                {
                    var lim = new RateLimiter(long.Parse(f[1]), 1);
                    var sb = new StringBuilder($"r {f[1]}");
                    foreach (var step in f[2..])
                    {
                        long t = long.Parse(step.Split(':')[0]);
                        sb.Append($" {t}:{(lim.AllowAt(t) ? "true" : "false")}");
                    }
                    got = sb.ToString();
                    break;
                }
                default:
                    throw new InvalidDataException(line);
            }
            Assert.Equal(line, got);
            count++;
        }
        Assert.Equal(199, count);
    }

    [Fact]
    public void DisabledLevelsDoNotFormatAndRateLimitConsumesTokens()
    {
        var lines = new List<string>();
        var logger = new BasicLogger(LogLevel.Info, new TestEmitter(lines.Add));
        int formatted = 0;
        string Probe()
        {
            formatted++;
            return "x";
        }
        logger.Debugf($"{Probe()}");
        Assert.Equal(0, formatted);
        logger.Infof($"info {Probe()}");
        logger.Warningf($"warn {Probe()}");
        Assert.Equal(["info x", "warn x"], lines);

        var limited = Log.RateLimited(logger, 3_600_000_000_000);
        limited.Infof($"first {Probe()}");
        limited.Infof($"second {Probe()}");
        Assert.Equal(["info x", "warn x", "first x"], lines);
        Assert.Equal(3, formatted);
    }

    [Fact]
    public void BugTracebackOnceReportsOncePerCallSite()
    {
        var lines = new List<string>();
        var old = Log.Current.Emitter;
        Log.SetTarget(new TestEmitter(lines.Add));
        try
        {
            for (int i = 0; i < 3; i++)
            {
                Log.BugTracebackfOnce("boom");
            }
            Log.BugTraceback(null);
            Assert.Single(lines);
            Assert.StartsWith("WARNING: BUG on ", lines[0]);
            Assert.Contains("\n\nboom\n:\n", lines[0]);
        }
        finally
        {
            Log.SetTarget(old);
        }
    }

    [Fact]
    public void GoogleEmitterDoesNotAllocate()
    {
        var w = new LogWriter(Stream.Null);
        var e = new GoogleEmitter(w);
        var ts = DateTimeOffset.UnixEpoch;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                e.Emit(LogLevel.Info, ts, "message", "/a/b.cs", 12, 42);
            }
        });
        Assert.Equal(0, bytes);
    }
}
