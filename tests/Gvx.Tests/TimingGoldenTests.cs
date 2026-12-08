using Gvx.Time;
using System.Text;
using Gvx.Timing;
using StarttimePkg = Gvx.Runsc.Starttime.Starttime;
using TimingPkg = Gvx.Timing.Timing;
using TimingTimer = Gvx.Timing.Timer;

namespace Gvx.Tests;

/// <summary>
/// Replays tests/golden/timing (pkg/timing and runsc/starttime). Each
/// scenario is a twin of one in oracle/timing_golden_test.go, run against a
/// fake clock that starts where Go's synctest clock does.
/// </summary>
[Collection(CpuidLogCollection.Name)]
public sealed class TimingGoldenTests
{
    private const long Ms = 1_000_000;
    private const long Sec = 1_000_000_000;

    /// <summary>A settable clock; Sleep advances it like time.Sleep in a bubble.</summary>
    private sealed class FakeClock
    {
        private long _ns;
        private ManualResetEventSlim? _armed;

        public readonly Func<GoTime> Now;

        public FakeClock() => Now = Read;

        private GoTime Read()
        {
            GoTime t = GoTime.FromUnixUtc(946684800, Volatile.Read(ref _ns));
            Interlocked.Exchange(ref _armed, null)?.Set();
            return t;
        }

        public void Sleep(long d) => Volatile.Write(ref _ns, _ns + d);

        /// <summary>Sets ev after the next clock read.</summary>
        public void Arm(ManualResetEventSlim ev) => Volatile.Write(ref _armed, ev);
    }

    /// <summary>
    /// Captures the log lines of the test thread and of threads a scenario
    /// starts (Allow). The emitter is process-wide, so threads left running
    /// by other tests may log while it is installed.
    /// </summary>
    private sealed class Capture(List<string> lines) : IEmitter
    {
        private readonly HashSet<int> _threads = [Environment.CurrentManagedThreadId];

        public void Allow()
        {
            lock (_threads)
            {
                _threads.Add(Environment.CurrentManagedThreadId);
            }
        }

        public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
        {
            lock (_threads)
            {
                if (!_threads.Contains(Environment.CurrentManagedThreadId))
                {
                    return;
                }
            }
            string[] parts = message.Split('\n');
            string l = level switch { LogLevel.Warning => "W", LogLevel.Info => "I", _ => "D" };
            lock (lines)
            {
                lines.Add($"log {l} {parts.Length}");
                foreach (string p in parts)
                {
                    lines.Add("> " + p);
                }
            }
        }
    }

    private static void Json(List<string> w, ExportedTimeline? e) => w.Add("json " + e!.ToJson());

    private static string Catch(Action f)
    {
        try
        {
            f();
            return "ok";
        }
        catch (InvalidOperationException e)
        {
            return "panic " + e.Message;
        }
    }

    private static void RunLogged(List<string> w, LogLevel level, Action body)
    {
        IEmitter old = Log.Current.Emitter;
        LogLevel oldLevel = Log.Level;
        Log.SetTarget(new Capture(w));
        Log.Level = level;
        try
        {
            body();
        }
        finally
        {
            Log.SetTarget(old);
            Log.Level = oldLevel;
        }
    }

    private static void Basic(List<string> w)
    {
        var c = new FakeClock();
        TimingTimer tm = TimingPkg.New("basic", c.Now(), c.Now);
        c.Sleep(1500_000);
        tm.Reached("a");
        Timeline? ch = tm.Fork("child");
        c.Sleep(700_000);
        ch.Reached("c1");
        c.Sleep(300_000 + 7);
        ch.End();
        c.Sleep(2 * Ms);
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Seconds(List<string> w)
    {
        var c = new FakeClock();
        GoTime start = c.Now();
        TimingTimer tm = TimingPkg.New("seconds é-ünï", start, c.Now);
        c.Sleep(250 * Ms);
        Timeline?[] kids = tm.MultiFork(["k0", "k1", "k2"])!;
        c.Sleep(123456789);
        kids[0].Reached("k0a");
        kids[1].ReachedAt("early", start.Add(-Ms));
        Lease? l = kids[1].Lease();
        l.Reached("leased");
        Timeline? g = l.Fork("grand");
        c.Sleep(333 * Ms);
        g.End();
        kids[0].End();
        Timeline? tr = l.Transfer();
        l.End();
        l.Reached("ignored");
        c.Sleep(1100 * Ms);
        tr.End();
        kids[2].Reached("k2a");
        c.Sleep(10 * Ms);
        kids[2].End();
        kids[2].End();
        Timeline? nilT = null;
        nilT.Reached("x");
        nilT.End();
        Lease? nilL = null;
        nilL.End();
        TimingTimer? nilTimer = null;
        w.Add($"nil {nilTimer.MultiFork(["a", "b"])!.Length} {(nilTimer.Fork("x") is null ? "true" : "false")} {(nilTimer.StartTime().IsZero() ? "true" : "false")}");
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Minutes(List<string> w)
    {
        var c = new FakeClock();
        TimingTimer tm = TimingPkg.New("minutes", c.Now(), c.Now);
        c.Sleep((2 * 60 * Sec) + (3 * Sec) + (456 * Ms));
        Timeline? ch = tm.Fork("slow");
        c.Sleep((61 * Sec) + (999 * Ms));
        ch.Reached("halfway");
        c.Sleep(5 * 3600 * Sec);
        ch.End();
        c.Sleep(1);
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Orphan(List<string> w)
    {
        var c = new FakeClock();
        Timeline o = TimingPkg.OrphanTimeline("orph", c.Now(), c.Now);
        c.Sleep(Ms);
        o.Reached("o1");
        o.End();
        w.Add(Catch(() => o.Fork("x")));
        w.Add(Catch(() => o.MultiFork(["x"])));
        c.Sleep(Ms);
        TimingTimer tm = TimingPkg.New("adopter", c.Now(), c.Now);
        c.Sleep(Ms);
        tm.Adopt(o);
        w.Add(Catch(() => tm.Adopt(o)));
        c.Sleep(2 * Ms);
        o.Reached("o2");
        Timeline? f = o.Fork("of");
        o.End();
        o.End();
        c.Sleep(Ms);
        f.End();
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Invalid(List<string> w)
    {
        var c = new FakeClock();
        TimingTimer tm = TimingPkg.New("inv", c.Now(), c.Now);
        Timeline? ch = tm.Fork("c");
        c.Sleep(Ms);
        ch.Invalidate("bad <thing>");
        ch.Invalidate("again");
        Lease? l = ch.Lease();
        l.Invalidate("lease");
        ch.End();
        Timeline? g = tm.Fork("g");
        g.Invalidate("second\nline");
        g.End();
        w.Add(Catch(() =>
        {
            l.End();
            l.Transfer();
        }));
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Ties(List<string> w)
    {
        var c = new FakeClock();
        GoTime start = c.Now();
        TimingTimer tm = TimingPkg.New("ties", start, c.Now);
        string[] names = [.. Enumerable.Range(0, 24).Select(i => $"t{i:D2}")];
        Timeline?[] kids = tm.MultiFork(names)!;
        for (int i = 0; i < kids.Length; i++)
        {
            for (int j = 0; j < 3; j++)
            {
                kids[i].ReachedAt($"m{j}", start.Add(((i * 7) + (j * 3)) % 5 * Ms));
            }
        }
        c.Sleep(4 * Ms);
        for (int i = 0; i < kids.Length; i++)
        {
            if (i % 3 == 0)
            {
                kids[i].End();
            }
        }
        tm.Reached("mid");
        c.Sleep(Ms);
        for (int i = 0; i < kids.Length; i++)
        {
            if (i % 3 != 0)
            {
                kids[i].End();
            }
        }
        tm.ReachedAt("same", start);
        tm.Log();
        Json(w, tm.Export());
    }

    private static void Waiting(List<string> w)
    {
        var c = new FakeClock();
        TimingTimer tm = TimingPkg.New("waiting", c.Now(), c.Now);
        Timeline? ch = tm.Fork("late");
        c.Sleep(Ms);
        // Go ends the child from a goroutine 5ms after the root ends.
        using var rootEnded = new ManualResetEventSlim();
        var t = new Thread(() =>
        {
            (Log.Current.Emitter as Capture)?.Allow();
            rootEnded.Wait();
            // Go's goroutine runs only once the main goroutine sleeps, after
            // it logs that the child is still running.
            while (true)
            {
                lock (w)
                {
                    if (w.Exists(l => l.Contains("child timelines are still running", StringComparison.Ordinal)))
                    {
                        break;
                    }
                }
                Thread.Sleep(1);
            }
            c.Sleep(5 * Ms);
            ch.End();
        });
        t.Start();
        c.Arm(rootEnded);
        tm.Log();
        t.Join();
        Json(w, tm.Export());
    }

    private static void Export(List<string> w)
    {
        var c = new FakeClock();
        TimingTimer tm = TimingPkg.New("exp <&> \u2028 é \x01 \"q\"", c.Now(), c.Now);
        c.Sleep(1);
        tm.Reached("r1");
        Timeline? ch = tm.Fork("c\t1");
        c.Sleep(999999999);
        ch.End();
        Json(w, tm.Export());
        ExportedTimeline r = TimingPkg.ReadExportedTimeline(Golden.PathOf("timing", "export.json"));
        Json(w, r);
        foreach (string name in new[] { "r1", "nope \"x\"" })
        {
            try
            {
                w.Add("reached " + r.Reached(name).FormatRfc3339Nano());
            }
            catch (InvalidOperationException e)
            {
                w.Add("reached-err " + e.Message);
            }
        }
        Json(w, ExportedTimeline.FromJson("""{"NAME":"n","start":"2001-02-03T04:05:06.5+05:30","end":"2001-02-03T04:05:06Z","midpoints":[{"name":"m","when":"2001-02-03T04:05:06.000000001-01:00"}],"extra":1,"children":null}"""u8));
    }

    private static void Compare(string[] want, List<string> got)
    {
        for (int i = 0; i < Math.Min(want.Length, got.Count); i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}: want {want[i]}\n got {got[i]}");
        }
        Assert.Equal(want.Length, got.Count);
    }

    private static bool HostIsUtc() =>
        TimeZoneInfo.Local.BaseUtcOffset == TimeSpan.Zero && !TimeZoneInfo.Local.SupportsDaylightSavingTime;

    [Fact]
    public void TimingMatchesGo()
    {
        var got = new List<string>();
        (string Name, Action<List<string>> Fn)[] scenarios =
        [
            ("basic", Basic), ("seconds", Seconds), ("minutes", Minutes), ("orphan", Orphan),
            ("invalid", Invalid), ("ties", Ties), ("waiting", Waiting), ("export", Export),
        ];
        RunLogged(got, LogLevel.Debug, () =>
        {
            foreach ((string name, Action<List<string>> fn) in scenarios)
            {
                got.Add("scenario " + name);
                fn(got);
            }
        });
        got.Add("scenario info-level");
        RunLogged(got, LogLevel.Info, () => Basic(got));
        Compare(Golden.Lines("timing", "timing.txt"), got);
    }

    private static string Q(IEnumerable<string> v) => "[" + string.Join(' ', v.Select(GoText.Quote)) + "]";

    [Fact]
    public void StarttimeMatchesGo()
    {
        if (!HostIsUtc())
        {
            Assert.Skip("starttime returns local times; the golden data was generated with TZ=UTC");
        }
        var env = new Dictionary<string, string>
        {
            ["RUNSC_START_TIME_NANOS"] = "946684800123456789",
            ["RUNSC_REEXEC_TIME_NANOS"] = "946684801000000500",
        };
        var c = new FakeClock();
        var got = new List<string>();
        try
        {
            StarttimePkg.ResetForTest(k => env.GetValueOrDefault(k), c.Now);
            RunLogged(got, LogLevel.Debug, () =>
            {
                got.Add($"get {StarttimePkg.Get().UnixNano()}");
                got.Add($"gostart {StarttimePkg.GoStartTime().UnixNano()}");
                TimingTimer tm = StarttimePkg.Timer("boot");
                c.Sleep(Ms);
                Json(got, tm.Export());
                string[]?[] envs =
                [
                    null,
                    ["A=1", "RUNSC_START_TIME_NANOS=5", "B", "RUNSC_REEXEC_TIME_NANOS=6=7", "RUNSC_START_TIME_NANOSX=1"],
                    ["RUNSC_REEXEC_TIME_NANOS", "=x"],
                ];
                foreach (string[]? e in envs)
                {
                    got.Add($"spawn {Q(e ?? [])} {Q(StarttimePkg.SpawnEnviron(e))}");
                    got.Add($"reexec {Q(e ?? [])} {Q(StarttimePkg.ReexecEnviron(e))}");
                }
            });
        }
        finally
        {
            StarttimePkg.ResetForTest(Environment.GetEnvironmentVariable, GoTime.Now);
        }
        Compare(Golden.Lines("timing", "starttime.txt"), got);
    }

    [Fact]
    public void StarttimeWithoutEnvironmentUsesProcessStart()
    {
        try
        {
            StarttimePkg.ResetForTest(_ => null, GoTime.Now);
            GoTime start = StarttimePkg.Get();
            Assert.False(start.IsZero());
            Assert.True(start.Equal(StarttimePkg.Get()));
            Assert.False(StarttimePkg.GoStartTime().IsZero());
            if (!File.Exists("/proc/self/status"))
            {
                Assert.True(start.Equal(StarttimePkg.GoStartTime()));
            }
            StarttimePkg.ResetForTest(k => k == "RUNSC_START_TIME_NANOS" ? "x1" : null, GoTime.Now);
            Assert.False(StarttimePkg.Get().IsZero());
        }
        finally
        {
            StarttimePkg.ResetForTest(Environment.GetEnvironmentVariable, GoTime.Now);
        }
    }

    [Fact]
    public void GoTimeMatchesGoSemantics()
    {
        GoTime zero = default;
        Assert.True(zero.IsZero());
        Assert.Equal("0001-01-01T00:00:00Z", zero.FormatRfc3339Nano());
        Assert.Equal(-6795364578871345152, zero.UnixNano());
        GoTime t = GoTime.FromUnixUtc(-1, -1);
        Assert.Equal("1969-12-31T23:59:58.999999999Z", t.FormatRfc3339Nano());
        Assert.Equal("23:59:58.999999", t.FormatClock(6));
        Assert.Equal(long.MaxValue, GoTime.FromUnixUtc(1L << 40, 0).Sub(zero));
        Assert.Equal(long.MinValue, zero.Sub(GoTime.FromUnixUtc(1L << 40, 0)));
        Assert.True(GoTime.TryParseRfc3339("2024-02-29T23:59:59.123-07:30", out GoTime p));
        Assert.Equal("2024-02-29T23:59:59.123-07:30", p.FormatRfc3339Nano());
        Assert.False(GoTime.TryParseRfc3339("2023-02-29T00:00:00Z", out _));
        Assert.False(GoTime.TryParseRfc3339("2023-01-01 00:00:00Z", out _));
        Assert.Throws<InvalidOperationException>(() => GoTime.FromUnixUtc(-1L << 40, 0).MarshalJson());
        GoTime a = GoTime.Now();
        GoTime b = a.Add(5);
        Assert.True(a.HasMonotonic && b.HasMonotonic);
        Assert.Equal(5, b.Sub(a));
        Assert.True(a.Before(b) && b.After(a) && !a.Equal(b));
        Assert.False(a.UTC().HasMonotonic);
    }

    [Fact]
    public void BarChartMatchesGo()
    {
        Assert.Equal("            ", TimingPkg.BarChart(0, 12));
        Assert.Equal("▉▉▉▉▉▉▉▉▉▉▉▉", TimingPkg.BarChart(1, 12));
        Assert.Equal("▉▉▉▉▉▉▋     ", TimingPkg.BarChart(0.55, 12));
    }

    [Fact]
    public void ReadExportedTimelineReportsErrors()
    {
        string p = Path.GetTempFileName();
        try
        {
            File.WriteAllText(p, "{\"start\":\"yesterday\"}", Encoding.UTF8);
            var e = Assert.Throws<FormatException>(() => TimingPkg.ReadExportedTimeline(p));
            Assert.StartsWith($"decoding timeline in {p}: ", e.Message);
        }
        finally
        {
            File.Delete(p);
        }
    }
}
