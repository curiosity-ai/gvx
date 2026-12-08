using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Ktime;
using Gvx.Sync;
using Gvx.Waiter;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KTime = Gvx.Sentry.Ktime.Time;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/ktime (pkg/sentry/ktime).</summary>
public sealed class KtimeGoldenTests
{
    private static long L(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    private static KTime T(string s) => KTime.FromNanoseconds(L(s));

    private static int B(bool b) => b ? 1 : 0;

    private static string S(Setting s) => $"{B(s.Enabled)} {s.Next.Nanoseconds()} {s.Period}";

    private static Setting ParseSetting(string[] f, int i) =>
        new() { Enabled = f[i] == "1", Next = T(f[i + 1]), Period = L(f[i + 2]) };

    private static string E(Errno e) => e == Errno.NOERRNO ? "nil" : e == Errno.EINVAL ? "EINVAL" : e.ToString();

    private static void Check(string want, string got) => Assert.True(want == got, $"want {want}\n got {got}");

    [Fact]
    public void TimeMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("ktime", "time.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "add":
                    got = $"add {f[1]} {f[2]} {T(f[1]).Add(L(f[2])).Nanoseconds()}";
                    break;
                case "addtime":
                    got = $"addtime {f[1]} {f[2]} {T(f[1]).AddTime(T(f[2])).Nanoseconds()}";
                    break;
                case "sub":
                    {
                        KTime t = T(f[1]), u = T(f[2]);
                        got = $"sub {f[1]} {f[2]} {t.Sub(u)} {B(t.Before(u))} {B(t.After(u))} {B(t.Equal(u))}";
                        break;
                    }
                case "fs":
                    got = $"fs {f[1]} {KtimeFns.FromSeconds(L(f[1])).Nanoseconds()}";
                    break;
                case "fu":
                    got = $"fu {f[1]} {f[2]} {KtimeFns.FromUnix(L(f[1]), L(f[2])).Nanoseconds()}";
                    break;
                case "conv":
                    {
                        KTime t = T(f[1]);
                        (long us, long uns) = t.Unix();
                        Timespec ts = t.Timespec();
                        Timeval tv = t.Timeval();
                        StatxTimestamp sx = t.StatxTimestamp();
                        got = $"conv {f[1]} {t.Microseconds()} {t.Seconds()} {us} {uns} {ts.Sec}.{ts.Nsec} {tv.Sec}.{tv.Usec} {sx.Sec}.{sx.Nsec} {t.TimeT().Value} {B(t.IsMin())} {B(t.IsZero())} {t}";
                        break;
                    }
                case "fts":
                    got = $"fts {f[1]} {f[2]} {KtimeFns.FromTimespec(new Timespec { Sec = L(f[1]), Nsec = L(f[2]) }).Nanoseconds()}";
                    break;
                case "ftv":
                    got = $"ftv {f[1]} {f[2]} {KtimeFns.FromTimeval(new Timeval { Sec = L(f[1]), Usec = L(f[2]) }).Nanoseconds()}";
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            Check(line, got);
            n++;
        }
        Assert.True(n > 10000);
    }

    private sealed class FixedClock(KTime now) : IClock
    {
        public KTime Now() => now;

        public ITimer NewTimer(IListener listener) => throw new NotSupportedException();
    }

    [Fact]
    public void SettingMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("ktime", "setting.txt"))
        {
            string[] f = line.Split(' ');
            string got;
            switch (f[0])
            {
                case "at":
                    {
                        Setting s = ParseSetting(f, 1);
                        (Setting s2, ulong exp) = s.At(T(f[4]));
                        got = $"at {S(s)} {f[4]} {S(s2)} {exp}";
                        break;
                    }
                case "spec":
                    {
                        Errno e = KtimeFns.SettingFromSpecAt(L(f[1]), L(f[2]), T(f[3]), out Setting s);
                        got = $"spec {f[1]} {f[2]} {f[3]} {E(e)} {S(s)}";
                        break;
                    }
                case "abs":
                    {
                        Errno e = KtimeFns.SettingFromAbsSpec(T(f[1]), L(f[2]), out Setting s);
                        got = $"abs {f[1]} {f[2]} {E(e)} {S(s)}";
                        break;
                    }
                case "its":
                    {
                        var its = new Itimerspec
                        {
                            Interval = new Timespec { Sec = L(f[1]), Nsec = L(f[2]) },
                            Value = new Timespec { Sec = L(f[3]), Nsec = L(f[4]) },
                        };
                        Errno e = KtimeFns.SettingFromItimerspec(its, f[5] == "1", new FixedClock(T(f[6])), out Setting s);
                        got = $"its {f[1]} {f[2]} {f[3]} {f[4]} {f[5]} {f[6]} {E(e)} {S(s)}";
                        break;
                    }
                case "sfs":
                    {
                        Setting s = ParseSetting(f, 1);
                        KTime now = T(f[4]);
                        (long v, long p) = KtimeFns.SpecFromSetting(now, s);
                        Itimerspec its = KtimeFns.ItimerspecFromSetting(now, s);
                        got = $"sfs {S(s)} {f[4]} {v} {p} {its.Interval.Sec}.{its.Interval.Nsec} {its.Value.Sec}.{its.Value.Nsec}";
                        break;
                    }
                default:
                    throw new InvalidDataException(line);
            }
            Check(line, got);
            n++;
        }
        Assert.True(n > 10000);
    }

    private sealed class Recorder(int id, List<string> log) : IListener
    {
        public void NotifyTimer(ulong exp) => log.Add($"ev {id} {exp}");
    }

    /// <summary>Compares output lines produced from the golden op lines with the golden file.</summary>
    private static void CompareTranscript(string[] want, List<string> got)
    {
        int n = Math.Min(want.Length, got.Count);
        for (int i = 0; i < n; i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}: want {want[i]}\n got {got[i]}");
        }
        Assert.Equal(want.Length, got.Count);
    }

    [Fact]
    public void SyntheticClockMatchesGo()
    {
        string[] want = Golden.Lines("ktime", "synthetic.txt");
        var got = new List<string>();
        var log = new List<string>();
        SyntheticClock c = new();
        var timers = new List<SyntheticTimer>();
        foreach (string line in want)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "ev":
                case "f":
                    continue;
                case "reset":
                    c = new SyntheticClock();
                    timers.Clear();
                    got.Add("reset");
                    break;
                case "new":
                    timers.Add(new SyntheticTimer(c, new Recorder(timers.Count, log)));
                    got.Add($"new {f[1]}");
                    break;
                case "set":
                    {
                        Setting s = ParseSetting(f, 2);
                        Action? fn = f[5] == "1" ? () => log.Add("f") : null;
                        (KTime now, Setting old) = timers[int.Parse(f[1])].Set(s, fn);
                        got.Add($"set {f[1]} {S(s)} {f[5]} = {now.Nanoseconds()} {S(old)}");
                        break;
                    }
                case "get":
                    {
                        (KTime now, Setting s) = timers[int.Parse(f[1])].Get();
                        got.Add($"get {f[1]} = {now.Nanoseconds()} {S(s)}");
                        break;
                    }
                case "destroy":
                    timers[int.Parse(f[1])].Destroy();
                    got.Add(line);
                    break;
                case "store":
                    got.Add(line);
                    c.Store(T(f[1]));
                    break;
                case "add":
                    got.Add(line);
                    c.Add(L(f[1]));
                    break;
                case "next":
                    {
                        bool ok = c.NextExpiration(out KTime t);
                        got.Add($"next = {B(ok)} {t.Nanoseconds()}");
                        break;
                    }
                case "now":
                    got.Add($"now = {c.Now().Nanoseconds()}");
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            got.AddRange(log);
            log.Clear();
        }
        CompareTranscript(want, got);
    }

    /// <summary>
    /// A deterministic ITimerScheduler, the counterpart of Go's synctest
    /// bubble. Kickers fire only from Wait and Sleep, on the calling thread.
    /// </summary>
    internal sealed class FakeScheduler : ITimerScheduler
    {
        private readonly List<FakeKicker> _kickers = [];

        public long Now { get; private set; }

        public ITimerKicker NewKicker(ITimerTickTarget target)
        {
            var k = new FakeKicker(this, target);
            _kickers.Add(k);
            return k;
        }

        /// <summary>Runs every wakeup due now, like synctest.Wait.</summary>
        public void Wait()
        {
            while (true)
            {
                FakeKicker? due = null;
                foreach (FakeKicker k in _kickers)
                {
                    if (!k.Closed && (k.Posted || (k.Deadline >= 0 && k.Deadline <= Now)))
                    {
                        due = k;
                        break;
                    }
                }
                if (due is null)
                {
                    return;
                }
                if (due.Posted)
                {
                    due.Posted = false;
                }
                else
                {
                    due.Deadline = -1;
                }
                due.Target.Tick();
            }
        }

        /// <summary>Advances time by d, firing kickers at their deadlines, like time.Sleep in a bubble.</summary>
        public void Sleep(long d)
        {
            long end = Now + d;
            while (true)
            {
                Wait();
                long next = long.MaxValue;
                foreach (FakeKicker k in _kickers)
                {
                    if (!k.Closed && k.Deadline >= 0 && k.Deadline <= end && k.Deadline < next)
                    {
                        next = k.Deadline;
                    }
                }
                if (next == long.MaxValue)
                {
                    break;
                }
                Now = next;
            }
            Now = end;
            Wait();
        }

        internal sealed class FakeKicker(FakeScheduler s, ITimerTickTarget target) : ITimerKicker
        {
            public readonly ITimerTickTarget Target = target;
            public long Deadline = -1;
            public bool Posted;
            public bool Closed;

            public void Reset(long ns)
            {
                long d = Math.Max(ns, 0);
                Deadline = d > long.MaxValue - s.Now ? long.MaxValue : s.Now + d;
            }

            public void Stop() => Deadline = -1;

            public void Post() => Posted = true;

            public void Close() => Closed = true;
        }
    }

    /// <summary>The C# twin of the oracle's ktimeFakeClock.</summary>
    private sealed class FakeClock(FakeScheduler sched, long offset, long rate) : ISampledClock
    {
        public readonly ClockEventsQueue Events = new();
        public long Offset = offset;
        public long Rate = rate;

        public KTime Now() => KTime.FromNanoseconds(Offset + (Rate * sched.Now));

        public long WallTimeUntil(KTime t, KTime now)
        {
            long d = t.Sub(now);
            return d <= 0 ? d : ((d - 1) / Rate) + 1;
        }

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener, sched);

        public EventMask Readiness(EventMask mask) => Events.Readiness(mask);

        public Errno EventRegister(Entry e) => Events.EventRegister(e);

        public void EventUnregister(Entry e) => Events.EventUnregister(e);
    }

    private sealed class SampledRecorder(int id, FakeScheduler sched, List<(int Id, string Text)> log) : IListener
    {
        public void NotifyTimer(ulong exp) => log.Add((id, $"ev {id} {exp} {sched.Now}"));
    }

    [Fact]
    public void SampledTimerMatchesGo()
    {
        string[] want = Golden.Lines("ktime", "sampled.txt");
        var got = new List<string>();
        var log = new List<(int Id, string Text)>();
        var sched = new FakeScheduler();
        var clocks = new List<FakeClock>();
        var timers = new List<SampledTimer>();
        foreach (string line in want)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "ev":
                    continue;
                case "clock":
                    clocks.Add(new FakeClock(sched, L(f[2]), L(f[3])));
                    got.Add(line);
                    break;
                case "new":
                    timers.Add(new SampledTimer(clocks[int.Parse(f[2])], new SampledRecorder(timers.Count, sched, log), sched));
                    got.Add(line);
                    break;
                case "set":
                    {
                        Setting s = ParseSetting(f, 2);
                        (KTime now, Setting old) = timers[int.Parse(f[1])].Set(s, null);
                        got.Add($"set {f[1]} {S(s)} = {now.Nanoseconds()} {S(old)}");
                        break;
                    }
                case "get":
                    {
                        (KTime now, Setting s) = timers[int.Parse(f[1])].Get();
                        got.Add($"get {f[1]} = {now.Nanoseconds()} {S(s)}");
                        break;
                    }
                case "swc":
                    {
                        Setting s = ParseSetting(f, 3);
                        (KTime now, Setting old) = timers[int.Parse(f[1])].SetWithClock(clocks[int.Parse(f[2])], s, null);
                        got.Add($"swc {f[1]} {f[2]} {S(s)} = {now.Nanoseconds()} {S(old)}");
                        break;
                    }
                case "sc":
                    timers[int.Parse(f[1])].SetClock(clocks[int.Parse(f[2])], ParseSetting(f, 3));
                    got.Add(line);
                    break;
                case "sleep":
                    sched.Sleep(L(f[1]));
                    got.Add(line);
                    break;
                case "jump":
                    {
                        FakeClock c = clocks[int.Parse(f[1])];
                        c.Offset += L(f[2]);
                        c.Events.Notify(KtimeFns.ClockEventSet);
                        got.Add(line);
                        break;
                    }
                case "rate":
                    {
                        FakeClock c = clocks[int.Parse(f[1])];
                        long now = c.Now().Nanoseconds();
                        c.Rate = L(f[2]);
                        c.Offset = now - (c.Rate * sched.Now);
                        c.Events.Notify(KtimeFns.ClockEventRateIncrease);
                        got.Add(line);
                        break;
                    }
                case "pause":
                    timers[int.Parse(f[1])].Pause();
                    got.Add(line);
                    break;
                case "resume":
                    timers[int.Parse(f[1])].Resume();
                    got.Add(line);
                    break;
                case "destroy":
                    timers[int.Parse(f[1])].Destroy();
                    got.Add(line);
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            sched.Wait();
            // Timers that fire at the same instant run in any order in Go;
            // the golden file sorts by timer and keeps each timer's order.
            foreach ((int _, string text) in log.Select((e, i) => (e, i)).OrderBy(x => x.e.Id).ThenBy(x => x.i).Select(x => x.e))
            {
                got.Add(text);
            }
            log.Clear();
        }
        CompareTranscript(want, got);
    }

    [Fact]
    public void PausedSampledTimerThrows()
    {
        var sched = new FakeScheduler();
        var clock = new FakeClock(sched, 0, 1);
        var t = new SampledTimer(clock, new Recorder(0, []), sched);
        t.Pause();
        Assert.Throws<InvalidOperationException>(() => t.Get());
        Assert.Throws<InvalidOperationException>(() => t.Set(default, null));
        t.Resume();
        t.Get();
        t.Destroy();
        t.Pause();
        t.Resume();
    }

    [Fact]
    public void SampledTimerFiresOnThreadPool()
    {
        var clock = new RealClock();
        IListener l = KtimeFns.NewChannelNotifier(out Notification ch);
        var t = new SampledTimer(clock, l);
        Assert.Same(clock, t.Clock());
        t.Set(new Setting { Enabled = true, Next = clock.Now().Add(2_000_000), Period = 0 }, null);
        Assert.True(ch.Receive(10_000));
        (KTime _, Setting s) = t.Get();
        Assert.False(s.Enabled);
        // A clock event wakes the timer early.
        t.Set(new Setting { Enabled = true, Next = clock.Now().Add(3_600_000_000_000), Period = 0 }, null);
        clock.Offset += 3_600_000_000_000;
        clock.Events.Notify(KtimeFns.ClockEventSet);
        Assert.True(ch.Receive(10_000));
        t.Destroy();
    }

    private sealed class RealClock : ISampledClock
    {
        public readonly ClockEventsQueue Events = new();
        public long Offset;

        public KTime Now() => KTime.FromNanoseconds(Offset + (long)(System.Diagnostics.Stopwatch.GetTimestamp() * (1e9 / System.Diagnostics.Stopwatch.Frequency)));

        public long WallTimeUntil(KTime t, KTime now) => new WallRateClock().WallTimeUntil(t, now);

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener);

        public EventMask Readiness(EventMask mask) => 0;

        public Errno EventRegister(Entry e) => Events.EventRegister(e);

        public void EventUnregister(Entry e) => Events.EventUnregister(e);
    }

    [Fact]
    public void SyntheticClockRejectsNegativeTime()
    {
        var c = new SyntheticClock();
        var e = Assert.Throws<InvalidOperationException>(() => c.Store(KTime.FromNanoseconds(-1)));
        Assert.Equal("invalid time -1", e.Message);
        Assert.False(c.NextExpiration(out _));
        Assert.Same(c, c.NewTimer(new Recorder(0, [])).Clock());
    }

    [Fact]
    public void ContextClock()
    {
        IContext bg = Context.Background();
        Assert.Null(KtimeFns.RealtimeClockFromContext(bg));
        Assert.Equal("encountered context without RealtimeClock", Assert.Throws<InvalidOperationException>(() => KtimeFns.NowFromContext(bg)).Message);
        IContext ctx = Context.WithValue(bg, KtimeFns.CtxRealtimeClock, new FixedClock(KTime.FromNanoseconds(42)));
        Assert.Equal(42, KtimeFns.NowFromContext(ctx).Nanoseconds());
        IContext bad = Context.WithValue(bg, KtimeFns.CtxRealtimeClock, "x");
        Assert.Throws<InvalidCastException>(() => KtimeFns.RealtimeClockFromContext(bad));
    }

    [Fact]
    public void ChannelNotifierCoalesces()
    {
        IListener l = KtimeFns.NewChannelNotifier(out Notification ch);
        l.NotifyTimer(1);
        l.NotifyTimer(2);
        Assert.True(ch.TryReceive());
        Assert.False(ch.TryReceive());
        Assert.Equal("{Enabled:true Next:5ns Period:1.5s}", new Setting { Enabled = true, Next = KTime.FromNanoseconds(5), Period = 1_500_000_000 }.ToString());
    }

    private sealed class CountingListener : IListener
    {
        public ulong Total;

        public void NotifyTimer(ulong exp) => Total += exp;
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var c = new SyntheticClock();
        var l = new CountingListener();
        var timers = new SyntheticTimer[16];
        for (int i = 0; i < timers.Length; i++)
        {
            timers[i] = new SyntheticTimer(c, l);
            timers[i].Set(new Setting { Enabled = true, Next = KTime.FromNanoseconds(10 + i), Period = 7 + i }, null);
        }
        long sink = 0;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                KTime t = KTime.FromNanoseconds(i * 12345L);
                sink += t.Add(i).Sub(KTime.FromNanoseconds(i)) + KtimeFns.FromUnix(i, i).Nanoseconds();
                (Setting s, ulong exp) = new Setting { Enabled = true, Next = t, Period = 3 }.At(t.Add(100));
                sink += (long)exp + s.Next.Nanoseconds();
                timers[i & 15].Set(new Setting { Enabled = true, Next = c.Now().Add(5 + (i & 7)), Period = i & 3 }, null);
                c.Add(3);
                (KTime now, Setting cur) = timers[(i + 3) & 15].Get();
                sink += now.Nanoseconds() + cur.Period;
            }
        });
        Assert.Equal(0, bytes);
        Assert.True(sink != 0 && l.Total > 0);

        var sched = new FakeScheduler();
        var clock = new FakeClock(sched, 0, 1);
        var st = new SampledTimer(clock, l, sched);
        bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                st.Set(new Setting { Enabled = true, Next = clock.Now().Add(1000), Period = 10 }, null);
                st.Get();
            }
        });
        Assert.Equal(0, bytes);
    }
}
