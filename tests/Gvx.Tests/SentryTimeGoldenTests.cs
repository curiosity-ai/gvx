// Replays tests/golden/sentrytime, written by oracle/timeshadow/emit.go from
// the real pkg/sentry/time code over a scripted fake host.

using Gvx.Errors;
using Gvx.Sentry.Time;
using Xunit;

namespace Gvx.Tests;

public sealed class SentryTimeGoldenTests
{
    private static string B(bool b) => b ? "true" : "false";

    private static string P(Parameters p) => $"{p.BaseCycles} {p.BaseRef} {p.Frequency}";

    [Fact]
    public void Vectors()
    {
        int n = 0;
        foreach (string line in Golden.Lines("sentrytime", "vectors.txt"))
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "M":
                    {
                        bool ok = TimeMath.MulDiv64(ulong.Parse(f[1]), ulong.Parse(f[2]), ulong.Parse(f[3]), out ulong q);
                        Assert.Equal(line, $"M {f[1]} {f[2]} {f[3]} {q} {B(ok)}");
                        break;
                    }
                case "P":
                    {
                        var p = new Parameters(long.Parse(f[1]), long.Parse(f[2]), ulong.Parse(f[3]));
                        bool ok = p.ComputeTime(long.Parse(f[4]), out long v);
                        Assert.Equal(line, $"P {P(p)} {f[4]} {v} {B(ok)}");
                        break;
                    }
                case "E":
                    {
                        var prev = new Parameters(long.Parse(f[1]), long.Parse(f[2]), ulong.Parse(f[3]));
                        var nw = new Parameters(long.Parse(f[4]), long.Parse(f[5]), ulong.Parse(f[6]));
                        long now = long.Parse(f[7]);
                        string? err = TimeMath.ErrorAdjust(prev, nw, now, out Parameters adj, out long errNS);
                        Assert.Equal(line, $"E {P(prev)} {P(nw)} {now} {P(adj)} {errNS} {err ?? "-"}");
                        break;
                    }
                case "F":
                    {
                        bool r = PrimedCalibratedClocks.FreqDeviatesBeyond(ulong.Parse(f[1]), ulong.Parse(f[2]), ulong.Parse(f[3]));
                        Assert.Equal(line, $"F {f[1]} {f[2]} {f[3]} {B(r)}");
                        break;
                    }
                case "I":
                    Assert.Equal(line, $"I {f[1]} {((ClockID)int.Parse(f[1])).String()}");
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            n++;
        }
        Assert.True(n > 1000);
    }

    /// <summary>The recorded trace: fakes pull their inputs from it in order.</summary>
    private sealed class Script(string[] lines)
    {
        private int _pos;

        public string[] Next(string kind)
        {
            Assert.True(_pos < lines.Length, $"script ended, want {kind}");
            string line = lines[_pos++];
            string[] f = line.Split(' ');
            Assert.True(f[0] == kind, $"line {_pos}: want {kind}, got {line}");
            return f;
        }

        public string? Peek() => _pos < lines.Length ? lines[_pos] : null;

        public string Take() => lines[_pos++];

        public int Line => _pos;
    }

    private sealed class FakeRef(Script s) : IReferenceClocks
    {
        public long Cycles() => long.Parse(s.Next("C")[1]);

        public Errno Sample(ClockID c, out Sample samp)
        {
            string[] f = s.Next("S");
            Assert.Equal(((int)c).ToString(), f[1]);
            if (f[2] == "err")
            {
                samp = default;
                return Errno.EIO;
            }
            samp = new Sample(long.Parse(f[2]), long.Parse(f[3]), long.Parse(f[4]));
            return Errno.NOERRNO;
        }
    }

    private sealed class FakeHost(Script s) : IHostClocks
    {
        public long Rdtsc() => long.Parse(s.Next("H")[1]);

        public long ClockGettime(ClockID c)
        {
            string[] f = s.Next("V");
            Assert.Equal(((int)c).ToString(), f[1]);
            return long.Parse(f[2]);
        }
    }

    private class FakeDomain(Script s) : IGuestCounterDomain
    {
        protected Script S => s;

        public (long Offset, ulong Gen, bool Ok) GuestCounterState()
        {
            string[] f = s.Next("D");
            return (long.Parse(f[1]), ulong.Parse(f[2]), f[3] == "true");
        }

        public void CheckCounterDrift() => s.Next("K");
    }

    private sealed class FakeReaderDomain(Script s) : FakeDomain(s), IGuestCounterReader
    {
        public bool GuestCycles(out long cycles)
        {
            string[] f = S.Next("G");
            cycles = long.Parse(f[1]);
            return f[2] == "true";
        }
    }

    private static string Q(string name, CalibratedClock? c) =>
        c is null ? $"Q {name} nil" : $"Q {name} {B(c.Ready)} {P(c.Params_)} {c.ErrorNS} {c.Ref.Overhead} {c.Ref.Count}";

    [Fact]
    public void Trace()
    {
        // The trace follows amd64's default sample overhead in TSC cycles;
        // on arm64 the sampler counts CNTVCT_EL0 ticks (sampler_arm64.go).
        Assert.SkipUnless(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64,
            "golden data is linux/amd64");
        var s = new Script(Golden.Lines("sentrytime", "trace.txt"));
        var refClocks = new FakeRef(s);
        var host = new FakeHost(s);
        IClocks? clocks = null;
        CalibratedClocks? inner = null;
        int ops = 0;
        while (s.Peek() is { } line)
        {
            s.Take();
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "new":
                    {
                        bool raw = f[2] == "true";
                        switch (f[1])
                        {
                            case "plain":
                                inner = new CalibratedClocks(raw, refClocks);
                                clocks = inner;
                                break;
                            case "primed":
                                inner = new CalibratedClocks(raw, refClocks);
                                clocks = new PrimedCalibratedClocks(inner, ulong.Parse(f[3]), host);
                                break;
                            default:
                                FakeDomain dom = f[4] == "true" ? new FakeReaderDomain(s) : new FakeDomain(s);
                                Func<long>? hc = f[5] == "true" ? host.Rdtsc : null;
                                var pc = PrimedCalibratedClocks.ForDomain(raw, dom, hc, ulong.Parse(f[3]), host);
                                inner = pc.Inner;
                                clocks = pc;
                                break;
                        }
                        break;
                    }
                case "advance" or "jump" or "freq" or "slow" or "shift" or "unavail" or "restore":
                    break;
                case "update":
                    {
                        UpdateResult r = clocks!.Update(f[1] == "true");
                        Assert.Equal(s.Take(), $"R {B(r.MonotonicOk)} {P(r.Monotonic)} {B(r.RealtimeOk)} {P(r.Realtime)} {B(r.MonotonicRawOk)} {P(r.MonotonicRaw)}");
                        Assert.Equal("state", s.Take());
                        Assert.Equal(s.Take(), Q("mono", inner!.Monotonic));
                        Assert.Equal(s.Take(), Q("real", inner.Realtime));
                        Assert.Equal(s.Take(), Q("raw", inner.MonotonicRaw));
                        break;
                    }
                case "gettime":
                    {
                        Errno err = clocks!.GetTime((ClockID)int.Parse(f[1]), out long v);
                        string e = err == Errno.NOERRNO ? "ok" : err == Errno.EINVAL ? "EINVAL" : "fake";
                        Assert.Equal(s.Take(), $"T {v} {e}");
                        break;
                    }
                case "snapshot":
                    {
                        bool ok = clocks!.TSCSnapshot(out TSCSnapshot snap);
                        Assert.Equal(s.Take(), $"N {B(ok)} {snap.Cycle} {snap.RealtimeNsec} {snap.Frequency}");
                        break;
                    }
                case "rawenabled":
                    Assert.Equal(s.Take(), $"B {B(clocks!.MonotonicRawEnabled())}");
                    break;
                default:
                    Assert.Fail($"line {s.Line}: unexpected {line}");
                    break;
            }
            ops++;
        }
        Assert.True(ops > 1000);
    }

    [Fact]
    public void ComputeTimeDoesNotAllocate()
    {
        var p = new Parameters(1000, 5_000_000_000, 2_400_000_000);
        long acc = 0;
        long bytes = Alloc.Min(() =>
        {
            for (long i = 0; i < 1000; i++)
            {
                p.ComputeTime(1000 + (i * 977), out long v);
                acc += v;
            }
        });
        Assert.Equal(0, bytes);
        Assert.NotEqual(0, acc);
    }

    [Fact]
    public void HostClocksCalibrate()
    {
        var c = new CalibratedClocks(true);
        Assert.Equal(Errno.NOERRNO, c.GetTime(ClockID.Monotonic, out long m1));
        Assert.Equal(Errno.EINVAL, c.GetTime(ClockID.Boottime, out _));
        Assert.True(m1 > 0);
        Assert.True(TimeKeeping.HostTSCRealtime(out long cyc, out long rt));
        Assert.True(cyc > 0 && rt > 0);
        if (OperatingSystem.IsLinux())
        {
            Assert.Equal(Errno.NOERRNO, TimeKeeping.EnableGuestAliasedOffset(out nint hostVA, out nint guestVA));
            Assert.NotEqual(0, hostVA);
            Assert.NotEqual(0, guestVA);
            Assert.Equal(Errno.NOERRNO, TimeKeeping.SetTSCOffset(1L << 40));
            Assert.Equal(1L << 40, TimeKeeping.TSCOffset());
            Assert.True(TimeKeeping.TSC() - TimeKeeping.Rdtsc() > 1L << 39);
            Assert.Equal(Errno.NOERRNO, TimeKeeping.SetTSCOffset(0));
            Assert.Equal(0, TimeKeeping.TSCOffset());
        }
    }
}
