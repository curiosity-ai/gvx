using System.Text;
using Gvx.Sleep;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/sleep (pkg/sleep) and tests cross-thread wake-ups.</summary>
public sealed class SleepGoldenTests
{
    [Fact]
    public void MatchesGoVectors()
    {
        var wakers = new Waker[8];
        for (int i = 0; i < wakers.Length; i++)
        {
            wakers[i] = new Waker();
        }
        string Asserted()
        {
            var sb = new StringBuilder(wakers.Length);
            foreach (var w in wakers)
            {
                sb.Append(w.IsAsserted() ? '1' : '0');
            }
            return sb.ToString();
        }
        int Index(Waker? w) => w == null ? -1 : Array.IndexOf(wakers, w);
        static string Go(bool b) => b ? "true" : "false";

        var s = new Sleeper();
        int n = 0;
        foreach (string line in Golden.Lines("sleep", "vectors.txt"))
        {
            string[] f = line.Split(' ', 4);
            Waker? w = f[1] == "-" ? null : wakers[int.Parse(f[1], System.Globalization.CultureInfo.InvariantCulture)];
            string ret = "-";
            switch (f[0])
            {
                case "new":
                    s = new Sleeper();
                    break;
                case "add":
                    try
                    {
                        s.AddWaker(w!);
                    }
                    catch (InvalidOperationException e)
                    {
                        ret = "panic " + e.Message;
                    }
                    break;
                case "as": w!.Assert(); break;
                case "cl": ret = Go(w!.Clear()); break;
                case "ia": ret = Go(w!.IsAsserted()); break;
                case "f0": ret = Index(s.Fetch(false)).ToString(System.Globalization.CultureInfo.InvariantCulture); break;
                case "f1": ret = Index(s.Fetch(true)).ToString(System.Globalization.CultureInfo.InvariantCulture); break;
                case "af": ret = Index(s.AssertAndFetch(w!)).ToString(System.Globalization.CultureInfo.InvariantCulture); break;
                case "done":
                    s.Done();
                    s = new Sleeper();
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            string got = $"{f[0]} {f[1]} {Asserted()} {ret}";
            Assert.True(line == got, $"line {n + 1}: want {line}\n got {got}");
            n++;
        }
        Assert.True(n > 2000, $"only {n} vectors");
    }

    [Fact]
    public void FetchBlocksUntilAnotherThreadAsserts()
    {
        var s = new Sleeper();
        var w1 = new Waker();
        var w2 = new Waker();
        s.AddWaker(w1);
        s.AddWaker(w2);
        Assert.Null(s.Fetch(false));
        var asserter = new Thread(() =>
        {
            Thread.Sleep(30);
            w2.Assert();
        });
        asserter.Start();
        Assert.Same(w2, s.Fetch(true));
        asserter.Join();
        Assert.False(w2.IsAsserted());
        Assert.Null(s.Fetch(false));
        s.Done();
    }

    [Fact]
    public void AssertsAreEdgeTriggered()
    {
        var s = new Sleeper();
        var w = new Waker();
        s.AddWaker(w);
        w.Assert();
        w.Assert();
        Assert.Same(w, s.Fetch(false));
        Assert.Null(s.Fetch(false));
        // A cleared waker stays queued but is skipped.
        w.Assert();
        Assert.True(w.Clear());
        Assert.False(w.Clear());
        Assert.Null(s.Fetch(false));
        s.Done();
    }

    [Fact]
    public void WakerMovesToAnotherSleeperAfterDone()
    {
        var s1 = new Sleeper();
        var w = new Waker();
        s1.AddWaker(w);
        w.Assert();
        s1.Done();
        // Done leaves the assertion in place; the next sleeper sees it.
        Assert.True(w.IsAsserted());
        var s2 = new Sleeper();
        s2.AddWaker(w);
        Assert.Same(w, s2.Fetch(false));
        var other = new Sleeper();
        var w2 = new Waker();
        s2.AddWaker(w2);
        var e = Assert.Throws<InvalidOperationException>(() => other.AddWaker(w2));
        Assert.Equal("waker has non-nil allWakersNext; owned by another sleeper?", e.Message);
        s2.Done();
    }

    [Fact]
    public void PingPongBetweenThreads()
    {
        const int rounds = 20_000;
        var s1 = new Sleeper();
        var s2 = new Sleeper();
        var w1 = new Waker();
        var w2 = new Waker();
        s1.AddWaker(w1);
        s2.AddWaker(w2);
        var peer = new Thread(() =>
        {
            for (int i = 0; i < rounds; i++)
            {
                s2.Fetch(true);
                w1.Assert();
            }
        });
        peer.Start();
        for (int i = 0; i < rounds; i++)
        {
            Assert.Same(w1, s1.AssertAndFetch(w2));
        }
        peer.Join();
        s1.Done();
        s2.Done();
    }

    [Fact]
    public void ManyAssertersNeverLoseAWakeup()
    {
        // Each producer increments its counter, then asserts its waker. The
        // consumer must eventually see every increment.
        const int producers = 3, per = 20_000;
        var s = new Sleeper();
        var wakers = new Waker[producers];
        var counts = new long[producers];
        for (int i = 0; i < producers; i++)
        {
            wakers[i] = new Waker();
            s.AddWaker(wakers[i]);
        }
        var threads = new Thread[producers];
        for (int p = 0; p < producers; p++)
        {
            int id = p;
            threads[p] = new Thread(() =>
            {
                for (int i = 0; i < per; i++)
                {
                    Interlocked.Increment(ref counts[id]);
                    wakers[id].Assert();
                    if (i % 64 == 0)
                    {
                        Thread.Yield();
                    }
                }
            });
            threads[p].Start();
        }
        var seen = new long[producers];
        long total = 0;
        while (total < producers * per)
        {
            Waker w = s.Fetch(true)!;
            int id = Array.IndexOf(wakers, w);
            long c = Interlocked.Read(ref counts[id]);
            total += c - seen[id];
            seen[id] = c;
        }
        foreach (var t in threads)
        {
            t.Join();
        }
        Assert.Equal(producers * per, total);
        s.Done();
    }

    [Fact]
    public void DoneWhileAssertersRaceLeavesWakersReusable()
    {
        for (int round = 0; round < 200; round++)
        {
            var s = new Sleeper();
            var ws = new Waker[4];
            for (int i = 0; i < ws.Length; i++)
            {
                ws[i] = new Waker();
                s.AddWaker(ws[i]);
            }
            var t = new Thread(() =>
            {
                foreach (var w in ws)
                {
                    w.Assert();
                }
            });
            t.Start();
            s.Done();
            t.Join();
            var s2 = new Sleeper();
            foreach (var w in ws)
            {
                s2.AddWaker(w);
                w.Assert();
            }
            int got = 0;
            while (s2.Fetch(false) != null)
            {
                got++;
            }
            Assert.Equal(ws.Length, got);
            s2.Done();
        }
    }

    [Fact]
    public void NonBlockingPathsDoNotAllocate()
    {
        var s = new Sleeper();
        var w = new Waker();
        s.AddWaker(w);
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                w.Assert();
                _ = s.Fetch(false);
                w.Assert();
                _ = s.AssertAndFetch(w);
                _ = w.Clear();
            }
        });
        Assert.Equal(0, bytes);
        s.Done();
    }
}
