using System.Globalization;
using Gvx.Syncevent;
using SynceventPkg = Gvx.Syncevent.Syncevent;
using EventWaiter = Gvx.Syncevent.Waiter;

namespace Gvx.Tests;

/// <summary>Replays tests/golden/syncevent (pkg/syncevent) and tests blocking waits.</summary>
public sealed class SynceventGoldenTests
{
    private static string X(Set s) => "0x" + ((ulong)s).ToString("x", CultureInfo.InvariantCulture);

    private static Set P(string s) => (Set)ulong.Parse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private sealed class Callback(int i, List<string> log) : IReceiverCallback
    {
        public Receiver R = null!;

        public void NotifyPending() => log.Add($"cb {i} {X(R.Pending())}");
    }

    [Fact]
    public void BroadcasterMatchesGo()
    {
        string[] want = Golden.Lines("syncevent", "broadcaster.txt");
        var got = new List<string>();
        var log = new List<string>();
        Broadcaster b = new();
        var rs = new List<Receiver>();
        EventWaiter wt = SynceventPkg.GetWaiter();
        foreach (string line in want)
        {
            string[] f = line.Split(' ');
            switch (f[0])
            {
                case "cb":
                    continue;
                case "reset":
                    b = new Broadcaster();
                    rs.Clear();
                    for (int i = 0; i < 12; i++)
                    {
                        var cb = new Callback(i, log);
                        var rv = new Receiver();
                        rv.Init(cb);
                        cb.R = rv;
                        rs.Add(rv);
                    }
                    SynceventPkg.PutWaiter(wt);
                    wt = SynceventPkg.GetWaiter();
                    wt.Ack(Set.AllEvents);
                    got.Add(line);
                    break;
                case "sub":
                    got.Add($"sub {f[1]} {f[2]} = {(ulong)b.SubscribeEvents(rs[int.Parse(f[1])], P(f[2]))}");
                    break;
                case "unsub":
                    b.UnsubscribeEvents((SubscriptionID)ulong.Parse(f[1]));
                    got.Add(line);
                    break;
                case "ackall":
                    got.Add("ackall = " + string.Join(',', rs.Select(r => X(r.PendingAndAckAll()))));
                    break;
                case "bcast":
                    got.Add(line);
                    b.Broadcast(P(f[1]));
                    break;
                case "filtered":
                    got.Add($"filtered = {X(b.FilteredEvents())}");
                    break;
                case "notify":
                    got.Add(line);
                    rs[int.Parse(f[1])].Notify(P(f[2]));
                    break;
                case "ack":
                    got.Add(line);
                    rs[int.Parse(f[1])].Ack(P(f[2]));
                    break;
                case "pend":
                    got.Add($"pend {f[1]} = {X(rs[int.Parse(f[1])].Pending())}");
                    break;
                case "wnotify":
                    got.Add(line);
                    wt.Notify(P(f[1]));
                    break;
                case "wack":
                    got.Add(line);
                    wt.Ack(P(f[1]));
                    break;
                case "wwait":
                    got.Add($"wwait {f[1]} = {X(wt.WaitFor(P(f[1])))}");
                    break;
                case "wwaitack":
                    got.Add($"wwaitack = {X(wt.WaitAndAckAll())}");
                    break;
                default:
                    throw new InvalidDataException(line);
            }
            got.AddRange(log);
            log.Clear();
        }
        for (int i = 0; i < Math.Min(want.Length, got.Count); i++)
        {
            Assert.True(want[i] == got[i], $"line {i + 1}: want {want[i]}\n got {got[i]}");
        }
        Assert.Equal(want.Length, got.Count);
    }

    [Fact]
    public void WaiterBlocksUntilNotified()
    {
        var w = new EventWaiter();
        for (int round = 0; round < 200; round++)
        {
            var t = new Thread(() => w.Notify((Set)(1UL << (round % 64))));
            t.Start();
            Set got = round % 2 == 0 ? w.WaitAndAckAll() : w.WaitFor((Set)(1UL << (round % 64)));
            Assert.Equal((Set)(1UL << (round % 64)), got);
            w.Ack(Set.AllEvents);
            t.Join();
        }
    }

    [Fact]
    public void WaiterPingPong()
    {
        var a = new EventWaiter();
        var b = new EventWaiter();
        const int n = 20000;
        var t = new Thread(() =>
        {
            for (int i = 0; i < n; i++)
            {
                b.WaitAndAckAll();
                a.Notify((Set)1);
            }
        });
        t.Start();
        for (int i = 0; i < n; i++)
        {
            b.Notify((Set)1);
            a.WaitAndAckAll();
        }
        t.Join();
        Assert.Equal(Set.NoEvents, a.Receiver().Pending());
    }

    [Fact]
    public void WaiterWithoutSpinBlocksUntilNotified()
    {
        var a = new EventWaiter();
        var b = new EventWaiter();
        const int n = 2000;
        var t = new Thread(() =>
        {
            for (int i = 0; i < n; i++)
            {
                Assert.Equal((Set)(1UL << (i % 64)), b.WaitAndAckAll(spin: false));
                a.Notify((Set)1);
            }
        });
        t.Start();
        for (int i = 0; i < n; i++)
        {
            if (i % 100 == 0)
            {
                // Let the other thread block before the notification.
                Thread.Sleep(1);
            }
            b.Notify((Set)(1UL << (i % 64)));
            Assert.Equal((Set)1, a.WaitAndAckAll(spin: false));
        }
        t.Join();
        Assert.Equal(Set.NoEvents, a.Receiver().Pending());
        Assert.Equal(Set.NoEvents, b.Receiver().Pending());
    }

    [Fact]
    public void WaiterWithoutSpinDoesNotAllocate()
    {
        var w = new EventWaiter();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                w.Notify((Set)1);
                w.WaitAndAckAll(spin: false);
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void WaitForIgnoresOtherEvents()
    {
        var w = new EventWaiter();
        w.Notify((Set)2);
        var t = new Thread(() =>
        {
            Thread.Sleep(20);
            w.Notify((Set)4);
        });
        t.Start();
        Assert.Equal((Set)6, w.WaitFor((Set)4));
        t.Join();
        SynceventPkg.UnsubscribeAndAck(new NoopSource(), w.Receiver(), (Set)2, new NoopSource().SubscribeEvents(w.Receiver(), Set.AllEvents));
        Assert.Equal((Set)4, w.Receiver().Pending());
    }

    private sealed class Counter : IReceiverCallback
    {
        public int N;

        public void NotifyPending() => N++;
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var b = new Broadcaster();
        var c = new Counter();
        var rs = new Receiver[16];
        for (int i = 0; i < rs.Length; i++)
        {
            rs[i] = new Receiver(c);
            b.SubscribeEvents(rs[i], (Set)(1UL << i) | (Set)0x10000);
        }
        var w = new EventWaiter();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 1000; i++)
            {
                b.Broadcast((Set)(1UL << (i & 15)) | (Set)0x10000);
                rs[i & 15].PendingAndAckAll();
                SubscriptionID id = b.SubscribeEvents(rs[i & 15], (Set)1);
                b.UnsubscribeEvents(id);
                w.Notify((Set)1);
                w.WaitAndAckAll();
                w.Notify((Set)3);
                w.WaitFor((Set)2);
                w.Ack(Set.AllEvents);
            }
        });
        Assert.Equal(0, bytes);
        Assert.True(c.N > 0);
    }
}
