// Differential tests for pkg/sentry/fsimpl/{eventfd,timerfd,nsfs,sockfs,dev}
// and pkg/sentry/inet (oracle/golden_sentryfs.go and
// oracle/timerfd_golden_test.go). SfState (SentryFsTestState.cs) mirrors
// sfState.run in the oracle.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Eventfd;
using SentryEventfd = Gvx.Sentry.Fsimpl.Eventfd.Eventfd;
using Gvx.Sentry.Fsimpl.Timerfd;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KTime = Gvx.Sentry.Ktime.Time;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;

namespace Gvx.Tests;

/// <summary>Replays the sentry filesystem and inet golden scripts.</summary>
public class SentryFsGoldenTests
{
    private static void Replay(string step, Func<string, string> run)
    {
        var mismatches = new List<string>();
        foreach (string line in Golden.Lines(step, "scripts.txt"))
        {
            int arrow = line.IndexOf(" => ", StringComparison.Ordinal);
            string cmd = line[..arrow];
            string want = line[(arrow + 4)..];
            string got = run(cmd);
            if (got != want)
            {
                mismatches.Add($"{cmd}\n  want: {want}\n  got:  {got}");
            }
        }
        Assert.True(mismatches.Count == 0, string.Join('\n', mismatches.Take(30)) + $"\n({mismatches.Count} mismatches)");
    }

    [Fact]
    public void EventfdMatchesGo()
    {
        // The last script uses host eventfds.
        Assert.SkipUnless(OperatingSystem.IsLinux(), "host eventfds need Linux");
        var sf = new SfState();
        Replay("eventfd", sf.Run);
    }

    [Fact]
    public void NsfsMatchesGo()
    {
        var sf = new SfState();
        Replay("nsfs", sf.Run);
    }

    [Fact]
    public void SockfsMatchesGo()
    {
        var sf = new SfState();
        Replay("sockfs", sf.Run);
    }

    [Fact]
    public void DevMatchesGo()
    {
        var sf = new SfState();
        Replay("devfs", sf.Run);
    }

    [Fact]
    public void InetMatchesGo()
    {
        var sf = new SfState();
        Replay("inet", sf.Run);
    }

    /// <summary>The C# twin of the oracle's ktimeFakeClock, reading a fake scheduler's time.</summary>
    private sealed class FakeClock(KtimeGoldenTests.FakeScheduler sched, long start, long offset, long rate) : ISampledClock
    {
        public readonly ClockEventsQueue Events = new();
        public long Offset = offset;

        public KTime Now() => KTime.FromNanoseconds(Offset + (rate * (sched.Now - start)));

        public long WallTimeUntil(KTime t, KTime now)
        {
            long d = t.Sub(now);
            return d <= 0 ? d : ((d - 1) / rate) + 1;
        }

        public ITimer NewTimer(IListener listener) => new SampledTimer(this, listener, sched);

        public EventMask Readiness(EventMask mask) => Events.Readiness(mask);

        public Errno EventRegister(Entry e) => Events.EventRegister(e);

        public void EventUnregister(Entry e) => Events.EventUnregister(e);
    }

    private static string Setting(Setting s) =>
        string.Create(CultureInfo.InvariantCulture, $"{(s.Enabled ? "true" : "false")}/{s.Next.Nanoseconds()}/{s.Period}");

    [Fact]
    public void TimerfdMatchesGo()
    {
        var sf = new SfState();
        var sched = new KtimeGoldenTests.FakeScheduler();
        long start = 0;
        var clocks = new List<FakeClock>();
        TimerFileDescription Tfd(string name) => (TimerFileDescription)sf.Vt._fds[name].Impl();
        string Run(string line)
        {
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            string res;
            switch (f[0])
            {
                case "newsf":
                    start = sched.Now;
                    clocks.Clear();
                    res = sf.Run(line);
                    break;
                case "clock":
                    clocks.Add(new FakeClock(sched, start, VtState.Int(f[2]), VtState.Int(f[3])));
                    res = "ok";
                    break;
                case "tfd":
                {
                    uint flags = (uint)Linux.O_RDWR;
                    if (f.Length > 3 && f[3] == "nonblock")
                    {
                        flags |= (uint)Linux.O_NONBLOCK;
                    }
                    Errno err = Timerfd.New(sf.Vt.Ctx, sf.Vt.VfsObj, clocks[(int)VtState.Int(f[2])], flags, sched, out FileDescription? nfd);
                    if (err != Errno.NOERRNO)
                    {
                        res = VtState.Err(err);
                        break;
                    }
                    sf.Vt._fds[f[1]] = nfd!;
                    res = string.Create(CultureInfo.InvariantCulture, $"ok flags={VtState.Amd64OpenFlags(nfd!.StatusFlags()):x} {sf.Vt.VdString(nfd.VirtualDentry())}");
                    break;
                }
                case "tset":
                {
                    FakeClock c = clocks[(int)VtState.Int(f[2])];
                    var s = new Setting { Enabled = f[3] == "1", Next = c.Now().Add(VtState.Int(f[4])), Period = VtState.Int(f[5]) };
                    (KTime now, Setting old) = Tfd(f[1]).SetTime(c, s);
                    res = string.Create(CultureInfo.InvariantCulture, $"ok set={Setting(s)} now={now.Nanoseconds()} old={Setting(old)}");
                    break;
                }
                case "tget":
                {
                    (KTime now, Setting s) = Tfd(f[1]).GetTime();
                    res = string.Create(CultureInfo.InvariantCulture, $"ok now={now.Nanoseconds()} {Setting(s)}");
                    break;
                }
                case "tclock":
                    res = "ok " + clocks.FindIndex(c => ReferenceEquals(c, Tfd(f[1]).Clock())).ToString(CultureInfo.InvariantCulture);
                    break;
                case "tpause":
                    Tfd(f[1]).PauseTimer();
                    res = "ok";
                    break;
                case "tresume":
                    Tfd(f[1]).ResumeTimer();
                    res = "ok";
                    break;
                case "sleep":
                    sched.Sleep(VtState.Int(f[1]));
                    res = "ok";
                    break;
                case "jump":
                {
                    FakeClock c = clocks[(int)VtState.Int(f[1])];
                    c.Offset += VtState.Int(f[2]);
                    c.Events.Notify(KtimeFns.ClockEventSet);
                    res = "ok";
                    break;
                }
                default:
                    res = sf.Run(line);
                    break;
            }
            sched.Wait();
            return res;
        }
        Replay("timerfd", Run);
    }

    [Fact]
    public void EventfdHotPathsDoNotAllocate()
    {
        var sf = new SfState();
        Assert.Equal("ok", sf.Run("newsf"));
        VtState st = sf.Vt;
        Assert.Equal(Errno.NOERRNO, SentryEventfd.New(st.Ctx, st.VfsObj, 0, false, (uint)Linux.O_RDWR, out FileDescription? fd));
        var efd = (EventFileDescription)fd!.Impl();
        byte[] wbuf = new byte[8];
        wbuf[0] = 3;
        byte[] rbuf = new byte[8];
        IOSequence src = IOSequence.OfBytes(wbuf);
        IOSequence dst = IOSequence.OfBytes(rbuf);
        bool ok = true;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                ok &= fd.Write(st.Ctx, src, default, out _) == Errno.NOERRNO;
                ok &= fd.Readiness(EventMask.ReadableEvents) == EventMask.ReadableEvents;
                ok &= fd.Read(st.Ctx, dst, default, out _) == Errno.NOERRNO;
                ok &= efd.Signal(1) == Errno.NOERRNO;
                ok &= fd.Read(st.Ctx, dst, default, out _) == Errno.NOERRNO;
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.True(ok);
                Assert.Equal(0, allocated);
            }
        }
        fd.DecRef(st.Ctx);
    }

    [Fact]
    public void TimerfdReadDoesNotAllocate()
    {
        var sf = new SfState();
        Assert.Equal("ok", sf.Run("newsf"));
        VtState st = sf.Vt;
        var sched = new KtimeGoldenTests.FakeScheduler();
        var clock = new FakeClock(sched, 0, 0, 1);
        Assert.Equal(Errno.NOERRNO, Timerfd.New(st.Ctx, st.VfsObj, clock, (uint)Linux.O_RDWR, sched, out FileDescription? fd));
        var tfd = (TimerFileDescription)fd!.Impl();
        var setting = new Setting { Enabled = true, Next = KTime.FromNanoseconds(1), Period = 1 };
        IOSequence dst = IOSequence.OfBytes(new byte[8]);
        bool ok = true;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                tfd.SetTime(clock, setting);
                tfd.NotifyTimer(2);
                ok &= fd.Readiness(EventMask.ReadableEvents) == EventMask.ReadableEvents;
                ok &= fd.Read(st.Ctx, dst, default, out _) == Errno.NOERRNO;
                ok &= fd.Read(st.Ctx, dst, default, out _) == Errno.EWOULDBLOCK;
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.True(ok);
                Assert.Equal(0, allocated);
            }
        }
        fd.DecRef(st.Ctx);
    }

    [Fact]
    public void McastEventsDoNotAllocate()
    {
        var sf = new SfState();
        foreach (string cmd in new[] { "newsf", "inetroot r none none", "nlsock a 0 0", "nlsock b 15 ffffffff", "mcadd r a", "mcadd r b" })
        {
            Assert.StartsWith("ok", sf.Run(cmd), StringComparison.Ordinal);
        }
        McastTable t = Namespace.NewRootNamespace(null, null, Sentry.Kernel.Auth.UserNamespace.NewRootUserNamespace()).NetlinkMcastTable();
        t.WithTableLocked(() => t.AddSocket(new SfState.SfNlSock(sf, "x", 0, 0)));
        var iface = new Interface { Name = "eth0" };
        var addr = new InterfaceAddr { Family = (byte)Linux.AF_INET };
        IContext ctx = sf.Vt.Ctx;
        for (int round = 0; round < 2; round++)
        {
            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 100; i++)
            {
                t.OnInterfaceChangeEvent(ctx, 2, iface);
                t.OnAddressEvent(ctx, 2, iface, addr, true);
            }
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            if (round == 1)
            {
                Assert.Equal(0, allocated);
            }
        }
    }

    [Fact]
    public void TestStackRemoveInterfaceAddrUnknownIndexIsEinval()
    {
        // Go returns fmt.Errorf("unknown idx: %d"); see docs/port/divergences.md.
        TestStack s = TestStack.NewTestStack();
        Assert.Equal(Errno.EINVAL, s.RemoveInterfaceAddr(Context.Background(), 9, default));
    }
}
