// Differential tests for pkg/tcpip/ports, faketime, transport, internal/tcp,
// and the tcpip writers, against tests/golden/tcpipext (oracle/golden_tcpip_ext.go).

using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Internal.Tcp;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Transport;
using Gvx.Time;
using static Gvx.Tests.TcpipGolden;
using ITimer = Gvx.Tcpip.ITimer;

namespace Gvx.Tests;

public class TcpipExtGoldenTests
{
    private static readonly Address[] PortAddrs =
    [
        default,
        Address.AddrFrom4(10, 0, 0, 1),
        Address.AddrFrom4(10, 0, 0, 2),
        Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
    ];

    private static readonly NetworkProtocolNumber[][] PortNets =
    [
        [(NetworkProtocolNumber)0x800],
        [(NetworkProtocolNumber)0x86dd],
        [(NetworkProtocolNumber)0x800, (NetworkProtocolNumber)0x86dd],
    ];

    private static readonly PortTester?[] PortTesters =
    [
        null,
        (ushort p, out bool good) =>
        {
            good = p % 2 == 0;
            return null;
        },
        (ushort p, out bool good) =>
        {
            good = p % 5 != 0;
            return p % 5 == 0 ? ErrBadLocalAddress.Instance : null;
        },
        (ushort p, out bool good) =>
        {
            good = false;
            return null;
        },
    ];

    private static string ErrName(Error? e) => e is null ? "nil" : e.GetType().Name;

    private static Reservation Res(string[] f, int i) => new()
    {
        Networks = PortNets[L(f[i])],
        Transport = (TransportProtocolNumber)L(f[i + 1]),
        Addr = PortAddrs[L(f[i + 2])],
        Port = (ushort)L(f[i + 3]),
        Flags = ((BitFlags)L(f[i + 4])).ToFlags(),
        BindToDevice = (NICID)L(f[i + 5]),
        Dest = new FullAddress { Addr = PortAddrs[L(f[i + 6])], Port = (ushort)L(f[i + 7]) },
    };

    [Fact]
    public void Ports()
    {
        PortManager pm = PortManager.NewPortManager();
        Replay("tcpipext", "ports.txt", 2000, new()
        {
            ["flags"] = f =>
            {
                Flags fl = ((BitFlags)L(f[1])).ToFlags();
                return $"{B(fl.MostRecent)} {B(fl.LoadBalanced)} {B(fl.TupleOnly)} {(uint)fl.Bits()} {(uint)fl.Effective().Bits()}";
            },
            ["fc"] = f =>
            {
                FlagCounter c = default;
                if (f[1] != "-")
                {
                    foreach (string op in f[1].Split(','))
                    {
                        var flags = (BitFlags)L(op[1..]);
                        if (op[0] == '+')
                        {
                            c.AddRef(flags);
                        }
                        else
                        {
                            c.DropRef(flags);
                        }
                    }
                }
                var q = (BitFlags)L(f[2]);
                return $"{c.TotalRefs()} {c.FlagRefs(q)} {B(c.AllRefsHave(q))} {(uint)c.SharedFlags()}";
            },
            ["pm"] = f =>
            {
                pm = PortManager.NewPortManager();
                Error? err = pm.SetPortRange((ushort)L(f[1]), (ushort)L(f[2]));
                (ushort first, ushort last) = pm.PortRange();
                return $"{ErrName(err)} {first} {last}";
            },
            ["range"] = f =>
            {
                Error? err = pm.SetPortRange((ushort)L(f[1]), (ushort)L(f[2]));
                (ushort first, ushort last) = pm.PortRange();
                return $"{ErrName(err)} {first} {last}";
            },
            ["reserve"] = f =>
            {
                var rng = new Rand.RNG(new MemoryStream(Unhex(f[9])));
                Error? err = pm.ReservePort(rng, Res(f, 1), PortTesters[L(f[10])], out ushort port);
                return $"{port} {ErrName(err)}";
            },
            ["tuple"] = f => B(pm.ReserveTuple(Res(f, 1))),
            ["release"] = f =>
            {
                pm.ReleasePort(Res(f, 1));
                return "ok";
            },
        });
    }

    [Fact]
    public void Faketime()
    {
        ManualClock clock = ManualClock.NewManualClock();
        var mu = new Lock();
        var log = new List<string>();
        var timers = new Dictionary<long, ITimer?>();

        ITimer Schedule(long id, Duration d) => clock.AfterFunc(d, () =>
        {
            long now = clock.NowNanoseconds();
            Assert.Equal(DateTime.UnixEpoch.AddTicks(now / 100), clock.Now());
            lock (mu)
            {
                log.Add($"{now:D20}:{id}");
            }
            if (id % 7 == 0 && id < 1000)
            {
                ITimer t = Schedule(id + 1000, 3 * Duration.Millisecond);
                lock (mu)
                {
                    timers[id + 1000] = t;
                }
            }
        });

        string Flush()
        {
            lock (mu)
            {
                log.Sort(StringComparer.Ordinal);
                var out_ = log.Select(l =>
                {
                    string[] p = l.Split(':', 2);
                    return $"{p[1]}@{L(p[0])}";
                }).ToList();
                log.Clear();
                return out_.Count == 0 ? "-" : string.Join(",", out_);
            }
        }

        string Now() => $"{clock.NowNanoseconds()} {clock.NowMonotonic().Sub(default).Nanoseconds()}";

        Replay("tcpipext", "faketime.txt", 1000, new()
        {
            ["clock"] = f =>
            {
                // Go starts each script with a fresh log. Let the previous
                // clock's immediate timers finish before dropping its log.
                clock.RunImmediatelyScheduledJobs();
                Flush();
                clock = ManualClock.NewManualClock();
                timers.Clear();
                return Now();
            },
            ["after"] = f =>
            {
                ITimer t = Schedule(L(f[1]), new Duration(L(f[2])));
                lock (mu)
                {
                    timers[L(f[1])] = t;
                }
                return "ok";
            },
            ["stop"] = f => B(timers[L(f[1])]!.Stop()),
            ["reset"] = f =>
            {
                timers[L(f[1])]!.Reset(new Duration(L(f[2])));
                return "ok";
            },
            ["advance"] = f =>
            {
                clock.Advance(new Duration(L(f[1])));
                return $"{Flush()} {Now()}";
            },
        });
    }

    [Fact]
    public void NullClockNeverMoves()
    {
        var c = new NullClock();
        Assert.Equal(DateTime.MinValue, c.Now());
        Assert.Equal(default, c.NowMonotonic());
        bool fired = false;
        ITimer t = c.AfterFunc(Duration.Zero, () => fired = true);
        t.Reset(Duration.Second);
        Assert.True(t.Stop());
        Assert.False(fired);
    }

    [Fact]
    public void Misc()
    {
        Replay("tcpipext", "misc.txt", 500, new()
        {
            ["dstate"] = f =>
            {
                try
                {
                    return ((DatagramEndpointState)L(f[1])).String();
                }
                catch (InvalidOperationException e)
                {
                    return "panic " + e.Message;
                }
            },
            ["ts"] = f =>
            {
                TSOffset o = TSOffset.NewTSOffset((uint)L(f[1]));
                MonotonicTime now = default(MonotonicTime).Add(new Duration(L(f[2])));
                uint ecr = (uint)L(f[3]);
                return $"{o.TSVal(now)} {o.Elapsed(now, ecr).Nanoseconds()}";
            },
            ["sw"] = f =>
            {
                byte[] buf = new byte[L(f[1])];
                long limit = L(f[2]);
                var sw = new SliceWriter(buf);
                var lw = new LimitedWriter { W = sw, N = limit };
                IWriter w = limit >= 0 ? lw : sw;
                var outs = new List<string>();
                foreach (string spec in f[3].Split(','))
                {
                    Errno err = w.Write(Unhex(spec), out int n);
                    string e = err == Errno.NOERRNO ? "nil" : err == GoErr.ShortWrite ? Q("short write") : err.ToString();
                    outs.Add($"{n}:{e}:{sw.Remaining.Length}:{lw.N}");
                }
                return $"{string.Join(",", outs)} {Hx(buf)}";
            },
        });
    }
}
