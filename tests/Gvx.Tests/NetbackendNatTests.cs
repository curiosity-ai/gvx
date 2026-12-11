// Unit and allocation tests for the NAT data path of pkg/netbackend that
// the golden replays do not pin: the UDP relay pump, the activity clock,
// the session table's eviction order, and auto-publish discovery of
// iptables DNAT rules.

using System.Net;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using NetStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tests;

public sealed class NetbackendNatTests
{
    /// <summary>A datagram source that yields count datagrams, then reports a closed connection.</summary>
    private sealed class CountingConn : INetConn
    {
        public int Left;
        public int Written;

        public EndPoint? RemoteEndPoint => null;

        public GoError? Read(Span<byte> b, out int n)
        {
            if (Left == 0)
            {
                n = 0;
                return NetConns.ErrClosed;
            }
            Left--;
            b[0] = 1;
            n = 64;
            return null;
        }

        public GoError? Write(ReadOnlySpan<byte> b, out int n)
        {
            Written++;
            n = b.Length;
            return null;
        }

        public GoError? Close() => null;

        public GoError? CloseWrite() => NetConns.ErrUnsupported;

        public GoError? SetReadDeadline(DateTime t) => null;

        public GoError? SetWriteDeadline(DateTime t) => null;
    }

    [Fact]
    public void PumpDatagramsAllocatesNothingPerDatagram()
    {
        var src = new CountingConn();
        var dst = new CountingConn();
        var clock = new ActivityClock();
        var sender = new DatagramSender(GoContext.Background, clock, null, BandwidthDirection.TX, dst);
        Func<byte[], int, GoError?> send = sender.Send;
        long idle = 30_000_000_000;
        long one = Alloc.Min(() =>
        {
            src.Left = 1;
            UdpRelay.PumpDatagrams(src, send, clock, idle);
        });
        long many = Alloc.Min(() =>
        {
            src.Left = 1025;
            UdpRelay.PumpDatagrams(src, send, clock, idle);
        });
        Assert.Equal(0, many - one);
        Assert.True(dst.Written > 1025);
    }

    [Fact]
    public void ActivityClockAllocatesNothing()
    {
        var clock = new ActivityClock();
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                clock.BeginSend();
                _ = clock.Deadline(1_000_000_000);
                clock.FinishSend(true);
                _ = clock.Expire(1_000_000_000);
                _ = clock.LastActivity();
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void ActivityClockExpiresOnlyWhenIdle()
    {
        var clock = new ActivityClock();
        Assert.False(clock.Expire(long.MaxValue));
        Assert.True(clock.BeginSend());
        // An in-flight send keeps the session alive whatever the idle time.
        Assert.False(clock.Expire(0));
        clock.FinishSend(false);
        Assert.True(clock.Expire(0));
        Assert.False(clock.BeginSend());
    }

    [Fact]
    public void SessionTableEvictsTheOldestIdleSession()
    {
        var table = new UdpSessionTable(2);
        var a = new UdpSession(new CountingConn(), new CountingConn(), new ActivityClock());
        Thread.Sleep(2);
        var b = new UdpSession(new CountingConn(), new CountingConn(), new ActivityClock());
        table.Add(a);
        table.Add(b);
        // a has a send in flight, so b goes first even though a is older.
        Assert.True(a.Clock.BeginSend());
        var c = new UdpSession(new CountingConn(), new CountingConn(), new ActivityClock());
        table.Add(c);
        Assert.Equal(2, table.Len());
        Assert.False(b.Clock.BeginSend());
        a.Clock.FinishSend(true);
        Thread.Sleep(2);
        c.Clock.BeginSend();
        c.Clock.FinishSend(true);
        // Now a is the least recently active session.
        table.Add(new UdpSession(new CountingConn(), new CountingConn(), new ActivityClock()));
        Assert.False(a.Clock.BeginSend());
        Assert.True(c.Clock.BeginSend());
    }

    private sealed class PortMatcher(ushort start, ushort end, bool inverted) : IMatcher, IDestinationPortRangeMatcher
    {
        public string Name => "fake";

        public (ushort Start, ushort End, bool Inverted) DestinationPortRange() => (start, end, inverted);

        public bool Match(Hook hook, PacketBuffer pkt, string inputInterfaceName, string outputInterfaceName, out bool hotdrop)
        {
            hotdrop = false;
            return true;
        }
    }

    [Fact]
    public void DiscoverFindsDNATPortsAndListeners()
    {
        Assert.Null(NatForwarder.NewNATStack(new NATConfig
        {
            DialContext = (GoContext _, string _, string _, out INetConn? c) =>
            {
                c = null;
                return new GoError("no host network");
            },
            DNSServers = ["192.0.2.53:53"],
        }, out NetStack? s, out NatForwarder? nf));
        try
        {
            IPTables it = s!.IPTables();
            Table nat = it.GetTable(TableID.NATID, false);
            Rule Dnat(TransportProtocolNumber proto, Address dst, Address mask, bool invert, IMatcher m)
            {
                var f = IPHeaderFilter.EmptyFilter4();
                f.CheckProtocol = true;
                f.Protocol = proto;
                f.Dst = dst;
                f.DstMask = mask;
                f.DstInvert = invert;
                return new Rule { Filter = f, Matchers = [m], Target = new DNATTarget { Addr = Address.AddrFrom4(10, 0, 2, 15), Port = 80, NetworkProtocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber } };
            }
            Address any = Address.AddrFrom4(0, 0, 0, 0);
            Address full = Address.AddrFrom4(255, 255, 255, 255);
            var rules = new List<Rule>
            {
                Dnat(Gvx.Tcpip.Header.Header.TCPProtocolNumber, any, any, false, new PortMatcher(8443, 8443, false)),
                Dnat(Gvx.Tcpip.Header.Header.UDPProtocolNumber, Address.AddrFrom4(127, 0, 0, 1), full, false, new PortMatcher(5300, 5300, false)),
                // A range, an inverted match, and an inverted destination are skipped.
                Dnat(Gvx.Tcpip.Header.Header.TCPProtocolNumber, any, any, false, new PortMatcher(9000, 9001, false)),
                Dnat(Gvx.Tcpip.Header.Header.TCPProtocolNumber, any, any, false, new PortMatcher(9100, 9100, true)),
                Dnat(Gvx.Tcpip.Header.Header.TCPProtocolNumber, Address.AddrFrom4(10, 0, 2, 15), full, true, new PortMatcher(9200, 9200, false)),
            };
            rules.AddRange(nat.Rules ?? []);
            nat.Rules = [.. rules];
            it.ReplaceTable(TableID.NATID, nat, false);
            using Gvx.Tcpip.Adapters.Gonet.TcpListener ln = Gvx.Tcpip.Adapters.Gonet.Gonet.ListenTCP(s, new FullAddress { Addr = Address.AddrFrom4(127, 0, 0, 1), Port = 7070 }, Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber);
            Dictionary<DynPortKey, string> got = PortForwarder.DiscoverGuestPublishedPorts(s);
            Assert.Equal("10.0.2.15", got[new DynPortKey("tcp", 8443)]);
            Assert.Equal("127.0.0.1", got[new DynPortKey("udp", 5300)]);
            Assert.Equal("127.0.0.1", got[new DynPortKey("tcp", 7070)]);
            Assert.Equal(3, got.Count);
        }
        finally
        {
            nf!.Close();
            s!.Close();
        }
    }
}
