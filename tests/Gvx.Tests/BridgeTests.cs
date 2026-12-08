// Differential tests for the bridge of pkg/tcpip/stack (bridge.go,
// bridge_forward_xplat.go, bridge_netfilter_xplat.go). They replay
// tests/golden/bridge/bridge.txt from oracle/golden_bridge.go on a C# stack
// built like the oracle's and compare every frame each link writes, every
// datagram the bridge's UDP endpoints read, and the FDB port of each host.

using System.Globalization;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Arp;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Waiter;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using EthernetLink = Gvx.Tcpip.Link.Ethernet.Ethernet;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tests;

public class BridgeTests
{
    private const int BridgeNIC = 1;
    private const int RouterNIC = 2;
    private const int PortNIC0 = 10;
    private const int Ports = 4;
    private const ushort UdpPort = 8080;

    private static LinkAddress Mac(params byte[] b) => new(b);

    private static readonly LinkAddress[] Macs =
    [
        Mac(2, 0, 0, 0, 2, 0), Mac(2, 0, 0, 0, 2, 1), Mac(2, 0, 0, 0, 2, 2), Mac(2, 0, 0, 0, 2, 3),
        Mac(2, 0, 0, 0, 0, 1),
        Mac(2, 0, 0, 0, 1, 0), Mac(2, 0, 0, 0, 1, 1), Mac(2, 0, 0, 0, 1, 2), Mac(2, 0, 0, 0, 1, 3),
        Mac(0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
        Mac(1, 0, 0x5e, 0, 0, 1), Mac(0x33, 0x33, 0, 0, 0, 1),
    ];

    private static readonly LinkAddress RemoteMac = Mac(2, 0, 0, 0, 0, 0x55);
    private static readonly LinkAddress RouterMac = Mac(2, 0, 0, 0, 0, 0x90);

    internal static Address V6(ushort prefix, byte last)
    {
        var b = new byte[16];
        b[0] = (byte)(prefix >> 8);
        b[1] = (byte)prefix;
        b[15] = last;
        return Address.AddrFrom16(b);
    }

    private static readonly Address[][] Ips =
    [
        [Address.AddrFrom4(10, 0, 0, 1), Address.AddrFrom4(10, 0, 0, 2), Address.AddrFrom4(10, 0, 0, 3), Address.AddrFrom4(10, 0, 0, 100), Address.AddrFrom4(10, 9, 0, 5), Address.AddrFrom4(10, 0, 0, 255)],
        [V6(0xfd00, 1), V6(0xfd00, 2), V6(0xfd00, 3), V6(0xfd00, 100), V6(0xfd09, 5)],
    ];

    private static readonly Address[] RouterIps = [Address.AddrFrom4(10, 9, 0, 1), V6(0xfd09, 1)];

    internal static NetworkProtocolNumber Proto(int v6) => v6 == 1 ? H.IPv6ProtocolNumber : H.IPv4ProtocolNumber;

    private sealed class World
    {
        public StackT S = null!;
        public BridgeEndpoint Br = null!;
        public readonly Dictionary<NICID, ChannelEP> Links = [];
        public readonly List<NICID> Nics = [];
        public readonly IEndpoint[] Eps = new IEndpoint[2];
    }

    private static void Check(Error? e) => Assert.Null(e);

    private static World NewWorld(ulong seed)
    {
        var w = new World();
        w.S = StackT.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Arp.NewProtocol, Ipv4.NewProtocol, Ipv6.NewProtocol],
            TransportProtocols = [Udp.NewProtocol],
            Clock = Gvx.Tcpip.Faketime.ManualClock.NewManualClock(),
            RandSource = new SplitMixSource(seed),
            SecureRNG = new IpTestReader(seed + 1000),
        });
        w.Br = BridgeEndpoint.NewBridgeEndpoint(1500);
        w.Br.SetLinkAddress(Macs[4]);
        Check(w.S.CreateNICWithOptions((NICID)BridgeNIC, w.Br, new NICOptions { Name = "br0" }));
        for (int i = 0; i < Ports; i++)
        {
            var id = (NICID)(PortNIC0 + i);
            ChannelEP l = Gvx.Tcpip.Link.Channel.Channel.New(64, 1500, Macs[5 + i]);
            w.Links[id] = l;
            w.Nics.Add(id);
            Check(w.S.CreateNICWithOptions(id, EthernetLink.New(l), new NICOptions { Name = $"port{i}" }));
            if (i < 3)
            {
                Check(w.S.SetNICCoordinator(id, (NICID)BridgeNIC));
            }
        }
        ChannelEP rl = Gvx.Tcpip.Link.Channel.Channel.New(64, 1500, RouterMac);
        w.Links[(NICID)RouterNIC] = rl;
        w.Nics.Insert(0, (NICID)RouterNIC);
        Check(w.S.CreateNICWithOptions((NICID)RouterNIC, EthernetLink.New(rl), new NICOptions { Name = "eth9" }));
        for (int v6 = 0; v6 < 2; v6++)
        {
            int pl = v6 == 1 ? 64 : 24;
            foreach ((int nic, Address addr) in new[] { (BridgeNIC, Ips[v6][0]), (RouterNIC, RouterIps[v6]) })
            {
                Check(w.S.AddProtocolAddress((NICID)nic, new ProtocolAddress { Protocol = Proto(v6), AddressWithPrefix = new AddressWithPrefix(addr, pl) }, default));
            }
            foreach ((int nic, Address addr, LinkAddress mac) in new[] { (BridgeNIC, Ips[v6][1], Macs[0]), (BridgeNIC, Ips[v6][2], Macs[1]), (BridgeNIC, Ips[v6][3], Macs[2]), (RouterNIC, Ips[v6][4], RemoteMac) })
            {
                Check(w.S.AddStaticNeighbor((NICID)nic, Proto(v6), addr, mac));
            }
            Check(w.S.SetForwardingDefaultAndAllNICs(Proto(v6), true));
        }
        w.S.SetRouteTable(
        [
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[0][0], 24).Subnet(), NIC = (NICID)BridgeNIC },
            new TcpipRoute { Destination = new AddressWithPrefix(RouterIps[0], 24).Subnet(), NIC = (NICID)RouterNIC },
            new TcpipRoute { Destination = new AddressWithPrefix(Ips[1][0], 64).Subnet(), NIC = (NICID)BridgeNIC },
            new TcpipRoute { Destination = new AddressWithPrefix(RouterIps[1], 64).Subnet(), NIC = (NICID)RouterNIC },
        ]);
        for (int v6 = 0; v6 < 2; v6++)
        {
            Check(w.S.NewEndpoint(Udp.ProtocolNumber, Proto(v6), new Queue(), out IEndpoint? ep));
            if (v6 == 1)
            {
                ep!.SocketOptions().SetV6Only(true);
            }
            Check(ep!.Bind(new FullAddress { Port = UdpPort }));
            w.Eps[v6] = ep;
        }
        return w;
    }

    internal static byte[] Payload(int n)
    {
        var b = new byte[n];
        for (int i = 0; i < n; i++)
        {
            b[i] = (byte)(i * 7 + n);
        }
        return b;
    }

    internal static byte[] IPPacket(int v6, string kind, Address src, Address dst, ushort sport, ushort dport, byte[] payload, bool bad)
    {
        byte[] l4;
        TransportProtocolNumber proto;
        if (kind == "udp")
        {
            proto = H.UDPProtocolNumber;
            l4 = new byte[H.UDPMinimumSize + payload.Length];
            var u = new UDP(l4);
            u.Encode(new UDPFields { SrcPort = sport, DstPort = dport, Length = (ushort)l4.Length });
            payload.CopyTo(l4.AsSpan(H.UDPMinimumSize));
            ushort xsum = H.PseudoHeaderChecksum(proto, src, dst, (ushort)l4.Length);
            u.SetChecksum((ushort)~Xsum.Calculate(l4, xsum));
        }
        else if (v6 == 1)
        {
            proto = H.ICMPv6ProtocolNumber;
            l4 = new byte[H.ICMPv6EchoMinimumSize + payload.Length];
            var h = new ICMPv6(l4);
            h.SetType(ICMPv6Type.ICMPv6EchoRequest);
            h.SetIdent(sport);
            h.SetSequence(dport);
            payload.CopyTo(l4.AsSpan(H.ICMPv6EchoMinimumSize));
            h.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams { Header = h, Src = src, Dst = dst }));
        }
        else
        {
            proto = H.ICMPv4ProtocolNumber;
            l4 = new byte[H.ICMPv4MinimumSize + payload.Length];
            var h = new ICMPv4(l4);
            h.SetType(ICMPv4Type.ICMPv4Echo);
            h.SetIdent(sport);
            h.SetSequence(dport);
            payload.CopyTo(l4.AsSpan(H.ICMPv4MinimumSize));
            h.SetChecksum((ushort)~Xsum.Calculate(l4, 0));
        }
        if (v6 == 1)
        {
            var b6 = new byte[H.IPv6MinimumSize + l4.Length];
            new IPv6(b6).Encode(new IPv6Fields { PayloadLength = (ushort)l4.Length, TransportProtocol = proto, HopLimit = 64, SrcAddr = src, DstAddr = dst });
            l4.CopyTo(b6.AsSpan(H.IPv6MinimumSize));
            return b6;
        }
        var b = new byte[H.IPv4MinimumSize + l4.Length];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, Protocol = (byte)proto, TTL = 64, SrcAddr = src, DstAddr = dst });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        if (bad)
        {
            ip.SetChecksum((ushort)(ip.Checksum() ^ 0x100));
        }
        l4.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    private static byte[] Frame(LinkAddress src, LinkAddress dst, NetworkProtocolNumber typ, ReadOnlySpan<byte> body)
    {
        var f = new byte[H.EthernetMinimumSize + body.Length];
        new Ethernet(f).Encode(new EthernetFields { SrcAddr = src, DstAddr = dst, Type = typ });
        body.CopyTo(f.AsSpan(H.EthernetMinimumSize));
        return f;
    }

    private static byte[] ArpRequest(LinkAddress src, Address srcIP, Address dstIP)
    {
        var b = new byte[H.ARPSize];
        var h = new ARP(b);
        h.SetIPv4OverEthernet();
        h.SetOp(ARPOp.ARPRequest);
        src.AsSpan().CopyTo(h.HardwareAddressSender());
        srcIP.AsSlice().CopyTo(h.ProtocolAddressSender());
        dstIP.AsSlice().CopyTo(h.ProtocolAddressTarget());
        return b;
    }

    private static void Inject(World w, NICID id, byte[] frame)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        w.Links[id].InjectInbound(0, pkt);
        pkt.DecRef();
    }

    private static string Bool(bool b) => b ? "true" : "false";

    private static string Exec(World w, string[] f)
    {
        int A(int i) => int.Parse(f[i], CultureInfo.InvariantCulture);
        switch (f[0])
        {
            case "frame":
            {
                int port = A(1), v6 = A(5);
                LinkAddress src = Macs[A(2)], dst = Macs[A(3)];
                Address sip = Ips[v6][A(6)], dip = Ips[v6][A(7)];
                byte[] payload = Payload(A(9));
                byte[] frame = f[4] switch
                {
                    "udp" or "icmp" or "bad" => Frame(src, dst, Proto(v6), IPPacket(v6, f[4] == "bad" ? "udp" : f[4], sip, dip, 40000, (ushort)A(8), payload, f[4] == "bad")),
                    "arp" => Frame(src, dst, H.ARPProtocolNumber, ArpRequest(src, Ips[0][A(6)], Ips[0][A(7)])),
                    "short" => Frame(src, dst, Proto(v6), payload.AsSpan(0, Math.Min(payload.Length, 10))),
                    _ => throw new InvalidOperationException(f[4]),
                };
                Inject(w, (NICID)(PortNIC0 + port), frame);
                return "ok";
            }
            case "remote":
            {
                int v6 = A(1);
                byte[] body = IPPacket(v6, "udp", Ips[v6][4], Ips[v6][A(2)], (ushort)A(3), (ushort)A(4), Payload(A(5)), false);
                Inject(w, (NICID)RouterNIC, Frame(RemoteMac, RouterMac, Proto(v6), body));
                return "ok";
            }
            case "send":
            {
                int v6 = A(1);
                int n = A(4);
                Error? err = w.Eps[v6].Write(new TcpTestPayload(n, (byte)n), new WriteOptions { To = new FullAddress { Addr = Ips[v6][A(2)], Port = (ushort)A(3) } }, out long written);
                return $"{written} {TcpTests.ErrName(err)}";
            }
            case "flags":
            {
                var id = (NICID)(PortNIC0 + A(1));
                Error? err = w.S.SetBridgePortFlags(id, f[2] == "1", f[3] == "1", f[4] == "1", f[5] == "1", out bool changed);
                bool ok = w.S.BridgePortFlags(id, out bool iso, out bool hp);
                return $"{Bool(changed)} {TcpTests.ErrName(err)} {Bool(iso)}/{Bool(hp)}/{Bool(ok)}";
            }
            case "mac":
                return TcpTests.ErrName(w.S.SetNICAddress((NICID)(PortNIC0 + A(1)), Macs[A(2)]));
            case "attach":
            {
                Error? err = w.S.EnsureNICCoordinator((NICID)(PortNIC0 + A(1)), (NICID)BridgeNIC, out bool changed);
                return $"{Bool(changed)} {TcpTests.ErrName(err)}";
            }
            case "detach":
            {
                Error? err = w.S.ClearNICCoordinator((NICID)(PortNIC0 + A(1)), out bool changed);
                return $"{Bool(changed)} {TcpTests.ErrName(err)}";
            }
            case "nf":
                w.S.SetBridgeNetfilter(Proto(A(1)), f[2] == "1");
                return $"{Bool(w.S.BridgeNetfilter(H.IPv4ProtocolNumber))}/{Bool(w.S.BridgeNetfilter(H.IPv6ProtocolNumber))}";
            case "table":
            {
                bool v6 = A(1) == 1;
                w.S.IPTables().ForceReplaceTable((TableID)A(3), IptTest.ParseTable(f[4], v6, []), v6);
                return "ok";
            }
            case "validate":
            {
                Error? err = w.S.ValidateCoordinatorTarget((NICID)BridgeNIC, out bool isBridge);
                Error? err2 = w.S.ValidateNICCoordinator((NICID)(PortNIC0 + A(1)), (NICID)BridgeNIC, out bool isBridge2);
                return $"{Bool(isBridge)} {TcpTests.ErrName(err)} {Bool(isBridge2)} {TcpTests.ErrName(err2)}";
            }
            case "rmbridge":
                return TcpTests.ErrName(w.S.RemoveNIC((NICID)BridgeNIC));
            default:
                throw new InvalidOperationException("unknown op " + f[0]);
        }
    }

    private static List<string> Effects(World w)
    {
        var lines = new List<string>();
        foreach (NICID id in w.Nics)
        {
            while (w.Links[id].Read() is { } pkt)
            {
                Gvx.View v = pkt.ToView();
                lines.Add($" out {(int)id} {Convert.ToHexStringLower(v.AsSlice())}");
                v.Release();
                pkt.DecRef();
            }
        }
        for (int v6 = 0; v6 < 2; v6++)
        {
            while (true)
            {
                var sink = new TcpTestSink();
                if (w.Eps[v6].Read(sink, new ReadOptions { NeedRemoteAddr = true }, out ReadResult res) is not null)
                {
                    break;
                }
                lines.Add($" rx{v6} {Convert.ToHexStringLower(sink.Bytes.ToArray())} {res.RemoteAddr.Addr}:{res.RemoteAddr.Port}");
            }
        }
        var fdb = new List<string>();
        for (int i = 0; i < 4; i++)
        {
            LinkAddress a = w.Br.FindFDBEntry(Macs[i]).PortLinkAddress();
            fdb.Add(a.Length == 0 ? "" : a.ToString());
        }
        lines.Add(" fdb " + string.Join(",", fdb));
        return lines;
    }

    /// <summary>Forwarding a unicast or flooded frame allocates nothing (BenchmarkBridgeForward*).</summary>
    [Fact]
    public void ForwardDoesNotAllocate()
    {
        StackT s = StackT.New(new Gvx.Tcpip.Stack.Options());
        BridgeEndpoint br = BridgeEndpoint.NewBridgeEndpoint(1500);
        br.SetLinkAddress(Macs[4]);
        Check(s.CreateNIC((NICID)BridgeNIC, br));
        var links = new ChannelEP[3];
        for (int i = 0; i < links.Length; i++)
        {
            var id = (NICID)(PortNIC0 + i);
            links[i] = Gvx.Tcpip.Link.Channel.Channel.New(64, 1500, Macs[5 + i]);
            Check(s.CreateNIC(id, EthernetLink.New(links[i])));
            Check(s.SetNICCoordinator(id, (NICID)BridgeNIC));
        }
        byte[] body = new byte[64];
        byte[] uni = Frame(Macs[0], Macs[1], H.IPv4ProtocolNumber, body);
        byte[] flood = Frame(Macs[0], Macs[3], H.IPv4ProtocolNumber, body);
        PacketBuffer learn = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(Frame(Macs[1], Macs[0], H.IPv4ProtocolNumber, body)) });
        links[1].InjectInbound(0, learn);
        learn.DecRef();
        foreach (ChannelEP l in links)
        {
            l.Drain();
        }
        void Send(byte[] frame)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
            links[0].InjectInbound(0, pkt);
            pkt.DecRef();
        }
        long uniBytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                Send(uni);
                links[1].Read()!.DecRef();
            }
        });
        long floodBytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                Send(flood);
                links[1].Read()!.DecRef();
                links[2].Read()!.DecRef();
            }
        });
        s.Close();
        s.Wait();
        Assert.Equal(0, uniBytes);
        Assert.Equal(0, floodBytes);
    }

    [Fact]
    public void Golden()
    {
        using var reader = new StreamReader(Gvx.Tests.Golden.PathOf("bridge", "bridge.txt"));
        string? line = reader.ReadLine();
        int scenarios = 0;
        while (line is not null)
        {
            Assert.StartsWith("scenario ", line);
            ulong seed = ulong.Parse(line["scenario ".Length..], CultureInfo.InvariantCulture);
            World w = NewWorld(seed);
            line = reader.ReadLine();
            try
            {
                while (line is not null && line.StartsWith("op ", StringComparison.Ordinal))
                {
                    string op = line[3..];
                    var expected = new List<string>();
                    line = reader.ReadLine();
                    while (line is not null && line.StartsWith(' '))
                    {
                        expected.Add(line);
                        line = reader.ReadLine();
                    }
                    var actual = new List<string> { " = " + Exec(w, op.Split(' ')) };
                    actual.AddRange(Effects(w));
                    Assert.True(expected.SequenceEqual(actual), $"scenario {seed} op {op}\nexpected:\n{string.Join("\n", expected)}\nactual:\n{string.Join("\n", actual)}");
                }
                Assert.Equal("end", line);
                line = reader.ReadLine();
            }
            finally
            {
                foreach (IEndpoint ep in w.Eps)
                {
                    ep.Close();
                }
                w.S.Close();
                w.S.Wait();
            }
            scenarios++;
        }
        Assert.Equal(10, scenarios);
    }
}
