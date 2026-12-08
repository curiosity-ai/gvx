// C# twins of oracle/bench_natrelay_test.go: a datagram from the private
// pipe to a relay-owned UDP endpoint (no admission), and a datagram the
// private stack forwards through a meter that admits at once.
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Benchmarks;

/// <summary>A private NAT stack with a pipe NIC and an uplink NIC (nrlBench).</summary>
public sealed class NatRelayBenchWorld
{
    private sealed class DiscardLink : ILinkEndpoint
    {
        public INetworkDispatcher? Disp;

        public uint MTU() => 1500;

        public void SetMTU(uint mtu)
        {
        }

        public ushort MaxHeaderLength() => 0;

        public LinkAddress LinkAddress() => default;

        public void SetLinkAddress(LinkAddress addr)
        {
        }

        public LinkEndpointCapabilities Capabilities() => 0;

        public void Attach(INetworkDispatcher? dispatcher) => Disp = dispatcher;

        public bool IsAttached() => Disp is not null;

        public void Wait()
        {
        }

        public ARPHardwareType ARPHardwareType() => Gvx.Tcpip.Header.ARPHardwareType.ARPHardwareNone;

        public void AddHeader(PacketBuffer pkt)
        {
        }

        public bool ParseHeader(PacketBuffer pkt) => true;

        public void Close()
        {
        }

        public void SetOnCloseAction(Action? action)
        {
        }

        public Error? WritePackets(PacketBufferList pkts, out long n)
        {
            n = pkts.Len();
            return null;
        }
    }

    /// <summary>Admits every packet at once (nrlNowMeter).</summary>
    private sealed class NowMeter : INATPacketMeter
    {
        public bool Enabled() => true;

        public void Enqueue(PacketBuffer pkt, long bytes, Action<PacketBuffer> deliver, Action? release)
        {
            deliver(pkt);
            release?.Invoke();
        }

        public bool Allows(PacketBuffer pkt) => true;

        public bool Run(Action deliver)
        {
            deliver();
            return true;
        }
    }

    public sealed class Discard : IWriter
    {
        public Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Errno.NOERRNO;
        }
    }

    private static readonly Address Stack1 = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address Guest = Address.AddrFrom4(10, 0, 0, 2);
    private static readonly Address Away = Address.AddrFrom4(8, 8, 8, 8);
    private static readonly Address Uplink = Address.AddrFrom4(192, 168, 1, 1);

    private readonly DiscardLink _pipe = new();
    private readonly NATPacketInput _input;
    public readonly IEndpoint Ep;
    public readonly byte[] Local;
    public readonly byte[] Remote;
    public readonly Discard Sink = new();

    public NatRelayBenchWorld()
    {
        StackT s = StackT.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [Udp.NewProtocol],
        });
        var relay = new NATRelayOwner();
        _input = NATPacketInput.NewNATPacketInput(new NowMeter(), relay);
        DiscardLink[] links = [_pipe, new DiscardLink()];
        Address[] addrs = [Stack1, Uplink];
        for (int i = 0; i < 2; i++)
        {
            Check(s.CreateNIC((NICID)(i + 1), links[i]));
            Check(s.AddProtocolAddress((NICID)(i + 1), new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(addrs[i], 24) }, default));
        }
        Check(s.SetForwardingDefaultAndAllNICs(H.IPv4ProtocolNumber, true));
        s.SetRouteTable(
        [
            new TcpipRoute { Destination = new AddressWithPrefix(Stack1, 24).Subnet(), NIC = (NICID)1 },
            new TcpipRoute { Destination = new AddressWithPrefix(H.IPv4Any, 0).Subnet(), NIC = (NICID)2 },
        ]);
        Check(s.NewEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? ep));
        ep!.SetOwner(relay);
        Check(ep.Bind(new FullAddress { Addr = Stack1, Port = 7000 }));
        Ep = ep;
        Local = UdpPacket(Guest, Stack1);
        Remote = UdpPacket(Guest, Away);
    }

    private static void Check(Error? e)
    {
        if (e is not null)
        {
            throw new InvalidOperationException(e.ToString());
        }
    }

    private static byte[] UdpPacket(Address src, Address dst)
    {
        var l4 = new byte[H.UDPMinimumSize + 64];
        var u = new UDP(l4);
        u.Encode(new UDPFields { SrcPort = 40000, DstPort = 7000, Length = (ushort)l4.Length });
        ushort xsum = H.PseudoHeaderChecksum(H.UDPProtocolNumber, src, dst, (ushort)l4.Length);
        u.SetChecksum((ushort)~Xsum.Calculate(l4, xsum));
        var b = new byte[H.IPv4MinimumSize + l4.Length];
        var ip = new IPv4(b);
        ip.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, Protocol = (byte)H.UDPProtocolNumber, TTL = 64, SrcAddr = src, DstAddr = dst });
        ip.SetChecksum((ushort)~ip.CalculateChecksum());
        l4.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    public void Inject(byte[] b)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(b) });
        pkt.Owner = _input;
        _pipe.Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
        pkt.DecRef();
    }
}

[Config(typeof(PortConfig))]
public class NatRelayBench
{
    private NatRelayBenchWorld _w = null!;

    [GlobalSetup]
    public void Setup() => _w = new NatRelayBenchWorld();

    [Benchmark]
    public void NATRelayUDPDeliver()
    {
        _w.Inject(_w.Local);
        if (_w.Ep.Read(_w.Sink, default, out _) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    [Benchmark]
    public void NATMeteredForward() => _w.Inject(_w.Remote);
}
