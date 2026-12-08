// C# twins of oracle/bench_ipv6_test.go: the IPv6 receive path, the write
// path with and without fragmentation, and reassembly.
using System.Buffers.Binary;
using BenchmarkDotNet.Attributes;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class Ipv6Bench
{
    internal static readonly Address Local = Address.AddrFrom16([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    internal static readonly Address Remote = Address.AddrFrom16([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);

    private Stack _s = null!;
    private IpNullLink _link = null!;
    private StackRoute _rt = null!;
    private byte[] _frame = [];
    private byte[] _small = [];
    private byte[] _large = [];
    private byte[] _first = [];
    private byte[] _second = [];

    /// <summary>A datagram from Remote to Local with an optional fragment header (ip6BenchDatagram).</summary>
    internal static byte[] Datagram(ReadOnlySpan<byte> frag, ReadOnlySpan<byte> payload)
    {
        int bodyLen = frag.Length + payload.Length;
        byte[] b = new byte[H.IPv6MinimumSize + bodyLen];
        new IPv6(b).Encode(new IPv6Fields
        {
            PayloadLength = (ushort)bodyLen,
            TransportProtocol = frag.Length != 0 ? (TransportProtocolNumber)H.IPv6FragmentHeader : IpBenchTransport.Proto6,
            HopLimit = 64,
            SrcAddr = Remote,
            DstAddr = Local,
        });
        frag.CopyTo(b.AsSpan(H.IPv6MinimumSize));
        payload.CopyTo(b.AsSpan(H.IPv6MinimumSize + frag.Length));
        return b;
    }

    /// <summary>A fragment header for the test transport (ip6BenchFragHeader).</summary>
    internal static byte[] FragHeader(int off, bool more, uint id)
    {
        byte[] fh = new byte[8];
        fh[0] = (byte)IpBenchTransport.Proto6;
        BinaryPrimitives.WriteUInt16BigEndian(fh.AsSpan(2), (ushort)(off / 8 << 3));
        if (more)
        {
            fh[3] |= 1;
        }
        BinaryPrimitives.WriteUInt32BigEndian(fh.AsSpan(4), id);
        return fh;
    }

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv6.NewProtocol],
            TransportProtocols = [_ => new IpBenchTransport(IpBenchTransport.Proto6)],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMix(7),
            SecureRNG = new IpBenchReader(8),
        });
        _link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        _s.CreateNIC((NICID)1, _link);
        _s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 64) }, default);
        _s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 64).Subnet(), NIC = (NICID)1 }]);
        _s.RegisterTransportEndpoint([H.IPv6ProtocolNumber], IpBenchTransport.Proto6, new TransportEndpointID(80, default, 0, default), new IpNullEndpoint(), default, 0);
        _s.FindRoute(0, default, Remote, H.IPv6ProtocolNumber, false, out StackRoute? rt);
        _rt = rt!;
        _frame = Datagram([], Ipv4Bench.Payload(44));
        _small = Ipv4Bench.Payload(100);
        _large = Ipv4Bench.Payload(3000);
        byte[] payload = Ipv4Bench.Payload(1024);
        _first = Datagram(FragHeader(0, true, 9), payload.AsSpan(0, 512));
        _second = Datagram(FragHeader(512, false, 9), payload.AsSpan(512));
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _rt.Release();
        _s.Destroy();
    }

    private void Deliver(byte[] frame)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        _link.Disp!.DeliverNetworkPacket(H.IPv6ProtocolNumber, pkt);
        pkt.DecRef();
    }

    private void Write(byte[] data)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = _rt.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(data) });
        if (_rt.WritePacket(new NetworkHeaderParams { Protocol = IpBenchTransport.Proto6, TTL = 64 }, pkt) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
        pkt.DecRef();
    }

    [Benchmark(Description = "Ipv6Receive/Deliver")]
    public void Receive() => Deliver(_frame);

    [Benchmark(Description = "Ipv6Write/Small")]
    public void WriteSmall() => Write(_small);

    [Benchmark(Description = "Ipv6Write/Fragment")]
    public void WriteFragment() => Write(_large);

    [Benchmark(Description = "Ipv6Reassemble/TwoFragments")]
    public void Reassemble()
    {
        Deliver(_first);
        Deliver(_second);
    }
}
