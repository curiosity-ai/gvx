// C# twins of oracle/bench_udp_test.go: a connected UDP send, a UDP receive
// (deliver and read), and an ICMP echo request and reply.
using BenchmarkDotNet.Attributes;
using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Icmp;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpipRoute = Gvx.Tcpip.Route;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Benchmarks;

/// <summary>A payloader that can be reset to new bytes (bytes.Reader).</summary>
internal sealed class ResetPayloader : IPayloader
{
    private byte[] _data = [];
    private int _off;

    public void Reset(byte[] data)
    {
        _data = data;
        _off = 0;
    }

    public long Len() => _data.Length - _off;

    public Errno Read(Span<byte> p, out int n)
    {
        if (_off >= _data.Length)
        {
            n = 0;
            return GoErr.EOF;
        }
        n = Math.Min(p.Length, _data.Length - _off);
        _data.AsSpan(_off, n).CopyTo(p);
        _off += n;
        return Errno.NOERRNO;
    }
}

/// <summary>A writer into a fixed buffer that can be reset (tcpip.SliceWriter).</summary>
internal sealed class ResetSliceWriter(byte[] buf) : IWriter
{
    private int _off;

    public void Reset() => _off = 0;

    public Errno Write(ReadOnlySpan<byte> b, out int n)
    {
        n = Math.Min(buf.Length - _off, b.Length);
        b[..n].CopyTo(buf.AsSpan(_off));
        _off += n;
        return n != b.Length ? GoErr.ShortWrite : Errno.NOERRNO;
    }
}

[Config(typeof(PortConfig))]
public class UdpBench
{
    private static readonly Address Local = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address Remote = Address.AddrFrom4(10, 0, 0, 2);

    private Stack _s = null!;
    private IpNullLink _link = null!;
    private IEndpoint _udp = null!;
    private IEndpoint _icmp = null!;
    private readonly ResetPayloader _payloader = new();
    private readonly ResetSliceWriter _writer = new(new byte[2048]);
    private byte[] _data = [];
    private byte[] _frame = [];
    private byte[] _req = [];
    private byte[] _reply = [];

    private static byte[] IPv4Packet(Address src, Address dst, TransportProtocolNumber proto, ReadOnlySpan<byte> payload)
    {
        byte[] b = new byte[H.IPv4MinimumSize + payload.Length];
        var h = new IPv4(b);
        h.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, TTL = 64, Protocol = (byte)proto, SrcAddr = src, DstAddr = dst });
        h.SetChecksum((ushort)~h.CalculateChecksum());
        payload.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    /// <summary>A UDP datagram with a valid checksum (udpPacket).</summary>
    private static byte[] UdpFrame(ushort sport, ushort dport, ReadOnlySpan<byte> data)
    {
        byte[] u = new byte[H.UDPMinimumSize + data.Length];
        data.CopyTo(u.AsSpan(H.UDPMinimumSize));
        var h = new UDP(u);
        h.Encode(new UDPFields { SrcPort = sport, DstPort = dport, Length = (ushort)u.Length });
        ushort xsum = H.PseudoHeaderChecksum(H.UDPProtocolNumber, Remote, Local, (ushort)u.Length);
        xsum = Xsum.Calculate(u, xsum);
        if (xsum != 0xffff)
        {
            xsum = (ushort)~xsum;
        }
        h.SetChecksum(xsum);
        return IPv4Packet(Remote, Local, H.UDPProtocolNumber, u);
    }

    private IEndpoint NewEndpoint(TransportProtocolNumber proto, ushort port)
    {
        Error? err = _s.NewEndpoint(proto, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? ep);
        err ??= ep!.Bind(new FullAddress { Addr = Local, Port = port });
        err ??= ep!.Connect(new FullAddress { Addr = Remote, Port = 53 });
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
        return ep!;
    }

    [GlobalSetup]
    public void Setup()
    {
        _s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [Udp.NewProtocol, Icmp.NewProtocol4],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMix(7),
            SecureRNG = new IpBenchReader(8),
        });
        _link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        _s.CreateNIC((NICID)1, _link);
        _s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 24) }, default);
        _s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 24).Subnet(), NIC = (NICID)1 }]);
        _udp = NewEndpoint(Udp.ProtocolNumber, 4000);
        _icmp = NewEndpoint(Icmp.ProtocolNumber4, 77);
        _data = Ipv4Bench.Payload(64);
        _frame = UdpFrame(53, 4000, _data);
        byte[] body = Ipv4Bench.Payload(56);
        _req = [(byte)ICMPv4Type.ICMPv4Echo, 0, 0, 0, 0, 0, 0, 1, .. body];
        byte[] reply = [(byte)ICMPv4Type.ICMPv4EchoReply, 0, 0, 0, 0, 77, 0, 1, .. body];
        Xsum.Put(reply.AsSpan(2), (ushort)~Xsum.Calculate(reply, 0));
        _reply = IPv4Packet(Remote, Local, H.ICMPv4ProtocolNumber, reply);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _udp.Close();
        _icmp.Close();
        _s.Destroy();
    }

    private void Send(IEndpoint ep, byte[] data)
    {
        _payloader.Reset(data);
        if (ep.Write(_payloader, default, out _) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    private void DeliverRead(IEndpoint ep, byte[] frame)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(frame) });
        _link.Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
        pkt.DecRef();
        _writer.Reset();
        if (ep.Read(_writer, new ReadOptions { NeedRemoteAddr = true }, out _) is { } err)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    [Benchmark(Description = "UdpSend/Small")]
    public void UdpSend() => Send(_udp, _data);

    [Benchmark(Description = "UdpReceive/DeliverRead")]
    public void UdpReceive() => DeliverRead(_udp, _frame);

    [Benchmark(Description = "IcmpEcho/Request")]
    public void IcmpRequest() => Send(_icmp, _req);

    [Benchmark(Description = "IcmpEcho/Reply")]
    public void IcmpReply() => DeliverRead(_icmp, _reply);
}
