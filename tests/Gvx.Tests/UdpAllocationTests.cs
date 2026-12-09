// Allocation tests for the datagram transport hot paths (the twins of
// oracle/bench_udp_test.go), and unit tests for the stack's raw endpoint
// constructors.

using Gvx.Errors;
using Gvx.Io;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Icmp;
using Gvx.Tcpip.Transport.Raw;
using Gvx.Tcpip.Transport.Udp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpipRoute = Gvx.Tcpip.Route;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tests;

public class UdpAllocationTests
{
    private static readonly Address Local = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address Remote = Address.AddrFrom4(10, 0, 0, 2);

    private sealed class ResetPayloader : IPayloader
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

    private sealed class ResetWriter(byte[] buf) : IWriter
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

    private static byte[] IPv4Packet(TransportProtocolNumber proto, ReadOnlySpan<byte> payload)
    {
        byte[] b = new byte[H.IPv4MinimumSize + payload.Length];
        var h = new IPv4(b);
        h.Encode(new IPv4Fields { TotalLength = (ushort)b.Length, TTL = 64, Protocol = (byte)proto, SrcAddr = Remote, DstAddr = Local });
        h.SetChecksum((ushort)~h.CalculateChecksum());
        payload.CopyTo(b.AsSpan(H.IPv4MinimumSize));
        return b;
    }

    private static Stack NewStack(out IpNullLink link, IRawFactory? raw = null)
    {
        var s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [Udp.NewProtocol, Icmp.NewProtocol4],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMixSource(7),
            SecureRNG = new IpTestReader(8),
            RawFactory = raw,
        });
        link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        Assert.Null(s.CreateNIC((NICID)1, link));
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 24) }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 24).Subnet(), NIC = (NICID)1 }]);
        return s;
    }

    private static IEndpoint Connected(Stack s, TransportProtocolNumber proto, ushort port)
    {
        Assert.Null(s.NewEndpoint(proto, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? ep));
        Assert.Null(ep!.Bind(new FullAddress { Addr = Local, Port = port }));
        Assert.Null(ep.Connect(new FullAddress { Addr = Remote, Port = 53 }));
        return ep;
    }

    [Fact]
    public void HotPathsAllocateNoMoreThanGo()
    {
        Stack s = NewStack(out IpNullLink link);
        IEndpoint udp = Connected(s, Udp.ProtocolNumber, 4000);
        IEndpoint icmp = Connected(s, Icmp.ProtocolNumber4, 77);
        byte[] data = new byte[64];
        byte[] u = new byte[H.UDPMinimumSize + data.Length];
        new UDP(u).Encode(new UDPFields { SrcPort = 53, DstPort = 4000, Length = (ushort)u.Length });
        byte[] frame = IPv4Packet(H.UDPProtocolNumber, u);
        byte[] req = [8, 0, 0, 0, 0, 0, 0, 1, .. new byte[56]];
        byte[] reply = [0, 0, 0, 0, 0, 77, 0, 1, .. new byte[56]];
        Xsum.Put(reply.AsSpan(2), (ushort)~Xsum.Calculate(reply, 0));
        byte[] replyFrame = IPv4Packet(H.ICMPv4ProtocolNumber, reply);
        var p = new ResetPayloader();
        var wr = new ResetWriter(new byte[2048]);

        void Send(IEndpoint ep, byte[] d)
        {
            p.Reset(d);
            ep.Write(p, default, out _);
        }

        void DeliverRead(IEndpoint ep, byte[] f)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(f) });
            link.Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
            pkt.DecRef();
            wr.Reset();
            ep.Read(wr, new ReadOptions { NeedRemoteAddr = true }, out _);
        }

        // Go allocates 56 bytes per send (the send-buffer release closure and
        // the payload copy) and 336 and 224 bytes per receive
        // (BenchmarkUdpSend, BenchmarkUdpReceive, BenchmarkIcmpEcho).
        long sendUdp = Alloc.Min(() => Send(udp, data));
        long recvUdp = Alloc.Min(() => DeliverRead(udp, frame));
        long sendIcmp = Alloc.Min(() => Send(icmp, req));
        long recvIcmp = Alloc.Min(() => DeliverRead(icmp, replyFrame));
        Assert.True(sendUdp <= 56, $"udp send {sendUdp}");
        Assert.True(recvUdp <= 336, $"udp receive {recvUdp}");
        Assert.True(sendIcmp <= 56, $"icmp send {sendIcmp}");
        Assert.True(recvIcmp <= 224, $"icmp receive {recvIcmp}");
        Assert.True(link.N > 0);
        udp.Close();
        icmp.Close();
        s.Destroy();
    }

    [Fact]
    public void RawEndpointsNeedAFactory()
    {
        Stack s = NewStack(out _);
        Assert.IsType<ErrNotPermitted>(s.NewRawEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), true, out _));
        Assert.IsType<ErrNotPermitted>(s.NewPacketEndpoint(false, H.IPv4ProtocolNumber, new Queue(), out _));
        Assert.IsType<ErrUnknownProtocol>(s.NewEndpoint((TransportProtocolNumber)99, H.IPv4ProtocolNumber, new Queue(), out _));
        s.Destroy();

        s = NewStack(out _, new CreateOnlyFactory());
        Assert.Null(s.NewRawEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), false, out IEndpoint? noop));
        Assert.IsType<ErrNotPermitted>(noop!.Write(new BytesPayloader(new byte[4]), default, out _));
        Assert.IsType<ErrNotPermitted>(s.NewPacketEndpoint(true, H.IPv4ProtocolNumber, new Queue(), out _));
        s.Destroy();

        // The full factory builds transport/packet endpoints.
        s = NewStack(out _, new EndpointFactory());
        Assert.Null(s.NewPacketEndpoint(true, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? packet));
        Assert.IsType<Gvx.Tcpip.Transport.Packet.Endpoint>(packet);
        packet!.Close();
        Assert.Null(s.NewRawEndpoint(Udp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), true, out IEndpoint? raw));
        Assert.Null(raw!.GetLocalAddress(out FullAddress la));
        Assert.Equal(17, la.Port);
        raw.Close();
        s.Destroy();
    }
}
