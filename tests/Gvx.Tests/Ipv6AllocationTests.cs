// Allocation tests for the IPv6 hot paths: the receive path, the write path
// with and without fragmentation, and reassembly. The limits are the bytes
// Go allocates per operation in oracle/bench_ipv6_test.go.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv6;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public class Ipv6AllocationTests
{
    private static readonly Address Local = Address.AddrFrom16([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    private static readonly Address Remote = Address.AddrFrom16([0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]);

    private static byte[] Datagram(int fragOff, bool more, bool frag, int n)
    {
        int fragLen = frag ? H.IPv6FragmentHeaderSize : 0;
        byte[] b = new byte[H.IPv6MinimumSize + fragLen + n];
        new IPv6(b).Encode(new IPv6Fields
        {
            PayloadLength = (ushort)(fragLen + n),
            TransportProtocol = frag ? (TransportProtocolNumber)H.IPv6FragmentHeader : IpTestTransport.Proto6,
            HopLimit = 64,
            SrcAddr = Remote,
            DstAddr = Local,
        });
        if (frag)
        {
            Span<byte> fh = b.AsSpan(H.IPv6MinimumSize, 8);
            fh[0] = (byte)IpTestTransport.Proto6;
            BinaryPrimitives.WriteUInt16BigEndian(fh[2..], (ushort)(fragOff / 8 << 3));
            if (more)
            {
                fh[3] |= 1;
            }
            BinaryPrimitives.WriteUInt32BigEndian(fh[4..], 9);
        }
        if (fragOff == 0)
        {
            b[H.IPv6MinimumSize + fragLen + 3] = 80;
        }
        return b;
    }

    [Fact]
    public void HotPathsDoNotAllocateMoreThanGo()
    {
        var s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv6.NewProtocol],
            TransportProtocols = [_ => new IpTestTransport([], IpTestTransport.Proto6)],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMixSource(7),
            SecureRNG = new IpTestReader(8),
        });
        var link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        Assert.Null(s.CreateNIC((NICID)1, link));
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv6ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 64) }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 64).Subnet(), NIC = (NICID)1 }]);
        var ep = new IpNullEndpoint();
        Assert.Null(s.RegisterTransportEndpoint([H.IPv6ProtocolNumber], IpTestTransport.Proto6, new TransportEndpointID(80, default, 0, default), ep, default, 0));
        Assert.Null(s.FindRoute(0, default, Remote, H.IPv6ProtocolNumber, false, out StackRoute? rt));
        byte[] small = new byte[100];
        byte[] big = new byte[3000];
        byte[] frame = Datagram(0, false, false, 44);
        byte[] f1 = Datagram(0, true, true, 512);
        byte[] f2 = Datagram(512, false, true, 512);

        void Write(byte[] data)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(data) });
            rt.WritePacket(new NetworkHeaderParams { Protocol = IpTestTransport.Proto6, TTL = 64 }, pkt);
            pkt.DecRef();
        }

        void Deliver(byte[] f)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(f) });
            link.Disp!.DeliverNetworkPacket(H.IPv6ProtocolNumber, pkt);
            pkt.DecRef();
        }

        long writeSmall = Alloc.Min(() => Write(small));
        long writeBig = Alloc.Min(() => Write(big));
        long receive = Alloc.Min(() => Deliver(frame));
        long reassemble = Alloc.Min(() =>
        {
            Deliver(f1);
            Deliver(f2);
        });
        // Go (BenchmarkIpv6*): 9 B for a small write, 59 B for a fragmented
        // write, 161 B for a receive, 735 B for a two-fragment reassembly.
        string all = $"write small: {writeSmall} B, write fragmented: {writeBig} B, receive: {receive} B, reassemble: {reassemble} B";
        Assert.True(writeSmall == 0, all);
        Assert.True(writeBig == 0, all);
        Assert.True(receive <= 161, all);
        Assert.True(reassemble <= 735, all);
        Assert.True(ep.N > 0);
        Assert.True(link.N > 0);
        rt!.Release();
        s.Destroy();
    }
}
