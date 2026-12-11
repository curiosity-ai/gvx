// Allocation tests for the IPv4 hot paths: the receive path, the write path
// with and without fragmentation, and reassembly.

using Gvx.Tcpip;
using Gvx.Tcpip.Faketime;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using StackRoute = Gvx.Tcpip.Stack.Route;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

/// <summary>A link that counts written packets (ip4NullLink).</summary>
internal sealed class IpNullLink(LinkAddress addr) : ILinkEndpoint
{
    public INetworkDispatcher? Disp;
    public long N;
    private uint _mtu = 1500;
    private LinkAddress _addr = addr;

    public uint MTU() => _mtu;

    public void SetMTU(uint mtu) => _mtu = mtu;

    public ushort MaxHeaderLength() => 0;

    public LinkAddress LinkAddress() => _addr;

    public void SetLinkAddress(LinkAddress addr) => _addr = addr;

    public LinkEndpointCapabilities Capabilities() => LinkEndpointCapabilities.CapabilityNone;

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
        N += pkts.Len();
        n = pkts.Len();
        return null;
    }
}

/// <summary>Counts delivered packets.</summary>
internal sealed class IpNullEndpoint : ITransportEndpoint
{
    public long N;

    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt) => N++;

    public void HandleError(ITransportError err, PacketBuffer pkt)
    {
    }

    public void Abort()
    {
    }

    public void Wait()
    {
    }
}

public class Ipv4AllocationTests
{
    private static readonly Address Local = Address.AddrFrom4(10, 0, 0, 1);
    private static readonly Address Remote = Address.AddrFrom4(10, 0, 0, 2);

    private static byte[] Datagram(ushort id, byte flags, ushort off, int n)
    {
        byte[] b = new byte[H.IPv4MinimumSize + n];
        var h = new IPv4(b);
        h.Encode(new IPv4Fields
        {
            TotalLength = (ushort)b.Length,
            ID = id,
            Flags = flags,
            FragmentOffset = off,
            TTL = 64,
            Protocol = (byte)IpTestTransport.Proto,
            SrcAddr = Remote,
            DstAddr = Local,
        });
        h.SetChecksum((ushort)~h.CalculateChecksum());
        b[H.IPv4MinimumSize + 3] = 80;
        return b;
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        var s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Ipv4.NewProtocol],
            TransportProtocols = [_ => new IpTestTransport([])],
            Clock = ManualClock.NewManualClock(),
            RandSource = new SplitMixSource(7),
            SecureRNG = new IpTestReader(8),
        });
        var link = new IpNullLink(new LinkAddress([2, 0, 0, 0, 0, 1]));
        Assert.Null(s.CreateNIC((NICID)1, link));
        Assert.Null(s.AddProtocolAddress((NICID)1, new ProtocolAddress { Protocol = H.IPv4ProtocolNumber, AddressWithPrefix = new AddressWithPrefix(Local, 24) }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(Local, 24).Subnet(), NIC = (NICID)1 }]);
        var ep = new IpNullEndpoint();
        Assert.Null(s.RegisterTransportEndpoint([H.IPv4ProtocolNumber], IpTestTransport.Proto, new TransportEndpointID(80, default, 0, default), ep, default, 0));
        Assert.Null(s.FindRoute(0, default, Remote, H.IPv4ProtocolNumber, false, out StackRoute? rt));
        byte[] small = new byte[100];
        byte[] big = new byte[3000];
        byte[] frame = Datagram(1, 0, 0, 44);
        byte[] f1 = Datagram(9, H.IPv4FlagMoreFragments, 0, 512);
        byte[] f2 = Datagram(9, 0, 512, 512);

        void Write(byte[] data)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = rt!.MaxHeaderLength(), Payload = Gvx.Buffer.MakeWithData(data) });
            rt.WritePacket(new NetworkHeaderParams { Protocol = IpTestTransport.Proto, TTL = 64 }, pkt);
            pkt.DecRef();
        }

        void Deliver(byte[] f)
        {
            PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(f) });
            link.Disp!.DeliverNetworkPacket(H.IPv4ProtocolNumber, pkt);
            pkt.DecRef();
        }

        Assert.Equal(0, Alloc.Min(() => Write(small)));
        Assert.Equal(0, Alloc.Min(() => Write(big)));
        Assert.Equal(0, Alloc.Min(() => Deliver(frame)));
        // Go allocates 366 bytes for a two-fragment reassembly
        // (BenchmarkIpv4Reassemble).
        Assert.InRange(Alloc.Min(() =>
        {
            Deliver(f1);
            Deliver(f2);
        }), 0, 366);
        Assert.True(ep.N > 0);
        Assert.True(link.N > 0);
        rt!.Release();
        s.Destroy();
    }
}
