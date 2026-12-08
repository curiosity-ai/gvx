// Port of pkg/tcpip/link/packetsocket/packetsocket.go.

using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Link.PacketSocket;

/// <summary>A link endpoint that also delivers every packet to packet sockets (packetsocket.Endpoint).</summary>
public sealed class Endpoint : Nested.Endpoint
{
    private Endpoint()
    {
    }

    internal static Endpoint Create(ILinkEndpoint lower)
    {
        var e = new Endpoint();
        e.Init(lower, e);
        return e;
    }

    /// <summary>Delivers to packet sockets, then to the network layer (DeliverNetworkPacket).</summary>
    public override void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        base.DeliverLinkPacket(protocol, pkt);
        base.DeliverNetworkPacket(protocol, pkt);
    }

    /// <summary>Delivers outgoing packets to packet sockets, then writes them (WritePackets).</summary>
    public override Error? WritePackets(PacketBufferList pkts, out long n)
    {
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            base.DeliverLinkPacket(pkt.NetworkProtocolNumber, pkt);
        }
        return base.WritePackets(pkts, out n);
    }
}

/// <summary>Functions of package packetsocket.</summary>
public static class PacketSocket
{
    /// <summary>Wraps lower (New).</summary>
    public static ILinkEndpoint New(ILinkEndpoint lower) => Endpoint.Create(lower);
}
