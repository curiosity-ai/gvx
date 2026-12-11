// Port of pkg/tcpip/link/ethernet/ethernet.go.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Link.Ethernet;

/// <summary>A link endpoint that adds and removes ethernet headers (ethernet.Endpoint).</summary>
public sealed class Endpoint : Nested.Endpoint
{
    private bool _networkMTU;

    /// <summary>Whether the MTU is the network MTU (Go: networkMTU), for checkpoints.</summary>
    internal bool NetworkMTU => _networkMTU;

    private Endpoint()
    {
    }

    /// <summary>Wraps ep (New).</summary>
    internal static Endpoint Create(ILinkEndpoint ep, bool networkMTU)
    {
        var e = new Endpoint { _networkMTU = networkMTU };
        e.Init(ep, e);
        return e;
    }

    /// <summary>The child's link address, or the unspecified ethernet address (LinkAddress).</summary>
    public override LinkAddress LinkAddress()
    {
        LinkAddress l = base.LinkAddress();
        return l.Length != 0 ? l : H.UnspecifiedEthernetAddress;
    }

    /// <summary>The child's MTU less the ethernet header, unless the child reports a network MTU (MTU).</summary>
    public override uint MTU()
    {
        uint mtu = base.MTU();
        if (_networkMTU)
        {
            return mtu;
        }
        return mtu > H.EthernetMinimumSize ? mtu - H.EthernetMinimumSize : 0;
    }

    /// <summary>Strips the ethernet header, sets the packet type, and delivers (DeliverNetworkPacket).</summary>
    public override void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        if (!ParseHeader(pkt))
        {
            return;
        }
        var eth = new Header.Ethernet(pkt.LinkHeader().Slice());
        LinkAddress dst = eth.DestinationAddress();
        if (dst == H.EthernetBroadcastAddress)
        {
            pkt.PktType = PacketType.PacketBroadcast;
        }
        else if (H.IsMulticastEthernetAddress(dst))
        {
            pkt.PktType = PacketType.PacketMulticast;
        }
        else if (dst == LinkAddress())
        {
            pkt.PktType = PacketType.PacketHost;
        }
        else
        {
            pkt.PktType = PacketType.PacketOtherHost;
        }
        base.DeliverNetworkPacket(eth.Type(), pkt);
    }

    /// <summary>The child's capabilities, needing resolution unless it loops back (Capabilities).</summary>
    public override LinkEndpointCapabilities Capabilities()
    {
        LinkEndpointCapabilities c = base.Capabilities();
        if ((c & LinkEndpointCapabilities.CapabilityLoopback) == 0)
        {
            c |= LinkEndpointCapabilities.CapabilityResolutionRequired;
        }
        return c;
    }

    public override ushort MaxHeaderLength() => (ushort)(H.EthernetMinimumSize + base.MaxHeaderLength());

    public override ARPHardwareType ARPHardwareType()
    {
        ARPHardwareType a = base.ARPHardwareType();
        return a != Header.ARPHardwareType.ARPHardwareNone ? a : Header.ARPHardwareType.ARPHardwareEther;
    }

    /// <summary>Pushes an ethernet header for the egress route (AddHeader).</summary>
    public override void AddHeader(PacketBuffer pkt)
    {
        var eth = new Header.Ethernet(pkt.LinkHeader().Push(H.EthernetMinimumSize));
        eth.Encode(new EthernetFields
        {
            SrcAddr = pkt.EgressRoute.LocalLinkAddress,
            DstAddr = pkt.EgressRoute.RemoteLinkAddress,
            Type = pkt.NetworkProtocolNumber,
        });
    }

    /// <summary>Consumes the ethernet header (ParseHeader).</summary>
    public override bool ParseHeader(PacketBuffer pkt) => pkt.LinkHeader().Consume(H.EthernetMinimumSize, out _);
}

/// <summary>Functions of package ethernet.</summary>
public static class Ethernet
{
    /// <summary>Wraps ep (New).</summary>
    public static Endpoint New(ILinkEndpoint ep) => Endpoint.Create(ep, false);

    /// <summary>Wraps ep, whose MTU already excludes the ethernet header (NewWithNetworkMTU).</summary>
    public static Endpoint NewWithNetworkMTU(ILinkEndpoint ep) => Endpoint.Create(ep, true);
}
