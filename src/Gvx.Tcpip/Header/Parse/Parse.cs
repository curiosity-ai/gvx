// Port of pkg/tcpip/header/parse/parse.go: parses network and transport
// headers into a packet buffer. Pending: IPv6, which waits for the ipv6
// protocol.

using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Header.Parse;

/// <summary>Header parsing into packet buffers (package parse).</summary>
public static class Parse
{
    /// <summary>Consumes an ARP header into the network header.</summary>
    public static bool ARP(PacketBuffer pkt)
    {
        bool ok = pkt.NetworkHeader().Consume(Header.ARPSize, out _);
        if (ok)
        {
            pkt.NetworkProtocolNumber = Header.ARPProtocolNumber;
        }
        return ok;
    }

    /// <summary>Consumes an IPv4 header and caps the data at the total length.</summary>
    public static bool IPv4(PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(Header.IPv4MinimumSize, out Span<byte> hdr))
        {
            return false;
        }
        int headerLen = new IPv4(hdr).HeaderLength();
        if (headerLen < Header.IPv4MinimumSize)
        {
            headerLen = Header.IPv4MinimumSize;
        }
        if (!pkt.NetworkHeader().Consume(headerLen, out hdr))
        {
            return false;
        }
        int length = new IPv4(hdr).TotalLength() - hdr.Length;
        if (length < 0)
        {
            return false;
        }
        pkt.NetworkProtocolNumber = Header.IPv4ProtocolNumber;
        pkt.Data().CapLength(length);
        return true;
    }

    /// <summary>Consumes a UDP header and caps the data at the UDP length.</summary>
    public static bool UDP(PacketBuffer pkt)
    {
        if (!pkt.TransportHeader().Consume(Header.UDPMinimumSize, out Span<byte> hdr))
        {
            return false;
        }
        pkt.TransportProtocolNumber = Header.UDPProtocolNumber;
        int length = new UDP(hdr).Length() - Header.UDPMinimumSize;
        if (length < 0 || length > pkt.Data().Size())
        {
            return false;
        }
        pkt.Data().CapLength(length);
        return true;
    }

    /// <summary>Consumes a TCP header with its options when the data offset fits.</summary>
    public static bool TCP(PacketBuffer pkt)
    {
        int hdrLen = Header.TCPMinimumSize;
        if (!pkt.Data().PullUp(hdrLen, out Span<byte> hdr))
        {
            return false;
        }
        int offset = new TCP(hdr).DataOffset();
        if (offset > Header.TCPMinimumSize && offset <= pkt.Data().Size())
        {
            hdrLen = offset;
        }
        bool ok = pkt.TransportHeader().Consume(hdrLen, out _);
        pkt.TransportProtocolNumber = Header.TCPProtocolNumber;
        return ok;
    }

    /// <summary>Consumes an ICMPv4 header.</summary>
    public static bool ICMPv4(PacketBuffer pkt)
    {
        if (pkt.TransportHeader().Consume(Header.ICMPv4MinimumSize, out _))
        {
            pkt.TransportProtocolNumber = Header.ICMPv4ProtocolNumber;
            return true;
        }
        return false;
    }

    /// <summary>Consumes an ICMPv6 header; NDP and MLD messages go whole into the transport header.</summary>
    public static bool ICMPv6(PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(Header.ICMPv6MinimumSize, out Span<byte> hdr))
        {
            return false;
        }
        switch (new ICMPv6(hdr).Type())
        {
            case ICMPv6Type.ICMPv6RouterSolicit or ICMPv6Type.ICMPv6RouterAdvert or ICMPv6Type.ICMPv6NeighborSolicit
                or ICMPv6Type.ICMPv6NeighborAdvert or ICMPv6Type.ICMPv6RedirectMsg or ICMPv6Type.ICMPv6MulticastListenerQuery
                or ICMPv6Type.ICMPv6MulticastListenerReport or ICMPv6Type.ICMPv6MulticastListenerV2Report
                or ICMPv6Type.ICMPv6MulticastListenerDone:
                int size = pkt.Data().Size();
                if (!pkt.TransportHeader().Consume(size, out _))
                {
                    throw new InvalidOperationException($"expected to consume the full data of size = {size} bytes into transport header");
                }
                break;
            default:
                if (!pkt.TransportHeader().Consume(Header.ICMPv6MinimumSize, out _))
                {
                    throw new InvalidOperationException($"expected to consume {Header.ICMPv6MinimumSize} bytes");
                }
                break;
        }
        pkt.TransportProtocolNumber = Header.ICMPv6ProtocolNumber;
        return true;
    }
}
