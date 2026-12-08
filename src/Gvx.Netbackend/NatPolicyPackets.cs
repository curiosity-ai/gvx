// Port of pkg/netbackend/nat_policy_packets.go: the NAT policy flow of a
// packet, read from its wire bytes without copying unless a header spans
// two views.

using System.Buffers.Binary;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using static Gvx.Tcpip.Header.Header;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Netbackend;

/// <summary>Packet classification for the NAT policy (natPacketPolicyFlow).</summary>
public static class NatPolicyPackets
{
    [ThreadStatic]
    private static byte[]? s_scratch;

    // natPacketCursor: borrows the wire bytes of a view list.
    private struct Cursor
    {
        public View? View;
        public int Offset;
        public int Remaining;

        public void Skip(int n)
        {
            Remaining -= n;
            while (View is not null)
            {
                int left = View.Size - Offset;
                if (n < left)
                {
                    Offset += n;
                    return;
                }
                n -= left;
                View = View.Next;
                Offset = 0;
            }
        }

        // take: n bytes, or an empty span when fewer remain.
        public Span<byte> Take(int n, Span<byte> scratch, out bool ok)
        {
            ok = false;
            if (n > Remaining || View is null)
            {
                return default;
            }
            Span<byte> data = View.AsSlice()[Offset..];
            if (data.Length >= n)
            {
                Skip(n);
                ok = true;
                return data[..n];
            }
            for (int copied = 0; copied < n;)
            {
                if (View is null)
                {
                    return default;
                }
                int count = Math.Min(n - copied, View.AsSlice().Length - Offset);
                View.AsSlice().Slice(Offset, count).CopyTo(scratch[copied..]);
                Skip(count);
                copied += count;
            }
            ok = true;
            return scratch[..n];
        }
    }

    /// <summary>
    /// The policy flow of pkt in direction: addresses, protocol, and the
    /// service port when the first transport header is present
    /// (natPacketPolicyFlow). Reports false for a packet it cannot read.
    /// </summary>
    public static bool PacketPolicyFlow(PacketBuffer pkt, NATPolicyDirection direction, out NATPolicyFlow flow)
    {
        flow = default;
        (ViewList views, int start) = pkt.AsViewList();
        var c = new Cursor { View = views.Front, Remaining = pkt.Size() + start };
        c.Skip(start + pkt.LinkHeader().Slice().Length);

        var f = new NATPolicyFlow { Direction = direction };
        Span<byte> transportHeader = pkt.TransportHeader().Slice();
        bool parsed = direction == NATPolicyDirection.Egress && pkt.NATInput() is not null && transportHeader.Length != 0;
        Span<byte> scratch = s_scratch ??= new byte[IPv6MinimumSize];
        IpAddr src, dst;
        bool transport;
        int size = c.Remaining;
        switch (pkt.NetworkProtocolNumber)
        {
            case IPv4ProtocolNumber:
            {
                Span<byte> hb = c.Take(IPv4MinimumSize, scratch, out bool ok);
                if (!ok)
                {
                    return false;
                }
                var h = new IPv4(hb);
                if (!h.IsValid(size))
                {
                    return false;
                }
                src = IpAddr.From4(h.SourceAddress().AsSlice());
                dst = IpAddr.From4(h.DestinationAddress().AsSlice());
                c.Remaining = h.TotalLength() - IPv4MinimumSize;
                c.Skip(h.HeaderLength() - IPv4MinimumSize);
                f.Protocol = h.Protocol();
                transport = h.FragmentOffset() == 0;
                break;
            }
            case IPv6ProtocolNumber:
            {
                Span<byte> hb = c.Take(IPv6MinimumSize, scratch, out bool ok);
                if (!ok)
                {
                    return false;
                }
                var h = new IPv6(hb);
                if (!h.IsValid(size))
                {
                    return false;
                }
                src = IpAddr.From16(h.SourceAddress().AsSlice());
                dst = IpAddr.From16(h.DestinationAddress().AsSlice());
                if (parsed)
                {
                    f.Protocol = (byte)pkt.TransportProtocolNumber;
                    ServicePort(ref f, transportHeader);
                    transport = false;
                    break;
                }
                c.Remaining = h.PayloadLength();
                if (!IPv6Protocol(ref c, h.NextHeader(), scratch, out byte proto, out transport))
                {
                    return false;
                }
                f.Protocol = proto;
                break;
            }
            default:
                return false;
        }
        if (transport)
        {
            switch ((TransportProtocolNumber)f.Protocol)
            {
                case TCPProtocolNumber:
                    ServicePort(ref f, c.Take(TCPMinimumSize, scratch, out _));
                    break;
                case UDPProtocolNumber:
                    ServicePort(ref f, c.Take(UDPMinimumSize, scratch, out _));
                    break;
            }
        }
        f.Guest = src;
        f.Remote = dst;
        if (direction == NATPolicyDirection.Ingress)
        {
            f.Guest = dst;
            f.Remote = src;
        }
        flow = f;
        return true;
    }

    // natPacketServicePort.
    private static void ServicePort(ref NATPolicyFlow flow, ReadOnlySpan<byte> transport)
    {
        switch ((TransportProtocolNumber)flow.Protocol)
        {
            case TCPProtocolNumber:
                if (transport.Length < TCPMinimumSize || ((transport[12] >> 4) * 4) < TCPMinimumSize)
                {
                    return;
                }
                break;
            case UDPProtocolNumber:
                if (transport.Length < UDPMinimumSize || BinaryPrimitives.ReadUInt16BigEndian(transport[4..]) < UDPMinimumSize)
                {
                    return;
                }
                break;
            default:
                return;
        }
        flow.Port = BinaryPrimitives.ReadUInt16BigEndian(transport[2..]);
        flow.PortKnown = true;
    }

    private static bool IsExtension(byte next)
    {
        var id = (IPv6ExtensionHeaderIdentifier)next;
        return id == IPv6ExtensionHeaderIdentifier.IPv6ExperimentExtHdrIdentifier ||
            (id != IPv6ExtensionHeaderIdentifier.IPv6NoNextHeaderIdentifier && IsExtensionHeader(next));
    }

    // natIPv6PacketProtocol: walks at most 8 extension headers and 256 bytes.
    private static bool IPv6Protocol(ref Cursor c, byte next, Span<byte> scratch, out byte protocol, out bool transport)
    {
        const int maxExtensionBytes = 256;
        const int maxExtensionCount = 8;
        protocol = 0;
        transport = false;
        int walked = 0, count = 0;
        bool fragmented = false;
        while (IsExtension(next))
        {
            if (count == maxExtensionCount || walked >= maxExtensionBytes)
            {
                return false;
            }
            count++;
            var id = (IPv6ExtensionHeaderIdentifier)next;
            if (id == IPv6ExtensionHeaderIdentifier.IPv6FragmentExtHdrIdentifier)
            {
                ReadOnlySpan<byte> fh = c.Take(IPv6FragmentExtHdrLength, scratch, out bool ok);
                if (!ok || fragmented || fh[1] != 0 || (fh[3] & 6) != 0)
                {
                    return false;
                }
                fragmented = true;
                next = fh[0];
                if ((BinaryPrimitives.ReadUInt16BigEndian(fh[2..]) & ~7) != 0)
                {
                    protocol = IsExtension(next) ? (byte)0 : next;
                    return true;
                }
                walked += IPv6FragmentExtHdrLength;
                continue;
            }
            if ((id == IPv6ExtensionHeaderIdentifier.IPv6HopByHopOptionsExtHdrIdentifier && walked != 0) ||
                (id == IPv6ExtensionHeaderIdentifier.IPv6RoutingExtHdrIdentifier && fragmented))
            {
                return false;
            }
            ReadOnlySpan<byte> h = c.Take(2, scratch, out bool hok);
            if (!hok)
            {
                return false;
            }
            next = h[0];
            int length = (h[1] + 1) * 8;
            switch (id)
            {
                case IPv6ExtensionHeaderIdentifier.IPv6AuthenticationExtHdrIdentifier:
                    length = (h[1] + 2) * 4;
                    if (length < 12 || length % 8 != 0)
                    {
                        return false;
                    }
                    break;
                case IPv6ExtensionHeaderIdentifier.IPv6ExperimentExtHdrIdentifier:
                    if (h[1] != 0)
                    {
                        return false;
                    }
                    length = IPv6ExperimentHdrLength;
                    break;
            }
            if (length > maxExtensionBytes - walked || length - 2 > c.Remaining)
            {
                return false;
            }
            walked += length;
            c.Skip(length - 2);
        }
        protocol = next;
        transport = true;
        return true;
    }
}
