// Port of pkg/tcpip/network/internal/ip/reject_with_reset.go: the TCP reset
// that the iptables REJECT target sends for IPv4 and IPv6.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using StackT = Gvx.Tcpip.Stack.Stack;
using View = Gvx.View;

namespace Gvx.Tcpip.Network.Internal.Ip;

/// <summary>Package-level functions of network/internal/ip.</summary>
public static class Ip
{
    // ipv6FragmentOffset returns the fragment offset of the IPv6 packet, if
    // it has a fragment extension header.
    private static bool Ipv6FragmentOffset(PacketBuffer pkt, IPv6 ipHdr, out ushort offset)
    {
        offset = 0;
        if (!H.IsExtensionHeader(ipHdr.NextHeader()))
        {
            return false;
        }
        Span<byte> netHeader = pkt.NetworkHeader().Slice();
        if (netHeader.Length <= H.IPv6MinimumSize)
        {
            return false;
        }
        IPv6PayloadIterator it = H.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)ipHdr.NextHeader(), Gvx.Buffer.MakeWithData(netHeader[H.IPv6MinimumSize..]));
        try
        {
            while (true)
            {
                if (it.Next(out IPv6PayloadHeader? extHdr, out bool done) is not null || done)
                {
                    break;
                }
                if (extHdr is IPv6FragmentExtHdr frag)
                {
                    offset = frag.FragmentOffset();
                    frag.Release();
                    return true;
                }
                extHdr?.Release();
            }
        }
        finally
        {
            it.Release();
        }
        return false;
    }

    // buildResetPayloadV4 builds an IPv4 and TCP reset packet.
    private static View BuildResetPayloadV4(byte ttl, Address src, Address dst, TCP tcpHdr, uint seq, uint ack, TCPFlags flags)
    {
        const int totalHdrLen = H.IPv4MinimumSize + H.TCPMinimumSize;
        View v = View.NewSize(totalHdrLen);
        Span<byte> buf = v.AsSlice();
        new IPv4(buf[..H.IPv4MinimumSize]).Encode(new IPv4Fields
        {
            TotalLength = totalHdrLen,
            TTL = ttl,
            Protocol = (byte)H.TCPProtocolNumber,
            TOS = StackT.DefaultTOS,
            Flags = H.IPv4FlagDontFragment,
            // Flip source and destination addresses.
            SrcAddr = dst,
            DstAddr = src,
        });
        FinishTCP(buf[H.IPv4MinimumSize..], src, dst, tcpHdr, seq, ack, flags);
        return v;
    }

    // buildResetPayloadV6 builds an IPv6 and TCP reset packet.
    private static View BuildResetPayloadV6(byte hopLimit, Address src, Address dst, TCP tcpHdr, uint seq, uint ack, TCPFlags flags)
    {
        const int totalHdrLen = H.IPv6MinimumSize + H.TCPMinimumSize;
        View v = View.NewSize(totalHdrLen);
        Span<byte> buf = v.AsSlice();
        new IPv6(buf[..H.IPv6MinimumSize]).Encode(new IPv6Fields
        {
            PayloadLength = H.TCPMinimumSize,
            TransportProtocol = H.TCPProtocolNumber,
            HopLimit = hopLimit,
            // Flip source and destination addresses.
            SrcAddr = dst,
            DstAddr = src,
        });
        FinishTCP(buf[H.IPv6MinimumSize..], src, dst, tcpHdr, seq, ack, flags);
        return v;
    }

    private static void FinishTCP(Span<byte> b, Address src, Address dst, TCP tcpHdr, uint seq, uint ack, TCPFlags flags)
    {
        var rst = new TCP(b);
        rst.Encode(new TCPFields
        {
            SrcPort = tcpHdr.DestinationPort(),
            DstPort = tcpHdr.SourcePort(),
            SeqNum = seq,
            AckNum = ack,
            DataOffset = H.TCPMinimumSize,
            Flags = flags,
        });
        ushort xsum = H.PseudoHeaderChecksum(H.TCPProtocolNumber, dst, src, H.TCPMinimumSize);
        rst.SetChecksum(0);
        rst.SetChecksum((ushort)~rst.CalculateChecksum(xsum));
    }

    // tcpHeaderOf returns the TCP header of pkt, pulling it up from the
    // payload when the transport header was not parsed, or an empty span.
    private static Span<byte> TcpHeaderOf(PacketBuffer pkt)
    {
        Span<byte> transportHdr = pkt.TransportHeader().Slice();
        if (transportHdr.Length >= H.TCPMinimumSize)
        {
            return transportHdr;
        }
        if (transportHdr.Length != 0)
        {
            return default;
        }
        // In the case of fragmented TCP packets, the TCP header may not be
        // parsed. Pull it up from the payload.
        if (!pkt.Data().PullUp(H.TCPMinimumSize, out Span<byte> b))
        {
            return default;
        }
        int hdrLen = new TCP(b).DataOffset();
        if (hdrLen < H.TCPMinimumSize || pkt.Data().Size() < hdrLen)
        {
            return default;
        }
        if (!pkt.Data().Consume(hdrLen, out Span<byte> tcpHdr))
        {
            return default;
        }
        pkt.TransportProtocolNumber = H.TCPProtocolNumber;
        return tcpHdr;
    }

    /// <summary>
    /// Sends a TCP reset in response to pkt (RejectWithTCPReset). Ref:
    /// net/ipv[4|6]/netfilter/nf_reject_ipv[4|6].c:nf_send_reset[6]().
    /// </summary>
    public static Error? RejectWithTCPReset(PacketBuffer pkt, NetworkProtocolNumber netProto, StackT stk, Hook hook)
    {
        Address src, dst;
        bool isFragment;
        if (netProto == H.IPv4ProtocolNumber)
        {
            Span<byte> nh = pkt.NetworkHeader().Slice();
            if (nh.Length < H.IPv4MinimumSize)
            {
                return null;
            }
            var ipHdr = new IPv4(nh);
            if (ipHdr.Protocol() != (byte)H.TCPProtocolNumber || ipHdr.FragmentOffset() != 0)
            {
                return null;
            }
            isFragment = ipHdr.More();
            src = ipHdr.SourceAddress();
            dst = ipHdr.DestinationAddress();
            if (H.IsV4MulticastAddress(dst) || H.IsV4MulticastAddress(src) || pkt.NetworkPacketInfo.LocalAddressBroadcast ||
                pkt.PktType == PacketType.PacketBroadcast || pkt.PktType == PacketType.PacketMulticast ||
                src == H.IPv4Any || dst == H.IPv4Any)
            {
                return null;
            }
        }
        else if (netProto == H.IPv6ProtocolNumber)
        {
            Span<byte> nh = pkt.NetworkHeader().Slice();
            if (nh.Length < H.IPv6MinimumSize)
            {
                return null;
            }
            var ipHdr = new IPv6(nh);
            bool ok = Ipv6FragmentOffset(pkt, ipHdr, out ushort fragOffset);
            if (ok && fragOffset != 0)
            {
                return null;
            }
            isFragment = ok;
            src = ipHdr.SourceAddress();
            dst = ipHdr.DestinationAddress();
            if (H.IsV6MulticastAddress(src) || H.IsV6MulticastAddress(dst) || H.IsV4MappedAddress(src) || H.IsV4MappedAddress(dst) ||
                src == H.IPv6Any || dst == H.IPv6Any || pkt.PktType == PacketType.PacketBroadcast || pkt.PktType == PacketType.PacketMulticast)
            {
                return null;
            }
        }
        else
        {
            return null;
        }

        Span<byte> hdr = TcpHeaderOf(pkt);
        if (hdr.IsEmpty)
        {
            return null;
        }
        var tcpHdr = new TCP(hdr);
        // No RST for RST as this will cause a loop.
        if (tcpHdr.Flags().Contains(H.TCPFlagRst))
        {
            return null;
        }
        // Check checksum integrity only for non-fragmented packets: there is
        // no refragmentation before REJECT.
        if (!isFragment && !pkt.RXChecksumValidated && hook != Hook.Output &&
            !tcpHdr.IsChecksumValid(src, dst, pkt.Data().Checksum(), (ushort)pkt.Data().Size()))
        {
            return null;
        }
        // A packet that was not delivered locally does not give the source
        // address of the response: the stack does not own its destination.
        Address localAddr = hook != Hook.Input ? default : dst;
        Error? err = stk.FindRoute(0, localAddr, src, netProto, false, out Stack.Route? route);
        if (err is not null)
        {
            return err;
        }
        try
        {
            byte ttl = route!.DefaultTTL();
            uint seq = 0;
            uint ack = 0;
            uint payloadLen = (uint)pkt.Data().Size();
            TCPFlags flags = H.TCPFlagRst;
            if ((tcpHdr.Flags() & H.TCPFlagAck).Value != 0)
            {
                seq = tcpHdr.AckNumber();
            }
            else
            {
                flags |= H.TCPFlagAck;
                ack = tcpHdr.SequenceNumber() + payloadLen;
                if ((tcpHdr.Flags() & H.TCPFlagSyn).Value != 0)
                {
                    ack++;
                }
                if ((tcpHdr.Flags() & H.TCPFlagFin).Value != 0)
                {
                    ack++;
                }
            }
            View v = netProto == H.IPv4ProtocolNumber
                ? BuildResetPayloadV4(ttl, src, dst, tcpHdr, seq, ack, flags)
                : BuildResetPayloadV6(ttl, src, dst, tcpHdr, seq, ack, flags);
            PacketBuffer rstPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = route.MaxHeaderLength(),
                Payload = Gvx.Buffer.MakeWithView(v),
            });
            rstPkt.TransportProtocolNumber = H.TCPProtocolNumber;
            try
            {
                // TODO: b/521536712 - Add support for mark propagation.
                return route.WriteHeaderIncludedPacket(rstPkt);
            }
            finally
            {
                rstPkt.DecRef();
            }
        }
        finally
        {
            route!.Release();
        }
    }
}
