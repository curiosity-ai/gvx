// Port of IPv6 in pkg/tcpip/header/parse/parse.go.

using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Header.Parse;

public static partial class Parse
{
    /// <summary>
    /// Consumes the IPv6 header and its extension headers up to the first
    /// fragment or transport header. Returns the transport protocol (0 after a
    /// fragment header) and the first non-atomic fragment's fields (IPv6).
    /// </summary>
    public static bool IPv6(PacketBuffer pkt, out TransportProtocolNumber proto, out uint fragID, out ushort fragOffset, out bool fragMore)
    {
        proto = 0;
        fragID = 0;
        fragOffset = 0;
        fragMore = false;
        if (!pkt.Data().PullUp(Header.IPv6MinimumSize, out Span<byte> hdr))
        {
            return false;
        }
        var ipHdr = new IPv6(hdr);
        byte nextHeader = ipHdr.NextHeader();

        // Drop bytes past the IPv6 payload, such as ethernet padding.
        pkt.Data().CapLength(Header.IPv6MinimumSize + ipHdr.PayloadLength());

        // Walk the extension headers to the transport header, or to the first
        // fragment header, whose payload cannot be parsed yet.
        Buffer dataBuf = pkt.Data().ToBuffer();
        dataBuf.TrimFront(Header.IPv6MinimumSize);
        long dataSize = dataBuf.Size;
        IPv6PayloadIterator it = Header.MakeIPv6PayloadIterator((IPv6ExtensionHeaderIdentifier)nextHeader, dataBuf);
        long extensionsSize = 0;
        try
        {
            while (true)
            {
                if (it.Next(out IPv6PayloadHeader? extHdr, out bool done) is not null)
                {
                    break;
                }
                if (done)
                {
                    extensionsSize = dataSize;
                    break;
                }
                if (extHdr is IPv6FragmentExtHdr frag)
                {
                    if (frag.IsAtomic())
                    {
                        // An atomic fragment is not a fragment; keep walking.
                        continue;
                    }
                    if (fragID == 0 && fragOffset == 0 && !fragMore)
                    {
                        fragID = frag.ID();
                        fragOffset = frag.FragmentOffset();
                        fragMore = frag.More();
                    }
                    IPv6RawPayloadHeader rawPayload = it.AsRawHeader(true);
                    extensionsSize = dataSize - rawPayload.Buf.Length;
                    rawPayload.Release();
                    frag.Release();
                    break;
                }
                if (extHdr is IPv6RawPayloadHeader raw)
                {
                    extensionsSize = dataSize - raw.Buf.Length;
                    proto = (TransportProtocolNumber)raw.Identifier;
                    raw.Release();
                    break;
                }
                extHdr!.Release();
            }
        }
        finally
        {
            it.Release();
        }

        int consume = Header.IPv6MinimumSize + (int)extensionsSize;
        if (!pkt.NetworkHeader().Consume(consume, out _))
        {
            throw new InvalidOperationException($"pkt.Data should have at least {consume} bytes, but only has {pkt.Data().Size()}.");
        }
        pkt.NetworkProtocolNumber = Header.IPv6ProtocolNumber;
        return true;
    }
}
