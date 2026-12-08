// Port of pkg/tcpip/link/sniffer/sniffer.go and pcap.go.
//
// The log lines reproduce Go's fmt output, including %+v of the TCP option
// structs and %#v of stack.GSO. The pcap writer takes a Stream where Go takes
// an io.Writer; write errors propagate as exceptions, as Go panics.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using P = Gvx.Tcpip.Header.Parse.Parse;

namespace Gvx.Tcpip.Link.Sniffer;

/// <summary>The direction of a sniffed packet (sniffer.Direction).</summary>
public enum Direction : long
{
    DirectionSend,
    DirectionRecv,
}

/// <summary>A link endpoint that logs and optionally records every packet as pcap (sniffer.Endpoint).</summary>
public sealed class Endpoint : Nested.Endpoint
{
    private readonly Stream? _writer;
    private readonly uint _maxPCAPLen;
    private readonly string _logPrefix = "";

    private Endpoint(Stream? writer, uint maxPCAPLen, string logPrefix)
    {
        _writer = writer;
        _maxPCAPLen = maxPCAPLen;
        _logPrefix = logPrefix;
    }

    internal static Endpoint Create(ILinkEndpoint lower, Stream? writer, uint snapLen, string logPrefix)
    {
        var e = new Endpoint(writer, snapLen, logPrefix);
        e.Init(lower, e);
        return e;
    }

    /// <summary>Dumps, then delivers an inbound packet (DeliverNetworkPacket).</summary>
    public override void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        DumpPacket(Direction.DirectionRecv, protocol, pkt, null);
        base.DeliverNetworkPacket(protocol, pkt);
    }

    /// <summary>Logs the packet and writes its pcap record; ts null uses the current time (DumpPacket).</summary>
    public void DumpPacket(Direction dir, NetworkProtocolNumber protocol, PacketBuffer pkt, DateTimeOffset? ts)
    {
        if (Volatile.Read(ref Sniffer.LogPackets) == 1)
        {
            Sniffer.LogPacket(_logPrefix, dir, protocol, pkt);
        }
        if (_writer is not null)
        {
            byte[] b = Sniffer.MarshalPCAPPacket(ts ?? DateTimeOffset.UtcNow, pkt, (int)_maxPCAPLen);
            _writer.Write(b);
        }
    }

    /// <summary>Dumps, then writes outbound packets (WritePackets).</summary>
    public override Error? WritePackets(PacketBufferList pkts, out long n)
    {
        foreach (PacketBuffer pkt in pkts.AsSlice())
        {
            DumpPacket(Direction.DirectionSend, pkt.NetworkProtocolNumber, pkt, null);
        }
        return base.WritePackets(pkts, out n);
    }
}

/// <summary>Functions and variables of package sniffer.</summary>
public static class Sniffer
{
    /// <summary>1 when packets are logged (LogPackets). Change it with Volatile or Interlocked.</summary>
    public static uint LogPackets = 1;

    /// <summary>The name of the direction (Direction.String). Throws (Go panics) for other values.</summary>
    public static string String(this Direction dr) => dr switch
    {
        Direction.DirectionSend => "send",
        Direction.DirectionRecv => "recv",
        _ => throw new InvalidOperationException($"invalid Direction {(long)dr}"),
    };

    /// <summary>Wraps lower and logs its packets (New).</summary>
    public static Endpoint New(ILinkEndpoint lower) => NewWithPrefix(lower, "");

    /// <summary>Wraps lower and logs its packets with a prefix (NewWithPrefix).</summary>
    public static Endpoint NewWithPrefix(ILinkEndpoint lower, string logPrefix) => Endpoint.Create(lower, null, 0, logPrefix);

    /// <summary>Wraps lower, writes the pcap file header, and records every packet (NewWithWriter).</summary>
    public static Endpoint NewWithWriter(ILinkEndpoint lower, Stream writer, uint snapLen)
    {
        WritePCAPHeader(writer, snapLen);
        return Endpoint.Create(lower, writer, snapLen, "");
    }

    /// <summary>The offset of local time from UTC at year 0, in seconds (zoneOffset).</summary>
    private static int ZoneOffset() =>
        // .NET dates start at year 1; the local zone rules are the same this far back.
        (int)(ZoneOverride ?? TimeZoneInfo.Local).GetUtcOffset(new DateTime(1, 1, 1, 0, 0, 0, DateTimeKind.Unspecified)).TotalSeconds;

    /// <summary>Replaces time.Local for tests; the oracle pins time.Local to UTC.</summary>
    internal static TimeZoneInfo? ZoneOverride;

    /// <summary>Writes the 24-byte pcap file header (writePCAPHeader).</summary>
    internal static void WritePCAPHeader(Stream w, uint maxLen)
    {
        Span<byte> b = stackalloc byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(b, 0xa1b2c3d4);
        BinaryPrimitives.WriteUInt16LittleEndian(b[4..], 2);
        BinaryPrimitives.WriteUInt16LittleEndian(b[6..], 4);
        BinaryPrimitives.WriteInt32LittleEndian(b[8..], ZoneOffset());
        BinaryPrimitives.WriteUInt32LittleEndian(b[12..], 0);
        BinaryPrimitives.WriteUInt32LittleEndian(b[16..], maxLen);
        BinaryPrimitives.WriteUInt32LittleEndian(b[20..], 101); // LINKTYPE_RAW
        w.Write(b);
    }

    /// <summary>The pcap record of the packet from its network header (pcapPacket.MarshalBinary).</summary>
    internal static byte[] MarshalPCAPPacket(DateTimeOffset timestamp, PacketBuffer packet, int maxCaptureLen)
    {
        PacketBuffer pkt = TrimmedClone(packet);
        try
        {
            int packetSize = pkt.Size();
            int captureLen = Math.Min(maxCaptureLen, packetSize);
            byte[] b = new byte[16 + captureLen];
            long unixNs = (timestamp.UtcTicks - DateTimeOffset.UnixEpoch.UtcTicks) * 100;
            long sec = Math.DivRem(unixNs, 1_000_000_000L, out long nsec);
            if (nsec < 0)
            {
                sec--;
                nsec += 1_000_000_000L;
            }
            BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)sec);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(4), (uint)(nsec / 1000));
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(8), (uint)captureLen);
            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(12), (uint)packetSize);
            int off = 16;
            foreach (ArraySegment<byte> v in pkt.AsSlices())
            {
                if (captureLen == 0)
                {
                    break;
                }
                int n = Math.Min(v.Count, captureLen);
                v.AsSpan(0, n).CopyTo(b.AsSpan(off));
                off += n;
                captureLen -= n;
            }
            return b;
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>A packet with the bytes from the network header on (trimmedClone).</summary>
    private static PacketBuffer TrimmedClone(PacketBuffer pkt) =>
        PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Stack.Stack.BufferSince(pkt.NetworkHeader()) });

    private static string ICMPv4TypeName(ICMPv4Type t) => t switch
    {
        ICMPv4Type.ICMPv4EchoReply => "echo reply",
        ICMPv4Type.ICMPv4DstUnreachable => "destination unreachable",
        ICMPv4Type.ICMPv4SrcQuench => "source quench",
        ICMPv4Type.ICMPv4Redirect => "redirect",
        ICMPv4Type.ICMPv4Echo => "echo",
        ICMPv4Type.ICMPv4TimeExceeded => "time exceeded",
        ICMPv4Type.ICMPv4ParamProblem => "param problem",
        ICMPv4Type.ICMPv4Timestamp => "timestamp",
        ICMPv4Type.ICMPv4TimestampReply => "timestamp reply",
        ICMPv4Type.ICMPv4InfoRequest => "info request",
        ICMPv4Type.ICMPv4InfoReply => "info reply",
        _ => "unknown",
    };

    private static string ICMPv6TypeName(ICMPv6Type t) => t switch
    {
        ICMPv6Type.ICMPv6DstUnreachable => "destination unreachable",
        ICMPv6Type.ICMPv6PacketTooBig => "packet too big",
        ICMPv6Type.ICMPv6TimeExceeded => "time exceeded",
        ICMPv6Type.ICMPv6ParamProblem => "param problem",
        ICMPv6Type.ICMPv6EchoRequest => "echo request",
        ICMPv6Type.ICMPv6EchoReply => "echo reply",
        ICMPv6Type.ICMPv6RouterSolicit => "router solicit",
        ICMPv6Type.ICMPv6RouterAdvert => "router advert",
        ICMPv6Type.ICMPv6NeighborSolicit => "neighbor solicit",
        ICMPv6Type.ICMPv6NeighborAdvert => "neighbor advert",
        ICMPv6Type.ICMPv6RedirectMsg => "redirect message",
        _ => "unknown",
    };

    private static string B(bool b) => b ? "true" : "false";

    /// <summary>Go's %+v of header.TCPSynOptions.</summary>
    internal static string FormatSynOptions(in TCPSynOptions o) => string.Create(CultureInfo.InvariantCulture,
        $"{{MSS:{o.MSS} WS:{o.WS} TS:{B(o.TS)} TSVal:{o.TSVal} TSEcr:{o.TSEcr} SACKPermitted:{B(o.SACKPermitted)} Flags:{o.Flags}}}");

    /// <summary>Go's %+v of header.TCPOptions.</summary>
    internal static string FormatOptions(TCPOptions o)
    {
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"{{TS:{B(o.TS)} TSVal:{o.TSVal} TSEcr:{o.TSEcr} SACKBlocks:[");
        ReadOnlySpan<SACKBlock> blocks = o.SACKBlocks.AsSpan();
        for (int i = 0; i < blocks.Length; i++)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }
            sb.Append(CultureInfo.InvariantCulture, $"{{Start:{blocks[i].Start} End:{blocks[i].End}}}");
        }
        sb.Append("]}");
        return sb.ToString();
    }

    /// <summary>Go's %#v of stack.GSO.</summary>
    internal static string FormatGSO(in GSO g) => string.Create(CultureInfo.InvariantCulture,
        $"stack.GSO{{Type:{(long)g.Type}, NeedsCsum:{B(g.NeedsCsum)}, CsumOffset:0x{g.CsumOffset:x}, MSS:0x{g.MSS:x}, L3HdrLen:0x{g.L3HdrLen:x}, MaxSize:0x{g.MaxSize:x}}}");

    private static void Info(string message) => Log.Infof($"{message}");

    /// <summary>Logs a summary of the packet (LogPacket).</summary>
    public static void LogPacket(string prefix, Direction dir, NetworkProtocolNumber protocol, PacketBuffer pkt)
    {
        CultureInfo ic = CultureInfo.InvariantCulture;
        byte transProto;
        Address src;
        Address dst;
        ushort size;
        uint id;
        ushort fragmentOffset = 0;
        bool moreFragments = false;

        // Parse a clone so the original keeps its headers.
        PacketBuffer clone = TrimmedClone(pkt);
        try
        {
            switch (protocol)
            {
                case H.IPv4ProtocolNumber:
                {
                    if (!P.IPv4(clone))
                    {
                        return;
                    }
                    var ipv4 = new IPv4(clone.NetworkHeader().Slice());
                    fragmentOffset = ipv4.FragmentOffset();
                    moreFragments = (ipv4.Flags() & H.IPv4FlagMoreFragments) == H.IPv4FlagMoreFragments;
                    src = ipv4.SourceAddress();
                    dst = ipv4.DestinationAddress();
                    transProto = ipv4.Protocol();
                    size = (ushort)(ipv4.TotalLength() - ipv4.HeaderLength());
                    id = ipv4.ID();
                    break;
                }
                case H.IPv6ProtocolNumber:
                {
                    if (!P.IPv6(clone, out TransportProtocolNumber proto, out uint fragID, out ushort fragOffset, out bool fragMore))
                    {
                        return;
                    }
                    var ipv6 = new IPv6(clone.NetworkHeader().Slice());
                    src = ipv6.SourceAddress();
                    dst = ipv6.DestinationAddress();
                    transProto = (byte)proto;
                    size = ipv6.PayloadLength();
                    id = fragID;
                    moreFragments = fragMore;
                    fragmentOffset = fragOffset;
                    break;
                }
                case H.ARPProtocolNumber:
                {
                    if (!P.ARP(clone))
                    {
                        return;
                    }
                    var arp = new ARP(clone.NetworkHeader().Slice());
                    Info(string.Create(ic, $"{prefix}{dir.String()} arp {Address.AddrFromSlice(arp.ProtocolAddressSender())} ({new LinkAddress(arp.HardwareAddressSender())}) -> {Address.AddrFromSlice(arp.ProtocolAddressTarget())} ({new LinkAddress(arp.HardwareAddressTarget())}) valid:{B(arp.IsValid())}"));
                    return;
                }
                default:
                    Info(string.Create(ic, $"{prefix}{dir.String()} unknown network protocol: {(ulong)protocol}"));
                    return;
            }

            string transName = "unknown";
            ushort srcPort = 0;
            ushort dstPort = 0;
            string details = "";
            switch ((TransportProtocolNumber)transProto)
            {
                case H.ICMPv4ProtocolNumber:
                {
                    transName = "icmp";
                    if (!clone.Data().PullUp(H.ICMPv4MinimumSize, out Span<byte> hdr))
                    {
                        break;
                    }
                    var icmp = new ICMPv4(hdr);
                    string icmpType = fragmentOffset == 0 ? ICMPv4TypeName(icmp.Type()) : "unknown";
                    Info(string.Create(ic, $"{prefix}{dir.String()} {transName} {src} -> {dst} {icmpType} len:{size} id:{id:x4} code:{(byte)icmp.Code()}"));
                    return;
                }
                case H.ICMPv6ProtocolNumber:
                {
                    transName = "icmp";
                    if (!clone.Data().PullUp(H.ICMPv6MinimumSize, out Span<byte> hdr))
                    {
                        break;
                    }
                    var icmp = new ICMPv6(hdr);
                    Info(string.Create(ic, $"{prefix}{dir.String()} {transName} {src} -> {dst} {ICMPv6TypeName(icmp.Type())} len:{size} id:{id:x4} code:{(byte)icmp.Code()}"));
                    return;
                }
                case H.UDPProtocolNumber:
                {
                    transName = "udp";
                    if (!P.UDP(clone))
                    {
                        break;
                    }
                    var udp = new UDP(clone.TransportHeader().Slice());
                    if (fragmentOffset == 0)
                    {
                        srcPort = udp.SourcePort();
                        dstPort = udp.DestinationPort();
                        details = string.Create(ic, $"xsum: 0x{udp.Checksum():x}");
                        size -= H.UDPMinimumSize;
                    }
                    break;
                }
                case H.TCPProtocolNumber:
                {
                    transName = "tcp";
                    if (!P.TCP(clone))
                    {
                        break;
                    }
                    var tcp = new TCP(clone.TransportHeader().Slice());
                    if (fragmentOffset == 0)
                    {
                        int offset = tcp.DataOffset();
                        if (offset < H.TCPMinimumSize)
                        {
                            details += string.Create(ic, $"invalid packet: tcp data offset too small {offset}");
                            break;
                        }
                        int tsize = clone.Data().Size() + tcp.AsSpan().Length;
                        if (offset > tsize)
                        {
                            details += moreFragments
                                ? string.Create(ic, $"truncated options (tcp data offset {offset}, tcp packet length {tsize})")
                                : string.Create(ic, $"invalid packet: tcp data offset {offset} larger than tcp packet length {tsize}");
                            break;
                        }
                        srcPort = tcp.SourcePort();
                        dstPort = tcp.DestinationPort();
                        size -= (ushort)offset;
                        TCPFlags flags = tcp.Flags();
                        details = string.Create(ic, $"flags:{flags} seqnum:{tcp.SequenceNumber()} ack:{tcp.AckNumber()} win:{tcp.WindowSize()} xsum:0x{tcp.Checksum():x}");
                        if ((flags & H.TCPFlagSyn).Value != 0)
                        {
                            details += " options:" + FormatSynOptions(H.ParseSynOptions(tcp.Options(), (flags & H.TCPFlagAck).Value != 0));
                        }
                        else
                        {
                            details += " options:" + FormatOptions(tcp.ParsedOptions());
                        }
                    }
                    break;
                }
                default:
                    Info(string.Create(ic, $"{prefix}{dir.String()} {src} -> {dst} unknown transport protocol: {transProto}"));
                    return;
            }

            if (pkt.GSOOptions.Type != GSOType.GSONone)
            {
                details += " gso:" + FormatGSO(pkt.GSOOptions);
            }

            Info(string.Create(ic, $"{prefix}{dir.String()} {transName} {src}:{srcPort} -> {dst}:{dstPort} len:{size} id:0x{id:x4} {details}"));
        }
        finally
        {
            clone.DecRef();
        }
    }
}
