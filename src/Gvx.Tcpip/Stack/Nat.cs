// Port of pkg/tcpip/stack/nat.go (NAT types, handlePacket, ConfigureNAT,
// IPTPerformNAT, IPTMaybePerformNoopNAT, NFTApplyNAT, masquerade), the NAT
// actions of iptables_targets.go (dnatAction, snatAction, natAction), the
// conntrack methods of packet_buffer.go (GetHeaders, UpdateHeaders,
// CalculateTransportChecksum, and the tuple accessors), the connection marks
// of conntrack_xplat.go, and nftables_types.go.
//
// Go returns header.Network and header.Transport interfaces from GetHeaders.
// Header views are ref structs here, so GetHeaders returns a PacketHeaders
// ref struct with both spans and their protocols. The NAT relay of
// nat.go (NATPacketInput, the meter, and its demuxer paths) is not ported.

using Gvx.Errors;
using Gvx.Tcpip.Header;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>The type of NAT (stack.NATType).</summary>
public enum NATType : long
{
    SNAT,
    DNAT,
    NATUnknown,
}

/// <summary>Go's helpers for NATType.</summary>
public static class NATTypeExtensions
{
    /// <summary>Converts a byte to a NATType (ToNATType).</summary>
    public static NATType ToNATType(byte t) => t switch
    {
        0 => NATType.SNAT,
        1 => NATType.DNAT,
        _ => NATType.NATUnknown,
    };

    public static string String(this NATType t) => t switch
    {
        NATType.SNAT => "SNAT",
        NATType.DNAT => "DNAT",
        _ => "NATUnknown",
    };
}

/// <summary>A range of ports or idents to use for NAT (stack.PortOrIdentRange).</summary>
public record struct PortOrIdentRange(ushort Start, uint Size);

/// <summary>An nftables hook (stack.NFHook).</summary>
public enum NFHook : ushort
{
    NFPrerouting,
    NFInput,
    NFForward,
    NFOutput,
    NFPostrouting,
    NFIngress,
    NFEgress,
    NFNumHooks,
}

/// <summary>An nftables address family (stack.AddressFamily).</summary>
public enum AddressFamily : long
{
    Unspec,
    IP,
    IP6,
    Inet,
    Arp,
    Bridge,
    Netdev,
    NumAFs,
}

/// <summary>Go's String and validation helpers of nftables_types.go.</summary>
public static class NFTablesTypes
{
    public static string String(this NFHook h) => h switch
    {
        NFHook.NFPrerouting => "Prerouting",
        NFHook.NFInput => "Input",
        NFHook.NFForward => "Forward",
        NFHook.NFOutput => "Output",
        NFHook.NFPostrouting => "Postrouting",
        NFHook.NFIngress => "Ingress",
        NFHook.NFEgress => "Egress",
        _ => throw new InvalidOperationException($"invalid NFHook: {(int)h}"),
    };

    public static string String(this AddressFamily f) => f switch
    {
        AddressFamily.Unspec => "UNSPEC",
        AddressFamily.IP => "IPv4",
        AddressFamily.IP6 => "IPv6",
        AddressFamily.Inet => "Internet (Both IPv4/IPv6)",
        AddressFamily.Arp => "ARP",
        AddressFamily.Bridge => "Bridge",
        AddressFamily.Netdev => "Netdev",
        _ => throw new InvalidOperationException($"invalid address family: {(long)f}"),
    };

    /// <summary>Returns an error for an address family out of range or unspecified (ValidateAddressFamily).</summary>
    public static GoError? ValidateAddressFamily(AddressFamily family) =>
        family < AddressFamily.IP || family >= AddressFamily.NumAFs ? new GoError($"invalid address family: {(long)family}") : null;

    /// <summary>The priority of the NAT hook (NfNATPriority).</summary>
    public static (int Priority, bool Ok) NfNATPriority(NFHook hook) => hook switch
    {
        NFHook.NFPrerouting => (-100, true),
        NFHook.NFPostrouting => (100, true),
        NFHook.NFOutput => (-100, true),
        NFHook.NFInput => (100, true),
        _ => (0, false),
    };

    /// <summary>The NAT type of the hook (NfHookToNATType).</summary>
    public static NATType NfHookToNATType(NFHook hook) => hook switch
    {
        NFHook.NFPrerouting or NFHook.NFOutput => NATType.DNAT,
        NFHook.NFInput or NFHook.NFPostrouting => NATType.SNAT,
        _ => NATType.NATUnknown,
    };
}

/// <summary>
/// The network and transport headers of a packet (the results of
/// GetHeaders). For an ICMP error they are the headers the error carries.
/// </summary>
public readonly ref struct PacketHeaders
{
    /// <summary>The network header, from its first byte; it may run on.</summary>
    public readonly Span<byte> Net;

    /// <summary>The transport header.</summary>
    public readonly Span<byte> Trans;

    public readonly NetworkProtocolNumber NetProto;
    public readonly TransportProtocolNumber TransProto;

    public PacketHeaders(Span<byte> net, NetworkProtocolNumber netProto, Span<byte> trans, TransportProtocolNumber transProto)
    {
        Net = net;
        NetProto = netProto;
        Trans = trans;
        TransProto = transProto;
    }

    public Address SourceAddress() => NetProto == IPv4ProtocolNumber ? new IPv4(Net).SourceAddress() : new IPv6(Net).SourceAddress();

    public Address DestinationAddress() => NetProto == IPv4ProtocolNumber ? new IPv4(Net).DestinationAddress() : new IPv6(Net).DestinationAddress();

    public ushort SourcePort() => TransProto switch
    {
        TCPProtocolNumber => new TCP(Trans).SourcePort(),
        UDPProtocolNumber => new UDP(Trans).SourcePort(),
        _ => 0,
    };

    public ushort DestinationPort() => TransProto switch
    {
        TCPProtocolNumber => new TCP(Trans).DestinationPort(),
        UDPProtocolNumber => new UDP(Trans).DestinationPort(),
        _ => 0,
    };
}

/// <summary>The embedded headers of an ICMP error (GetEmbeddedNetAndTransHeaders results).</summary>
public readonly ref struct EmbeddedHeaders
{
    public readonly PacketHeaders H;

    public EmbeddedHeaders(PacketHeaders h) => H = h;

    public Address SourceAddress() => H.SourceAddress();

    public Address DestinationAddress() => H.DestinationAddress();

    public ushort SourcePort() => H.SourcePort();

    public ushort DestinationPort() => H.DestinationPort();
}

public sealed partial class PacketBuffer
{
    /// <summary>Reports whether connection tracking is set for this packet (IsConnTrackConfigured).</summary>
    public bool IsConnTrackConfigured() => Tuple is not null;

    /// <summary>Fills the tracking information of the packet's connection (FillConnTrackInfo).</summary>
    public bool FillConnTrackInfo(in ConnTrackInfoOpts opts, ref ConnTrackInfo info) =>
        Tuple is { } t && t.Conn.FillConnTrackInfo(opts, ref info);

    /// <summary>Reports whether the packet belongs to the reply direction (IsReplyPacket).</summary>
    public bool IsReplyPacket() => Tuple is { } t && t.Reply;

    /// <summary>Reports whether NAT of the type is configured (IsNATConfigured).</summary>
    public bool IsNATConfigured(NATType nt) => Tuple is { } t && t.Conn.IsNATConfigured(nt);

    /// <summary>Reports whether NAT of the type changed the connection (IsNATApplied).</summary>
    public bool IsNATApplied(NATType nt) => Tuple is { } t && t.Conn.IsNATApplied(nt);

    /// <summary>Configures a no-op NAT for the packet (ConfigureNoopNAT).</summary>
    public bool ConfigureNoopNAT(NATType natType) => Tuple is { } t && t.Conn.ConfigureNoopNAT(this, natType);

    /// <summary>Configures NAT for the packet; returns whether it was configured (ConfigureNAT).</summary>
    public bool ConfigureNAT(PortOrIdentRange portsOrIdents, Address natAddress, NATType natType, bool changePort, bool changeAddress) =>
        Tuple is { } t && t.Conn.ConfigureNAT(portsOrIdents, natAddress, natType, changePort, changeAddress);

    /// <summary>Configures masquerade to the primary address of outNICID (ConfigureMasquerade).</summary>
    public bool ConfigureMasquerade(PortOrIdentRange portsOrIdents, Route? route, NICID outNICID, Stack stk, bool changePort) =>
        Tuple is { } t && t.Conn.ConfigureMasquerade(this, route, outNICID, stk, portsOrIdents, changePort);

    /// <summary>Finalizes the connection of the packet (FinalizeConnTrack).</summary>
    public bool FinalizeConnTrack() => Tuple is not { } t || t.Conn.Finalize();

    /// <summary>The connection mark, or 0 without a connection (ConnMark).</summary>
    public uint ConnMark() => Tuple is { } t ? Volatile.Read(ref t.Conn.MarkValue) : 0;

    /// <summary>Sets the connection mark; does nothing without a connection (SetConnMark).</summary>
    public void SetConnMark(uint mark)
    {
        if (Tuple is { } t)
        {
            Volatile.Write(ref t.Conn.MarkValue, mark);
        }
    }

    /// <summary>Atomically replaces the connection mark with update(old) and returns it (UpdateConnMark).</summary>
    public uint UpdateConnMark(Func<uint, uint> update)
    {
        if (Tuple is not { } t)
        {
            return 0;
        }
        while (true)
        {
            uint old = Volatile.Read(ref t.Conn.MarkValue);
            uint next = update(old);
            if (Interlocked.CompareExchange(ref t.Conn.MarkValue, next, old) == old)
            {
                return next;
            }
        }
    }

    /// <summary>The headers that an ICMP error carries (GetEmbeddedNetAndTransHeaders).</summary>
    public bool GetEmbeddedNetAndTransHeaders(int netHdrLength, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, out EmbeddedHeaders h)
    {
        int minTrans;
        switch (transProto)
        {
            case TCPProtocolNumber:
                minTrans = TCPMinimumSize;
                break;
            case UDPProtocolNumber:
                minTrans = UDPMinimumSize;
                break;
            default:
                h = default;
                return false;
        }
        if (!Data().PullUp(netHdrLength + minTrans, out Span<byte> b))
        {
            h = default;
            return false;
        }
        // v4NetAndTransHdr and v6NetAndTransHdr: the IPv4 header length comes
        // from the header itself, the IPv6 one is fixed.
        int off = netProto == IPv4ProtocolNumber ? new IPv4(b).HeaderLength() : IPv6MinimumSize;
        h = new EmbeddedHeaders(new PacketHeaders(b, netProto, b[off..][..minTrans], transProto));
        return true;
    }

    /// <summary>
    /// The network and transport headers of the packet, and whether they are
    /// the headers inside an ICMP error (GetHeaders).
    /// </summary>
    public bool GetHeaders(out PacketHeaders h, out bool isICMPError)
    {
        isICMPError = false;
        h = default;
        switch (TransportProtocolNumber)
        {
            case TCPProtocolNumber:
            {
                Span<byte> th = TransportHeader().Slice();
                if (th.Length >= TCPMinimumSize)
                {
                    h = new PacketHeaders(NetworkFor(this), NetworkProtocolNumber, th, TCPProtocolNumber);
                    return true;
                }
                return false;
            }
            case UDPProtocolNumber:
            {
                Span<byte> th = TransportHeader().Slice();
                if (th.Length >= UDPMinimumSize)
                {
                    h = new PacketHeaders(NetworkFor(this), NetworkProtocolNumber, th, UDPProtocolNumber);
                    return true;
                }
                return false;
            }
            case ICMPv4ProtocolNumber:
            {
                Span<byte> th = TransportHeader().Slice();
                if (th.Length < ICMPv4MinimumSize)
                {
                    return false;
                }
                switch (new ICMPv4(th).Type())
                {
                    case ICMPv4Type.ICMPv4Echo:
                    case ICMPv4Type.ICMPv4EchoReply:
                        h = new PacketHeaders(NetworkFor(this), NetworkProtocolNumber, th, ICMPv4ProtocolNumber);
                        return true;
                    case ICMPv4Type.ICMPv4DstUnreachable:
                    case ICMPv4Type.ICMPv4TimeExceeded:
                    case ICMPv4Type.ICMPv4ParamProblem:
                        break;
                    default:
                        return false;
                }
                if (!Data().PullUp(IPv4MinimumSize, out Span<byte> ip))
                {
                    return false;
                }
                int hdrLength = new IPv4(ip).HeaderLength();
                // Pull up the full IPv4 header, which may include options.
                // TODO(https://gvisor.dev/issue/6765): Handle IPv4 options.
                if (hdrLength > IPv4MinimumSize && !Data().PullUp(hdrLength, out ip))
                {
                    return false;
                }
                if (GetEmbeddedNetAndTransHeaders(hdrLength, IPv4ProtocolNumber, new IPv4(ip).TransportProtocol(), out EmbeddedHeaders e))
                {
                    h = e.H;
                    isICMPError = true;
                    return true;
                }
                return false;
            }
            case ICMPv6ProtocolNumber:
            {
                Span<byte> th = TransportHeader().Slice();
                if (th.Length < ICMPv6MinimumSize)
                {
                    return false;
                }
                switch (new ICMPv6(th).Type())
                {
                    case ICMPv6Type.ICMPv6EchoRequest:
                    case ICMPv6Type.ICMPv6EchoReply:
                        h = new PacketHeaders(NetworkFor(this), NetworkProtocolNumber, th, ICMPv6ProtocolNumber);
                        return true;
                    case ICMPv6Type.ICMPv6DstUnreachable:
                    case ICMPv6Type.ICMPv6PacketTooBig:
                    case ICMPv6Type.ICMPv6TimeExceeded:
                    case ICMPv6Type.ICMPv6ParamProblem:
                        break;
                    default:
                        return false;
                }
                if (!Data().PullUp(IPv6MinimumSize, out Span<byte> ip))
                {
                    return false;
                }
                // Extension headers in ICMP errors are not supported.
                // TODO(https://gvisor.dev/issue/6789): Support extension headers.
                new IPv6(ip).TryParseTransportProtocol(out TransportProtocolNumber transProto);
                if (GetEmbeddedNetAndTransHeaders(IPv6MinimumSize, IPv6ProtocolNumber, transProto, out EmbeddedHeaders e))
                {
                    h = e.H;
                    isICMPError = true;
                    return true;
                }
                return false;
            }
            default:
                return false;
        }
    }

    /// <summary>The network header of the packet; Go's pkt.Network() panics for other protocols.</summary>
    internal static Span<byte> NetworkFor(PacketBuffer pk) => pk.NetworkProtocolNumber switch
    {
        IPv4ProtocolNumber or IPv6ProtocolNumber => pk.NetworkHeader().Slice(),
        _ => throw new InvalidOperationException($"unknown network protocol number {(ulong)pk.NetworkProtocolNumber}"),
    };

    /// <summary>Rewrites one side of the headers with a new port or ident and address (UpdateHeaders).</summary>
    public static void UpdateHeaders(in PacketHeaders h, bool updateSRCFields, bool fullChecksum, bool updatePseudoHeader, ushort newPortOrIdent, Address newAddr)
    {
        Address oldAddr;
        switch (h.TransProto)
        {
            case TCPProtocolNumber:
                UpdateChecksummable(new TCP(h.Trans), h, updateSRCFields, fullChecksum, updatePseudoHeader, newPortOrIdent, newAddr);
                break;
            case UDPProtocolNumber:
                UpdateChecksummable(new UDP(h.Trans), h, updateSRCFields, fullChecksum, updatePseudoHeader, newPortOrIdent, newAddr);
                break;
            case ICMPv4ProtocolNumber:
            {
                var t = new ICMPv4(h.Trans);
                switch (t.Type())
                {
                    case ICMPv4Type.ICMPv4Echo:
                        if (updateSRCFields)
                        {
                            t.SetIdentWithChecksumUpdate(newPortOrIdent);
                        }
                        break;
                    case ICMPv4Type.ICMPv4EchoReply:
                        if (!updateSRCFields)
                        {
                            t.SetIdentWithChecksumUpdate(newPortOrIdent);
                        }
                        break;
                    default:
                        throw new InvalidOperationException($"unexpected ICMPv4 type = {(byte)t.Type()}");
                }
                break;
            }
            case ICMPv6ProtocolNumber:
            {
                var t = new ICMPv6(h.Trans);
                switch (t.Type())
                {
                    case ICMPv6Type.ICMPv6EchoRequest:
                        if (updateSRCFields)
                        {
                            t.SetIdentWithChecksumUpdate(newPortOrIdent);
                        }
                        break;
                    case ICMPv6Type.ICMPv6EchoReply:
                        if (!updateSRCFields)
                        {
                            t.SetIdentWithChecksumUpdate(newPortOrIdent);
                        }
                        break;
                    default:
                        throw new InvalidOperationException($"unexpected ICMPv6 type = {(byte)t.Type()}");
                }
                oldAddr = updateSRCFields ? h.SourceAddress() : h.DestinationAddress();
                t.UpdateChecksumPseudoHeaderAddress(oldAddr, newAddr);
                break;
            }
            default:
                throw new InvalidOperationException($"unhandled transport = {(ulong)h.TransProto}");
        }

        if (h.NetProto == IPv4ProtocolNumber)
        {
            var n = new IPv4(h.Net);
            if (updateSRCFields)
            {
                n.SetSourceAddressWithChecksumUpdate(newAddr);
            }
            else
            {
                n.SetDestinationAddressWithChecksumUpdate(newAddr);
            }
        }
        else
        {
            var n = new IPv6(h.Net);
            if (updateSRCFields)
            {
                n.SetSourceAddress(newAddr);
            }
            else
            {
                n.SetDestinationAddress(newAddr);
            }
        }
    }

    private static void UpdateChecksummable<T>(T t, in PacketHeaders h, bool updateSRCFields, bool fullChecksum, bool updatePseudoHeader, ushort newPortOrIdent, Address newAddr)
        where T : IChecksummableTransport, allows ref struct
    {
        if (updateSRCFields)
        {
            if (fullChecksum)
            {
                t.SetSourcePortWithChecksumUpdate(newPortOrIdent);
            }
            else
            {
                t.SetSourcePort(newPortOrIdent);
            }
        }
        else if (fullChecksum)
        {
            t.SetDestinationPortWithChecksumUpdate(newPortOrIdent);
        }
        else
        {
            t.SetDestinationPort(newPortOrIdent);
        }

        if (updatePseudoHeader)
        {
            Address oldAddr = updateSRCFields ? h.SourceAddress() : h.DestinationAddress();
            t.UpdateChecksumPseudoHeaderAddress(oldAddr, newAddr, fullChecksum);
        }
    }

    /// <summary>Computes the transport checksum of the packet from scratch (CalculateTransportChecksum).</summary>
    public void CalculateTransportChecksum()
    {
        bool ok = GetHeaders(out PacketHeaders h, out bool isICMPError);
        if (isICMPError)
        {
            // GetHeaders returned the inner headers; NAT updated them incrementally.
            return;
        }
        if (!ok)
        {
            // Parse the headers from the data, as for a forwarded packet.
            if (NetworkProtocolNumber == 0)
            {
                return;
            }
            Span<byte> net = NetworkFor(this);
            TransportProtocolNumber transProto = NetworkProtocolNumber == IPv4ProtocolNumber
                ? new IPv4(net).TransportProtocol()
                : new IPv6(net).TransportProtocol();
            int headerSize;
            switch (transProto)
            {
                case TCPProtocolNumber:
                    if (!Data().PullUp(TCPMinimumSize, out Span<byte> b))
                    {
                        return;
                    }
                    headerSize = new TCP(b).DataOffset();
                    if (headerSize < TCPMinimumSize)
                    {
                        return;
                    }
                    break;
                case UDPProtocolNumber:
                    headerSize = UDPMinimumSize;
                    break;
                default:
                    return;
            }
            if (!TransportHeader().Consume(headerSize, out _))
            {
                return;
            }
            TransportProtocolNumber = transProto;
            ok = GetHeaders(out h, out isICMPError);
            if (!ok || isICMPError)
            {
                return;
            }
        }

        switch (h.TransProto)
        {
            case TCPProtocolNumber:
            {
                var t = new TCP(h.Trans);
                PacketData d = Data();
                ushort totalLen = (ushort)(h.Trans.Length + d.Size());
                ushort xsum = PseudoHeaderChecksum(TCPProtocolNumber, h.SourceAddress(), h.DestinationAddress(), totalLen);
                xsum = Checksum.Combine(xsum, d.Checksum());
                t.SetChecksum(0);
                t.SetChecksum((ushort)~t.CalculateChecksum(xsum));
                break;
            }
            case UDPProtocolNumber:
            {
                var t = new UDP(h.Trans);
                PacketData d = Data();
                ushort totalLen = (ushort)(h.Trans.Length + d.Size());
                ushort xsum = PseudoHeaderChecksum(UDPProtocolNumber, h.SourceAddress(), h.DestinationAddress(), totalLen);
                xsum = Checksum.Combine(xsum, d.Checksum());
                t.SetChecksum(0);
                ushort csum = (ushort)~t.CalculateChecksum(xsum);
                // RFC 768: a zero checksum is sent as all ones.
                if (csum == 0)
                {
                    csum = 0xFFFF;
                }
                t.SetChecksum(csum);
                break;
            }
        }
    }
}

/// <summary>The NAT functions of nat.go and iptables_targets.go.</summary>
public static class IPTablesNat
{
    /// <summary>The source address of the network header (pkt.Network().SourceAddress()).</summary>
    internal static Address NetworkSource(PacketBuffer pkt)
    {
        Span<byte> n = PacketBuffer.NetworkFor(pkt);
        return pkt.NetworkProtocolNumber == IPv4ProtocolNumber ? new IPv4(n).SourceAddress() : new IPv6(n).SourceAddress();
    }

    /// <summary>The destination address of the network header (pkt.Network().DestinationAddress()).</summary>
    internal static Address NetworkDestination(PacketBuffer pkt)
    {
        Span<byte> n = PacketBuffer.NetworkFor(pkt);
        return pkt.NetworkProtocolNumber == IPv4ProtocolNumber ? new IPv4(n).DestinationAddress() : new IPv6(n).DestinationAddress();
    }

    internal static (RuleVerdict, int) DnatAction(PacketBuffer pkt, Hook hook, Route? r, ushort port, Address address, bool changePort, bool changeAddress) =>
        NatAction(pkt, hook, r, new PortOrIdentRange(port, 1), address, dnat: true, changePort, changeAddress);

    /// <summary>The default source port range for an original port, as iptables(8) defines it (targetPortRangeForTCPAndUDP).</summary>
    internal static PortOrIdentRange TargetPortRangeForTCPAndUDP(ushort originalSrcPort) => originalSrcPort switch
    {
        < 512 => new PortOrIdentRange(1, 511),
        < 1024 => new PortOrIdentRange(1, 1023),
        _ => new PortOrIdentRange(1024, ushort.MaxValue - 1023),
    };

    internal static (RuleVerdict, int) SnatAction(PacketBuffer pkt, Hook hook, Route? r, ushort port, Address address, bool changePort, bool changeAddress)
    {
        var portsOrIdents = new PortOrIdentRange(port, 1);
        switch (pkt.TransportProtocolNumber)
        {
            case UDPProtocolNumber:
                if (port == 0)
                {
                    portsOrIdents = TargetPortRangeForTCPAndUDP(new UDP(pkt.TransportHeader().Slice()).SourcePort());
                }
                break;
            case TCPProtocolNumber:
                if (port == 0)
                {
                    portsOrIdents = TargetPortRangeForTCPAndUDP(new TCP(pkt.TransportHeader().Slice()).SourcePort());
                }
                break;
            case ICMPv4ProtocolNumber:
            case ICMPv6ProtocolNumber:
                // Any 16-bit ident, as Linux allows.
                portsOrIdents = new PortOrIdentRange(0, ushort.MaxValue + 1);
                break;
        }
        return NatAction(pkt, hook, r, portsOrIdents, address, dnat: false, changePort, changeAddress);
    }

    internal static (RuleVerdict, int) NatAction(PacketBuffer pkt, Hook hook, Route? r, PortOrIdentRange portsOrIdents, Address address, bool dnat, bool changePort, bool changeAddress)
    {
        // Drop the packet if the network or transport header is not set.
        if (pkt.NetworkHeader().Slice().Length == 0 || pkt.TransportHeader().Slice().Length == 0)
        {
            return (RuleVerdict.RuleDrop, 0);
        }
        if (pkt.Tuple is not null)
        {
            IPTPerformNAT(pkt, hook, r, portsOrIdents, address, dnat, changePort, changeAddress);
            return (RuleVerdict.RuleAccept, 0);
        }
        return (RuleVerdict.RuleDrop, 0);
    }

    private struct HandlePacketOpts
    {
        internal bool FullChecksum;
        internal bool UpdatePseudoHeader;
        internal NATType NatType;
    }

    /// <summary>
    /// Applies the NAT of the packet's connection, if any. Returns true if the
    /// packet can skip the NAT table (handlePacket).
    /// </summary>
    private static bool HandlePacket(PacketBuffer pkt, in HandlePacketOpts opts)
    {
        if (opts.NatType == NATType.NATUnknown)
        {
            return false;
        }
        if (!pkt.GetHeaders(out PacketHeaders h, out bool isICMPError))
        {
            return false;
        }

        bool dnat = opts.NatType == NATType.DNAT;
        if (dnat ? pkt.DnatDone : pkt.SnatDone)
        {
            throw new InvalidOperationException($"packet already had NAT: {opts.NatType.String()} performed");
        }

        // TODO(gvisor.dev/issue/5748): Validate inbound TCP checksums when
        // offload is off. It may need IP defrag for fragments.

        ConnTuple tuple = pkt.Tuple!;
        bool reply = tuple.Reply;
        Conn cn = tuple.Conn;

        TupleID tid;
        ManipType manip;
        cn.Mu.RLock();
        if (reply)
        {
            tid = cn.Original.TupleID;
            manip = dnat ? cn.SourceManip : cn.DestinationManip;
        }
        else
        {
            tid = cn.Reply.TupleID;
            manip = dnat ? cn.DestinationManip : cn.SourceManip;
        }
        cn.Mu.RUnlock();

        switch (manip)
        {
            case ManipType.ManipNotPerformed:
                return false;
            case ManipType.ManipPerformedNoop:
                SetNatDone(pkt, dnat);
                return true;
            case ManipType.ManipPerformed:
                break;
            default:
                throw new InvalidOperationException($"unhandled manip = {(long)manip}");
        }

        ushort newPort = dnat ? tid.SrcPortOrEchoRequestIdent : tid.DstPortOrEchoReplyIdent;
        Address newAddr = dnat ? tid.SrcAddr : tid.DstAddr;

        PacketBuffer.UpdateHeaders(h, !dnat != isICMPError, opts.FullChecksum, opts.UpdatePseudoHeader, newPort, newAddr);

        SetNatDone(pkt, dnat);

        if (!isICMPError)
        {
            return true;
        }

        // NAT rewrote the packet inside the ICMP error; now fix the error.
        switch (pkt.TransportProtocolNumber)
        {
            case ICMPv4ProtocolNumber:
            {
                var icmp = new ICMPv4(pkt.TransportHeader().Slice());
                // TODO(https://gvisor.dev/issue/6788): Update the ICMP checksum incrementally.
                icmp.SetChecksum(0);
                icmp.SetChecksum(ICMPv4Checksum(icmp, pkt.Data().Checksum()));
                var network = new IPv4(pkt.NetworkHeader().Slice());
                if (dnat)
                {
                    network.SetDestinationAddressWithChecksumUpdate(tid.SrcAddr);
                }
                else
                {
                    network.SetSourceAddressWithChecksumUpdate(tid.DstAddr);
                }
                break;
            }
            case ICMPv6ProtocolNumber:
            {
                var network = new IPv6(pkt.NetworkHeader().Slice());
                Address srcAddr = network.SourceAddress();
                Address dstAddr = network.DestinationAddress();
                if (dnat)
                {
                    dstAddr = tid.SrcAddr;
                }
                else
                {
                    srcAddr = tid.DstAddr;
                }
                var icmp = new ICMPv6(pkt.TransportHeader().Slice());
                icmp.SetChecksum(0);
                PacketData payload = pkt.Data();
                icmp.SetChecksum(ICMPv6Checksum(new ICMPv6ChecksumParams
                {
                    Header = icmp,
                    Src = srcAddr,
                    Dst = dstAddr,
                    PayloadCsum = payload.Checksum(),
                    PayloadLen = payload.Size(),
                }));
                if (dnat)
                {
                    network.SetDestinationAddress(dstAddr);
                }
                else
                {
                    network.SetSourceAddress(srcAddr);
                }
                break;
            }
        }
        return true;
    }

    private static void SetNatDone(PacketBuffer pkt, bool dnat)
    {
        if (dnat)
        {
            pkt.DnatDone = true;
        }
        else
        {
            pkt.SnatDone = true;
        }
    }

    private static bool NeedsPseudoOnly(PacketBuffer pkt) =>
        pkt.TransportProtocolNumber == TCPProtocolNumber && pkt.GSOOptions.Type != GSOType.GSONone && pkt.GSOOptions.NeedsCsum;

    /// <summary>Applies NAT to the packet if its connection needs it (IPTHandlePacket).</summary>
    public static bool IPTHandlePacket(PacketBuffer pkt, Hook hook, Route? r)
    {
        var opts = new HandlePacketOpts { NatType = NATType.SNAT };
        bool requiresTXTransportChecksum = r is not null && r.RequiresTXTransportChecksum();
        switch (hook)
        {
            case Hook.Prerouting:
                opts.FullChecksum = true;
                opts.UpdatePseudoHeader = true;
                opts.NatType = NATType.DNAT;
                break;
            case Hook.Input:
                break;
            case Hook.Forward:
                throw new InvalidOperationException("should not handle packet in the forwarding hook");
            case Hook.Output:
            case Hook.Postrouting:
                if (hook == Hook.Output)
                {
                    opts.NatType = NATType.DNAT;
                }
                if (NeedsPseudoOnly(pkt))
                {
                    opts.UpdatePseudoHeader = true;
                }
                else if (requiresTXTransportChecksum)
                {
                    opts.FullChecksum = true;
                    opts.UpdatePseudoHeader = true;
                }
                break;
            default:
                throw new InvalidOperationException($"unrecognized hook = {(ulong)hook}");
        }
        return HandlePacket(pkt, opts);
    }

    /// <summary>Applies NAT for an nftables hook (NFTApplyNAT).</summary>
    public static bool NFTApplyNAT(PacketBuffer pkt, NFHook hook, Route? rt)
    {
        bool requiresTXTransportChecksum = rt is not null && rt.RequiresTXTransportChecksum();
        var opts = new HandlePacketOpts { NatType = NATType.SNAT };
        switch (hook)
        {
            case NFHook.NFPrerouting:
                opts.FullChecksum = true;
                opts.UpdatePseudoHeader = true;
                opts.NatType = NATType.DNAT;
                break;
            case NFHook.NFInput:
                break;
            case NFHook.NFForward:
                throw new InvalidOperationException("should not handle packet in the forwarding hook");
            case NFHook.NFOutput:
            case NFHook.NFPostrouting:
                if (hook == NFHook.NFOutput)
                {
                    opts.NatType = NATType.DNAT;
                }
                if (NeedsPseudoOnly(pkt))
                {
                    opts.UpdatePseudoHeader = true;
                }
                else if (requiresTXTransportChecksum)
                {
                    opts.FullChecksum = true;
                    opts.UpdatePseudoHeader = true;
                }
                break;
            default:
                throw new InvalidOperationException($"unrecognized hook = {(ushort)hook}");
        }
        return HandlePacket(pkt, opts);
    }

    /// <summary>Configures NAT on the packet's connection and rewrites the packet (IPTPerformNAT).</summary>
    public static void IPTPerformNAT(PacketBuffer pkt, Hook hook, Route? r, PortOrIdentRange portsOrIdents, Address natAddress, bool dnat, bool changePort, bool changeAddress)
    {
        try
        {
            Conn cn = pkt.Tuple!.Conn;
            _ = cn.ConfigureNAT(portsOrIdents, natAddress, dnat ? NATType.DNAT : NATType.SNAT, changePort, changeAddress);
        }
        finally
        {
            // Rewrite the packet whatever the outcome; we are in the NAT table.
            _ = IPTHandlePacket(pkt, hook, r);
        }
    }

    /// <summary>
    /// Marks DNAT as a no-op, or remaps the source port of SNAT so it cannot
    /// clash with existing NAT bindings (IPTMaybePerformNoopNAT).
    /// </summary>
    public static void IPTMaybePerformNoopNAT(PacketBuffer pkt, Hook hook, Route? r, bool dnat)
    {
        Conn cn = pkt.Tuple!.Conn;
        cn.Mu.Lock();
        ref ManipType manip = ref dnat ? ref cn.DestinationManip : ref cn.SourceManip;
        if (manip != ManipType.ManipNotPerformed)
        {
            cn.Mu.Unlock();
            _ = IPTHandlePacket(pkt, hook, r);
            return;
        }
        if (dnat)
        {
            manip = ManipType.ManipPerformedNoop;
            cn.Mu.Unlock();
            _ = IPTHandlePacket(pkt, hook, r);
            return;
        }
        cn.Mu.Unlock();

        // SNAT not configured yet: remap the source port of local traffic so it
        // does not clash with ports of existing NAT bindings.
        _ = SnatAction(pkt, hook, r, 0, default, changePort: true, changeAddress: false);
    }
}

internal sealed partial class Conn
{
    /// <summary>
    /// Sets up the connection for the NAT. A connection that already has NAT
    /// of the type keeps it. Returns whether NAT was configured (ConfigureNAT).
    /// </summary>
    internal bool ConfigureNAT(PortOrIdentRange portsOrIdents, Address natAddress, NATType natType, bool changePort, bool changeAddress)
    {
        uint lastPortOrIdentU32 = portsOrIdents.Start + portsOrIdents.Size - 1;
        if (lastPortOrIdentU32 > ushort.MaxValue)
        {
            ConnTrackCold.Warn($"got lastPortOrIdent = {lastPortOrIdentU32}, want <= MaxUint16(={ushort.MaxValue}); portsOrIdents={portsOrIdents}");
            return false;
        }
        ushort lastPortOrIdent = (ushort)lastPortOrIdentU32;

        Mu.Lock();
        try
        {
            bool dnat = natType == NATType.DNAT;
            ref ManipType manip = ref dnat ? ref DestinationManip : ref SourceManip;
            if (manip != ManipType.ManipNotPerformed)
            {
                return true;
            }
            ref TupleID rt = ref Reply.TupleID;
            Address origAddress = dnat ? rt.SrcAddr : rt.DstAddr;
            ushort origPortOrIdent = dnat ? rt.SrcPortOrEchoRequestIdent : rt.DstPortOrEchoReplyIdent;
            manip = ManipType.ManipPerformed;
            try
            {
                return ConfigureNATLocked(ref rt, dnat, portsOrIdents, lastPortOrIdent, natAddress, changePort, changeAddress);
            }
            finally
            {
                // Like nf_nat_setup_info, count the NAT as performed only if
                // it changed the tuple.
                Address address = dnat ? rt.SrcAddr : rt.DstAddr;
                ushort portOrIdent = dnat ? rt.SrcPortOrEchoRequestIdent : rt.DstPortOrEchoReplyIdent;
                if (address == origAddress && portOrIdent == origPortOrIdent)
                {
                    manip = ManipType.ManipPerformedNoop;
                }
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private static void SetPort(ref TupleID rt, bool dnat, ushort p)
    {
        if (dnat)
        {
            rt.SrcPortOrEchoRequestIdent = p;
        }
        else
        {
            rt.DstPortOrEchoReplyIdent = p;
        }
    }

    private bool ConfigureNATLocked(ref TupleID rt, bool dnat, PortOrIdentRange portsOrIdents, ushort lastPortOrIdent, Address natAddress, bool changePort, bool changeAddress)
    {
        if (changeAddress)
        {
            if (dnat)
            {
                rt.SrcAddr = natAddress;
            }
            else
            {
                rt.DstAddr = natAddress;
            }
        }

        // The rest picks the port.
        // TODO: b/486197011 - Handle reply tuple collisions when changePort
        // is false. Ref: net/netfilter/nf_nat_core.c:nf_nat_l4proto_unique_tuple.
        if (!changePort)
        {
            return true;
        }

        ushort cur = dnat ? rt.SrcPortOrEchoRequestIdent : rt.DstPortOrEchoReplyIdent;
        if (portsOrIdents.Start <= cur && cur <= lastPortOrIdent)
        {
            // The port fits. Keep it if the reply tuple is unique or belongs
            // to this connection, as for a self-connected socket.
            ConnTuple? other = Ct.ConnForTID(rt);
            if (other is null || other.Conn == this)
            {
                return true;
            }
        }

        // Look for a port that makes the reply tuple unique, with a bounded
        // number of attempts, as Linux commit a504b703bb1d does.
        const uint maxAttemptsForInitialRound = 128;
        const uint minAttemptsToContinue = 16;

        uint allowedInitialAttempts = maxAttemptsForInitialRound;
        if (allowedInitialAttempts > portsOrIdents.Size)
        {
            allowedInitialAttempts = portsOrIdents.Size;
        }

        for (uint maxAttempts = allowedInitialAttempts; ; maxAttempts /= 2)
        {
            // Each round starts at a random offset.
            uint randOffset = Ct.Rng.Uint32();
            for (uint i = 0; i < maxAttempts; i++)
            {
                uint newPortOrIdentU32 = portsOrIdents.Start + ((randOffset + i) % portsOrIdents.Size);
                if (newPortOrIdentU32 > ushort.MaxValue)
                {
                    ConnTrackCold.Warn($"got newPortOrIdentU32 = {newPortOrIdentU32}, want <= MaxUint16(={ushort.MaxValue}); portsOrIdents={portsOrIdents}");
                    continue;
                }
                SetPort(ref rt, dnat, (ushort)newPortOrIdentU32);
                if (Ct.ConnForTID(rt) is null)
                {
                    return true;
                }
            }
            if (maxAttempts == portsOrIdents.Size)
            {
                // Every port of the range was tried.
                return false;
            }
            if (maxAttempts < minAttemptsToContinue)
            {
                return false;
            }
        }
    }

    /// <summary>Reports whether NAT of the type is configured (IsNATConfigured).</summary>
    internal bool IsNATConfigured(NATType natType)
    {
        Mu.RLock();
        try
        {
            return natType switch
            {
                NATType.SNAT => SourceManip != ManipType.ManipNotPerformed,
                NATType.DNAT => DestinationManip != ManipType.ManipNotPerformed,
                _ => false,
            };
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Reports whether NAT of the type changed the tuple; a no-op NAT does not count (IsNATApplied).</summary>
    internal bool IsNATApplied(NATType natType)
    {
        Mu.RLock();
        try
        {
            return natType switch
            {
                NATType.SNAT => SourceManip == ManipType.ManipPerformed,
                NATType.DNAT => DestinationManip == ManipType.ManipPerformed,
                _ => false,
            };
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>Configures a no-op NAT, independent of iptables (ConfigureNoopNAT).</summary>
    internal bool ConfigureNoopNAT(PacketBuffer pkt, NATType natType)
    {
        Mu.Lock();
        ref ManipType manip = ref natType == NATType.DNAT ? ref DestinationManip : ref SourceManip;
        if (manip != ManipType.ManipNotPerformed)
        {
            Mu.Unlock();
            return true;
        }
        if (natType == NATType.DNAT)
        {
            manip = ManipType.ManipPerformedNoop;
            Mu.Unlock();
            return true;
        }
        Mu.Unlock();

        // SNAT: remap the source port so local traffic does not clash with
        // ports of existing NAT bindings.
        var portsOrIdents = new PortOrIdentRange(0, ushort.MaxValue + 1);
        ushort port = pkt.TransportProtocolNumber switch
        {
            UDPProtocolNumber => new UDP(pkt.TransportHeader().Slice()).SourcePort(),
            TCPProtocolNumber => new TCP(pkt.TransportHeader().Slice()).SourcePort(),
            _ => 0,
        };
        if (port != 0)
        {
            portsOrIdents = IPTablesNat.TargetPortRangeForTCPAndUDP(port);
        }
        return ConfigureNAT(portsOrIdents, default, natType, changePort: true, changeAddress: false);
    }

    /// <summary>Configures masquerade to the primary address of outNICID; route only gives the next hop (configureMasquerade).</summary>
    internal bool ConfigureMasquerade(PacketBuffer pkt, Route? route, NICID outNICID, Stack stk, PortOrIdentRange ports, bool changePort)
    {
        Address srcAddr = IPTablesNat.NetworkSource(pkt);
        if (srcAddr == IPv4Any || srcAddr == IPv6Any)
        {
            return false;
        }
        // Masquerade needs the output interface of postrouting.
        if (outNICID == 0)
        {
            return false;
        }
        if (stk.GetNetworkEndpoint(outNICID, pkt.NetworkProtocolNumber, out INetworkEndpoint? netEP) is not null)
        {
            return false;
        }
        if (netEP is not IAddressableEndpoint addressEP)
        {
            return false;
        }

        // Ref: net/netfilter/nf_nat_masquerade.c: use the next hop if set.
        Address nh = default;
        if (route is not null)
        {
            nh = route.NextHop();
        }
        if (nh.Len() == 0)
        {
            nh = IPTablesNat.NetworkDestination(pkt);
        }

        IAddressEndpoint? ep = addressEP.AcquireOutgoingPrimaryAddress(nh, default, false);
        if (ep is null)
        {
            return false;
        }
        Address address = ep.AddressWithPrefix().Address;
        ep.DecRef();
        return ConfigureNAT(ports, address, NATType.SNAT, changePort, changeAddress: true);
    }
}
