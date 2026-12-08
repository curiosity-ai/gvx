// Port of pkg/tcpip/network/ipv6/icmp.go: ICMPv6 (RFC 4443) handling,
// Neighbor Discovery messages, MLD dispatch, echo replies, link address
// resolution, and ICMPv6 error generation.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using IPv6View = Gvx.Tcpip.Header.IPv6;
using StackRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Network.Ipv6;

/// <summary>
/// An ICMPv6 error delivered to transport endpoints (the
/// icmpv6*SockError types).
/// </summary>
internal sealed class Icmpv6SockError(ICMPv6Type type, ICMPv6Code code, TransportErrorKind kind, uint info = 0) : ITransportError
{
    internal static readonly Icmpv6SockError DestinationNetworkUnreachable =
        new(ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6NetworkUnreachable, TransportErrorKind.DestinationNetworkUnreachableTransportError);

    internal static readonly Icmpv6SockError DestinationPortUnreachable =
        new(ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6PortUnreachable, TransportErrorKind.DestinationPortUnreachableTransportError);

    internal static readonly Icmpv6SockError DestinationAddressUnreachable =
        new(ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6AddressUnreachable, TransportErrorKind.DestinationHostUnreachableTransportError);

    internal static Icmpv6SockError PacketTooBig(uint mtu) =>
        new(ICMPv6Type.ICMPv6PacketTooBig, H.ICMPv6UnusedCode, TransportErrorKind.PacketTooBigTransportError, mtu);

    public SockErrOrigin Origin() => SockErrOrigin.SockExtErrorOriginICMP6;

    public byte Type() => (byte)type;

    public byte Code() => (byte)code;

    public uint Info() => info;

    public TransportErrorKind Kind() => kind;
}

/// <summary>The kinds of ICMPv6 error IPv6 sends (the icmpReason* types).</summary>
internal enum IcmpReasonKind : byte
{
    ParameterProblem,
    AdministrativelyProhibited,
    PortUnreachable,
    NetUnreachable,
    HostUnreachable,
    PacketTooBig,
    HopLimitExceeded,
    ReassemblyTimeout,
}

/// <summary>An ICMPv6 error to send (ipv6.icmpReason).</summary>
internal readonly record struct IcmpReason(IcmpReasonKind Kind, ICMPv6Code Code = 0, uint Pointer = 0, bool RespondToMulticast = false)
{
    internal static IcmpReason AdministrativelyProhibited => new(IcmpReasonKind.AdministrativelyProhibited);

    internal static IcmpReason PortUnreachable => new(IcmpReasonKind.PortUnreachable);

    internal static IcmpReason NetUnreachable => new(IcmpReasonKind.NetUnreachable);

    internal static IcmpReason HostUnreachable => new(IcmpReasonKind.HostUnreachable);

    internal static IcmpReason PacketTooBig => new(IcmpReasonKind.PacketTooBig);

    internal static IcmpReason HopLimitExceeded => new(IcmpReasonKind.HopLimitExceeded);

    internal static IcmpReason ReassemblyTimeout => new(IcmpReasonKind.ReassemblyTimeout);

    internal static IcmpReason ParameterProblem(ICMPv6Code code, uint pointer, bool respondToMulticast = false) =>
        new(IcmpReasonKind.ParameterProblem, code, pointer, respondToMulticast);

    // respondsToMulticast reports the RFC 4443 section 2.4 (e.3) exceptions.
    internal bool RespondsToMulticast() => Kind switch
    {
        IcmpReasonKind.ParameterProblem => RespondToMulticast,
        IcmpReasonKind.PacketTooBig => true,
        _ => false,
    };
}

internal sealed partial class Endpoint
{
    private bool CheckLocalAddress(Address addr)
    {
        if (Nic.Spoofing())
        {
            return true;
        }
        return AcquireAssignedAddress(addr, false, PrimaryEndpointBehavior.NeverPrimaryEndpoint, readOnly: true) is not null;
    }

    // handleControl delivers an ICMP error to the transport endpoint that sent
    // the original packet, whose headers are the data of pkt.
    private void HandleControl(ITransportError transErr, PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(H.IPv6MinimumSize, out Span<byte> h))
        {
            return;
        }
        IPv6View hdr = h;
        Address srcAddr = hdr.SourceAddress();
        if (!CheckLocalAddress(srcAddr))
        {
            return;
        }
        var p = (TransportProtocolNumber)hdr.NextHeader();
        Address dstAddr = hdr.DestinationAddress();
        if (!pkt.Data().Consume(H.IPv6MinimumSize, out _))
        {
            throw new InvalidOperationException("could not consume IPv6MinimumSize bytes");
        }
        if ((int)p == H.IPv6FragmentHeader)
        {
            if (!pkt.Data().PullUp(H.IPv6FragmentHeaderSize, out Span<byte> f))
            {
                return;
            }
            IPv6Fragment fragHdr = f;
            if (!fragHdr.IsValid() || fragHdr.FragmentOffset() != 0)
            {
                return;
            }
            p = fragHdr.TransportProtocol();
            if (!pkt.Data().Consume(H.IPv6FragmentHeaderSize, out _))
            {
                throw new InvalidOperationException("could not consume IPv6FragmentHeaderSize bytes");
            }
        }
        _dispatcher.DeliverTransportError(srcAddr, dstAddr, Ipv6.ProtocolNumber, p, transErr, pkt);
    }

    // getLinkAddrOption finds the one link address option of a kind. ok is
    // false when the options are malformed or carry two such options.
    private static bool GetLinkAddrOption(NDPOptionIterator it, NDPOptionIdentifier kind, out LinkAddress linkAddr)
    {
        linkAddr = default;
        while (true)
        {
            if (it.Next(out NDPOption opt, out bool done) is not null)
            {
                linkAddr = default;
                return false;
            }
            if (done)
            {
                break;
            }
            if (opt.Kind != kind)
            {
                continue;
            }
            LinkAddress addr = kind == NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType
                ? opt.AsSourceLinkLayerAddress().EthernetAddress()
                : opt.AsTargetLinkLayerAddress().EthernetAddress();
            if (addr.Length != 0)
            {
                if (linkAddr.Length != 0)
                {
                    linkAddr = default;
                    return false;
                }
                linkAddr = addr;
            }
        }
        return true;
    }

    private static bool GetSourceLinkAddr(NDPOptionIterator it, out LinkAddress linkAddr) =>
        GetLinkAddrOption(it, NDPOptionIdentifier.NdpSourceLinkLayerAddressOptionType, out linkAddr);

    private static bool GetTargetLinkAddr(NDPOptionIterator it, out LinkAddress linkAddr) =>
        GetLinkAddrOption(it, NDPOptionIdentifier.NdpTargetLinkLayerAddressOptionType, out linkAddr);

    private static bool IsMLDValid(PacketBuffer pkt, IPv6View iph, IPv6RouterAlertOption? routerAlert)
    {
        if (routerAlert is null || routerAlert.Value != IPv6RouterAlertValue.IPv6RouterAlertMLD)
        {
            return false;
        }
        if (pkt.TransportHeader().Slice().Length < H.ICMPv6HeaderSize + H.MLDMinimumSize)
        {
            return false;
        }
        if (iph.HopLimit() != H.MLDHopLimit)
        {
            return false;
        }
        return H.IsV6LinkLocalUnicastAddress(iph.SourceAddress());
    }

    internal void HandleICMP(PacketBuffer pkt, bool hasFragmentHeader, IPv6RouterAlertOption? routerAlert)
    {
        ref MultiCounterICMPv6SentPacketStats sent = ref Stats_.ICMP.PacketsSent;
        ref MultiCounterICMPv6ReceivedPacketStats received = ref Stats_.ICMP.PacketsReceived;
        ICMPv6 h = pkt.TransportHeader().Slice();
        if (h.AsSpan().Length < H.ICMPv6MinimumSize)
        {
            received.Invalid.Increment();
            return;
        }
        IPv6View iph = pkt.NetworkHeader().Slice();
        Address srcAddr = iph.SourceAddress();
        Address dstAddr = iph.DestinationAddress();

        PacketData payload = pkt.Data();
        if (h.Checksum() != H.ICMPv6Checksum(new ICMPv6ChecksumParams
        {
            Header = h,
            Src = srcAddr,
            Dst = dstAddr,
            PayloadCsum = payload.Checksum(),
            PayloadLen = payload.Size(),
        }))
        {
            received.Invalid.Increment();
            return;
        }

        // RFC 4861: NDP messages need a hop limit of 255 and code 0; RFC 6980:
        // they must not be fragments.
        bool isNDPValid = !hasFragmentHeader && iph.HopLimit() == H.NDPHopLimit && h.Code() == 0;

        ICMPv6Type icmpType = h.Type();
        switch (icmpType)
        {
            case ICMPv6Type.ICMPv6PacketTooBig:
            {
                received.P.PacketTooBig.Increment();
                if (Ipv6.CalculateNetworkMTU(h.MTU(), H.IPv6MinimumSize, out uint networkMTU) is not null)
                {
                    networkMTU = 0;
                }
                HandleControl(Icmpv6SockError.PacketTooBig(networkMTU), pkt);
                break;
            }
            case ICMPv6Type.ICMPv6DstUnreachable:
                received.P.DstUnreachable.Increment();
                switch (h.Code())
                {
                    case ICMPv6Code.ICMPv6NetworkUnreachable:
                        HandleControl(Icmpv6SockError.DestinationNetworkUnreachable, pkt);
                        break;
                    case ICMPv6Code.ICMPv6PortUnreachable:
                        HandleControl(Icmpv6SockError.DestinationPortUnreachable, pkt);
                        break;
                }
                break;
            case ICMPv6Type.ICMPv6NeighborSolicit:
                received.P.NeighborSolicit.Increment();
                if (!isNDPValid || h.AsSpan().Length < H.ICMPv6NeighborSolicitMinimumSize)
                {
                    received.Invalid.Increment();
                    return;
                }
                HandleNeighborSolicit(pkt, h, srcAddr, dstAddr, ref sent, ref received);
                break;
            case ICMPv6Type.ICMPv6NeighborAdvert:
                received.P.NeighborAdvert.Increment();
                if (!isNDPValid || h.AsSpan().Length < H.ICMPv6NeighborAdvertMinimumSize)
                {
                    received.Invalid.Increment();
                    return;
                }
                HandleNeighborAdvert(h, dstAddr, ref received);
                break;
            case ICMPv6Type.ICMPv6EchoRequest:
                received.P.EchoRequest.Increment();
                HandleEchoRequest(pkt, h, srcAddr, dstAddr, iph);
                break;
            case ICMPv6Type.ICMPv6EchoReply:
                received.P.EchoReply.Increment();
                if (h.AsSpan().Length < H.ICMPv6EchoMinimumSize)
                {
                    received.Invalid.Increment();
                    return;
                }
                _dispatcher.DeliverTransportPacket(H.ICMPv6ProtocolNumber, pkt);
                break;
            case ICMPv6Type.ICMPv6TimeExceeded:
                received.P.TimeExceeded.Increment();
                break;
            case ICMPv6Type.ICMPv6ParamProblem:
                received.P.ParamProblem.Increment();
                break;
            case ICMPv6Type.ICMPv6RouterSolicit:
            {
                received.P.RouterSolicit.Increment();
                if (!isNDPValid || h.AsSpan().Length - H.ICMPv6HeaderSize < H.NDPRSMinimumSize)
                {
                    received.Invalid.Increment();
                    return;
                }
                if (!Forwarding())
                {
                    received.RouterOnlyPacketsDroppedByHost.Increment();
                    return;
                }
                NDPRouterSolicit rs = h.MessageBody();
                if (rs.Options().Iter(false, out NDPOptionIterator it) is not null)
                {
                    received.Invalid.Increment();
                    return;
                }
                if (!GetSourceLinkAddr(it, out LinkAddress sourceLinkAddr))
                {
                    received.Invalid.Increment();
                    return;
                }
                if (sourceLinkAddr.Length != 0)
                {
                    if (srcAddr == H.IPv6Any)
                    {
                        received.Invalid.Increment();
                        return;
                    }
                    HandleNeighborProbeResult(Nic.HandleNeighborProbe(Ipv6.ProtocolNumber, srcAddr, sourceLinkAddr));
                }
                break;
            }
            case ICMPv6Type.ICMPv6RouterAdvert:
            {
                received.P.RouterAdvert.Increment();
                if (!isNDPValid || h.AsSpan().Length - H.ICMPv6HeaderSize < H.NDPRAMinimumSize)
                {
                    received.Invalid.Increment();
                    return;
                }
                Address routerAddr = srcAddr;
                if (!H.IsV6LinkLocalUnicastAddress(routerAddr))
                {
                    received.Invalid.Increment();
                    return;
                }
                NDPRouterAdvert ra = h.MessageBody();
                if (ra.Options().Iter(false, out NDPOptionIterator it) is not null)
                {
                    received.Invalid.Increment();
                    return;
                }
                if (!GetSourceLinkAddr(it, out LinkAddress sourceLinkAddr))
                {
                    received.Invalid.Increment();
                    return;
                }
                if (sourceLinkAddr.Length != 0)
                {
                    HandleNeighborProbeResult(Nic.HandleNeighborProbe(Ipv6.ProtocolNumber, routerAddr, sourceLinkAddr));
                }
                lock (Mu)
                {
                    _ndp.HandleRA(routerAddr, ra);
                }
                break;
            }
            case ICMPv6Type.ICMPv6RedirectMsg:
                received.P.RedirectMsg.Increment();
                if (!isNDPValid)
                {
                    received.Invalid.Increment();
                    return;
                }
                break;
            case ICMPv6Type.ICMPv6MulticastListenerQuery:
            case ICMPv6Type.ICMPv6MulticastListenerReport:
            case ICMPv6Type.ICMPv6MulticastListenerV2Report:
            case ICMPv6Type.ICMPv6MulticastListenerDone:
            {
                Span<byte> icmpBody = h.MessageBody();
                switch (icmpType)
                {
                    case ICMPv6Type.ICMPv6MulticastListenerQuery:
                        received.P.MulticastListenerQuery.Increment();
                        break;
                    case ICMPv6Type.ICMPv6MulticastListenerReport:
                        received.P.MulticastListenerReport.Increment();
                        break;
                    case ICMPv6Type.ICMPv6MulticastListenerV2Report:
                        received.P.MulticastListenerReportV2.Increment();
                        break;
                    default:
                        received.P.MulticastListenerDone.Increment();
                        break;
                }
                if (!IsMLDValid(pkt, iph, routerAlert))
                {
                    received.Invalid.Increment();
                    return;
                }
                switch (icmpType)
                {
                    case ICMPv6Type.ICMPv6MulticastListenerQuery:
                        lock (Mu)
                        {
                            if (icmpBody.Length >= H.MLDv2QueryMinimumSize)
                            {
                                _mld.HandleMulticastListenerQueryV2(icmpBody);
                            }
                            else
                            {
                                _mld.HandleMulticastListenerQuery(icmpBody);
                            }
                        }
                        break;
                    case ICMPv6Type.ICMPv6MulticastListenerReport:
                        lock (Mu)
                        {
                            _mld.HandleMulticastListenerReport(icmpBody);
                        }
                        break;
                }
                break;
            }
            default:
                received.Unrecognized.Increment();
                break;
        }
    }

    private static void HandleNeighborProbeResult(Error? err)
    {
        switch (err)
        {
            case null:
            case ErrNotSupported:
                // The NIC may not need link resolution.
                break;
            default:
                throw new InvalidOperationException($"unexpected error when informing NIC of neighbor probe message: {err}");
        }
    }

    private void HandleNeighborSolicit(PacketBuffer pkt, ICMPv6 h, Address srcAddr, Address dstAddr, ref MultiCounterICMPv6SentPacketStats sent, ref MultiCounterICMPv6ReceivedPacketStats received)
    {
        NDPNeighborSolicit ns = h.MessageBody();
        Address targetAddr = ns.TargetAddress();
        if (H.IsV6MulticastAddress(targetAddr))
        {
            received.Invalid.Increment();
            return;
        }
        if (ns.Options().Iter(false, out NDPOptionIterator it) is not null)
        {
            received.Invalid.Increment();
            return;
        }

        if (HasTentativeAddr(targetAddr))
        {
            // A node performing DAD for our tentative address (RFC 4862
            // section 5.4.3) sends from the unspecified address.
            if (srcAddr == H.IPv6Any)
            {
                ReadOnlySpan<byte> nonce = default;
                while (true)
                {
                    if (it.Next(out NDPOption opt, out bool done) is not null)
                    {
                        received.Invalid.Increment();
                        return;
                    }
                    if (done)
                    {
                        break;
                    }
                    if (opt.Kind == NDPOptionIdentifier.NdpNonceOptionType)
                    {
                        nonce = opt.AsNonce().Nonce();
                        break;
                    }
                }
                switch (DupTentativeAddrDetected(targetAddr, default, nonce))
                {
                    case null:
                    case ErrBadAddress:
                    case ErrInvalidEndpointState:
                        break;
                    case { } err:
                        throw new InvalidOperationException($"unexpected error handling duplicate tentative address: {err}");
                }
            }
            return;
        }

        if (!CheckLocalAddress(targetAddr))
        {
            return;
        }
        if (!GetSourceLinkAddr(it, out LinkAddress sourceLinkAddr))
        {
            received.Invalid.Increment();
            return;
        }
        bool unspecifiedSource = srcAddr == H.IPv6Any;
        if (sourceLinkAddr.Length == 0)
        {
            if (H.IsV6MulticastAddress(dstAddr) && !unspecifiedSource)
            {
                received.Invalid.Increment();
                return;
            }
        }
        else if (unspecifiedSource)
        {
            received.Invalid.Increment();
            return;
        }
        else
        {
            HandleNeighborProbeResult(Nic.HandleNeighborProbe(Ipv6.ProtocolNumber, srcAddr, sourceLinkAddr));
        }

        if (unspecifiedSource && !H.IsSolicitedNodeAddr(dstAddr))
        {
            received.Invalid.Increment();
            return;
        }

        Address remoteAddr = unspecifiedSource ? H.IPv6AllNodesMulticastAddress : srcAddr;
        if (Proto.Stack.FindRoute(Nic.ID(), targetAddr, remoteAddr, Ipv6.ProtocolNumber, false, out StackRoute? r) is not null)
        {
            return;
        }
        try
        {
            if (sourceLinkAddr.Length != 0)
            {
                r!.ResolveWith(sourceLinkAddr);
            }
            NDPOptionsSerializer optsSerializer = new NDPSerializableOption[] { NDPSerializableOption.TargetLinkLayerAddress(Nic.LinkAddress()) };
            int neighborAdvertSize = H.ICMPv6NeighborAdvertMinimumSize + optsSerializer.Length();
            PacketBuffer napkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = r!.MaxHeaderLength() + neighborAdvertSize,
            });
            try
            {
                napkt.TransportProtocolNumber = H.ICMPv6ProtocolNumber;
                ICMPv6 packet = napkt.TransportHeader().Push(neighborAdvertSize);
                packet.SetType(ICMPv6Type.ICMPv6NeighborAdvert);
                NDPNeighborAdvert na = packet.MessageBody();
                na.SetSolicitedFlag(!unspecifiedSource);
                na.SetOverrideFlag(true);
                na.SetRouterFlag(Forwarding());
                na.SetTargetAddress(targetAddr);
                na.Options().Serialize(optsSerializer);
                packet.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams
                {
                    Header = packet,
                    Src = r.LocalAddress(),
                    Dst = r.RemoteAddress(),
                }));
                if (r.WritePacket(new NetworkHeaderParams { Protocol = H.ICMPv6ProtocolNumber, TTL = H.NDPHopLimit, TOS = StackT.DefaultTOS }, napkt) is not null)
                {
                    sent.Dropped.Increment();
                    return;
                }
                sent.P.NeighborAdvert.Increment();
            }
            finally
            {
                napkt.DecRef();
            }
        }
        finally
        {
            r!.Release();
        }
    }

    private void HandleNeighborAdvert(ICMPv6 h, Address dstAddr, ref MultiCounterICMPv6ReceivedPacketStats received)
    {
        NDPNeighborAdvert na = h.MessageBody();
        if (na.Options().Iter(false, out NDPOptionIterator it) is not null)
        {
            received.Invalid.Increment();
            return;
        }
        if (!GetTargetLinkAddr(it, out LinkAddress targetLinkAddr))
        {
            received.Invalid.Increment();
            return;
        }
        Address targetAddr = na.TargetAddress();
        lock (_dadMu)
        {
            _dad.StopLocked(targetAddr, new DADDupAddrDetected(targetLinkAddr));
        }
        if (HasTentativeAddr(targetAddr))
        {
            switch (DupTentativeAddrDetected(targetAddr, targetLinkAddr, default))
            {
                case null:
                case ErrBadAddress:
                case ErrInvalidEndpointState:
                    return;
                case { } err:
                    throw new InvalidOperationException($"unexpected error handling duplicate tentative address: {err}");
            }
        }
        if (H.IsV6MulticastAddress(dstAddr) && na.SolicitedFlag())
        {
            received.Invalid.Increment();
            return;
        }
        switch (Nic.HandleNeighborConfirmation(Ipv6.ProtocolNumber, targetAddr, targetLinkAddr, new ReachabilityConfirmationFlags
        {
            Solicited = na.SolicitedFlag(),
            Override = na.OverrideFlag(),
            IsRouter = na.RouterFlag(),
        }))
        {
            case null:
            case ErrNotSupported:
                break;
            case { } err:
                throw new InvalidOperationException($"unexpected error when informing NIC of neighbor confirmation message: {err}");
        }
    }

    private void HandleEchoRequest(PacketBuffer pkt, ICMPv6 h, Address srcAddr, Address dstAddr, IPv6View iph)
    {
        Gvx.Buffer replyPayload = pkt.Data().ToBuffer();
        Span<byte> replyHeader = stackalloc byte[H.ICMPv6EchoMinimumSize];
        h.AsSpan()[..H.ICMPv6EchoMinimumSize].CopyTo(replyHeader);
        // Go keeps a slice of the request's IP header; delivery may change
        // the packet, so keep a copy of the fixed header.
        Span<byte> ipHdr = stackalloc byte[H.IPv6MinimumSize];
        iph.AsSpan()[..H.IPv6MinimumSize].CopyTo(ipHdr);

        bool defaultHandlerHandled = false;
        if (_dispatcher is ITransportDispatcherWithDefaultHandlerResult d)
        {
            d.DeliverTransportPacketWithDefaultHandlerResult(H.ICMPv6ProtocolNumber, pkt, out defaultHandlerHandled);
        }
        else
        {
            _dispatcher.DeliverTransportPacket(H.ICMPv6ProtocolNumber, pkt);
        }
        if (defaultHandlerHandled)
        {
            replyPayload.Release();
            return;
        }
        SendICMPEchoReply(replyPayload, replyHeader, srcAddr, dstAddr, ipHdr);
    }

    private void SendICMPEchoReply(Gvx.Buffer replyPayload, ReadOnlySpan<byte> replyHeader, Address srcAddr, Address dstAddr, IPv6View ipHdr)
    {
        ref MultiCounterICMPv6SentPacketStats sent = ref Stats_.ICMP.PacketsSent;
        Address localAddr = H.IsV6MulticastAddress(dstAddr) ? default : dstAddr;
        if (Proto.Stack.FindRoute(Nic.ID(), localAddr, srcAddr, Ipv6.ProtocolNumber, false, out StackRoute? r) is not null)
        {
            replyPayload.Release();
            return;
        }
        try
        {
            if (!Proto.AllowICMPReply(ICMPv6Type.ICMPv6EchoReply))
            {
                sent.RateLimited.Increment();
                replyPayload.Release();
                return;
            }
            PacketBuffer replyPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = r!.MaxHeaderLength() + H.ICMPv6EchoMinimumSize,
                Payload = replyPayload,
            });
            try
            {
                ICMPv6 icmp = replyPkt.TransportHeader().Push(H.ICMPv6EchoMinimumSize);
                replyPkt.TransportProtocolNumber = H.ICMPv6ProtocolNumber;
                replyHeader.CopyTo(icmp.AsSpan());
                icmp.SetType(ICMPv6Type.ICMPv6EchoReply);
                PacketData replyData = replyPkt.Data();
                icmp.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams
                {
                    Header = icmp,
                    Src = r.LocalAddress(),
                    Dst = r.RemoteAddress(),
                    PayloadCsum = replyData.Checksum(),
                    PayloadLen = replyData.Size(),
                }));
                byte replyTClass = ipHdr.TOS().Tos;
                if (r.WritePacket(new NetworkHeaderParams
                {
                    Protocol = H.ICMPv6ProtocolNumber,
                    TTL = r.DefaultTTL(),
                    TOS = replyTClass,
                }, replyPkt) is not null)
                {
                    sent.Dropped.Increment();
                    return;
                }
                sent.P.EchoReply.Increment();
            }
            finally
            {
                replyPkt.DecRef();
            }
        }
        finally
        {
            r!.Release();
        }
    }

    public NetworkProtocolNumber LinkAddressProtocol() => H.IPv6ProtocolNumber;

    public Error? LinkAddressRequest(Address targetAddr, Address localAddr, LinkAddress remoteLinkAddr)
    {
        Address remoteAddr = targetAddr;
        if (remoteLinkAddr.Length == 0)
        {
            remoteAddr = H.SolicitedNodeAddr(targetAddr);
            remoteLinkAddr = H.EthernetAddressFromMulticastIPv6Address(remoteAddr);
        }
        if (localAddr.BitLen() == 0)
        {
            IAddressEndpoint? addressEndpoint = AcquireOutgoingPrimaryAddress(remoteAddr, default, false);
            if (addressEndpoint is null)
            {
                return ErrNetworkUnreachable.Instance;
            }
            localAddr = addressEndpoint.AddressWithPrefix().Address;
            addressEndpoint.DecRef();
        }
        else if (!CheckLocalAddress(localAddr))
        {
            return ErrBadLocalAddress.Instance;
        }
        return SendNDPNS(localAddr, remoteAddr, targetAddr, remoteLinkAddr,
            new NDPSerializableOption[] { NDPSerializableOption.SourceLinkLayerAddress(Nic.LinkAddress()) });
    }

    public bool ResolveStaticAddress(Address addr, out LinkAddress linkAddr)
    {
        if (H.IsV6MulticastAddress(addr))
        {
            linkAddr = H.EthernetAddressFromMulticastIPv6Address(addr);
            return true;
        }
        linkAddr = default;
        return false;
    }

    // sendNDPNS sends a Neighbor Solicitation.
    internal Error? SendNDPNS(Address srcAddr, Address dstAddr, Address targetAddr, LinkAddress remoteLinkAddr, NDPOptionsSerializer opts)
    {
        int size = H.ICMPv6NeighborSolicitMinimumSize + opts.Length();
        View icmpView = View.NewSize(size);
        ICMPv6 icmp = icmpView.AsSlice();
        icmp.SetType(ICMPv6Type.ICMPv6NeighborSolicit);
        NDPNeighborSolicit ns = icmp.MessageBody();
        ns.SetTargetAddress(targetAddr);
        ns.Options().Serialize(opts);
        icmp.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams { Header = icmp, Src = srcAddr, Dst = dstAddr }));

        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = MaxHeaderLength(),
            Payload = Gvx.Buffer.MakeWithView(icmpView),
        });
        try
        {
            if (Ipv6.AddIPHeader(srcAddr, dstAddr, pkt, new NetworkHeaderParams
            {
                Protocol = H.ICMPv6ProtocolNumber,
                TTL = H.NDPHopLimit,
            }, default) is { } err)
            {
                throw new InvalidOperationException($"failed to add IP header: {err}");
            }
            Error? werr = Nic.WritePacketToRemote(remoteLinkAddr, pkt);
            if (werr is not null)
            {
                Stats_.ICMP.PacketsSent.Dropped.Increment();
            }
            else
            {
                Stats_.ICMP.PacketsSent.P.NeighborSolicit.Increment();
            }
            return werr;
        }
        finally
        {
            pkt.DecRef();
        }
    }
}

internal sealed partial class Protocol
{
    // returnError sends the ICMPv6 error for reason back to the sender of pkt.
    internal Error? ReturnError(IcmpReason reason, PacketBuffer pkt, bool deliveredLocally)
    {
        IPv6View origIPHdr = pkt.NetworkHeader().Slice();
        Address origIPHdrSrc = origIPHdr.SourceAddress();
        Address origIPHdrDst = origIPHdr.DestinationAddress();

        bool allowResponseToMulticast = reason.RespondsToMulticast();
        bool isOrigDstMulticast = H.IsV6MulticastAddress(origIPHdrDst);
        if ((!allowResponseToMulticast && isOrigDstMulticast) || origIPHdrSrc == H.IPv6Any)
        {
            return null;
        }
        Address localAddr = origIPHdrDst;
        if (!deliveredLocally || isOrigDstMulticast)
        {
            localAddr = default;
        }
        if (Stack.FindRoute(pkt.NICID, localAddr, origIPHdrSrc, Ipv6.ProtocolNumber, false, out StackRoute? route) is { } err)
        {
            return err;
        }
        try
        {
            return ReturnErrorWithRoute(reason, pkt, route!);
        }
        finally
        {
            route!.Release();
        }
    }

    private Error? ReturnErrorWithRoute(IcmpReason reason, PacketBuffer pkt, StackRoute route)
    {
        if (!GetEndpointForNIC(route.NICID(), out Endpoint? netEP))
        {
            return ErrNotConnected.Instance;
        }
        if (pkt.TransportProtocolNumber == H.ICMPv6ProtocolNumber)
        {
            ICMPv6Type typ = ((ICMPv6)pkt.TransportHeader().Slice()).Type();
            if (typ.IsErrorType() || typ == ICMPv6Type.ICMPv6RedirectMsg)
            {
                return null;
            }
        }

        ref MultiCounterICMPv6SentPacketStats sent = ref netEP!.Stats_.ICMP.PacketsSent;
        ICMPv6Type icmpType;
        ICMPv6Code icmpCode;
        uint typeSpecific = 0;
        switch (reason.Kind)
        {
            case IcmpReasonKind.ParameterProblem:
                (icmpType, icmpCode, typeSpecific) = (ICMPv6Type.ICMPv6ParamProblem, reason.Code, reason.Pointer);
                break;
            case IcmpReasonKind.AdministrativelyProhibited:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6Prohibited);
                break;
            case IcmpReasonKind.PortUnreachable:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6PortUnreachable);
                break;
            case IcmpReasonKind.NetUnreachable:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6NetworkUnreachable);
                break;
            case IcmpReasonKind.HostUnreachable:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6DstUnreachable, ICMPv6Code.ICMPv6AddressUnreachable);
                break;
            case IcmpReasonKind.PacketTooBig:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6PacketTooBig, H.ICMPv6UnusedCode);
                break;
            case IcmpReasonKind.HopLimitExceeded:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6TimeExceeded, ICMPv6Code.ICMPv6HopLimitExceeded);
                break;
            case IcmpReasonKind.ReassemblyTimeout:
                (icmpType, icmpCode) = (ICMPv6Type.ICMPv6TimeExceeded, ICMPv6Code.ICMPv6ReassemblyTimeout);
                break;
            default:
                throw new InvalidOperationException($"unsupported ICMP type {reason.Kind}");
        }

        if (!AllowICMPReply(icmpType))
        {
            sent.RateLimited.Increment();
            return null;
        }

        int mtu = (int)route.MTU();
        const int maxIPv6Data = H.IPv6MinimumMTU - H.IPv6FixedHeaderSize;
        if (mtu > maxIPv6Data)
        {
            mtu = maxIPv6Data;
        }
        int available = mtu - H.ICMPv6ErrorHeaderSize;
        if (available < H.IPv6MinimumSize)
        {
            return null;
        }
        int networkSize = pkt.NetworkHeader().Slice().Length;
        int transportSize = pkt.TransportHeader().Slice().Length;
        int payloadLen = networkSize + transportSize + pkt.Data().Size();
        if (payloadLen > available)
        {
            payloadLen = available;
        }
        Gvx.Buffer payload = Gvx.Buffer.MakeWithView(pkt.NetworkHeader().View());
        payload.Append(pkt.TransportHeader().View());
        int dataCap = payloadLen - (int)payload.Size;
        if (dataCap > 0)
        {
            Gvx.Buffer buf = pkt.Data().ToBuffer();
            buf.Truncate(dataCap);
            payload.Merge(ref buf);
        }
        else
        {
            payload.Truncate(payloadLen);
        }

        PacketBuffer newPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = route.MaxHeaderLength() + H.ICMPv6ErrorHeaderSize,
            Payload = payload,
        });
        try
        {
            newPkt.TransportProtocolNumber = H.ICMPv6ProtocolNumber;
            ICMPv6 icmpHdr = newPkt.TransportHeader().Push(H.ICMPv6DstUnreachableMinimumSize);
            icmpHdr.SetType(icmpType);
            icmpHdr.SetCode(icmpCode);
            icmpHdr.SetTypeSpecific(typeSpecific);
            PacketData pktData = newPkt.Data();
            icmpHdr.SetChecksum(H.ICMPv6Checksum(new ICMPv6ChecksumParams
            {
                Header = icmpHdr,
                Src = route.LocalAddress(),
                Dst = route.RemoteAddress(),
                PayloadCsum = pktData.Checksum(),
                PayloadLen = pktData.Size(),
            }));
            if (route.WritePacket(new NetworkHeaderParams
            {
                Protocol = H.ICMPv6ProtocolNumber,
                TTL = route.DefaultTTL(),
                TOS = StackT.DefaultTOS,
            }, newPkt) is { } werr)
            {
                sent.Dropped.Increment();
                return werr;
            }
            switch (reason.Kind)
            {
                case IcmpReasonKind.ParameterProblem:
                    sent.P.ParamProblem.Increment();
                    break;
                case IcmpReasonKind.PacketTooBig:
                    sent.P.PacketTooBig.Increment();
                    break;
                case IcmpReasonKind.HopLimitExceeded:
                case IcmpReasonKind.ReassemblyTimeout:
                    sent.P.TimeExceeded.Increment();
                    break;
                default:
                    sent.P.DstUnreachable.Increment();
                    break;
            }
            return null;
        }
        finally
        {
            newPkt.DecRef();
        }
    }

    public void OnReassemblyTimeout(PacketBuffer? pkt)
    {
        if (pkt is not null)
        {
            ReturnError(IcmpReason.ReassemblyTimeout, pkt, deliveredLocally: true);
        }
    }
}
