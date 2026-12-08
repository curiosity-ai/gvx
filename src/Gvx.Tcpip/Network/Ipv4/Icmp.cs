// Port of pkg/tcpip/network/ipv4/icmp.go: ICMPv4 (RFC 792) handling, echo
// replies, and ICMP error generation.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using HeaderParse = Gvx.Tcpip.Header.Parse.Parse;
using IPv4View = Gvx.Tcpip.Header.IPv4;
using StackRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Network.Ipv4;

/// <summary>
/// An ICMPv4 Destination Unreachable error delivered to transport endpoints
/// (the icmpv4*SockError types).
/// </summary>
internal sealed class Icmpv4SockError(ICMPv4Code code, TransportErrorKind kind, uint info = 0) : ITransportError
{
    internal static readonly Icmpv4SockError DestinationHostUnreachable = new(ICMPv4Code.ICMPv4HostUnreachable, TransportErrorKind.DestinationHostUnreachableTransportError);
    internal static readonly Icmpv4SockError DestinationNetUnreachable = new(ICMPv4Code.ICMPv4NetUnreachable, TransportErrorKind.DestinationNetworkUnreachableTransportError);
    internal static readonly Icmpv4SockError DestinationPortUnreachable = new(ICMPv4Code.ICMPv4PortUnreachable, TransportErrorKind.DestinationPortUnreachableTransportError);
    internal static readonly Icmpv4SockError DestinationProtoUnreachable = new(ICMPv4Code.ICMPv4ProtoUnreachable, TransportErrorKind.DestinationProtoUnreachableTransportError);
    internal static readonly Icmpv4SockError SourceRouteFailed = new(ICMPv4Code.ICMPv4SourceRouteFailed, TransportErrorKind.SourceRouteFailedTransportError);
    internal static readonly Icmpv4SockError SourceHostIsolated = new(ICMPv4Code.ICMPv4SourceHostIsolated, TransportErrorKind.SourceHostIsolatedTransportError);
    internal static readonly Icmpv4SockError DestinationHostUnknown = new(ICMPv4Code.ICMPv4DestinationHostUnknown, TransportErrorKind.DestinationHostDownTransportError);

    internal static Icmpv4SockError FragmentationNeeded(uint mtu) => new(ICMPv4Code.ICMPv4FragmentationNeeded, TransportErrorKind.PacketTooBigTransportError, mtu);

    public SockErrOrigin Origin() => SockErrOrigin.SockExtErrorOriginICMP;

    public byte Type() => (byte)ICMPv4Type.ICMPv4DstUnreachable;

    public byte Code() => (byte)code;

    public uint Info() => info;

    public TransportErrorKind Kind() => kind;
}

/// <summary>The kinds of ICMP error IPv4 sends (the icmpReason* types).</summary>
internal enum IcmpReasonKind : byte
{
    NetworkProhibited,
    HostProhibited,
    AdministrativelyProhibited,
    PortUnreachable,
    ProtoUnreachable,
    TTLExceeded,
    ReassemblyTimeout,
    ParamProblem,
    NetworkUnreachable,
    FragmentationNeeded,
    HostUnreachable,
}

/// <summary>An ICMP error to send (ipv4.icmpReason).</summary>
internal readonly record struct IcmpReason(IcmpReasonKind Kind, byte Pointer = 0, uint Mtu = 0)
{
    internal static IcmpReason NetworkProhibited => new(IcmpReasonKind.NetworkProhibited);

    internal static IcmpReason HostProhibited => new(IcmpReasonKind.HostProhibited);

    internal static IcmpReason AdministrativelyProhibited => new(IcmpReasonKind.AdministrativelyProhibited);

    internal static IcmpReason PortUnreachable => new(IcmpReasonKind.PortUnreachable);

    internal static IcmpReason ProtoUnreachable => new(IcmpReasonKind.ProtoUnreachable);

    internal static IcmpReason TTLExceeded => new(IcmpReasonKind.TTLExceeded);

    internal static IcmpReason ReassemblyTimeout => new(IcmpReasonKind.ReassemblyTimeout);

    internal static IcmpReason NetworkUnreachable => new(IcmpReasonKind.NetworkUnreachable);

    internal static IcmpReason HostUnreachable => new(IcmpReasonKind.HostUnreachable);

    internal static IcmpReason ParamProblem(byte pointer) => new(IcmpReasonKind.ParamProblem, pointer);

    internal static IcmpReason FragmentationNeeded(uint mtu) => new(IcmpReasonKind.FragmentationNeeded, 0, mtu);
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
    private void HandleControl(ITransportError errInfo, PacketBuffer pkt)
    {
        if (!pkt.Data().PullUp(H.IPv4MinimumSize, out Span<byte> h))
        {
            return;
        }
        IPv4View hdr = h;
        Address srcAddr = hdr.SourceAddress();
        if (!CheckLocalAddress(srcAddr))
        {
            return;
        }
        if (!pkt.Data().PullUp(H.IPv4MinimumSize, out h))
        {
            return;
        }
        hdr = h;
        int hlen = hdr.HeaderLength();
        if (pkt.Data().Size() < hlen || hdr.FragmentOffset() != 0)
        {
            return;
        }
        TransportProtocolNumber p = hdr.TransportProtocol();
        Address dstAddr = hdr.DestinationAddress();
        if (!pkt.Data().Consume(hlen, out _))
        {
            throw new InvalidOperationException($"could not consume the IP header of {hlen} bytes");
        }
        _dispatcher.DeliverTransportError(srcAddr, dstAddr, Ipv4.ProtocolNumber, p, errInfo, pkt);
    }

    private void HandleICMP(PacketBuffer pkt)
    {
        ref MultiCounterICMPv4ReceivedPacketStats received = ref Stats_.ICMP.PacketsReceived;
        ICMPv4 h = pkt.TransportHeader().Slice();
        if (h.AsSpan().Length < H.ICMPv4MinimumSize)
        {
            received.Invalid.Increment();
            return;
        }
        if (Xsum.Calculate(h.AsSpan(), pkt.Data().Checksum()) != 0xffff)
        {
            received.Invalid.Increment();
            if (h.Type() == ICMPv4Type.ICMPv4Echo)
            {
                _dispatcher.DeliverTransportPacket(H.ICMPv4ProtocolNumber, pkt);
            }
            return;
        }

        Span<byte> newOptions = stackalloc byte[H.IPv4MaximumOptionsSize];
        int newOptionsLen = 0;
        IPv4View iph = pkt.NetworkHeader().Slice();
        Span<byte> opts = iph.Options().AsSpan();
        if (opts.Length != 0)
        {
            OptionsUsage op = h.Type() == ICMPv4Type.ICMPv4Echo ? OptionsUsage.Echo : OptionsUsage.Receive;
            IPv4OptParameterProblem? optProblem = ProcessIPOptions(pkt, opts, op, newOptions, out newOptionsLen, out _);
            if (optProblem is { } pp)
            {
                if (pp.NeedICMP)
                {
                    Proto.ReturnError(IcmpReason.ParamProblem(pp.Pointer), pkt, deliveredLocally: true);
                    Stats_.IP.MalformedPacketsReceived.Increment();
                }
                return;
            }
            iph = pkt.NetworkHeader().Slice();
            ReplaceOptions(iph.Options().AsSpan(), newOptions[..newOptionsLen]);
            h = pkt.TransportHeader().Slice();
        }

        switch (h.Type())
        {
            case ICMPv4Type.ICMPv4Echo:
                HandleEcho(pkt, newOptions[..newOptionsLen]);
                break;
            case ICMPv4Type.ICMPv4EchoReply:
                received.P.EchoReply.Increment();
                _dispatcher.DeliverTransportPacket(H.ICMPv4ProtocolNumber, pkt);
                break;
            case ICMPv4Type.ICMPv4DstUnreachable:
                received.P.DstUnreachable.Increment();
                ushort mtu = h.MTU();
                switch (h.Code())
                {
                    case ICMPv4Code.ICMPv4NetUnreachable:
                    case ICMPv4Code.ICMPv4DestinationNetworkUnknown:
                    case ICMPv4Code.ICMPv4NetUnreachableForTos:
                    case ICMPv4Code.ICMPv4NetProhibited:
                        HandleControl(Icmpv4SockError.DestinationNetUnreachable, pkt);
                        break;
                    case ICMPv4Code.ICMPv4HostUnreachable:
                    case ICMPv4Code.ICMPv4HostProhibited:
                    case ICMPv4Code.ICMPv4AdminProhibited:
                    case ICMPv4Code.ICMPv4HostUnreachableForTos:
                    case ICMPv4Code.ICMPv4HostPrecedenceViolation:
                    case ICMPv4Code.ICMPv4PrecedenceCutInEffect:
                        HandleControl(Icmpv4SockError.DestinationHostUnreachable, pkt);
                        break;
                    case ICMPv4Code.ICMPv4PortUnreachable:
                        HandleControl(Icmpv4SockError.DestinationPortUnreachable, pkt);
                        break;
                    case ICMPv4Code.ICMPv4FragmentationNeeded:
                        if (Ipv4.CalculateNetworkMTU(mtu, H.IPv4MinimumSize, out uint networkMTU) is not null)
                        {
                            networkMTU = 0;
                        }
                        HandleControl(Icmpv4SockError.FragmentationNeeded(networkMTU), pkt);
                        break;
                    case ICMPv4Code.ICMPv4ProtoUnreachable:
                        HandleControl(Icmpv4SockError.DestinationProtoUnreachable, pkt);
                        break;
                    case ICMPv4Code.ICMPv4SourceRouteFailed:
                        HandleControl(Icmpv4SockError.SourceRouteFailed, pkt);
                        break;
                    case ICMPv4Code.ICMPv4SourceHostIsolated:
                        HandleControl(Icmpv4SockError.SourceHostIsolated, pkt);
                        break;
                    case ICMPv4Code.ICMPv4DestinationHostUnknown:
                        HandleControl(Icmpv4SockError.DestinationHostUnknown, pkt);
                        break;
                }
                break;
            case ICMPv4Type.ICMPv4SrcQuench:
                received.P.SrcQuench.Increment();
                break;
            case ICMPv4Type.ICMPv4Redirect:
                received.P.Redirect.Increment();
                break;
            case ICMPv4Type.ICMPv4TimeExceeded:
                received.P.TimeExceeded.Increment();
                break;
            case ICMPv4Type.ICMPv4ParamProblem:
                received.P.ParamProblem.Increment();
                break;
            case ICMPv4Type.ICMPv4Timestamp:
                received.P.Timestamp.Increment();
                break;
            case ICMPv4Type.ICMPv4TimestampReply:
                received.P.TimestampReply.Increment();
                break;
            case ICMPv4Type.ICMPv4InfoRequest:
                received.P.InfoRequest.Increment();
                break;
            case ICMPv4Type.ICMPv4InfoReply:
                received.P.InfoReply.Increment();
                break;
            default:
                received.Invalid.Increment();
                break;
        }
    }

    private void HandleEcho(PacketBuffer pkt, ReadOnlySpan<byte> newOptions)
    {
        Stats_.ICMP.PacketsReceived.P.EchoRequest.Increment();
        View? replyData = StackT.PayloadSince(pkt.TransportHeader());
        try
        {
            bool localAddressTemporary = pkt.NetworkPacketInfo.LocalAddressTemporary;
            bool localAddressBroadcast = pkt.NetworkPacketInfo.LocalAddressBroadcast;

            // The delivery below may change the packet, so keep the request's
            // base IP header, as Go keeps its slice.
            Span<byte> ipHdr = stackalloc byte[H.IPv4MinimumSize];
            pkt.NetworkHeader().Slice()[..H.IPv4MinimumSize].CopyTo(ipHdr);

            bool defaultHandlerHandled = false;
            if (_dispatcher is ITransportDispatcherWithDefaultHandlerResult d)
            {
                d.DeliverTransportPacketWithDefaultHandlerResult(H.ICMPv4ProtocolNumber, pkt, out defaultHandlerHandled);
            }
            else
            {
                _dispatcher.DeliverTransportPacket(H.ICMPv4ProtocolNumber, pkt);
            }
            if (defaultHandlerHandled || localAddressTemporary || localAddressBroadcast || H.IsV4MulticastAddress(((IPv4View)ipHdr).DestinationAddress()))
            {
                return;
            }
            SendICMPEchoReply(replyData!, ipHdr, newOptions, localAddressBroadcast);
        }
        finally
        {
            replyData?.Release();
        }
    }

    private void SendICMPEchoReply(View replyData, ReadOnlySpan<byte> ipHdrBase, ReadOnlySpan<byte> newOptions, bool localAddressBroadcast)
    {
        ref MultiCounterICMPv4SentPacketStats sent = ref Stats_.ICMP.PacketsSent;
        if (!Proto.AllowICMPReply(ICMPv4Type.ICMPv4EchoReply, H.ICMPv4UnusedCode))
        {
            sent.RateLimited.Increment();
            return;
        }
        IPv4View ipHdr = System.Runtime.InteropServices.MemoryMarshal.CreateSpan(
            ref System.Runtime.InteropServices.MemoryMarshal.GetReference(ipHdrBase), ipHdrBase.Length);
        Address localAddr = ipHdr.DestinationAddress();
        if (localAddressBroadcast || H.IsV4MulticastAddress(localAddr))
        {
            localAddr = default;
        }
        if (Proto.Stack.FindRoute(Nic.ID(), localAddr, ipHdr.SourceAddress(), Ipv4.ProtocolNumber, false, out StackRoute? r) is not null)
        {
            return;
        }
        try
        {
            if (!Proto.GetEndpointForNIC(r!.NICID(), out Endpoint? outgoingEP))
            {
                sent.Dropped.Increment();
                return;
            }
            byte replyHeaderLength = (byte)(H.IPv4MinimumSize + newOptions.Length);
            View replyIPHdrView = View.NewSize(replyHeaderLength);
            Span<byte> rb = replyIPHdrView.AsSlice();
            ipHdrBase[..H.IPv4MinimumSize].CopyTo(rb);
            newOptions.CopyTo(rb[H.IPv4MinimumSize..]);
            IPv4View replyIPHdr = rb;
            replyIPHdr.SetHeaderLength(replyHeaderLength);
            replyIPHdr.SetSourceAddress(r.LocalAddress());
            replyIPHdr.SetDestinationAddress(r.RemoteAddress());
            replyIPHdr.SetTTL(r.DefaultTTL());
            replyIPHdr.SetTotalLength((ushort)(rb.Length + replyData.Size));
            replyIPHdr.SetChecksum(0);
            replyIPHdr.SetChecksum((ushort)~replyIPHdr.CalculateChecksum());

            ICMPv4 replyICMPHdr = replyData.AsSlice();
            replyICMPHdr.SetType(ICMPv4Type.ICMPv4EchoReply);
            replyICMPHdr.SetChecksum(0);
            replyICMPHdr.SetChecksum((ushort)~Xsum.Calculate(replyData.AsSlice(), 0));

            Gvx.Buffer replyBuf = Gvx.Buffer.MakeWithView(replyIPHdrView);
            replyBuf.Append(replyData.Clone());
            PacketBuffer replyPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
            {
                ReserveHeaderBytes = r.MaxHeaderLength(),
                Payload = replyBuf,
            });
            try
            {
                if (!HeaderParse.IPv4(replyPkt))
                {
                    throw new InvalidOperationException("expected to parse IPv4 header we just created");
                }
                if (!HeaderParse.ICMPv4(replyPkt))
                {
                    throw new InvalidOperationException("expected to parse ICMPv4 header we just created");
                }
                if (outgoingEP!.WritePacketInner(r, replyPkt) is not null)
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
}

internal sealed partial class Protocol
{
    // returnError sends the ICMP error for reason back to the sender of pkt,
    // which must hold a valid IPv4 packet.
    internal Error? ReturnError(IcmpReason reason, PacketBuffer pkt, bool deliveredLocally)
    {
        IPv4View origIPHdr = pkt.NetworkHeader().Slice();
        Address origIPHdrSrc = origIPHdr.SourceAddress();
        Address origIPHdrDst = origIPHdr.DestinationAddress();
        if (pkt.NetworkPacketInfo.LocalAddressBroadcast || H.IsV4MulticastAddress(origIPHdrDst) || origIPHdrSrc == H.IPv4Any)
        {
            return null;
        }
        Address localAddr = deliveredLocally ? origIPHdrDst : default;
        if (Stack.FindRoute(pkt.NICID, localAddr, origIPHdrSrc, Ipv4.ProtocolNumber, false, out StackRoute? route) is { } err)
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
        IPv4View origIPHdr = pkt.NetworkHeader().Slice();
        Span<byte> transportHeader = pkt.TransportHeader().Slice();
        if (origIPHdr.Protocol() == (byte)H.ICMPv4ProtocolNumber)
        {
            if (transportHeader.Length < H.ICMPv4MinimumSize)
            {
                return null;
            }
            switch (((ICMPv4)transportHeader).Type())
            {
                case ICMPv4Type.ICMPv4EchoReply:
                case ICMPv4Type.ICMPv4Echo:
                case ICMPv4Type.ICMPv4Timestamp:
                case ICMPv4Type.ICMPv4TimestampReply:
                case ICMPv4Type.ICMPv4InfoRequest:
                case ICMPv4Type.ICMPv4InfoReply:
                    break;
                default:
                    return null;
            }
        }

        ref MultiCounterICMPv4SentPacketStats sent = ref netEP!.Stats_.ICMP.PacketsSent;
        ICMPv4Type icmpType;
        ICMPv4Code icmpCode;
        byte pointer = 0;
        ushort nextHopMTU = 0;
        bool timeExceeded = false;
        bool paramProblem = false;
        switch (reason.Kind)
        {
            case IcmpReasonKind.NetworkProhibited:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4NetProhibited);
                break;
            case IcmpReasonKind.HostProhibited:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4HostProhibited);
                break;
            case IcmpReasonKind.AdministrativelyProhibited:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4AdminProhibited);
                break;
            case IcmpReasonKind.PortUnreachable:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4PortUnreachable);
                break;
            case IcmpReasonKind.ProtoUnreachable:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4ProtoUnreachable);
                break;
            case IcmpReasonKind.NetworkUnreachable:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4NetUnreachable);
                break;
            case IcmpReasonKind.HostUnreachable:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4HostUnreachable);
                break;
            case IcmpReasonKind.FragmentationNeeded:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4DstUnreachable, ICMPv4Code.ICMPv4FragmentationNeeded);
                nextHopMTU = (ushort)Math.Min(reason.Mtu, ushort.MaxValue);
                break;
            case IcmpReasonKind.TTLExceeded:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4TimeExceeded, ICMPv4Code.ICMPv4TTLExceeded);
                timeExceeded = true;
                break;
            case IcmpReasonKind.ReassemblyTimeout:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4TimeExceeded, ICMPv4Code.ICMPv4ReassemblyTimeout);
                timeExceeded = true;
                break;
            case IcmpReasonKind.ParamProblem:
                (icmpType, icmpCode) = (ICMPv4Type.ICMPv4ParamProblem, H.ICMPv4UnusedCode);
                pointer = reason.Pointer;
                paramProblem = true;
                break;
            default:
                throw new InvalidOperationException($"unsupported ICMP type {reason.Kind}");
        }

        if (!AllowICMPReply(icmpType, icmpCode))
        {
            sent.RateLimited.Increment();
            return null;
        }

        int mtu = (int)route.MTU();
        const int maxIPData = H.IPv4MinimumProcessableDatagramSize - H.IPv4MinimumSize;
        if (mtu > maxIPData)
        {
            mtu = maxIPData;
        }
        int available = mtu - H.ICMPv4MinimumSize;
        if (available < origIPHdr.AsSpan().Length + H.ICMPv4MinimumErrorPayloadSize)
        {
            return null;
        }
        int payloadLen = origIPHdr.AsSpan().Length + transportHeader.Length + pkt.Data().Size();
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

        PacketBuffer icmpPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            ReserveHeaderBytes = route.MaxHeaderLength() + H.ICMPv4MinimumSize,
            Payload = payload,
        });
        try
        {
            icmpPkt.TransportProtocolNumber = H.ICMPv4ProtocolNumber;
            ICMPv4 icmpHdr = icmpPkt.TransportHeader().Push(H.ICMPv4MinimumSize);
            icmpHdr.SetCode(icmpCode);
            icmpHdr.SetType(icmpType);
            icmpHdr.SetPointer(pointer);
            icmpHdr.SetMTU(nextHopMTU);
            icmpHdr.SetChecksum(H.ICMPv4Checksum(icmpHdr, icmpPkt.Data().Checksum()));
            if (route.WritePacket(new NetworkHeaderParams
            {
                Protocol = H.ICMPv4ProtocolNumber,
                TTL = route.DefaultTTL(),
                TOS = StackT.DefaultTOS,
            }, icmpPkt) is { } werr)
            {
                sent.Dropped.Increment();
                return werr;
            }
            if (timeExceeded)
            {
                sent.P.TimeExceeded.Increment();
            }
            else if (paramProblem)
            {
                sent.P.ParamProblem.Increment();
            }
            else
            {
                sent.P.DstUnreachable.Increment();
            }
            return null;
        }
        finally
        {
            icmpPkt.DecRef();
        }
    }
}
