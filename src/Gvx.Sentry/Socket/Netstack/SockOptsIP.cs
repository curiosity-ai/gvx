// Port of the protocol-level socket options of
// pkg/sentry/socket/netstack/netstack.go: SOL_TCP, SOL_ICMPV6, SOL_IPV6,
// SOL_IP, and SOL_PACKET.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Marshalling;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;
using InetPkg = Gvx.Sentry.Inet.Inet;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;
using TcpEndpointState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using TcpipError = Gvx.Tcpip.Error;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>Package-level hooks of the netstack socket package.</summary>
public static partial class Netstack
{
    private static INetfilterSockOpts? s_netfilter = Gvx.Sentry.Socket.Netfilter.NetfilterSockOpts.Instance;

    /// <summary>Replaces the iptables socket options (pkg/sentry/socket/netfilter); tests may install a fake.</summary>
    public static void SetNetfilter(INetfilterSockOpts? nf) => Volatile.Write(ref s_netfilter, nf);

    internal static INetfilterSockOpts? Netfilter => Volatile.Read(ref s_netfilter);

    /// <summary>Linux's default TTL, which every stack must use (Go: DefaultTTL).</summary>
    public const int DefaultTTL = 64;
}

public sealed partial class Sock
{
    private static OptBytes I32(int v) => OptBytes.Int32(v);

    private static int B(bool v) => v ? 1 : 0;

    private static SysErr? T(TcpipError? err) => SyserrNetstack.TranslateNetstackError(err);

    private static OptBytes Truncated(ReadOnlySpan<byte> b, long outLen) => new(b[..(int)Math.Min(b.Length, Math.Max(outLen, 0))].ToArray());

    private SysErr? GetSockOptTCP(KTask t, long name, long outLen, out IMarshallable? value)
    {
        value = null;
        if (!Socket.IsTCP(this))
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        SocketOptions so = Endpoint.SocketOptions();
        switch (name)
        {
            case Linux.TCP_NODELAY:
                return SockOpts.TruncateInt32Result(B(!so.GetDelayOption()), outLen, out value);
            case Linux.TCP_CORK:
                return SockOpts.TruncateInt32Result(B(so.GetCorkOption()), outLen, out value);
            case Linux.TCP_QUICKACK:
                return SockOpts.TruncateInt32Result(B(so.GetQuickAck()), outLen, out value);
            case Linux.TCP_MAXSEG:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.MaxSegOption, out long v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)v, outLen, out value);
            }
            case Linux.TCP_KEEPIDLE:
            {
                var v = new KeepaliveIdleOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)(v.Value.Nanoseconds() / Duration.SecondNs), outLen, out value);
            }
            case Linux.TCP_KEEPINTVL:
            {
                var v = new KeepaliveIntervalOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)(v.Value.Nanoseconds() / Duration.SecondNs), outLen, out value);
            }
            case Linux.TCP_KEEPCNT:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.KeepaliveCountOption, out long v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)v, outLen, out value);
            }
            case Linux.TCP_USER_TIMEOUT:
            {
                var v = new TCPUserTimeoutOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)(v.Value.Nanoseconds() / Duration.MillisecondNs), outLen, out value);
            }
            case Linux.TCP_INFO:
            {
                var v = new TCPInfoOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                var info = new TCPInfo
                {
                    State = (byte)v.State,
                    RTO = (uint)(v.RTO.Nanoseconds() / Duration.MicrosecondNs),
                    RTT = (uint)(v.RTT.Nanoseconds() / Duration.MicrosecondNs),
                    RTTVar = (uint)(v.RTTVar.Nanoseconds() / Duration.MicrosecondNs),
                    SndSsthresh = v.SndSsthresh,
                    SndCwnd = v.SndCwnd,
                    SndMss = v.SndMss,
                    TotalRetrans = v.TotalRetrans,
                };
                if (v.Timestamps)
                {
                    info.Options |= Linux.TCPI_OPT_TIMESTAMPS;
                }
                if (v.SACKPermitted)
                {
                    info.Options |= Linux.TCPI_OPT_SACK;
                }
                switch (v.CcState)
                {
                    case CongestionControlState.RTORecovery:
                        info.CaState = Linux.TCP_CA_Loss;
                        break;
                    case CongestionControlState.FastRecovery:
                    case CongestionControlState.SACKRecovery:
                        info.CaState = Linux.TCP_CA_Recovery;
                        break;
                    case CongestionControlState.Disorder:
                        info.CaState = Linux.TCP_CA_Disorder;
                        break;
                    case CongestionControlState.Open:
                        info.CaState = Linux.TCP_CA_Open;
                        break;
                }
                // netstack only tracks whether reordering was seen.
                if (v.ReorderSeen)
                {
                    info.ReordSeen = 1;
                }
                // Linux truncates the output to outLen.
                value = Truncated(Marshaller.AsBytes(ref info), outLen);
                return null;
            }
            case Linux.TCP_CC_INFO:
            case Linux.TCP_NOTSENT_LOWAT:
            case Linux.TCP_ZEROCOPY_RECEIVE:
                // Not supported.
                return Syserr.ErrProtocolNotAvailable;
            case Linux.TCP_CONGESTION:
            {
                if (outLen <= 0)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var v = new CongestionControlOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                // Linux returns at most TCP_CA_NAME_MAX bytes.
                const int tcpCANameMax = 16;
                int toCopy = (int)Math.Min(tcpCANameMax, outLen);
                byte[] b = new byte[toCopy];
                byte[] name0 = System.Text.Encoding.UTF8.GetBytes(v.Value);
                name0.AsSpan(0, Math.Min(name0.Length, toCopy)).CopyTo(b);
                value = new OptBytes(b);
                return null;
            }
            case Linux.TCP_LINGER2:
            {
                var v = new TCPLingerTimeoutOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                int lingerTimeout = v.Value.Nanoseconds() >= 0 ? (int)(v.Value.Nanoseconds() / Duration.SecondNs) : -1;
                return SockOpts.TruncateInt32Result(lingerTimeout, outLen, out value);
            }
            case Linux.TCP_DEFER_ACCEPT:
            {
                var v = new TCPDeferAcceptOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)(v.Value.Nanoseconds() / Duration.SecondNs), outLen, out value);
            }
            case Linux.TCP_SYNCNT:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.TCPSynCountOption, out long v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)v, outLen, out value);
            }
            case Linux.TCP_WINDOW_CLAMP:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.TCPWindowClampOption, out long v) is { } err)
                {
                    return T(err);
                }
                return SockOpts.TruncateInt32Result((int)v, outLen, out value);
            }
            default:
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    private SysErr? GetSockOptICMPv6(KTask t, long name, long outLen, out IMarshallable? value)
    {
        value = null;
        if (Type().Family != Linux.AF_INET6)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (name == Linux.ICMPV6_FILTER)
        {
            var v = new ICMPv6Filter();
            if (Endpoint.GetSockOpt(v) is { } err)
            {
                return T(err);
            }
            var filter = new ICMP6Filter();
            for (int i = 0; i < 8; i++)
            {
                filter.Filter[i] = v.DenyType[i];
            }
            // Linux truncates the output to outLen.
            value = Truncated(Marshaller.AsBytes(ref filter), outLen);
            return null;
        }
        return Syserr.ErrProtocolNotAvailable;
    }

    private static TcpipError? DefaultTTL(KTask t, NetworkProtocolNumber network, out int ttl)
    {
        ttl = 0;
        var opt = new DefaultTTLOption();
        var stack = (Stack)InetPkg.StackFromContext(t)!;
        if (stack.TcpipStack.NetworkProtocolOption(network, opt) is { } err)
        {
            return err;
        }
        ttl = opt.Value;
        return null;
    }

    private SysErr? NetfilterGet(KTask t, Func<INetfilterSockOpts, TcpipStack, (SysErr?, IMarshallable?)> f, out IMarshallable? value)
    {
        value = null;
        if (InetPkg.StackFromContext(t) is not { } stk)
        {
            return Syserr.ErrNoDevice;
        }
        if (Netstack.Netfilter is not { } nf)
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        var (err, v) = f(nf, ((Stack)stk).TcpipStack);
        value = v;
        return err;
    }

    private SysErr? GetSockOptIPv6(KTask t, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        if (Type().Family != Linux.AF_INET6)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        SocketOptions so = Endpoint.SocketOptions();
        switch (name)
        {
            case Linux.IPV6_CHECKSUM:
            {
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.IPv6Checksum, out long v) is { } err)
                {
                    return T(err);
                }
                value = I32((int)v);
                return null;
            }
            case Linux.IPV6_V6ONLY:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetV6Only()));
                return null;
            case Linux.IPV6_UNICAST_HOPS:
            {
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.IPv6HopLimitOption, out long v) is { } err)
                {
                    return T(err);
                }
                int vp = (int)v;
                // Fill in the default value, if needed.
                if (vp == -1 && DefaultTTL(t, H.IPv6ProtocolNumber, out vp) is { } terr)
                {
                    return T(terr);
                }
                value = I32(vp);
                return null;
            }
            case Linux.IPV6_RECVHOPLIMIT:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveHopLimit()));
                return null;
            case Linux.IPV6_PATHMTU:
                // Not supported.
                return Syserr.ErrProtocolNotAvailable;
            case Linux.IPV6_TCLASS:
            {
                // Length handling for parity with Linux.
                if (outLen == 0)
                {
                    value = new OptBytes([]);
                    return null;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.IPv6TrafficClassOption, out long v) is { } err)
                {
                    return T(err);
                }
                Span<byte> ib = stackalloc byte[4];
                BinaryPrimitives.WriteUInt32LittleEndian(ib, (uint)v);
                // Linux truncates the output to outLen.
                value = Truncated(ib, outLen);
                return null;
            }
            case Linux.IPV6_RECVTCLASS:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveTClass()));
                return null;
            case Linux.IPV6_RECVERR:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetIPv6RecvError()));
                return null;
            case Linux.IPV6_RECVORIGDSTADDR:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveOriginalDstAddress()));
                return null;
            case Linux.IPV6_RECVPKTINFO:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetIPv6ReceivePacketInfo()));
                return null;
            case Linux.IP6T_ORIGINAL_DST:
            {
                if (outLen < Socket.SockAddrInet6Size)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var v = new OriginalDestinationOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                value = Socket.ConvertAddress(Linux.AF_INET6, new FullAddress { NIC = v.NIC, Addr = v.Addr, Port = v.Port, LinkAddr = v.LinkAddr }, out _);
                return null;
            }
            case Linux.IP6T_SO_GET_INFO:
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                if (outLen != Linux.SizeOfIPTGetinfo)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return NetfilterGet(t, (nf, stk) => (nf.GetInfo(t, stk, outPtr, true, out var v), v), out value);
            case Linux.IP6T_SO_GET_ENTRIES:
                // IPTGetEntries is reused for IPv6.
                if (outLen < Linux.SizeOfIPTGetEntries)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, stk) => (nf.GetEntries(t, stk, outPtr, outLen, true, out var v), v), out value);
            case Linux.IP6T_SO_GET_REVISION_MATCH:
                if (outLen < Linux.SizeOfXTGetRevision)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, _) => (nf.MatchRevision(t, outPtr, out var v), v), out value);
            case Linux.IP6T_SO_GET_REVISION_TARGET:
                if (outLen < Linux.SizeOfXTGetRevision)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, _) => (nf.TargetRevision(t, outPtr, H.IPv6ProtocolNumber, out var v), v), out value);
            case Linux.IPV6_MULTICAST_IF:
            {
                if (Endpoint.GetSockOptInt(SockOptInt.IPv6MulticastInterfaceOption, out long v) is { } err)
                {
                    return T(err);
                }
                value = I32((int)v);
                return null;
            }
            default:
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    // SO_IP_SET of pkg/sentry/socket/netfilter.
    private const long SoIPSet = 83;

    private SysErr? GetSockOptIP(KTask t, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        // Linux rejects SOL_IP options on AF_INET6 raw sockets.
        var (family, skType, _) = Type();
        if (family == Linux.AF_INET6 && skType == Linux.SOCK_RAW)
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        SocketOptions so = Endpoint.SocketOptions();
        switch (name)
        {
            case Linux.IP_TTL:
            {
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.IPv4TTLOption, out long v) is { } err)
                {
                    return T(err);
                }
                int vp = (int)v;
                // Fill in the default value, if needed.
                if (vp == 0 && DefaultTTL(t, H.IPv4ProtocolNumber, out vp) is { } terr)
                {
                    return T(terr);
                }
                value = I32(vp);
                return null;
            }
            case Linux.IP_RECVTTL:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveTTL()));
                return null;
            case Linux.IP_MULTICAST_TTL:
            {
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.MulticastTTLOption, out long v) is { } err)
                {
                    return T(err);
                }
                value = I32((int)v);
                return null;
            }
            case Linux.IP_MULTICAST_IF:
            {
                if (outLen < 4)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var v = new MulticastInterfaceOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                var a = (SockAddrInet)Socket.ConvertAddress(Linux.AF_INET, new FullAddress { Addr = v.InterfaceAddr }, out _)!;
                value = new OptBytes(((ReadOnlySpan<byte>)a.Addr).ToArray());
                return null;
            }
            case Linux.IP_MULTICAST_LOOP:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetMulticastLoop()));
                return null;
            case Linux.IP_TOS:
            {
                if (outLen == 0)
                {
                    value = new OptBytes([]);
                    return null;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.IPv4TOSOption, out long v) is { } err)
                {
                    return T(err);
                }
                value = outLen < SockOpts.SizeOfInt32 ? new OptBytes([(byte)v]) : I32((int)v);
                return null;
            }
            case Linux.IP_RECVTOS:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveTOS()));
                return null;
            case Linux.IP_RECVERR:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetIPv4RecvError()));
                return null;
            case Linux.IP_PKTINFO:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceivePacketInfo()));
                return null;
            case Linux.IP_HDRINCL:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetHeaderIncluded()));
                return null;
            case Linux.IP_RECVORIGDSTADDR:
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                value = I32(B(so.GetReceiveOriginalDstAddress()));
                return null;
            case Linux.SO_ORIGINAL_DST:
            {
                if (outLen < Socket.SockAddrInetSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var v = new OriginalDestinationOption();
                if (Endpoint.GetSockOpt(v) is { } err)
                {
                    return T(err);
                }
                value = Socket.ConvertAddress(Linux.AF_INET, new FullAddress { NIC = v.NIC, Addr = v.Addr, Port = v.Port, LinkAddr = v.LinkAddr }, out _);
                return null;
            }
            case Linux.IPT_SO_GET_INFO:
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                if (outLen != Linux.SizeOfIPTGetinfo)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return NetfilterGet(t, (nf, stk) => (nf.GetInfo(t, stk, outPtr, false, out var v), v), out value);
            case Linux.IPT_SO_GET_ENTRIES:
                if (outLen < Linux.SizeOfIPTGetEntries)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, stk) => (nf.GetEntries(t, stk, outPtr, outLen, false, out var v), v), out value);
            case Linux.IPT_SO_GET_REVISION_MATCH:
                if (outLen < Linux.SizeOfXTGetRevision)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, _) => (nf.MatchRevision(t, outPtr, out var v), v), out value);
            case Linux.IPT_SO_GET_REVISION_TARGET:
                if (outLen < Linux.SizeOfXTGetRevision)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, _) => (nf.TargetRevision(t, outPtr, H.IPv4ProtocolNumber, out var v), v), out value);
            case SoIPSet:
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterGet(t, (nf, stk) => (nf.IPSetSockOpt(t, stk, outPtr, outLen, out var v), v), out value);
            case Linux.IP_MTU_DISCOVER:
            {
                if (outLen < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Endpoint.GetSockOptInt(SockOptInt.MTUDiscoverOption, out long v) is { } err)
                {
                    return T(err);
                }
                int lv = (PMTUDStrategy)v switch
                {
                    PMTUDStrategy.PMTUDiscoveryWant => Linux.IP_PMTUDISC_WANT,
                    PMTUDStrategy.PMTUDiscoveryDont => Linux.IP_PMTUDISC_DONT,
                    PMTUDStrategy.PMTUDiscoveryDo => Linux.IP_PMTUDISC_DO,
                    PMTUDStrategy.PMTUDiscoveryProbe => Linux.IP_PMTUDISC_PROBE,
                    _ => throw new InvalidOperationException($"unknown PMTUD option: {v}"),
                };
                value = I32(lv);
                return null;
            }
            default:
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    private SysErr? GetSockOptPacket(KTask t, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        switch (name)
        {
            case Linux.PACKET_HDRLEN:
            {
                // Go ignores the copy error and reads a zero version.
                Span<byte> vb = stackalloc byte[4];
                t.CopyInBytes(outPtr, vb, out _);
                int version = BinaryPrimitives.ReadInt32LittleEndian(vb);
                switch (version)
                {
                    case Linux.TPACKET_V1:
                        value = I32(Marshaller.SizeBytes<TpacketHdr>());
                        return null;
                    case Linux.TPACKET_V2:
                        value = I32(Marshaller.SizeBytes<Tpacket2Hdr>());
                        return null;
                    default:
                        return Syserr.ErrInvalidArgument;
                }
            }
            case Linux.PACKET_STATISTICS:
            {
                var tps = new Tcpip.TpacketStats();
                if (Endpoint.GetSockOpt(tps) is { } err)
                {
                    return T(err);
                }
                value = OptBytes.Of(new Abi.TpacketStats { Packets = tps.Packets, Dropped = tps.Dropped });
                return null;
            }
            default:
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    private SysErr? SetSockOptTCP(KTask t, long name, ReadOnlySpan<byte> optVal)
    {
        if (!Socket.IsTCP(this))
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        SocketOptions so = Endpoint.SocketOptions();
        switch (name)
        {
            case Linux.TCP_NODELAY:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                so.SetDelayOption(BinaryPrimitives.ReadUInt32LittleEndian(optVal) == 0);
                return null;
            case Linux.TCP_CORK:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                so.SetCorkOption(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.TCP_QUICKACK:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                so.SetQuickAck(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.TCP_MAXSEG:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.MaxSegOption, BinaryPrimitives.ReadUInt32LittleEndian(optVal)));
            case Linux.TCP_KEEPIDLE:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                if (v < 1 || v > Linux.MAX_TCP_KEEPIDLE)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOpt(new KeepaliveIdleOption { Value = new Duration(Duration.SecondNs * v) }));
            }
            case Linux.TCP_KEEPINTVL:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                if (v < 1 || v > Linux.MAX_TCP_KEEPINTVL)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOpt(new KeepaliveIntervalOption { Value = new Duration(Duration.SecondNs * v) }));
            }
            case Linux.TCP_KEEPCNT:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                uint v = BinaryPrimitives.ReadUInt32LittleEndian(optVal);
                if (v < 1 || v > Linux.MAX_TCP_KEEPCNT)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.KeepaliveCountOption, v));
            }
            case Linux.TCP_USER_TIMEOUT:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                int v = BinaryPrimitives.ReadInt32LittleEndian(optVal);
                if (v < 0)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOpt(new TCPUserTimeoutOption { Value = new Duration(Duration.MillisecondNs * v) }));
            }
            case Linux.TCP_CONGESTION:
            {
                var v = new CongestionControlOption { Value = System.Text.Encoding.Latin1.GetString(optVal) };
                return T(Endpoint.SetSockOpt(v));
            }
            case Linux.TCP_LINGER2:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                int v = BinaryPrimitives.ReadInt32LittleEndian(optVal);
                return T(Endpoint.SetSockOpt(new TCPLingerTimeoutOption { Value = new Duration(Duration.SecondNs * v) }));
            }
            case Linux.TCP_DEFER_ACCEPT:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                int v = Math.Max(BinaryPrimitives.ReadInt32LittleEndian(optVal), 0);
                return T(Endpoint.SetSockOpt(new TCPDeferAcceptOption { Value = new Duration(Duration.SecondNs * v) }));
            }
            case Linux.TCP_SYNCNT:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.TCPSynCountOption, BinaryPrimitives.ReadUInt32LittleEndian(optVal)));
            case Linux.TCP_WINDOW_CLAMP:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.TCPWindowClampOption, BinaryPrimitives.ReadUInt32LittleEndian(optVal)));
            default:
                // Known unimplemented options and unknown ones both succeed.
                NetstackMetrics.IncrementBadSetSocketOption(t, "TCP", name);
                return null;
        }
    }

    private SysErr? SetSockOptICMPv6(KTask t, long name, ReadOnlySpan<byte> optVal)
    {
        if (Type().Family != Linux.AF_INET6)
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        if (name == Linux.ICMPV6_FILTER)
        {
            int size = Marshaller.SizeBytes<ICMP6Filter>();
            if (optVal.Length < size)
            {
                return Syserr.ErrInvalidArgument;
            }
            var req = MemoryMarshal.Read<ICMP6Filter>(optVal);
            var f = new ICMPv6Filter();
            for (int i = 0; i < 8; i++)
            {
                f.DenyType[i] = req.Filter[i];
            }
            return T(Endpoint.SetSockOpt(f));
        }
        NetstackMetrics.IncrementBadSetSocketOption(t, "ICMPV6", name);
        return null;
    }

    private SysErr? SetSockOptIPv6(KTask t, long name, ReadOnlySpan<byte> optVal)
    {
        if (Type().Family != Linux.AF_INET6)
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        SocketOptions so = Endpoint.SocketOptions();
        switch (name)
        {
            case Linux.IPV6_CHECKSUM:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv6Checksum, BinaryPrimitives.ReadInt32LittleEndian(optVal)));
            case Linux.IPV6_V6ONLY:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (Socket.IsTCP(this) && (TcpEndpointState)Endpoint.State() != TcpEndpointState.StateInitial)
                {
                    return SyserrNetstack.ErrInvalidEndpointState;
                }
                if (Socket.IsUDP(this) && (Gvx.Tcpip.Transport.DatagramEndpointState)Endpoint.State() != Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateInitial)
                {
                    return SyserrNetstack.ErrInvalidEndpointState;
                }
                so.SetV6Only(BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.IPV6_ADD_MEMBERSHIP:
            case Linux.IPV6_DROP_MEMBERSHIP:
            {
                SysErr? err = CopyInMulticastV6Request(optVal, out Inet6MulticastRequest req);
                if (err is not null)
                {
                    return err;
                }
                var nic = (NICID)req.InterfaceIndex;
                Address maddr = Address.AddrFrom16(req.MulticastAddr);
                ISettableSocketOption opt = name == Linux.IPV6_ADD_MEMBERSHIP
                    ? new AddMembershipOption { NIC = nic, MulticastAddr = maddr }
                    : new RemoveMembershipOption { NIC = nic, MulticastAddr = maddr };
                return T(Endpoint.SetSockOpt(opt));
            }
            case Linux.IPV6_MULTICAST_IF:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv6MulticastInterfaceOption, BinaryPrimitives.ReadInt32LittleEndian(optVal)));
            case Linux.IPV6_IPSEC_POLICY:
            case Linux.IPV6_JOIN_ANYCAST:
            case Linux.IPV6_LEAVE_ANYCAST:
            case Linux.IPV6_PKTINFO:
            case Linux.IPV6_ROUTER_ALERT:
            case Linux.IPV6_XFRM_POLICY:
            case Linux.MCAST_BLOCK_SOURCE:
            case Linux.MCAST_JOIN_GROUP:
            case Linux.MCAST_JOIN_SOURCE_GROUP:
            case Linux.MCAST_LEAVE_GROUP:
            case Linux.MCAST_LEAVE_SOURCE_GROUP:
            case Linux.MCAST_UNBLOCK_SOURCE:
                break;
            case Linux.IPV6_RECVORIGDSTADDR:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                so.SetReceiveOriginalDstAddress(BinaryPrimitives.ReadInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.IPV6_RECVPKTINFO:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                so.SetIPv6ReceivePacketInfo(BinaryPrimitives.ReadInt32LittleEndian(optVal) != 0);
                return null;
            case Linux.IPV6_UNICAST_HOPS:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                int v = BinaryPrimitives.ReadInt32LittleEndian(optVal);
                if (v < -1 || v > 255)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv6HopLimitOption, v));
            }
            case Linux.IPV6_RECVHOPLIMIT:
            {
                SysErr? err = ParseIntOrChar(optVal, out int v);
                if (err is not null)
                {
                    return err;
                }
                so.SetReceiveHopLimit(v != 0);
                return null;
            }
            case Linux.IPV6_TCLASS:
            {
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                int v = BinaryPrimitives.ReadInt32LittleEndian(optVal);
                if (v < -1 || v > 255)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (v == -1)
                {
                    v = 0;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv6TrafficClassOption, v));
            }
            case Linux.IPV6_RECVTCLASS:
            {
                SysErr? err = ParseIntOrChar(optVal, out int v);
                if (err is not null)
                {
                    return err;
                }
                so.SetReceiveTClass(v != 0);
                return null;
            }
            case Linux.IPV6_RECVERR:
            {
                if (optVal.Length == 0)
                {
                    return null;
                }
                SysErr? err = ParseIntOrChar(optVal, out int v);
                if (err is not null)
                {
                    return err;
                }
                so.SetIPv6RecvError(v != 0);
                return null;
            }
            case Linux.IP6T_SO_SET_REPLACE:
                if (optVal.Length < Linux.SizeOfIP6TReplace)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterSet(t, optVal, true);
            case Linux.IP6T_SO_SET_ADD_COUNTERS:
                Log.Infof($"IP6T_SO_SET_ADD_COUNTERS is not supported");
                return null;
        }
        // The listed unimplemented options, and unknown ones, succeed.
        NetstackMetrics.IncrementBadSetSocketOption(t, "IPV6", name);
        return null;
    }

    private SysErr? NetfilterSet(KTask t, ReadOnlySpan<byte> optVal, bool ipv6)
    {
        if (InetPkg.StackFromContext(t) is not { } stk)
        {
            return Syserr.ErrNoDevice;
        }
        if (Netstack.Netfilter is not { } nf)
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        return nf.SetEntries(t.Credentials().UserNamespace, ((Stack)stk).TcpipStack, optVal, ipv6);
    }

    private const int InetMulticastRequestSize = 8;
    private const int InetMulticastRequestWithNICSize = 12;
    private const int Inet6MulticastRequestSize = 20;

    private static SysErr? CopyInMulticastRequest(ReadOnlySpan<byte> optVal, bool allowAddr, out InetMulticastRequestWithNIC req)
    {
        req = default;
        if (optVal.Length < 4)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (optVal.Length < InetMulticastRequestSize)
        {
            if (!allowAddr)
            {
                return Syserr.ErrInvalidArgument;
            }
            optVal[..4].CopyTo(req.InetMulticastRequest.InterfaceAddr);
            return null;
        }
        if (optVal.Length >= InetMulticastRequestWithNICSize)
        {
            req = MemoryMarshal.Read<InetMulticastRequestWithNIC>(optVal);
            return null;
        }
        req.InetMulticastRequest = MemoryMarshal.Read<InetMulticastRequest>(optVal);
        return null;
    }

    private static SysErr? CopyInMulticastV6Request(ReadOnlySpan<byte> optVal, out Inet6MulticastRequest req)
    {
        req = default;
        if (optVal.Length < Inet6MulticastRequestSize)
        {
            return Syserr.ErrInvalidArgument;
        }
        req = MemoryMarshal.Read<Inet6MulticastRequest>(optVal);
        return null;
    }

    // Parses an int, or a single char when the option is shorter.
    private static SysErr? ParseIntOrChar(ReadOnlySpan<byte> buf, out int v)
    {
        v = 0;
        if (buf.Length == 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        v = buf.Length >= SockOpts.SizeOfInt32 ? BinaryPrimitives.ReadInt32LittleEndian(buf) : buf[0];
        return null;
    }

    private SysErr? SetSockOptIP(KTask t, long name, ReadOnlySpan<byte> optVal)
    {
        var (family, skType, _) = Type();
        if (family == Linux.AF_INET6 && skType == Linux.SOCK_RAW)
        {
            return SyserrNetstack.ErrUnknownProtocolOption;
        }
        SocketOptions so = Endpoint.SocketOptions();
        SysErr? err;
        int v;
        switch (name)
        {
            case Linux.IP_MULTICAST_TTL:
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                if (v == -1)
                {
                    // Linux translates -1 to 1.
                    v = 1;
                }
                if (v < 0 || v > 255)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.MulticastTTLOption, v));
            case Linux.IP_ADD_MEMBERSHIP:
            case Linux.IP_DROP_MEMBERSHIP:
            {
                if ((err = CopyInMulticastRequest(optVal, false, out InetMulticastRequestWithNIC req)) is not null)
                {
                    return err;
                }
                var nic = (NICID)req.InterfaceIndex;
                Address ifAddr = Address.AddrFrom4(req.InetMulticastRequest.InterfaceAddr);
                Address mAddr = Address.AddrFrom4(req.InetMulticastRequest.MulticastAddr);
                ISettableSocketOption opt = name == Linux.IP_ADD_MEMBERSHIP
                    ? new AddMembershipOption { NIC = nic, InterfaceAddr = ifAddr, MulticastAddr = mAddr }
                    : new RemoveMembershipOption { NIC = nic, InterfaceAddr = ifAddr, MulticastAddr = mAddr };
                return T(Endpoint.SetSockOpt(opt));
            }
            case Linux.IP_MULTICAST_IF:
            {
                if ((err = CopyInMulticastRequest(optVal, true, out InetMulticastRequestWithNIC req)) is not null)
                {
                    return err;
                }
                return T(Endpoint.SetSockOpt(new MulticastInterfaceOption
                {
                    NIC = (NICID)req.InterfaceIndex,
                    InterfaceAddr = Socket.BytesToIPAddress(req.InetMulticastRequest.InterfaceAddr),
                }));
            }
            case Linux.IP_MULTICAST_LOOP:
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetMulticastLoop(v != 0);
                return null;
            case Linux.MCAST_JOIN_GROUP:
                // Linux supports this, but netstack does not.
                return Syserr.ErrInvalidArgument;
            case Linux.IP_TTL:
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                // -1 means the default TTL, stored as 0.
                if (v == -1)
                {
                    v = 0;
                }
                else if (v < 1 || v > 255)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv4TTLOption, v));
            case Linux.IP_RECVTTL:
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetReceiveTTL(v != 0);
                return null;
            case Linux.IP_TOS:
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.IPv4TOSOption, v));
            case Linux.IP_RECVTOS:
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetReceiveTOS(v != 0);
                return null;
            case Linux.IP_RECVERR:
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetIPv4RecvError(v != 0);
                return null;
            case Linux.IP_PKTINFO:
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetReceivePacketInfo(v != 0);
                return null;
            case Linux.IP_HDRINCL:
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetHeaderIncluded(v != 0);
                return null;
            case Linux.IP_RECVORIGDSTADDR:
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                so.SetReceiveOriginalDstAddress(v != 0);
                return null;
            case Linux.IPT_SO_SET_REPLACE:
                if (optVal.Length < Linux.SizeOfIPTReplace)
                {
                    return Syserr.ErrInvalidArgument;
                }
                if (!HasCapability(Linux.CAP_NET_ADMIN, t))
                {
                    return Syserr.ErrNotPermitted;
                }
                return NetfilterSet(t, optVal, false);
            case Linux.IP_MTU_DISCOVER:
            {
                if (optVal.Length == 0)
                {
                    return null;
                }
                if ((err = ParseIntOrChar(optVal, out v)) is not null)
                {
                    return err;
                }
                PMTUDStrategy st;
                switch (v)
                {
                    case Linux.IP_PMTUDISC_DONT:
                        st = PMTUDStrategy.PMTUDiscoveryDont;
                        break;
                    case Linux.IP_PMTUDISC_WANT:
                        st = PMTUDStrategy.PMTUDiscoveryWant;
                        break;
                    case Linux.IP_PMTUDISC_DO:
                        st = PMTUDStrategy.PMTUDiscoveryDo;
                        break;
                    case Linux.IP_PMTUDISC_PROBE:
                        st = PMTUDStrategy.PMTUDiscoveryProbe;
                        break;
                    case Linux.IP_PMTUDISC_INTERFACE:
                    case Linux.IP_PMTUDISC_OMIT:
                        return null;
                    default:
                        return SyserrNetstack.ErrNotSupported;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.MTUDiscoverOption, (long)st));
            }
            default:
                // Known unimplemented options and unknown ones succeed.
                NetstackMetrics.IncrementBadSetSocketOption(t, "IP", name);
                return null;
        }
    }

    private SysErr? SetSockOptPacket(KTask t, long name, ReadOnlySpan<byte> optVal)
    {
        switch (name)
        {
            case Linux.PACKET_RX_RING:
            {
                if (optVal.Length < Marshaller.SizeBytes<Abi.TpacketReq>())
                {
                    return Syserr.ErrInvalidArgument;
                }
                var tpacketReq = MemoryMarshal.Read<Abi.TpacketReq>(optVal);
                var req = new Tcpip.TpacketReq
                {
                    TpBlockSize = tpacketReq.TpBlockSize,
                    TpBlockNr = tpacketReq.TpBlockNr,
                    TpFrameSize = tpacketReq.TpFrameSize,
                    TpFrameNr = tpacketReq.TpFrameNr,
                };
                if (Endpoint.SetSockOpt(req) is { } err)
                {
                    return T(err);
                }
                return SetPacketRxRing(t, req);
            }
            case Linux.PACKET_VERSION:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.PacketMMapVersionOption, BinaryPrimitives.ReadUInt32LittleEndian(optVal)));
            case Linux.PACKET_RESERVE:
                if (optVal.Length < SockOpts.SizeOfInt32)
                {
                    return Syserr.ErrInvalidArgument;
                }
                return T(Endpoint.SetSockOptInt(SockOptInt.PacketMMapReserveOption, BinaryPrimitives.ReadUInt32LittleEndian(optVal)));
            case Linux.PACKET_ADD_MEMBERSHIP:
            case Linux.PACKET_AUXDATA:
                NetstackMetrics.IncrementBadSetSocketOption(t, "PACKET", name);
                return null;
            default:
                NetstackMetrics.IncrementBadSetSocketOption(t, "IP", name);
                return SyserrNetstack.ErrNotSupported;
        }
    }
}
