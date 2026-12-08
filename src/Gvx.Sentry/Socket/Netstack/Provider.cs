// Port of pkg/sentry/socket/netstack/provider.go: the AF_INET, AF_INET6,
// and AF_PACKET socket providers, and tun.go. Go registers the providers
// in init; call Netstack.Register at startup.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using KTask = Gvx.Sentry.Kernel.Task;
using SysErr = Gvx.Syserr.Error;
using TcpipEndpoint = Gvx.Tcpip.IEndpoint;
using TcpProtocol = Gvx.Tcpip.Transport.Tcp.Tcp;
using TunFlags = Gvx.Tcpip.Link.Tun.Flags;
using UdpProtocol = Gvx.Tcpip.Transport.Udp.Udp;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>A socket provider over the network namespace's netstack (Go: provider).</summary>
internal sealed class NetstackProvider(long family, NetworkProtocolNumber netProto) : IProvider
{
    private static readonly ILogger s_rawMissingLogger = Log.BasicRateLimitedLogger(60L * 1_000_000_000);

    // Returns the transport protocol of a socket type and protocol, and
    // whether a raw endpoint is associated with it.
    private static SysErr? GetTransportProtocol(KTask t, SockType stype, long protocol, out TransportProtocolNumber proto, out bool associated)
    {
        proto = 0;
        associated = true;
        switch (stype.Value)
        {
            case Linux.SOCK_STREAM:
                if (protocol != 0 && protocol != Linux.IPPROTO_TCP)
                {
                    return Syserr.ErrInvalidArgument;
                }
                proto = TcpProtocol.ProtocolNumber;
                return null;
            case Linux.SOCK_DGRAM:
                switch (protocol)
                {
                    case 0:
                    case Linux.IPPROTO_UDP:
                        proto = UdpProtocol.ProtocolNumber;
                        return null;
                    case Linux.IPPROTO_ICMP:
                        proto = H.ICMPv4ProtocolNumber;
                        return null;
                    case Linux.IPPROTO_ICMPV6:
                        proto = H.ICMPv6ProtocolNumber;
                        return null;
                }
                break;
            case Linux.SOCK_RAW:
                // Raw sockets need CAP_NET_RAW.
                if (!t.HasCapabilityIn(Linux.CAP_NET_RAW, t.NetworkNamespace()!.UserNamespace()))
                {
                    s_rawMissingLogger.Infof($"A process tried to create a raw socket without CAP_NET_RAW. Should the container config enable CAP_NET_RAW?");
                    return Syserr.ErrNotPermitted;
                }
                switch (protocol)
                {
                    case Linux.IPPROTO_ICMP:
                        proto = H.ICMPv4ProtocolNumber;
                        return null;
                    case Linux.IPPROTO_ICMPV6:
                        proto = H.ICMPv6ProtocolNumber;
                        return null;
                    case Linux.IPPROTO_UDP:
                        proto = H.UDPProtocolNumber;
                        return null;
                    case Linux.IPPROTO_TCP:
                        proto = H.TCPProtocolNumber;
                        return null;
                    case Linux.IPPROTO_RAW:
                        associated = false;
                        return null;
                }
                break;
        }
        return Syserr.ErrProtocolNotSupported;
    }

    public SysErr? Socket(KTask t, SockType stype, long protocol, out FileDescription? fd)
    {
        fd = null;
        // Fail when this namespace has no netstack stack.
        if (t.NetworkContext() is not Stack eps)
        {
            return null;
        }
        if (family == Linux.AF_PACKET)
        {
            return PacketSocket(t, eps, stype, protocol, out fd);
        }
        SysErr? err = GetTransportProtocol(t, stype, protocol, out TransportProtocolNumber transProto, out bool associated);
        if (err is not null)
        {
            return err;
        }
        var wq = new Queue();
        TcpipEndpoint? ep;
        Error? e;
        if (stype == Linux.SOCK_RAW)
        {
            e = eps.TcpipStack.NewRawEndpoint(transProto, netProto, wq, associated, out ep);
        }
        else
        {
            e = eps.TcpipStack.NewEndpoint(transProto, netProto, wq, out ep);
            // Assign task to the endpoint as its owner.
            if (e is null)
            {
                ep!.SetOwner(t);
            }
        }
        if (e is not null)
        {
            return SyserrNetstack.TranslateNetstackError(e);
        }
        if (stype == Linux.SOCK_STREAM)
        {
            ep!.SocketOptions().SetDelayOption(true);
        }
        return Sock.New(t, family, stype, (long)transProto, wq, ep!, out fd);
    }

    private static SysErr? PacketSocket(KTask t, Stack epStack, SockType stype, long protocol, out FileDescription? fd)
    {
        fd = null;
        // Packet sockets need CAP_NET_RAW.
        if (!t.HasCapabilityIn(Linux.CAP_NET_RAW, t.NetworkNamespace()!.UserNamespace()))
        {
            s_rawMissingLogger.Infof($"A process tried to create a raw socket without CAP_NET_RAW. Should the container config enable CAP_NET_RAW?");
            return Syserr.ErrNotPermitted;
        }
        bool cooked;
        switch (stype.Value)
        {
            case Linux.SOCK_DGRAM:
                cooked = true;
                break;
            case Linux.SOCK_RAW:
                cooked = false;
                break;
            default:
                return Syserr.ErrProtocolNotSupported;
        }
        // The protocol is in network byte order.
        var netProto = (NetworkProtocolNumber)Gvx.Sentry.Socket.Socket.Ntohs((ushort)protocol);
        var wq = new Queue();
        Error? err = epStack.TcpipStack.NewPacketEndpoint(cooked, netProto, wq, out TcpipEndpoint? ep);
        if (err is not null)
        {
            if (err is ErrNotPermitted)
            {
                s_rawMissingLogger.Infof($"A process tried to create a raw socket, which is disabled by default. Should the runtime config enable --net-raw?");
            }
            return SyserrNetstack.TranslateNetstackError(err);
        }
        return Sock.New(t, Linux.AF_PACKET, stype, protocol, wq, ep!, out fd);
    }

    public SysErr? Pair(KTask t, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2)
    {
        // Netstack does not support socket pairs.
        fd1 = null;
        fd2 = null;
        return null;
    }
}

public static partial class Netstack
{
    private static int s_registered;

    /// <summary>
    /// Registers the AF_INET, AF_INET6, and AF_PACKET providers (Go: the
    /// init function of provider.go). Later calls do nothing.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        Socket.RegisterProvider(Linux.AF_INET, new NetstackProvider(Linux.AF_INET, H.IPv4ProtocolNumber));
        Socket.RegisterProvider(Linux.AF_INET6, new NetstackProvider(Linux.AF_INET6, H.IPv6ProtocolNumber));
        Socket.RegisterProvider(Linux.AF_PACKET, new NetstackProvider(Linux.AF_PACKET, 0));
    }

    /// <summary>Converts TUN flags to Linux flags (Go: TUNFlagsToLinux).</summary>
    public static ushort TUNFlagsToLinux(TunFlags flags)
    {
        ushort ret = Linux.IFF_NOFILTER;
        if (flags.TAP)
        {
            ret |= Linux.IFF_TAP;
        }
        if (flags.TUN)
        {
            ret |= Linux.IFF_TUN;
        }
        if (flags.NoPacketInfo)
        {
            ret |= Linux.IFF_NO_PI;
        }
        if (flags.Exclusive)
        {
            ret |= Linux.IFF_TUN_EXCL;
        }
        return ret;
    }

    /// <summary>Converts Linux flags to TUN flags (Go: LinuxToTUNFlags).</summary>
    public static Errno LinuxToTUNFlags(ushort flags, out TunFlags result)
    {
        result = default;
        if ((flags & ~(Linux.IFF_TUN | Linux.IFF_TAP | Linux.IFF_NO_PI | Linux.IFF_ONE_QUEUE | Linux.IFF_TUN_EXCL)) != 0)
        {
            return Errno.EINVAL;
        }
        result = new TunFlags
        {
            TUN = (flags & Linux.IFF_TUN) != 0,
            TAP = (flags & Linux.IFF_TAP) != 0,
            NoPacketInfo = (flags & Linux.IFF_NO_PI) != 0,
            Exclusive = (flags & Linux.IFF_TUN_EXCL) != 0,
        };
        return Errno.NOERRNO;
    }
}
