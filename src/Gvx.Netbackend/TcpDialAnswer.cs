// Port of pkg/netbackend/tcp_dial_answer.go, tcp_dial_answer_unix.go, and
// tcp_dial_answer_windows.go: the NAT's answer to a guest SYN whose host
// dial failed, and the ICMPv4 destination unreachable message it sends.
//
// Go matches the errno of the dial with the syscall constants of the host:
// Unix errnos in one file, WSAE codes in the other. The port keeps both
// tables (DialErrnoAnswer with the host's errno numbers) and also maps
// .NET's SocketError, which names the same classes on every host.

using System.Net.Sockets;
using Gvx.Tcpip;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Stack;
using static Gvx.Tcpip.Header.Header;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Netbackend;

/// <summary>The NAT's answer to a guest SYN when its host dial fails (Go: dialAnswer).</summary>
public enum DialAnswer
{
    /// <summary>A RST: the guest connect fails with ECONNREFUSED.</summary>
    Reset,

    /// <summary>No answer: the guest retries, then fails with ETIMEDOUT.</summary>
    None,

    /// <summary>ICMPv4 host unreachable: EHOSTUNREACH.</summary>
    HostUnreachable,

    /// <summary>ICMPv4 network unreachable: ENETUNREACH.</summary>
    NetUnreachable,
}

/// <summary>The host errno family of a dial error.</summary>
public enum DialErrnoHost
{
    Linux,
    Darwin,
    Windows,
}

/// <summary>Dial answer helpers of pkg/netbackend.</summary>
public static class TcpDialAnswer
{
    /// <summary>The text of the answer in log records (String).</summary>
    public static string Text(this DialAnswer a) => a switch
    {
        DialAnswer.None => "none",
        DialAnswer.HostUnreachable => "host-unreachable",
        DialAnswer.NetUnreachable => "network-unreachable",
        _ => "reset",
    };

    /// <summary>The ICMPv4 code of the answer; false when it sends no ICMP message (icmpCode).</summary>
    public static bool IcmpCode(this DialAnswer a, out ICMPv4Code code)
    {
        switch (a)
        {
            case DialAnswer.HostUnreachable:
                code = ICMPv4Code.ICMPv4HostUnreachable;
                return true;
            case DialAnswer.NetUnreachable:
                code = ICMPv4Code.ICMPv4NetUnreachable;
                return true;
            default:
                code = 0;
                return false;
        }
    }

    /// <summary>The dial host of the running process.</summary>
    public static DialErrnoHost CurrentHost =>
        OperatingSystem.IsWindows() ? DialErrnoHost.Windows : OperatingSystem.IsMacOS() ? DialErrnoHost.Darwin : DialErrnoHost.Linux;

    /// <summary>dialErrnoAnswer of the host's file, for its raw errno numbers.</summary>
    public static DialAnswer DialErrnoAnswer(long errno, DialErrnoHost host)
    {
        (long timedOut, long hostUnreach, long hostDown, long netUnreach, long netDown) = host switch
        {
            DialErrnoHost.Darwin => (60L, 65L, 64L, 51L, 50L),
            DialErrnoHost.Windows => (10060L, 10065L, 10064L, 10051L, 10050L),
            _ => (110L, 113L, 112L, 101L, 100L),
        };
        if (errno == timedOut)
        {
            return DialAnswer.None;
        }
        if (errno == hostUnreach || errno == hostDown)
        {
            return DialAnswer.HostUnreachable;
        }
        if (errno == netUnreach || errno == netDown)
        {
            return DialAnswer.NetUnreachable;
        }
        return DialAnswer.Reset;
    }

    /// <summary>
    /// classifyDialError: a socket error decides the answer; a timeout
    /// without one leaves the SYN unanswered; anything else gets a RST.
    /// </summary>
    public static DialAnswer ClassifyDialError(Exception? err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (e is SocketException se)
            {
                return se.SocketErrorCode switch
                {
                    SocketError.TimedOut => DialAnswer.None,
                    SocketError.HostUnreachable or SocketError.HostDown => DialAnswer.HostUnreachable,
                    SocketError.NetworkUnreachable or SocketError.NetworkDown => DialAnswer.NetUnreachable,
                    _ => DialAnswer.Reset,
                };
            }
            if (e is TimeoutException or OperationCanceledException { CancellationToken.IsCancellationRequested: false })
            {
                return DialAnswer.None;
            }
        }
        return DialAnswer.Reset;
    }

    /// <summary>
    /// The ICMPv4 destination unreachable message with code for the guest
    /// SYN of id, from the gateway 10.0.2.2 (the packet of
    /// sendDestinationUnreachable). Returns null when id is not IPv4.
    /// </summary>
    public static byte[]? BuildDestinationUnreachable(in TransportEndpointID id, ICMPv4Code code)
    {
        if (id.LocalAddress.Len() != IPv4AddressSize || id.RemoteAddress.Len() != IPv4AddressSize)
        {
            return null;
        }
        const int quoteLen = IPv4MinimumSize + TCPMinimumSize;
        const int totalLen = IPv4MinimumSize + ICMPv4MinimumSize + quoteLen;
        byte[] pkt = new byte[totalLen];

        var outer = new IPv4(pkt);
        outer.Encode(new IPv4Fields
        {
            TotalLength = totalLen,
            TTL = StackSetup.DefaultTTL,
            Protocol = (byte)ICMPv4ProtocolNumber,
            SrcAddr = NetAddrs.HostGateway,
            DstAddr = id.RemoteAddress,
        });
        outer.SetChecksum((ushort)~outer.CalculateChecksum());

        var icmp = new ICMPv4(pkt.AsSpan(IPv4MinimumSize));
        icmp.SetType(ICMPv4Type.ICMPv4DstUnreachable);
        icmp.SetCode(code);

        Span<byte> quote = pkt.AsSpan(IPv4MinimumSize + ICMPv4MinimumSize);
        var quotedIP = new IPv4(quote);
        quotedIP.Encode(new IPv4Fields
        {
            TotalLength = quoteLen,
            TTL = StackSetup.DefaultTTL,
            Protocol = (byte)TCPProtocolNumber,
            SrcAddr = id.RemoteAddress,
            DstAddr = id.LocalAddress,
        });
        quotedIP.SetChecksum((ushort)~quotedIP.CalculateChecksum());
        new TCP(quote[IPv4MinimumSize..]).Encode(new TCPFields
        {
            SrcPort = id.RemotePort,
            DstPort = id.LocalPort,
            DataOffset = TCPMinimumSize,
            Flags = TCPFlagSyn,
        });
        icmp.SetChecksum(ICMPv4Checksum(new ICMPv4(pkt.AsSpan(IPv4MinimumSize, ICMPv4MinimumSize)), Xsum.Calculate(quote, 0)));
        return pkt;
    }
}

/// <summary>The fixed guest network addresses as tcpip.Address values.</summary>
internal static class NetAddrs
{
    public static readonly Address HostGateway = Address.AddrFrom4(10, 0, 2, 2);
    public static readonly Address HostDNS = Address.AddrFrom4(10, 0, 2, 3);
    public static readonly Address Guest = Address.AddrFrom4(10, 0, 2, 15);
}
