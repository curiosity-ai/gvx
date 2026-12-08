// Port of the filter tables of pkg/sentry/socket/hostinet: AllowedSocketType,
// AllowedSocketTypes, and AllowedRawSocketTypes (socket.go), and SockOpt and
// SockOpts (sockopt.go). The host socket implementation is not ported yet;
// runsc/boot/filter/config builds its syscall filters from these tables.

using Gvx.Abi;

namespace Gvx.Sentry.Socket.Hostinet;

/// <summary>A socket family, type, and protocol (Go: AllowedSocketType).</summary>
/// <param name="Family">The socket family.</param>
/// <param name="Type">The socket type.</param>
/// <param name="Protocol">The protocol; <see cref="Hostinet.AllowAllProtocols"/> allows every protocol.</param>
public readonly record struct AllowedSocketType(long Family, long Type, long Protocol);

/// <summary>
/// A socket option that hostinet passes to the host (Go: SockOpt). It
/// generates get and set handlers and syscall filters.
/// </summary>
/// <param name="Level">The level the option applies to.</param>
/// <param name="Name">The option name.</param>
/// <param name="Size">The parameter size; 0 allows any size.</param>
/// <param name="AllowGet">Whether getsockopt is supported.</param>
/// <param name="AllowSet">Whether setsockopt is supported.</param>
/// <param name="AllowTruncatedGet">Whether getsockopt accepts optlen below Size.</param>
public readonly record struct SockOpt(ulong Level, ulong Name, ulong Size, bool AllowGet, bool AllowSet, bool AllowTruncatedGet);

/// <summary>Package-level declarations of pkg/sentry/socket/hostinet.</summary>
public static class Hostinet
{
    private const long AF_INET = 2, AF_INET6 = 10, AF_PACKET = 17;
    private const long SOCK_STREAM = 1, SOCK_DGRAM = 2, SOCK_RAW = 3;
    private const long IPPROTO_ICMP = 1, IPPROTO_TCP = 6, IPPROTO_UDP = 17, IPPROTO_ICMPV6 = 58, IPPROTO_RAW = 255;
    private const ulong SizeofInt32 = 4;

    /// <summary>The protocol that allows every protocol in the stack and the filters.</summary>
    public const long AllowAllProtocols = -1;

    /// <summary>
    /// The socket types hostinet supports. They validate the arguments of
    /// socket() and generate syscall filters.
    /// </summary>
    public static readonly AllowedSocketType[] AllowedSocketTypes =
    [
        new(AF_INET, SOCK_STREAM, IPPROTO_TCP),
        new(AF_INET, SOCK_DGRAM, IPPROTO_UDP),
        new(AF_INET, SOCK_DGRAM, IPPROTO_ICMP),

        new(AF_INET6, SOCK_STREAM, IPPROTO_TCP),
        new(AF_INET6, SOCK_DGRAM, IPPROTO_UDP),
        new(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6),
    ];

    /// <summary>The socket types hostinet supports with raw sockets enabled.</summary>
    public static readonly AllowedSocketType[] AllowedRawSocketTypes =
    [
        new(AF_INET, SOCK_RAW, IPPROTO_RAW),
        new(AF_INET, SOCK_RAW, IPPROTO_TCP),
        new(AF_INET, SOCK_RAW, IPPROTO_UDP),
        new(AF_INET, SOCK_RAW, IPPROTO_ICMP),

        new(AF_INET6, SOCK_RAW, IPPROTO_RAW),
        new(AF_INET6, SOCK_RAW, IPPROTO_TCP),
        new(AF_INET6, SOCK_RAW, IPPROTO_UDP),
        new(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6),

        // AF_PACKET do not allow Write or SendMsg.
        new(AF_PACKET, SOCK_DGRAM, AllowAllProtocols),
        new(AF_PACKET, SOCK_RAW, AllowAllProtocols),
    ];

    private static SockOpt O(long level, long name, ulong size, bool get, bool set, bool truncated) =>
        new((ulong)level, (ulong)name, size, get, set, truncated);

    /// <summary>
    /// The socket options hostinet supports by making syscalls to the host.
    /// SO_TYPE, SO_PROTOCOL, SO_DOMAIN, SO_SNDTIMEO, and SO_RCVTIMEO need no
    /// host syscall, so they are not listed.
    /// </summary>
    public static readonly SockOpt[] SockOpts =
    [
        O(Linux.SOL_IP, Linux.IP_ADD_MEMBERSHIP, 0, false, true, false),
        O(Linux.SOL_IP, Linux.IP_DROP_MEMBERSHIP, 0, false, true, false),
        O(Linux.SOL_IP, Linux.IP_HDRINCL, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_MULTICAST_IF, 0 /* kernel allows multiple structures to be passed */, true, true, false),
        O(Linux.SOL_IP, Linux.IP_MULTICAST_LOOP, 0 /* can be 32-bit int or 8-bit uint */, true, true, false),
        O(Linux.SOL_IP, Linux.IP_MULTICAST_TTL, 0 /* can be 32-bit int or 8-bit uint */, true, true, false),
        O(Linux.SOL_IP, Linux.IP_MTU_DISCOVER, 0 /* can be 32-bit int or 8-bit uint */, true, true, false),
        O(Linux.SOL_IP, Linux.IP_PKTINFO, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_RECVERR, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_RECVORIGDSTADDR, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_RECVTOS, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_RECVTTL, SizeofInt32, true, true, false),
        O(Linux.SOL_IP, Linux.IP_TOS, 0 /* Can be 32, 16, or 8 bits */, true, true, false),
        O(Linux.SOL_IP, Linux.IP_TTL, SizeofInt32, true, true, true),
        O(Linux.SOL_IP, Linux.SO_ORIGINAL_DST, (ulong)Linux.SockAddrInetSize, true, false, false),

        O(Linux.SOL_IPV6, Linux.IPV6_CHECKSUM, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_MULTICAST_HOPS, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_RECVERR, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_RECVHOPLIMIT, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_RECVORIGDSTADDR, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_RECVPKTINFO, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_RECVTCLASS, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_TCLASS, SizeofInt32, true, true, true),
        O(Linux.SOL_IPV6, Linux.IPV6_UNICAST_HOPS, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IPV6_V6ONLY, SizeofInt32, true, true, false),
        O(Linux.SOL_IPV6, Linux.IP6T_ORIGINAL_DST, (ulong)Linux.SockAddrInet6Size, true, false, false),

        O(Linux.SOL_SOCKET, Linux.SO_ACCEPTCONN, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_BINDTODEVICE, 0, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_BROADCAST, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_ERROR, SizeofInt32, true, false, false),
        O(Linux.SOL_SOCKET, Linux.SO_KEEPALIVE, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_LINGER, (ulong)Linux.SizeOfLinger, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_NO_CHECK, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_OOBINLINE, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_PASSCRED, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_RCVBUF, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_RCVBUFFORCE, SizeofInt32, false, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_RCVLOWAT, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_REUSEADDR, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_REUSEPORT, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_SNDBUF, SizeofInt32, true, true, false),
        O(Linux.SOL_SOCKET, Linux.SO_TIMESTAMP, SizeofInt32, true, true, false),

        O(Linux.SOL_TCP, Linux.TCP_CONGESTION, 0 /* string */, true, true, false),
        O(Linux.SOL_TCP, Linux.TCP_CORK, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_DEFER_ACCEPT, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_INFO, (ulong)Linux.SizeOfTCPInfo, true, false, true),
        O(Linux.SOL_TCP, Linux.TCP_INQ, SizeofInt32, true, true, false),
        O(Linux.SOL_TCP, Linux.TCP_KEEPCNT, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_KEEPIDLE, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_KEEPINTVL, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_LINGER2, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_MAXSEG, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_NODELAY, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_QUICKACK, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_SYNCNT, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_USER_TIMEOUT, SizeofInt32, true, true, true),
        O(Linux.SOL_TCP, Linux.TCP_WINDOW_CLAMP, SizeofInt32, true, true, true),

        O(Linux.SOL_ICMPV6, Linux.ICMPV6_FILTER, (ulong)Linux.ICMP6FilterSize, true, true, true),
    ];
}
