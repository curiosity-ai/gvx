// Port of the filter tables of pkg/sentry/socket/hostinet: AllowedSocketType,
// AllowedSocketTypes, and AllowedRawSocketTypes (socket.go), and SockOpt and
// SockOpts (sockopt.go). runsc/boot/filter/config builds its syscall filters
// from these tables.
//
// It also ports the host-independent decisions of the package: the socket
// option map and the checks of GetSockOpt and SetSockOpt before their host
// syscall (sockopt.go, sockopt_impl.go), the socket type validation of
// socketProvider.Socket, the ioctl commands that reach the host
// (socket_unsafe.go), translateIOSyscallError, isOversizedPing,
// parseUnixControlMessages, and the provider registration of init. The host
// socket is in Socket.cs and the host Stack in Stack.cs.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Vfs;
using KTask = Gvx.Sentry.Kernel.Task;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;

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

    /// <summary>The kind of an ioctl command on a host socket (the cases of socket_unsafe.go ioctl).</summary>
    public enum IoctlKind
    {
        /// <summary>Not supported: ENOTTY.</summary>
        Unsupported,

        /// <summary>TIOCINQ and TIOCOUTQ: an int32 from the host.</summary>
        QueueSize,

        /// <summary>An ifreq query the host answers.</summary>
        IfReq,

        /// <summary>SIOCGIFCONF with a guest buffer.</summary>
        IfConf,

        /// <summary>SIOCETHTOOL; only ETHTOOL_GFEATURES is answered, from the sentry stack.</summary>
        Ethtool,
    }

    private static readonly Lazy<Dictionary<(ulong Level, ulong Name), SockOpt>> s_sockOptMap = new(() => NewSockOptMap(SockOpts));

    /// <summary>
    /// Builds the option map; throws for duplicate options, as Go panics
    /// (initSockOptMap). extraSockOpts adds nothing in this build.
    /// </summary>
    internal static Dictionary<(ulong Level, ulong Name), SockOpt> NewSockOptMap(ReadOnlySpan<SockOpt> opts)
    {
        var m = new Dictionary<(ulong, ulong), SockOpt>(opts.Length);
        foreach (SockOpt opt in opts)
        {
            if (!m.TryAdd((opt.Level, opt.Name), opt))
            {
                throw new InvalidOperationException($"multiple sockopts with level={opt.Level} and name={opt.Name}");
            }
        }
        return m;
    }

    /// <summary>The option with the level and name, if hostinet passes it to the host.</summary>
    public static bool LookupSockOpt(long level, long name, out SockOpt opt) =>
        s_sockOptMap.Value.TryGetValue(((ulong)level, (ulong)name), out opt);

    /// <summary>
    /// Checks a getsockopt of an option other than SO_RCVTIMEO and
    /// SO_SNDTIMEO before the host call (Socket.GetSockOpt). On success,
    /// bufLen is the size of the host buffer and outLen the size the guest
    /// gets. A closed socket (hasFD false) answers SO_ERROR with ECONNRESET
    /// itself (soErrorReset).
    /// </summary>
    public static Syserr.Error? CheckGetSockOpt(long level, long name, long optLen, bool hasFD, out int bufLen, out int outLen, out bool soErrorReset)
    {
        bufLen = outLen = 0;
        soErrorReset = false;
        if (optLen < 0)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!LookupSockOpt(level, name, out SockOpt opt))
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        if (!opt.AllowGet)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!hasFD)
        {
            if (level == Linux.SOL_SOCKET && name == Linux.SO_ERROR)
            {
                soErrorReset = true;
                return null;
            }
            return Syserr.ErrConnectionAborted;
        }
        if (opt.Size > 0)
        {
            if ((ulong)optLen < opt.Size && !opt.AllowTruncatedGet)
            {
                return Syserr.ErrInvalidArgument;
            }
            bufLen = (int)opt.Size;
        }
        else
        {
            bufLen = (int)optLen;
        }
        // The host may return less; the guest gets at most optLen bytes of a
        // fixed-size option.
        outLen = (ulong)optLen < opt.Size ? (int)optLen : bufLen;
        return null;
    }

    /// <summary>
    /// Checks a setsockopt of an option other than SO_RCVTIMEO and
    /// SO_SNDTIMEO before the host call (Socket.SetSockOpt). It returns
    /// null with pass false for options it ignores; with pass true, len is
    /// the number of bytes to pass to the host. hasNetAdmin is the root
    /// CAP_NET_ADMIN of the task.
    /// </summary>
    public static Syserr.Error? CheckSetSockOpt(long level, long name, int optLen, bool hasFD, bool hasNetAdmin, out bool pass, out int len)
    {
        pass = false;
        len = optLen;
        if (level == Linux.SOL_TLS || (level == Linux.SOL_TCP && name == Linux.TCP_ULP))
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        if (!LookupSockOpt(level, name, out SockOpt opt))
        {
            // Unknown options succeed without effect.
            return null;
        }
        if (!opt.AllowSet)
        {
            return Syserr.ErrInvalidArgument;
        }
        if (!hasFD)
        {
            return Syserr.ErrConnectionAborted;
        }
        if (opt.Size > 0)
        {
            if ((ulong)optLen < opt.Size)
            {
                return Syserr.ErrInvalidArgument;
            }
            len = (int)opt.Size;
        }
        if (level == Linux.SOL_SOCKET && name == Linux.SO_RCVBUFFORCE && !hasNetAdmin)
        {
            return Syserr.ErrNotPermitted;
        }
        pass = true;
        return null;
    }

    /// <summary>
    /// Resolves IPPROTO_IP and reports whether hostinet creates the socket
    /// (socketProvider.Socket). A false result leaves the socket to other
    /// providers.
    /// </summary>
    public static bool SocketSupported(ReadOnlySpan<AllowedSocketType> allowed, long family, long stype, ref long protocol)
    {
        if (protocol == Linux.IPPROTO_IP && (family == AF_INET || family == AF_INET6))
        {
            switch (stype)
            {
                case SOCK_STREAM:
                    protocol = IPPROTO_TCP;
                    break;
                case SOCK_DGRAM:
                    protocol = IPPROTO_UDP;
                    break;
            }
        }
        foreach (AllowedSocketType a in allowed)
        {
            if (family == a.Family && stype == a.Type && (protocol == a.Protocol || a.Protocol == AllowAllProtocols))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether socket() needs CAP_NET_RAW: raw and packet sockets (socketProvider.Socket).</summary>
    public static bool NeedsNetRaw(long family, long stype) => stype == SOCK_RAW || family == AF_PACKET;

    /// <summary>The handling of an ioctl command on a host socket (ioctl).</summary>
    public static IoctlKind ClassifyIoctl(ulong cmd) => cmd switch
    {
        Linux.TIOCINQ or Linux.TIOCOUTQ => IoctlKind.QueueSize,
        Linux.SIOCGIFFLAGS or Linux.SIOCGIFHWADDR or Linux.SIOCGIFINDEX or Linux.SIOCGIFMTU or
            Linux.SIOCGIFNAME or Linux.SIOCGIFNETMASK or Linux.SIOCGIFTXQLEN => IoctlKind.IfReq,
        Linux.SIOCGIFCONF => IoctlKind.IfConf,
        Linux.SIOCETHTOOL => IoctlKind.Ethtool,
        _ => IoctlKind.Unsupported,
    };

    /// <summary>Maps EAGAIN of a host I/O call to the sentry's would-block error (translateIOSyscallError).</summary>
    public static Errno TranslateIOSyscallError(Errno err) => err == Errno.EAGAIN ? Errno.EWOULDBLOCK : err;

    /// <summary>
    /// The size check of ping_common_sendmsg, done before the guest buffer is
    /// read so that EMSGSIZE wins over EFAULT (isOversizedPing).
    /// </summary>
    public static bool IsOversizedPing(long family, long stype, long protocol, long length) =>
        length > 0xffff && stype == SOCK_DGRAM &&
        ((family == AF_INET && protocol == IPPROTO_ICMP) || (family == AF_INET6 && protocol == IPPROTO_ICMPV6));

    /// <summary>The interface name of an ifreq.</summary>
    internal static string IfName(in IFReq ifr) => Encoding.UTF8.GetString(ifr.Name().Span);

    private static int CmsgAlignOf(int l) => (l + 7) & ~7;

    /// <summary>
    /// Parses host control messages into IP control messages (Go:
    /// unix.ParseSocketControlMessage, then parseUnixControlMessages).
    /// Returns false for a malformed header (EINVAL).
    /// </summary>
    public static bool ParseControlMessages(ReadOnlySpan<byte> b, out IPControlMessages cm)
    {
        cm = default;
        const int hdrLen = 16;
        // Validate every header first, as ParseSocketControlMessage does.
        for (int i = 0; i + hdrLen <= b.Length;)
        {
            ulong len = MemoryMarshal.Read<ulong>(b[i..]);
            if (len < hdrLen || len > (ulong)(b.Length - i))
            {
                return false;
            }
            i += CmsgAlignOf((int)len);
        }
        for (int i = 0; i + hdrLen <= b.Length;)
        {
            int len = (int)MemoryMarshal.Read<ulong>(b[i..]);
            int level = MemoryMarshal.Read<int>(b[(i + 8)..]);
            int type = MemoryMarshal.Read<int>(b[(i + 12)..]);
            ReadOnlySpan<byte> data = b[(i + hdrLen)..(i + len)];
            ParseControlMessage(level, type, data, ref cm);
            i += CmsgAlignOf(len);
        }
        return true;
    }

    // One case of parseUnixControlMessages.
    private static void ParseControlMessage(int level, int type, ReadOnlySpan<byte> data, ref IPControlMessages cm)
    {
        switch (level)
        {
            case Linux.SOL_SOCKET:
                if (type == Linux.SO_TIMESTAMP)
                {
                    cm.HasTimestamp = true;
                    Timeval ts = MemoryMarshal.Read<Timeval>(data);
                    cm.Timestamp = DateTime.UnixEpoch.AddTicks(ts.Sec * TimeSpan.TicksPerSecond + ts.Usec * 10);
                }
                break;
            case Linux.SOL_IP:
                switch (type)
                {
                    case Linux.IP_TOS:
                        cm.HasTOS = true;
                        cm.TOS = data[0];
                        break;
                    case Linux.IP_TTL:
                        cm.HasTTL = true;
                        cm.TTL = MemoryMarshal.Read<uint>(data);
                        break;
                    case Linux.IP_PKTINFO:
                        cm.HasIPPacketInfo = true;
                        cm.PacketInfo = MemoryMarshal.Read<ControlMessageIPPacketInfo>(data);
                        break;
                    case Linux.IP_RECVORIGDSTADDR:
                        cm.OriginalDstAddress = MemoryMarshal.Read<SockAddrInet>(data);
                        break;
                    case 11: // IP_RECVERR
                        cm.SockErr = MemoryMarshal.Read<SockErrCMsgIPv4>(data);
                        break;
                }
                break;
            case Linux.SOL_IPV6:
                switch (type)
                {
                    case Linux.IPV6_TCLASS:
                        cm.HasTClass = true;
                        cm.TClass = MemoryMarshal.Read<uint>(data);
                        break;
                    case Linux.IPV6_PKTINFO:
                        cm.HasIPv6PacketInfo = true;
                        cm.IPv6PacketInfo = MemoryMarshal.Read<ControlMessageIPv6PacketInfo>(data);
                        break;
                    case Linux.IPV6_HOPLIMIT:
                        cm.HasHopLimit = true;
                        cm.HopLimit = MemoryMarshal.Read<uint>(data);
                        break;
                    case Linux.IPV6_RECVORIGDSTADDR:
                        cm.OriginalDstAddress = MemoryMarshal.Read<SockAddrInet6>(data);
                        break;
                    case 25: // IPV6_RECVERR
                        cm.SockErr = MemoryMarshal.Read<SockErrCMsgIPv6>(data);
                        break;
                }
                break;
            case Linux.SOL_TCP:
                if (type == Linux.TCP_INQ)
                {
                    cm.HasInq = true;
                    cm.Inq = MemoryMarshal.Read<int>(data);
                }
                break;
        }
    }

    private static int s_registered;

    /// <summary>
    /// Registers the provider of every family in AllowedSocketTypes and
    /// AllowedRawSocketTypes, as Go's init does. Raw families are rejected
    /// in Socket when raw sockets are off. Idempotent.
    /// </summary>
    public static void Register()
    {
        if (Interlocked.Exchange(ref s_registered, 1) != 0)
        {
            return;
        }
        var registered = new HashSet<long>();
        foreach (AllowedSocketType t in (AllowedSocketType[])[.. AllowedSocketTypes, .. AllowedRawSocketTypes])
        {
            if (registered.Add(t.Family))
            {
                SocketPkg.RegisterProvider(t.Family, new SocketProvider(t.Family));
            }
        }
    }

    // Go: socketProvider.
    private sealed class SocketProvider(long family) : IProvider
    {
        public SysErr? Socket(KTask t, SockType stypeflags, long protocol, out FileDescription? fd)
        {
            fd = null;
            // Check that the task uses the host network stack.
            if (t.NetworkContext() is not Stack stack)
            {
                return null;
            }
            long stype = stypeflags.Value & Linux.SOCK_TYPE_MASK;
            // Raw and packet sockets require CAP_NET_RAW.
            if (NeedsNetRaw(family, stype) && !t.HasCapabilityIn(Linux.CAP_NET_RAW, t.NetworkNamespace()!.UserNamespace()))
            {
                return Syserr.ErrNotPermitted;
            }
            if (!SocketSupported(stack.AllowedSocketTypes, family, stype, ref protocol))
            {
                // Other providers may create the socket.
                return null;
            }
            // The application's flags are ignored: the host socket is always
            // non-blocking and close-on-exec.
            int hfd = Gvx.Interop.Posix.Socket((int)family, (int)stype | 0x800 | 0x80000, (int)protocol);
            if (hfd < 0)
            {
                return Syserr.FromError(Gvx.Host.HostErrno.FromResult(hfd));
            }
            return Gvx.Sentry.Socket.Hostinet.Socket.NewSocket(t, family, new SockType(stype), protocol, hfd, (uint)(stypeflags.Value & 0x800), out fd);
        }

        public SysErr? Pair(KTask t, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2)
        {
            // AF_INET and AF_INET6 do not support socketpair.
            fd1 = fd2 = null;
            return null;
        }
    }
}
