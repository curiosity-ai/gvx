// Port of pkg/sentry/socket/socket.go: the interfaces that socket
// implementations and providers provide, per-family demultiplexing of
// socket creation, and address conversions.

using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Usermem;
using H = Gvx.Tcpip.Header.Header;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using SysErr = Gvx.Syserr.Error;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;

namespace Gvx.Sentry.Socket;

/// <summary>The union of Unix and IP control messages (Go: ControlMessages).</summary>
public struct ControlMessages
{
    /// <summary>Unix domain socket control messages.</summary>
    public UnixControlMessages Unix;

    /// <summary>IP socket control messages.</summary>
    public IPControlMessages IP;

    /// <summary>Releases Unix domain socket credentials and rights.</summary>
    public void Release(IContext ctx) => Unix.Release(ctx);
}

/// <summary>Socket control messages for IP sockets in Linux form (Go: IPControlMessages).</summary>
public struct IPControlMessages
{
    public bool HasTimestamp;

    /// <summary>The receive time of the last packet that made up the data read.</summary>
    public DateTime Timestamp;

    public bool HasInq;

    /// <summary>The number of bytes ready to be received.</summary>
    public int Inq;

    public bool HasTOS;

    public byte TOS;

    public bool HasTTL;

    public uint TTL;

    public bool HasHopLimit;

    public uint HopLimit;

    public bool HasTClass;

    public uint TClass;

    public bool HasIPPacketInfo;

    public ControlMessageIPPacketInfo PacketInfo;

    public bool HasIPv6PacketInfo;

    public ControlMessageIPv6PacketInfo IPv6PacketInfo;

    /// <summary>The original destination address and port of the packet.</summary>
    public ISockAddr? OriginalDstAddress;

    /// <summary>The dequeued socket error on recvmsg(MSG_ERRQUEUE).</summary>
    public ISockErrCMsg? SockErr;
}

/// <summary>The socket syscalls the syscall layer redirects to an implementation (Go: Socket).</summary>
/// <remarks>Implementations derive from <see cref="FileDescriptionImpl"/>.</remarks>
public interface ISocket
{
    /// <summary>connect(2).</summary>
    SysErr? Connect(KTask t, ReadOnlySpan<byte> sockaddr, bool blocking);

    /// <summary>
    /// accept4(2). Returns the new fd, the peer address and its real length
    /// when peerRequested.
    /// </summary>
    SysErr? Accept(KTask t, bool peerRequested, long flags, bool blocking, out int fd, out ISockAddr? peerAddr, out uint peerAddrLen);

    /// <summary>bind(2).</summary>
    SysErr? Bind(KTask t, ReadOnlySpan<byte> sockaddr);

    /// <summary>listen(2).</summary>
    SysErr? Listen(KTask t, long backlog);

    /// <summary>shutdown(2).</summary>
    SysErr? Shutdown(KTask t, long how);

    /// <summary>getsockopt(2).</summary>
    SysErr? GetSockOpt(KTask t, long level, long name, Addr outPtr, long outLen, out IMarshallable? value);

    /// <summary>setsockopt(2).</summary>
    SysErr? SetSockOpt(KTask t, long level, long name, ReadOnlySpan<byte> opt);

    /// <summary>getsockname(2). addrLen is the length to give the application.</summary>
    SysErr? GetSockName(KTask t, out ISockAddr? addr, out uint addrLen);

    /// <summary>getpeername(2). addrLen is the length to give the application.</summary>
    SysErr? GetPeerName(KTask t, out ISockAddr? addr, out uint addrLen);

    /// <summary>Returns the peer credentials of the socket.</summary>
    SysErr? GetPeerCreds(KTask t, out IMarshallable? creds);

    /// <summary>
    /// recvmsg(2). msgFlags tell how the call completed; senderAddrLen is
    /// the length to give the application.
    /// </summary>
    SysErr? RecvMsg(KTask t, IOSequence dst, long flags, bool haveDeadline, KTime deadline, bool senderRequested, ulong controlDataLen,
        out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out ControlMessages controlMessages);

    /// <summary>
    /// sendmsg(2). Does not take ownership of controlMessages on error. If
    /// n is positive, the error is null or comes from blocking.
    /// </summary>
    SysErr? SendMsg(KTask t, IOSequence src, ReadOnlySpan<byte> to, long flags, bool haveDeadline, KTime deadline, ControlMessages controlMessages, out long n);

    /// <summary>Sets the receive timeout in ns. Zero means none; negative means DONTWAIT.</summary>
    void SetRecvTimeout(long nanoseconds);

    /// <summary>The receive timeout in ns.</summary>
    long RecvTimeout();

    /// <summary>Sets the send timeout in ns. Zero means none; negative means DONTWAIT.</summary>
    void SetSendTimeout(long nanoseconds);

    /// <summary>The send timeout in ns.</summary>
    long SendTimeout();

    /// <summary>The protocol-specific state, as Linux shows it in procfs.</summary>
    uint State();

    /// <summary>The family, socket type, and protocol.</summary>
    (long Family, SockType Type, long Protocol) Type();
}

/// <summary>A provider of sockets for an address family (Go: Provider).</summary>
public interface IProvider
{
    /// <summary>
    /// Creates a socket. A null file and a null error mean the protocol is
    /// not supported by this provider.
    /// </summary>
    SysErr? Socket(KTask t, SockType stype, long protocol, out FileDescription? fd);

    /// <summary>Creates a pair of connected sockets. See Socket for errors.</summary>
    SysErr? Pair(KTask t, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2);
}

/// <summary>
/// Send and receive timeouts (Go: SendReceiveTimeout). Socket
/// implementations hold one and forward the ISocket timeout methods.
/// </summary>
public sealed class SendReceiveTimeout
{
    private long _send;
    private long _recv;

    public void SetRecvTimeout(long nanoseconds) => Volatile.Write(ref _recv, nanoseconds);

    public long RecvTimeout() => Volatile.Read(ref _recv);

    public void SetSendTimeout(long nanoseconds) => Volatile.Write(ref _send, nanoseconds);

    public long SendTimeout() => Volatile.Read(ref _send);
}

/// <summary>A marshallable value holding fixed bytes, as getsockopt returns (Go: marshal.Marshallable).</summary>
public sealed class OptBytes(byte[] b) : IMarshallable
{
    /// <summary>The value's bytes.</summary>
    public byte[] Bytes { get; } = b;

    public int SizeBytes() => Bytes.Length;

    public Span<byte> MarshalBytes(Span<byte> dst)
    {
        Bytes.CopyTo(dst);
        return dst[Bytes.Length..];
    }

    public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
    {
        src[..Bytes.Length].CopyTo(Bytes);
        return src[Bytes.Length..];
    }

    /// <summary>Returns the bytes of a fixed-layout value (marshal.Marshal).</summary>
    public static OptBytes Of<T>(in T v) where T : unmanaged => new(Marshaller.Marshal(v));

    /// <summary>A primitive.Int32.</summary>
    public static OptBytes Int32(int v) => Of(v);

    /// <summary>A primitive.Uint32.</summary>
    public static OptBytes Uint32(uint v) => Of(v);
}

/// <summary>Package-level functions of pkg/sentry/socket.</summary>
public static class Socket
{
    private static readonly Lock s_familiesMu = new();

    // Go: families. Registration happens during initialization.
    private static readonly Dictionary<long, List<IProvider>> s_families = [];

    /// <summary>The size of a sockaddr_in.</summary>
    public const int SockAddrInetSize = 16;

    /// <summary>The size of a sockaddr_in6.</summary>
    public const int SockAddrInet6Size = 28;

    /// <summary>The size of a sockaddr_ll.</summary>
    public const int SockAddrLinkSize = 20;

    /// <summary>
    /// Registers the provider of an address family so that socket() and
    /// socketpair() can create its sockets.
    /// </summary>
    public static void RegisterProvider(long family, IProvider provider)
    {
        lock (s_familiesMu)
        {
            if (!s_families.TryGetValue(family, out var list))
            {
                s_families[family] = list = [];
            }
            list.Add(provider);
        }
    }

    /// <summary>Removes every registered provider. For tests only.</summary>
    internal static void ResetProviders()
    {
        lock (s_familiesMu)
        {
            s_families.Clear();
        }
    }

    private static IProvider[]? Providers(long family)
    {
        lock (s_familiesMu)
        {
            return s_families.TryGetValue(family, out var list) ? [.. list] : null;
        }
    }

    /// <summary>Creates a new socket with the given family, type, and protocol.</summary>
    public static SysErr? New(KTask t, long family, SockType stype, long protocol, out FileDescription? fd)
    {
        foreach (IProvider p in Providers(family) ?? [])
        {
            SysErr? err = p.Socket(t, stype, protocol, out FileDescription? s);
            if (err is not null)
            {
                fd = null;
                return err;
            }
            if (s is not null)
            {
                t.Kernel().RecordSocket(s);
                fd = s;
                return null;
            }
        }
        fd = null;
        return Syserr.ErrAddressFamilyNotSupported;
    }

    /// <summary>Creates a connected socket pair with the given family, type, and protocol.</summary>
    public static SysErr? Pair(KTask t, long family, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2)
    {
        fd1 = null;
        fd2 = null;
        IProvider[]? providers = Providers(family);
        if (providers is null)
        {
            return Syserr.ErrAddressFamilyNotSupported;
        }
        foreach (IProvider p in providers)
        {
            SysErr? err = p.Pair(t, stype, protocol, out FileDescription? s1, out FileDescription? s2);
            if (err is not null)
            {
                return err;
            }
            if (s1 is not null && s2 is not null)
            {
                var k = t.Kernel();
                k.RecordSocket(s1);
                k.RecordSocket(s2);
                fd1 = s1;
                fd2 = s2;
                return null;
            }
        }
        return Syserr.ErrSocketNotSupported;
    }

    /// <summary>Converts IPPacketInfo from tcpip form to Linux form.</summary>
    internal static ControlMessageIPPacketInfo PacketInfoToLinux(in IPPacketInfo packetInfo)
    {
        var p = new ControlMessageIPPacketInfo { NIC = (int)packetInfo.NIC };
        CopyAddr(packetInfo.LocalAddr.AsSlice(), p.LocalAddr);
        CopyAddr(packetInfo.DestinationAddr.AsSlice(), p.DestinationAddr);
        return p;
    }

    private static void CopyAddr(ReadOnlySpan<byte> src, Span<byte> dst) => src[..Math.Min(src.Length, dst.Length)].CopyTo(dst);

    /// <summary>Converts IPv6PacketInfo from tcpip form to Linux form.</summary>
    internal static ControlMessageIPv6PacketInfo IPv6PacketInfoToLinux(in IPv6PacketInfo packetInfo)
    {
        var p = new ControlMessageIPv6PacketInfo();
        ReadOnlySpan<byte> a = packetInfo.Addr.AsSlice();
        if (a.Length != 16)
        {
            throw new InvalidOperationException($"got copy({Convert.ToHexStringLower(p.Addr)}, {Convert.ToHexStringLower(a)}) = {Math.Min(a.Length, 16)}, want = 16");
        }
        a.CopyTo(p.Addr);
        p.NIC = (uint)packetInfo.NIC;
        return p;
    }

    /// <summary>Maps a tcpip socket error origin to the Linux constant.</summary>
    internal static byte ErrOriginToLinux(SockErrOrigin origin) => origin switch
    {
        SockErrOrigin.SockExtErrorOriginNone => Linux.SO_EE_ORIGIN_NONE,
        SockErrOrigin.SockExtErrorOriginLocal => Linux.SO_EE_ORIGIN_LOCAL,
        SockErrOrigin.SockExtErrorOriginICMP => Linux.SO_EE_ORIGIN_ICMP,
        SockErrOrigin.SockExtErrorOriginICMP6 => Linux.SO_EE_ORIGIN_ICMP6,
        _ => throw new InvalidOperationException($"unknown socket origin: {(byte)origin}"),
    };

    /// <summary>Converts a SockError control message from tcpip form to Linux form.</summary>
    internal static ISockErrCMsg? SockErrCmsgToLinux(SockError? sockErr)
    {
        if (sockErr is null)
        {
            return null;
        }
        var ee = new SockExtendedErr
        {
            Errno = (uint)SyserrNetstack.TranslateNetstackError(sockErr.Err)!.ToLinux(),
            Origin = ErrOriginToLinux(sockErr.Cause!.Origin()),
            Type = sockErr.Cause.Type(),
            Code = sockErr.Cause.Code(),
            Info = sockErr.Cause.Info(),
        };
        if (sockErr.NetProto == H.IPv4ProtocolNumber)
        {
            var errMsg = new SockErrCMsgIPv4 { SockExtendedErr = ee };
            if (sockErr.Offender.Addr.AsSlice().Length > 0)
            {
                errMsg.Offender = ConvertInet(sockErr.Offender);
            }
            return errMsg;
        }
        if (sockErr.NetProto == H.IPv6ProtocolNumber)
        {
            var errMsg = new SockErrCMsgIPv6 { SockExtendedErr = ee };
            if (sockErr.Offender.Addr.AsSlice().Length > 0)
            {
                errMsg.Offender = ConvertInet6(sockErr.Offender);
            }
            return errMsg;
        }
        throw new InvalidOperationException($"invalid net proto for creating SockErrCMsg: {(uint)sockErr.NetProto}");
    }

    /// <summary>Converts tcpip control messages to Linux form (Go: NewIPControlMessages).</summary>
    public static IPControlMessages NewIPControlMessages(long family, in ReceivableControlMessages cmgs)
    {
        ISockAddr? orgDstAddr = null;
        if (cmgs.HasOriginalDstAddress)
        {
            orgDstAddr = ConvertAddress(family, cmgs.OriginalDstAddress, out _);
        }
        var cm = new IPControlMessages
        {
            HasTimestamp = cmgs.HasTimestamp,
            Timestamp = cmgs.Timestamp,
            HasInq = cmgs.HasInq,
            Inq = cmgs.Inq,
            HasTOS = cmgs.HasTOS,
            TOS = cmgs.TOS,
            HasTTL = cmgs.HasTTL,
            TTL = cmgs.TTL,
            HasHopLimit = cmgs.HasHopLimit,
            HopLimit = cmgs.HopLimit,
            HasTClass = cmgs.HasTClass,
            TClass = cmgs.TClass,
            HasIPPacketInfo = cmgs.HasIPPacketInfo,
            PacketInfo = PacketInfoToLinux(cmgs.PacketInfo),
            HasIPv6PacketInfo = cmgs.HasIPv6PacketInfo,
            OriginalDstAddress = orgDstAddr,
            SockErr = SockErrCmsgToLinux(cmgs.SockErr),
        };
        if (cm.HasIPv6PacketInfo)
        {
            cm.IPv6PacketInfo = IPv6PacketInfoToLinux(cmgs.IPv6PacketInfo);
        }
        return cm;
    }

    /// <summary>
    /// Unmarshals a struct sockaddr of the given family. Short data is
    /// zero-padded; bytes past the address type are ignored.
    /// </summary>
    public static ISockAddr UnmarshalSockAddr(long family, ReadOnlySpan<byte> data)
    {
        ISockAddr addr = family switch
        {
            Linux.AF_INET => new SockAddrInet(),
            Linux.AF_INET6 => new SockAddrInet6(),
            Linux.AF_UNIX => new SockAddrUnix(),
            Linux.AF_NETLINK => new SockAddrNetlink(),
            Linux.AF_PACKET => new SockAddrLink(),
            _ => throw new InvalidOperationException($"Unsupported socket family {family}"),
        };
        int size = addr.SizeBytes();
        if (data.Length < size)
        {
            var padded = new byte[size];
            data.CopyTo(padded);
            data = padded;
        }
        addr.UnmarshalBytes(data);
        return addr;
    }

    /// <summary>Converts a 16-bit number from network to host byte order on a little-endian host.</summary>
    public static ushort Ntohs(ushort v) => (ushort)(v << 8 | v >> 8);

    /// <summary>Converts a 16-bit number from host to network byte order on a little-endian host.</summary>
    public static ushort Htons(ushort v) => Ntohs(v);

    /// <summary>Reports whether addr is an IPv6 link-local address (fe80::/10).</summary>
    internal static bool IsLinkLocal(Address addr)
    {
        ReadOnlySpan<byte> b = addr.AsSlice();
        return b.Length >= 2 && b[0] == 0xfe && (b[1] & 0xc0) == 0x80;
    }

    private static SockAddrInet ConvertInet(in FullAddress addr)
    {
        var o = new SockAddrInet { Family = Linux.AF_INET, Port = Htons(addr.Port) };
        CopyAddr(addr.Addr.AsSlice(), o.Addr);
        return o;
    }

    private static SockAddrInet6 ConvertInet6(in FullAddress addr)
    {
        var o = new SockAddrInet6();
        ReadOnlySpan<byte> b = addr.Addr.AsSlice();
        if (b.Length == H.IPv4AddressSize)
        {
            // Copy the address in v4-mapped format.
            Span<byte> a = o.Addr;
            b.CopyTo(a[12..]);
            a[10] = 0xff;
            a[11] = 0xff;
        }
        else
        {
            CopyAddr(b, o.Addr);
        }
        o.Family = Linux.AF_INET6;
        o.Port = Htons(addr.Port);
        if (IsLinkLocal(addr.Addr))
        {
            o.Scope_id = (uint)addr.NIC;
        }
        return o;
    }

    /// <summary>Converts the given address to Linux form; returns null for other families.</summary>
    public static ISockAddr? ConvertAddress(long family, in FullAddress addr, out uint len)
    {
        switch (family)
        {
            case Linux.AF_INET:
                len = SockAddrInetSize;
                return ConvertInet(addr);
            case Linux.AF_INET6:
                len = SockAddrInet6Size;
                return ConvertInet6(addr);
            case Linux.AF_PACKET:
            {
                var o = new SockAddrLink
                {
                    Family = Linux.AF_PACKET,
                    InterfaceIndex = (int)addr.NIC,
                    HardwareAddrLen = H.EthernetAddressSize,
                };
                CopyAddr(addr.LinkAddr.AsSpan(), o.HardwareAddr);
                len = SockAddrLinkSize;
                return o;
            }
            default:
                len = 0;
                return null;
        }
    }

    /// <summary>
    /// Converts an IPv4 or IPv6 address from the user to netstack form; the
    /// all-zero address becomes the empty address.
    /// </summary>
    public static Address BytesToIPAddress(ReadOnlySpan<byte> addr)
    {
        if ((addr.Length == 4 || addr.Length == 16) && !addr.ContainsAnyExcept((byte)0))
        {
            return default;
        }
        return Address.AddrFromSlice(addr);
    }

    /// <summary>
    /// Reads a sockaddr and converts it to a FullAddress. Supports AF_INET,
    /// AF_INET6, AF_PACKET, and AF_UNSPEC.
    /// </summary>
    public static SysErr? AddressAndFamily(ReadOnlySpan<byte> addr, out FullAddress result, out ushort family)
    {
        result = default;
        family = 0;
        if (addr.Length < 2)
        {
            return Syserr.ErrInvalidArgument;
        }
        ushort f = BinaryPrimitives.ReadUInt16LittleEndian(addr);
        switch (f)
        {
            case Linux.AF_INET:
            {
                family = f;
                if (addr.Length < SockAddrInetSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var a = MemoryMarshal.Read<SockAddrInet>(addr);
                result = new FullAddress { Addr = BytesToIPAddress(a.Addr), Port = Ntohs(a.Port) };
                return null;
            }
            case Linux.AF_INET6:
            {
                family = f;
                if (addr.Length < SockAddrInet6Size)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var a = MemoryMarshal.Read<SockAddrInet6>(addr);
                result = new FullAddress { Addr = BytesToIPAddress(a.Addr), Port = Ntohs(a.Port) };
                if (IsLinkLocal(result.Addr))
                {
                    result.NIC = (NICID)a.Scope_id;
                }
                return null;
            }
            case Linux.AF_PACKET:
            {
                family = f;
                if (addr.Length < SockAddrLinkSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                var a = MemoryMarshal.Read<SockAddrLink>(addr);
                // Go assumes every interface has an Ethernet address.
                if (a.Family != Linux.AF_PACKET || a.HardwareAddrLen != H.EthernetAddressSize)
                {
                    return Syserr.ErrInvalidArgument;
                }
                result = new FullAddress
                {
                    NIC = (NICID)a.InterfaceIndex,
                    LinkAddr = new LinkAddress(((ReadOnlySpan<byte>)a.HardwareAddr)[..a.HardwareAddrLen]),
                    Port = Ntohs(a.Protocol),
                };
                return null;
            }
            case Linux.AF_UNSPEC:
                family = f;
                return null;
            default:
                return Syserr.ErrAddressFamilyNotSupported;
        }
    }

    private static bool IsInet(long fam) => fam == Linux.AF_INET || fam == Linux.AF_INET6;

    /// <summary>Reports whether s is a TCP socket.</summary>
    public static bool IsTCP(ISocket s)
    {
        var (fam, typ, proto) = s.Type();
        return IsInet(fam) && typ == Linux.SOCK_STREAM && (proto == 0 || proto == Linux.IPPROTO_TCP);
    }

    /// <summary>Reports whether s is a UDP socket.</summary>
    public static bool IsUDP(ISocket s)
    {
        var (fam, typ, proto) = s.Type();
        return IsInet(fam) && typ == Linux.SOCK_DGRAM && (proto == 0 || proto == Linux.IPPROTO_UDP);
    }

    /// <summary>Reports whether s is an ICMP socket.</summary>
    public static bool IsICMP(ISocket s)
    {
        var (fam, typ, proto) = s.Type();
        return IsInet(fam) && typ == Linux.SOCK_DGRAM && (proto == Linux.IPPROTO_ICMP || proto == Linux.IPPROTO_ICMPV6);
    }

    /// <summary>Reports whether s is a raw socket.</summary>
    public static bool IsRaw(ISocket s)
    {
        var (fam, typ, _) = s.Type();
        return IsInet(fam) && typ == Linux.SOCK_RAW;
    }
}
