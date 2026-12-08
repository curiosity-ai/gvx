// Port of pkg/sentry/socket/netstack/netstack.go (the sock type and its
// syscalls) and socketopt_custom.go (whose hooks handle nothing). The
// socket-level option handlers shared with Unix sockets live in
// SockOpts.cs and the ioctls in Ioctl.cs.
//
// The iptables socket options (IPT_SO_*, IP6T_SO_*, SO_IP_SET) need
// pkg/sentry/socket/netfilter, which is not ported; they go through
// INetfilterSockOpts, and without one they fail with ENOPROTOOPT.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Usermem;
using ReadOptions = Gvx.Sentry.Vfs.ReadOptions;
using WriteOptions = Gvx.Sentry.Vfs.WriteOptions;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using InetPkg = Gvx.Sentry.Inet.Inet;
using IoWriter = Gvx.Io.IWriter;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using SockfsPkg = Gvx.Sentry.Fsimpl.Sockfs.Sockfs;
using SysErr = Gvx.Syserr.Error;
using TcpEndpoint = Gvx.Tcpip.Transport.Tcp.Endpoint;
using TcpEndpointState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using TcpipEndpoint = Gvx.Tcpip.IEndpoint;
using TcpipError = Gvx.Tcpip.Error;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>
/// The intersection of a tcpip endpoint and a Unix transport endpoint (Go:
/// commonEndpoint).
/// </summary>
public interface ICommonEndpoint
{
    EventMask Readiness(EventMask mask);

    TcpipError? SetSockOpt(ISettableSocketOption opt);

    TcpipError? SetSockOptInt(SockOptInt opt, long v);

    TcpipError? GetSockOpt(IGettableSocketOption opt);

    TcpipError? GetSockOptInt(SockOptInt opt, out long v);

    uint State();

    TcpipError? LastError();

    SocketOptions SocketOptions();
}

/// <summary>
/// The iptables socket options of pkg/sentry/socket/netfilter, which is not
/// ported. Register an implementation with Netstack.SetNetfilter.
/// </summary>
public interface INetfilterSockOpts
{
    SysErr? GetInfo(KTask t, Gvx.Tcpip.Stack.Stack stk, Addr outPtr, bool ipv6, out IMarshallable? v);

    SysErr? GetEntries(KTask t, Gvx.Tcpip.Stack.Stack stk, Addr outPtr, long outLen, bool ipv6, out IMarshallable? v);

    SysErr? MatchRevision(KTask t, Addr outPtr, out IMarshallable? v);

    SysErr? TargetRevision(KTask t, Addr outPtr, NetworkProtocolNumber netProto, out IMarshallable? v);

    SysErr? IPSetSockOpt(KTask t, Gvx.Tcpip.Stack.Stack stk, Addr outPtr, long outLen, out IMarshallable? v);

    SysErr? SetEntries(Kernel.Auth.UserNamespace userNS, Gvx.Tcpip.Stack.Stack stk, ReadOnlySpan<byte> optVal, bool ipv6);
}

/// <summary>Adapts an IOSequence to tcpip's payload reader and writer (Go: IOSequenceReadWriter).</summary>
internal sealed class IOSequencePayloader : IPayloader, IoWriter
{
    private readonly IOSequenceReadWriter _rw = new(Context.Background(), default);

    public void Init(IContext ctx, IOSequence s) => _rw.Init(ctx, s);

    public long Len() => _rw.Len;

    public Errno Read(Span<byte> p, out int n) => _rw.Read(p, out n);

    public Errno Write(ReadOnlySpan<byte> p, out int n) => _rw.Write(p, out n);
}

/// <summary>A writer that discards everything (Go: io.Discard).</summary>
internal sealed class DiscardWriter : IoWriter
{
    public static readonly DiscardWriter Instance = new();

    public Errno Write(ReadOnlySpan<byte> p, out int n)
    {
        n = p.Length;
        return Errno.NOERRNO;
    }
}

/// <summary>A socket over a netstack endpoint (Go: netstack.sock).</summary>
public sealed partial class Sock : FileDescriptionImpl, ISocket
{
    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly SendReceiveTimeout _timeouts = new();

    /// <summary>The endpoint's waiter queue.</summary>
    public readonly Queue Queue;

    private readonly long _family;

    /// <summary>The netstack endpoint.</summary>
    public readonly TcpipEndpoint Endpoint;

    private readonly SockType _skType;
    private readonly long _protocol;
    private readonly InetNamespace _namespace;

    // Serializes use of _readWriter.
    private readonly Lock _mu = new();
    private readonly IOSequencePayloader _readWriter = new();

    // Serializes receive metadata and control-message generation.
    private readonly Lock _readMu = new();

    // SO_TIMESTAMP. When false, the timestamp of the last message is kept
    // for SIOCGSTAMP instead. Protected by _readMu.
    private bool _sockOptTimestamp;
    private bool _timestampValid;
    private DateTime _timestamp;

    // TCP_INQ. Protected by _readMu.
    private bool _sockOptInq;

    private Sock(Queue queue, long family, TcpipEndpoint endpoint, SockType skType, long protocol, InetNamespace ns)
    {
        Queue = queue;
        _family = family;
        Endpoint = endpoint;
        _skType = skType;
        _protocol = protocol;
        _namespace = ns;
        InitLocks(new FileLocks());
    }

    /// <summary>Creates a socket file for endpoint (Go: New).</summary>
    public static SysErr? New(KTask t, long family, SockType skType, long protocol, Queue queue, TcpipEndpoint endpoint, out FileDescription? fd)
    {
        fd = null;
        Mount mnt = t.Kernel().SocketMount()!;
        Dentry d = SockfsPkg.NewDentry(t, mnt);
        try
        {
            InetNamespace ns = t.NetworkNamespace()!;
            var s = new Sock(queue, family, endpoint, skType, protocol, ns);
            Errno err = s.Vfsfd.Init(s, Linux.O_RDWR, t.Credentials(), mnt, d, new FileDescriptionOptions
            {
                DenyPRead = true,
                DenyPWrite = true,
                UseDentryMetadata = true,
                SpecialFile = true,
            });
            if (err != Errno.NOERRNO)
            {
                return Syserr.FromError(err);
            }
            ns.IncRef();
            fd = s.Vfsfd;
            return null;
        }
        finally
        {
            d.DecRef(t);
        }
    }

    public override void Release(IContext ctx)
    {
        KernelT.KernelFromContext(ctx)?.DeleteSocket(Vfsfd);
        Entry e = Entry.NewChannelEntry(EventMask.EventHUp | EventMask.EventErr | EventMask.EventInternal, out Sync.Notification ch);
        EventRegister(e);
        try
        {
            Endpoint.Close();
            // SO_LINGER applies only to TCP.
            var (family, skType, _) = Type();
            if (skType == Linux.SOCK_STREAM && (family == Linux.AF_INET || family == Linux.AF_INET6))
            {
                LingerOption v = Endpoint.SocketOptions().GetLinger();
                // The tcp endpoint handles a zero timeout. As in Linux, close
                // does not linger if the task is exiting. Otherwise it blocks
                // until the FIN is acknowledged, the timeout passes, or the
                // task is interrupted.
                KTask? t = KernelT.TaskFromContext(ctx);
                bool exiting = t is not null && t.ExitState() >= TaskExitState.TaskExitInitiated;
                if (v.Enabled && v.Timeout.Nanoseconds() != 0 && !exiting)
                {
                    long timeout = v.Timeout.Nanoseconds();
                    while (IsClosing((TcpEndpointState)Endpoint.State()))
                    {
                        if (ctx.BlockWithTimeout(ch, true, timeout, out timeout) != Errno.NOERRNO)
                        {
                            break;
                        }
                    }
                }
            }
        }
        finally
        {
            EventUnregister(e);
        }
        _namespace.DecRef(ctx);
    }

    // Whether a TCP endpoint waits for the peer to acknowledge its FIN, like
    // Linux's sk_stream_closing.
    private static bool IsClosing(TcpEndpointState st) =>
        st is TcpEndpointState.StateFinWait1 or TcpEndpointState.StateClosing or TcpEndpointState.StateLastAck;

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override bool Epollable() => true;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        // Flags other than RWF_NOWAIT are ignored; RWF_NOWAIT is unsupported.
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        SysErr? err = NonBlockingRead(ctx, dst, false, false, false, out long rn, out _, out _, out _, out _);
        if (err == Syserr.ErrWouldBlock)
        {
            n = rn;
            return Errno.EWOULDBLOCK;
        }
        if (err is not null)
        {
            return err.ToError();
        }
        n = rn;
        return Errno.NOERRNO;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        long wn;
        TcpipError? err;
        lock (_mu)
        {
            _readWriter.Init(ctx, src);
            err = Endpoint.Write(_readWriter, default, out wn);
        }
        if (err is ErrWouldBlock)
        {
            return Errno.EWOULDBLOCK;
        }
        if (err is not null)
        {
            return SyserrNetstack.TranslateNetstackError(err).ToError();
        }
        n = wn;
        return wn < src.NumBytes ? Errno.EWOULDBLOCK : Errno.NOERRNO;
    }

    public SysErr? Accept(KTask t, bool peerRequested, long flags, bool blocking, out int fd, out ISockAddr? peerAddr, out uint peerAddrLen)
    {
        fd = 0;
        peerAddr = null;
        peerAddrLen = 0;
        TcpipError? terr = Endpoint.Accept(out FullAddress peer, out TcpipEndpoint? ep, out Queue? wq);
        if (terr is not null)
        {
            if (terr is not ErrWouldBlock || !blocking)
            {
                return SyserrNetstack.TranslateNetstackError(terr);
            }
            SysErr? berr = BlockingAccept(t, out peer, out ep, out wq);
            if (berr is not null)
            {
                return berr;
            }
        }
        SysErr? err = New(t, _family, _skType, _protocol, wq!, ep!, out FileDescription? ns);
        if (err is not null)
        {
            return err;
        }
        try
        {
            Errno e = ns!.SetStatusFlags(t, t.Credentials(), (uint)(flags & Linux.SOCK_NONBLOCK));
            if (e != Errno.NOERRNO)
            {
                return Syserr.FromError(e);
            }
            if (peerRequested)
            {
                // The address of the peer.
                peerAddr = Socket.ConvertAddress(_family, peer, out peerAddrLen);
            }
            Errno fe = t.NewFDFrom(0, ns, new FDFlags { CloseOnExec = (flags & Linux.SOCK_CLOEXEC) != 0 }, out fd);
            t.Kernel().RecordSocket(ns);
            return Syserr.FromError(fe);
        }
        finally
        {
            ns!.DecRef(t);
        }
    }

    public SysErr? GetSockOpt(KTask t, long level, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        // SO_TIMESTAMP and TCP_INQ are specific to netstack sockets.
        if (level == Linux.SOL_SOCKET && name == Linux.SO_TIMESTAMP)
        {
            if (outLen < SockOpts.SizeOfInt32)
            {
                return Syserr.ErrInvalidArgument;
            }
            lock (_readMu)
            {
                value = OptBytes.Int32(_sockOptTimestamp ? 1 : 0);
            }
            return null;
        }
        if (level == Linux.SOL_TCP && name == Linux.TCP_INQ)
        {
            if (outLen < SockOpts.SizeOfInt32)
            {
                return Syserr.ErrInvalidArgument;
            }
            lock (_readMu)
            {
                value = OptBytes.Int32(_sockOptInq ? 1 : 0);
            }
            return null;
        }
        switch (level)
        {
            case Linux.SOL_SOCKET:
                return SockOpts.GetSockOptSocket(t, this, (ICommonEndpoint)new TcpipCommonEndpoint(Endpoint), _family, _skType, name, outLen, out value);
            case Linux.SOL_TCP:
                return GetSockOptTCP(t, name, outLen, out value);
            case Linux.SOL_IPV6:
                return GetSockOptIPv6(t, name, outPtr, outLen, out value);
            case Linux.SOL_IP:
                return GetSockOptIP(t, name, outPtr, outLen, out value);
            case Linux.SOL_ICMPV6:
                return GetSockOptICMPv6(t, name, outLen, out value);
            case Linux.SOL_PACKET:
                return GetSockOptPacket(t, name, outPtr, outLen, out value);
            default:
                // SOL_UDP and SOL_RAW are not supported.
                return Syserr.ErrProtocolNotAvailable;
        }
    }

    public SysErr? SetSockOpt(KTask t, long level, long name, ReadOnlySpan<byte> optVal)
    {
        if (level == Linux.SOL_TLS || (level == Linux.SOL_TCP && name == Linux.TCP_ULP))
        {
            return Syserr.ErrProtocolNotAvailable;
        }
        if (level == Linux.SOL_SOCKET && name == Linux.SO_TIMESTAMP)
        {
            if (optVal.Length < SockOpts.SizeOfInt32)
            {
                return Syserr.ErrInvalidArgument;
            }
            lock (_readMu)
            {
                _sockOptTimestamp = BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0;
            }
            return null;
        }
        if (level == Linux.SOL_TCP && name == Linux.TCP_INQ)
        {
            if (optVal.Length < SockOpts.SizeOfInt32)
            {
                return Syserr.ErrInvalidArgument;
            }
            lock (_readMu)
            {
                _sockOptInq = BinaryPrimitives.ReadUInt32LittleEndian(optVal) != 0;
            }
            return null;
        }
        switch (level)
        {
            case Linux.SOL_SOCKET:
                return SockOpts.SetSockOptSocket(t, this, new TcpipCommonEndpoint(Endpoint), name, optVal);
            case Linux.SOL_TCP:
                return SetSockOptTCP(t, name, optVal);
            case Linux.SOL_ICMPV6:
                return SetSockOptICMPv6(t, name, optVal);
            case Linux.SOL_IPV6:
                return SetSockOptIPv6(t, name, optVal);
            case Linux.SOL_IP:
                return SetSockOptIP(t, name, optVal);
            case Linux.SOL_PACKET:
                return SetSockOptPacket(t, name, optVal);
            default:
                // SOL_UDP and SOL_RAW are not supported.
                return null;
        }
    }

    // The minimum length of a socket address of the socket's family.
    private int MinSockAddrLen()
    {
        const int addressFamilySize = 2;
        return _family switch
        {
            Linux.AF_UNIX => addressFamilySize,
            Linux.AF_INET => Socket.SockAddrInetSize,
            Linux.AF_INET6 => Socket.SockAddrInet6Size,
            Linux.AF_PACKET => Socket.SockAddrLinkSize,
            Linux.AF_UNSPEC => addressFamilySize,
            _ => throw new InvalidOperationException($"s.family unrecognized = {_family}"),
        };
    }

    private bool IsPacketBased() =>
        _skType == Linux.SOCK_DGRAM || _skType == Linux.SOCK_SEQPACKET || _skType == Linux.SOCK_RDM || _skType == Linux.SOCK_RAW;

    public override EventMask Readiness(EventMask mask) => Endpoint.Readiness(mask);

    // Reports whether family may be used with the socket; exact requires the
    // socket's own family.
    private bool CheckFamily(ushort family, bool exact)
    {
        if (family == _family)
        {
            return true;
        }
        return !exact && family == Linux.AF_INET && _family == Linux.AF_INET6 && !Endpoint.SocketOptions().GetV6Only();
    }

    private static readonly Address s_v4MappedAny = Address.AddrFrom16([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0]);

    // Maps the AF_INET ANY address to the IPv4-mapped IPv6 ANY on AF_INET6
    // sockets, since both ANY addresses are empty.
    private FullAddress MapFamily(FullAddress addr, ushort family)
    {
        if (addr.Addr.BitLen() == 0 && _family == Linux.AF_INET6 && family == Linux.AF_INET)
        {
            addr.Addr = s_v4MappedAny;
        }
        return addr;
    }

    public SysErr? Connect(KTask t, ReadOnlySpan<byte> sockaddr, bool blocking)
    {
        SysErr? err = Socket.AddressAndFamily(sockaddr, out FullAddress addr, out ushort family);
        if (err is not null)
        {
            return err;
        }
        if (family == Linux.AF_UNSPEC)
        {
            TcpipError? derr = Endpoint.Disconnect();
            if (derr is ErrNotSupported)
            {
                return Syserr.ErrAddressFamilyNotSupported;
            }
            return SyserrNetstack.TranslateNetstackError(derr);
        }
        if (!CheckFamily(family, false))
        {
            return Syserr.ErrInvalidArgument;
        }
        addr = MapFamily(addr, family);
        // Return right away in the non-blocking case.
        if (!blocking)
        {
            return SyserrNetstack.TranslateNetstackError(Endpoint.Connect(addr));
        }
        // Register for writability, then start the connection.
        Entry e = Entry.NewChannelEntry(EventMask.WritableEvents, out Sync.Notification ch);
        EventRegister(e);
        try
        {
            TcpipError? cerr = Endpoint.Connect(addr);
            switch (cerr)
            {
                case ErrConnectStarted:
                case ErrAlreadyConnecting:
                    break;
                case ErrNoPortAvailable:
                    if ((_family == Linux.AF_INET || _family == Linux.AF_INET6) && _skType == Linux.SOCK_STREAM)
                    {
                        // TCP, unlike UDP, returns EADDRNOTAVAIL when it finds
                        // no ephemeral port.
                        return Syserr.ErrAddressNotAvailable;
                    }
                    return SyserrNetstack.TranslateNetstackError(cerr);
                default:
                    return SyserrNetstack.TranslateNetstackError(cerr);
            }
            // Wait for the connection, then fetch its result.
            Errno berr = t.Block(ch);
            if (berr != Errno.NOERRNO)
            {
                return Syserr.FromError(berr);
            }
            return SyserrNetstack.TranslateNetstackError(Endpoint.Connect(addr));
        }
        finally
        {
            EventUnregister(e);
        }
    }

    public SysErr? Bind(KTask t, ReadOnlySpan<byte> sockaddr)
    {
        if (sockaddr.Length < 2)
        {
            return Syserr.ErrInvalidArgument;
        }
        ushort family = BinaryPrimitives.ReadUInt16LittleEndian(sockaddr);
        FullAddress addr;
        // Bind for AF_PACKET needs only the family, protocol, and ifindex,
        // so it skips AddressAndFamily's length check.
        if (family == Linux.AF_PACKET)
        {
            if (sockaddr.Length < Socket.SockAddrLinkSize)
            {
                return Syserr.ErrInvalidArgument;
            }
            var a = default(SockAddrLink);
            a.UnmarshalBytes(sockaddr);
            Span<byte> b16 = stackalloc byte[16];
            ((ReadOnlySpan<byte>)a.HardwareAddr)[..H.EthernetAddressSize].CopyTo(b16);
            addr = new FullAddress
            {
                NIC = (NICID)a.InterfaceIndex,
                Addr = Address.AddrFrom16Slice(b16),
                Port = Socket.Ntohs(a.Protocol),
            };
        }
        else
        {
            if (MinSockAddrLen() > sockaddr.Length)
            {
                return Syserr.ErrInvalidArgument;
            }
            SysErr? err = Socket.AddressAndFamily(sockaddr, out addr, out family);
            if (err is not null)
            {
                return err;
            }
            if (!CheckFamily(family, true))
            {
                return Syserr.ErrAddressFamilyNotSupported;
            }
            addr = MapFamily(addr, family);
        }
        if (CheckPrivilegedPort(t, addr) is { } perr)
        {
            return perr;
        }
        TcpipError? berr = Endpoint.Bind(addr);
        if (berr is ErrNoPortAvailable)
        {
            // Bind returns EADDRINUSE whether the port was taken or no
            // ephemeral port was free.
            berr = ErrPortInUse.Instance;
        }
        return SyserrNetstack.TranslateNetstackError(berr);
    }

    // Rejects binding a privileged port without CAP_NET_BIND_SERVICE
    // (Go: checkPrivilegedPort in bindport_xplat.go).
    private SysErr? CheckPrivilegedPort(KTask t, FullAddress addr)
    {
        if (_family != Linux.AF_INET && _family != Linux.AF_INET6)
        {
            return null;
        }
        if (_skType != Linux.SOCK_STREAM && _skType != Linux.SOCK_DGRAM)
        {
            return null;
        }
        if (_protocol != (long)H.TCPProtocolNumber && _protocol != (long)H.UDPProtocolNumber)
        {
            return null;
        }
        if (_namespace.Stack() is not Stack stack || addr.Port == 0 || addr.Port >= stack.UnprivilegedPortStart())
        {
            return null;
        }
        if (t.HasCapabilityIn(Linux.CAP_NET_BIND_SERVICE, _namespace.UserNamespace()))
        {
            return null;
        }
        return Syserr.ErrPermissionDenied;
    }

    public SysErr? Listen(KTask t, long backlog)
    {
        if (Endpoint.Listen(backlog) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        if (!Socket.IsTCP(this))
        {
            return null;
        }
        // Go emits a SentryTcpListenEvent with the bound port on the event
        // channel; the port has no event channel consumer for it.
        if (Endpoint.GetLocalAddress(out _) is { } aerr)
        {
            throw new InvalidOperationException($"GetLocalAddress failed for tcp socket: {aerr}");
        }
        return null;
    }

    // A blocking accept: waits until a connection is ready.
    private SysErr? BlockingAccept(KTask t, out FullAddress peer, out TcpipEndpoint? ep, out Queue? wq)
    {
        Entry e = Entry.NewChannelEntry(EventMask.ReadableEvents, out Sync.Notification ch);
        EventRegister(e);
        try
        {
            while (true)
            {
                TcpipError? err = Endpoint.Accept(out peer, out ep, out wq);
                if (err is not ErrWouldBlock)
                {
                    return SyserrNetstack.TranslateNetstackError(err);
                }
                Errno berr = t.Block(ch);
                if (berr != Errno.NOERRNO)
                {
                    return Syserr.FromError(berr);
                }
            }
        }
        finally
        {
            EventUnregister(e);
        }
    }

    public SysErr? Shutdown(KTask t, long how)
    {
        SysErr? err = SockOpts.ConvertShutdown(how, out ShutdownFlags f);
        if (err is not null)
        {
            return err;
        }
        return SyserrNetstack.TranslateNetstackError(Endpoint.Shutdown(f));
    }

    public SysErr? GetSockName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (Endpoint.GetLocalAddress(out FullAddress a) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        addr = Socket.ConvertAddress(_family, a, out addrLen);
        return null;
    }

    public SysErr? GetPeerName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        addr = null;
        addrLen = 0;
        if (Endpoint.GetRemoteAddress(out FullAddress a) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err);
        }
        addr = Socket.ConvertAddress(_family, a, out addrLen);
        return null;
    }

    public SysErr? GetPeerCreds(KTask t, out IMarshallable? creds)
    {
        creds = null;
        return SyserrNetstack.ErrNotSupported;
    }

    // Preconditions: _readMu is held.
    private void FillCmsgInq(ref ControlMessages cmsg)
    {
        if (!_sockOptInq)
        {
            return;
        }
        if (Endpoint.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long rcvBufUsed) is not null)
        {
            return;
        }
        cmsg.IP.HasInq = true;
        cmsg.IP.Inq = (int)rcvBufUsed;
    }

    private static byte ToLinuxPacketType(PacketType pktType) => pktType switch
    {
        PacketType.PacketHost => Linux.PACKET_HOST,
        PacketType.PacketOtherHost => Linux.PACKET_OTHERHOST,
        PacketType.PacketOutgoing => Linux.PACKET_OUTGOING,
        PacketType.PacketBroadcast => Linux.PACKET_BROADCAST,
        PacketType.PacketMulticast => Linux.PACKET_MULTICAST,
        _ => throw new InvalidOperationException($"unknown packet type: {(byte)pktType}"),
    };

    private SysErr? NonBlockingRead(IContext ctx, IOSequence dst, bool peek, bool trunc, bool senderRequested,
        out long n, out long flags, out ISockAddr? addr, out uint addrLen, out ControlMessages cmsg)
    {
        n = 0;
        flags = 0;
        addr = null;
        addrLen = 0;
        cmsg = default;
        bool isPacket = IsPacketBased();
        var readOptions = new Tcpip.ReadOptions { Peek = peek, NeedRemoteAddr = senderRequested, NeedLinkPacketInfo = isPacket };
        lock (_readMu)
        {
            ReadResult res;
            TcpipError? err;
            if (!isPacket && trunc)
            {
                var w = new LimitedWriter { W = DiscardWriter.Instance, N = dst.NumBytes };
                err = Endpoint.Read(w, readOptions, out res);
            }
            else
            {
                lock (_mu)
                {
                    _readWriter.Init(ctx, dst);
                    err = Endpoint.Read(_readWriter, readOptions, out res);
                }
            }
            if (err is ErrBadBuffer && dst.NumBytes == 0)
            {
                err = null;
            }
            if (err is not null)
            {
                return SyserrNetstack.TranslateNetstackError(err);
            }
            UpdateTimestamp(res.ControlMessages);
            if (isPacket)
            {
                if (senderRequested)
                {
                    addr = Socket.ConvertAddress(_family, res.RemoteAddr, out addrLen);
                    if (addr is SockAddrLink link)
                    {
                        link.Protocol = Socket.Htons((ushort)res.LinkPacketInfo.Protocol);
                        link.PacketType = ToLinuxPacketType(res.LinkPacketInfo.PktType);
                        addr = link;
                    }
                }
                n = trunc ? res.Total : res.Count;
                if (res.Total > res.Count)
                {
                    flags |= Linux.MSG_TRUNC;
                }
                cmsg = NetstackToLinuxControlMessages(res.ControlMessages);
                return null;
            }
            if (peek)
            {
                if (trunc)
                {
                    if (Endpoint.GetSockOptInt(SockOptInt.ReceiveQueueSizeOption, out long rql) is { } qerr)
                    {
                        return SyserrNetstack.TranslateNetstackError(qerr);
                    }
                    n = Math.Min(dst.NumBytes, rql);
                    return null;
                }
            }
            else if (res.Count != 0)
            {
                Endpoint.ModerateRecvBuf(res.Count);
            }
            cmsg = NetstackToLinuxControlMessages(res.ControlMessages);
            FillCmsgInq(ref cmsg);
            n = res.Count;
            return null;
        }
    }

    // Preconditions: _readMu is held.
    private ControlMessages NetstackToLinuxControlMessages(in ReceivableControlMessages cm)
    {
        IPControlMessages readCM = Socket.NewIPControlMessages(_family, cm);
        readCM.HasTimestamp = readCM.HasTimestamp && _sockOptTimestamp;
        return new ControlMessages { IP = readCM };
    }

    private static SendableControlMessages LinuxToNetstackControlMessages(in ControlMessages cm) => new()
    {
        HasTTL = cm.IP.HasTTL,
        TTL = (byte)cm.IP.TTL,
        HasHopLimit = cm.IP.HasHopLimit,
        HopLimit = (byte)cm.IP.HopLimit,
    };

    // Preconditions: _readMu is held.
    private void UpdateTimestamp(in ReceivableControlMessages cm)
    {
        // Without SO_TIMESTAMP the timestamp is kept for SIOCGSTAMP.
        if (!_sockOptTimestamp)
        {
            _timestampValid = true;
            _timestamp = cm.Timestamp;
        }
    }

    private SockError? DequeueErr()
    {
        SocketOptions so = Endpoint.SocketOptions();
        SockError? err = so.DequeueErr();
        if (err is null)
        {
            return null;
        }
        // Update the last error to the next queued ICMP error, if any.
        if (so.PeekErr() is { } nextErr && nextErr.Cause!.Origin().IsICMPErr())
        {
            so.SetLastError(nextErr.Err);
        }
        else if (err.Cause!.Origin().IsICMPErr())
        {
            so.SetLastError(null);
        }
        return err;
    }

    private static long AddrFamilyFromNetProto(NetworkProtocolNumber net)
    {
        if (net == H.IPv4ProtocolNumber)
        {
            return Linux.AF_INET;
        }
        if (net == H.IPv6ProtocolNumber)
        {
            return Linux.AF_INET6;
        }
        throw new InvalidOperationException($"invalid net proto for addr family inference: {(uint)net}");
    }

    private SysErr? RecvErr(KTask t, IOSequence dst, out long n, out long msgFlags, out ISockAddr? addr, out uint addrLen, out ControlMessages cmsgs)
    {
        n = 0;
        msgFlags = 0;
        addr = null;
        addrLen = 0;
        cmsgs = default;
        SockError? sockErr = DequeueErr();
        if (sockErr is null)
        {
            return Syserr.ErrTryAgain;
        }
        try
        {
            msgFlags = Linux.MSG_ERRQUEUE;
            int size = sockErr.Payload?.Size ?? 0;
            if (dst.NumBytes < size)
            {
                msgFlags |= Linux.MSG_TRUNC;
            }
            Errno err = dst.CopyOut(t, sockErr.Payload is null ? [] : sockErr.Payload.AsSlice(), out int cn);
            n = cn;
            addr = Socket.ConvertAddress(AddrFamilyFromNetProto(sockErr.NetProto), sockErr.Dst, out addrLen);
            cmsgs = new ControlMessages { IP = Socket.NewIPControlMessages(_family, new ReceivableControlMessages { SockErr = sockErr }) };
            return Syserr.FromError(err);
        }
        finally
        {
            sockErr.Payload?.Release();
        }
    }

    public SysErr? RecvMsg(KTask t, IOSequence dst, long flags, bool haveDeadline, KTime deadline, bool senderRequested, ulong controlDataLen,
        out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out ControlMessages controlMessages)
    {
        if ((flags & Linux.MSG_ERRQUEUE) != 0)
        {
            return RecvErr(t, dst, out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
        }
        bool trunc = (flags & Linux.MSG_TRUNC) != 0;
        bool peek = (flags & Linux.MSG_PEEK) != 0;
        bool dontWait = (flags & Linux.MSG_DONTWAIT) != 0;
        bool waitAll = (flags & Linux.MSG_WAITALL) != 0;
        if (senderRequested && !IsPacketBased())
        {
            senderRequested = false;
        }
        SysErr? err = NonBlockingRead(t, dst, peek, trunc, senderRequested, out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
        if (IsPacketBased() && err == SyserrNetstack.ErrClosedForReceive && (flags & Linux.MSG_DONTWAIT) != 0)
        {
            Clear(out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
            return Syserr.ErrTryAgain;
        }
        if (err is not null && (err != Syserr.ErrWouldBlock || dontWait))
        {
            Clear(out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
            return err;
        }
        if (err is null && (dontWait || !waitAll || IsPacketBased() || n >= dst.NumBytes))
        {
            return null;
        }
        dst = dst.DropFirst(n);
        Entry e = Entry.NewChannelEntry(EventMask.ReadableEvents | EventMask.EventErr, out Sync.Notification ch);
        EventRegister(e);
        try
        {
            while (true)
            {
                err = NonBlockingRead(t, dst, peek, trunc, senderRequested, out long rn, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
                n += rn;
                if (err is not null && err != Syserr.ErrWouldBlock)
                {
                    return n > 0 ? null : err;
                }
                if (err is null && (IsPacketBased() || !waitAll || rn >= dst.NumBytes))
                {
                    return null;
                }
                dst = dst.DropFirst(rn);
                Errno berr = t.BlockWithDeadline(ch, haveDeadline, deadline);
                if (berr != Errno.NOERRNO)
                {
                    if (n > 0)
                    {
                        return null;
                    }
                    Clear(out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
                    return berr == Errno.ETIMEDOUT ? Syserr.ErrTryAgain : Syserr.FromError(berr);
                }
            }
        }
        finally
        {
            EventUnregister(e);
        }
    }

    private static void Clear(out long n, out long msgFlags, out ISockAddr? addr, out uint addrLen, out ControlMessages cm)
    {
        n = 0;
        msgFlags = 0;
        addr = null;
        addrLen = 0;
        cm = default;
    }

    public SysErr? SendMsg(KTask t, IOSequence src, ReadOnlySpan<byte> to, long flags, bool haveDeadline, KTime deadline, ControlMessages controlMessages, out long n)
    {
        n = 0;
        if (!controlMessages.Unix.Empty())
        {
            return Syserr.ErrInvalidArgument;
        }
        FullAddress? addr = null;
        if (to.Length > 0)
        {
            SysErr? aerr = Socket.AddressAndFamily(to, out FullAddress addrBuf, out ushort family);
            if (aerr is not null)
            {
                return aerr;
            }
            if (!CheckFamily(family, false))
            {
                return Syserr.ErrInvalidArgument;
            }
            addr = MapFamily(addrBuf, family);
        }
        var opts = new Tcpip.WriteOptions
        {
            To = addr,
            More = (flags & Linux.MSG_MORE) != 0,
            EndOfRecord = (flags & Linux.MSG_EOR) != 0,
            ControlMessages = LinuxToNetstackControlMessages(controlMessages),
        };
        var r = new IOSequencePayloader();
        r.Init(t, src);
        long total = 0;
        Entry? entry = null;
        Sync.Notification? ch = null;
        try
        {
            while (true)
            {
                TcpipError? err = Endpoint.Write(r, opts, out long wn);
                total += wn;
                if ((flags & Linux.MSG_DONTWAIT) != 0)
                {
                    n = total;
                    return SyserrNetstack.TranslateNetstackError(err);
                }
                bool block = err switch
                {
                    null => total != src.NumBytes,
                    ErrWouldBlock => true,
                    _ => false,
                };
                if (!block)
                {
                    n = total;
                    return SyserrNetstack.TranslateNetstackError(err);
                }
                if (ch is null)
                {
                    entry = Entry.NewChannelEntry(EventMask.WritableEvents, out ch);
                    EventRegister(entry);
                }
                else
                {
                    Errno berr = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (berr != Errno.NOERRNO)
                    {
                        n = total;
                        return berr == Errno.ETIMEDOUT ? Syserr.ErrTryAgain : Syserr.FromError(berr);
                    }
                }
            }
        }
        finally
        {
            if (entry is not null)
            {
                EventUnregister(entry);
            }
        }
    }

    public uint State()
    {
        if (_family != Linux.AF_INET && _family != Linux.AF_INET6)
        {
            return 0;
        }
        if (Socket.IsTCP(this))
        {
            return (TcpEndpointState)Endpoint.State() switch
            {
                TcpEndpointState.StateEstablished => Linux.TCP_ESTABLISHED,
                TcpEndpointState.StateSynSent => Linux.TCP_SYN_SENT,
                TcpEndpointState.StateSynRecv => Linux.TCP_SYN_RECV,
                TcpEndpointState.StateFinWait1 => Linux.TCP_FIN_WAIT1,
                TcpEndpointState.StateFinWait2 => Linux.TCP_FIN_WAIT2,
                TcpEndpointState.StateTimeWait => Linux.TCP_TIME_WAIT,
                TcpEndpointState.StateClose or TcpEndpointState.StateInitial or TcpEndpointState.StateBound
                    or TcpEndpointState.StateConnecting or TcpEndpointState.StateError => Linux.TCP_CLOSE,
                TcpEndpointState.StateCloseWait => Linux.TCP_CLOSE_WAIT,
                TcpEndpointState.StateLastAck => Linux.TCP_LAST_ACK,
                TcpEndpointState.StateListen => Linux.TCP_LISTEN,
                TcpEndpointState.StateClosing => Linux.TCP_CLOSING,
                _ => 0,
            };
        }
        if (Socket.IsUDP(this))
        {
            return (Gvx.Tcpip.Transport.DatagramEndpointState)Endpoint.State() switch
            {
                Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateInitial or Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateBound
                    or Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateClosed => Linux.TCP_CLOSE,
                Gvx.Tcpip.Transport.DatagramEndpointState.DatagramEndpointStateConnected => Linux.TCP_ESTABLISHED,
                _ => 0,
            };
        }
        if (Socket.IsICMP(this) || Socket.IsRaw(this))
        {
            return 0;
        }
        Log.Warningf($"Unknown transport protocol for an existing socket: family={_family}, type={_skType.Value}, protocol={_protocol}, internal type {Endpoint.GetType().Name}");
        return 0;
    }

    public (long Family, SockType Type, long Protocol) Type() => (_family, _skType, _protocol);

    public override Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry e) => Queue.EventUnregister(e);

    /// <summary>Reports whether t has cap in the socket's network namespace's user namespace.</summary>
    public bool HasCapability(Capability cap, KTask t) => t.HasCapabilityIn(cap, _namespace.UserNamespace());

    public void SetRecvTimeout(long nanoseconds) => _timeouts.SetRecvTimeout(nanoseconds);

    public long RecvTimeout() => _timeouts.RecvTimeout();

    public void SetSendTimeout(long nanoseconds) => _timeouts.SetSendTimeout(nanoseconds);

    public long SendTimeout() => _timeouts.SendTimeout();
}

/// <summary>Adapts a tcpip endpoint to ICommonEndpoint.</summary>
internal readonly struct TcpipCommonEndpoint(TcpipEndpoint ep) : ICommonEndpoint
{
    public TcpipEndpoint Ep => ep;

    public EventMask Readiness(EventMask mask) => ep.Readiness(mask);

    public TcpipError? SetSockOpt(ISettableSocketOption opt) => ep.SetSockOpt(opt);

    public TcpipError? SetSockOptInt(SockOptInt opt, long v) => ep.SetSockOptInt(opt, v);

    public TcpipError? GetSockOpt(IGettableSocketOption opt) => ep.GetSockOpt(opt);

    public TcpipError? GetSockOptInt(SockOptInt opt, out long v) => ep.GetSockOptInt(opt, out v);

    public uint State() => ep.State();

    public TcpipError? LastError() => ep.LastError();

    public SocketOptions SocketOptions() => ep.SocketOptions();
}
