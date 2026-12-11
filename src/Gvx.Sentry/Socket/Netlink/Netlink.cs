// Port of pkg/sentry/socket/netlink/socket.go, provider.go, ack_xplat.go, and
// dump_xplat.go: the netlink socket, its protocol registry, acknowledgements,
// and resumable dumps. Go registers the provider in init; call
// Netlink.Register at startup.

using System.Buffers.Binary;
using System.Numerics;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Socket.Netlink.Nlmsg;
using Gvx.Sentry.Socket.Unix;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using GID = Gvx.Sentry.Kernel.Auth.GID;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using InetRoute = Gvx.Sentry.Inet.Route;
using Message = Gvx.Sentry.Socket.Netlink.Nlmsg.Message;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using KTime = Gvx.Sentry.Ktime.Time;
using Lock = System.Threading.Lock;
using NlmsgPkg = Gvx.Sentry.Socket.Netlink.Nlmsg.Nlmsg;
using PortManager = Gvx.Sentry.Socket.Netlink.Port.Manager;
using ReadOptions = Gvx.Sentry.Vfs.ReadOptions;
using SockfsPkg = Gvx.Sentry.Fsimpl.Sockfs.Sockfs;
using SocketControlMessages = Gvx.Sentry.Socket.ControlMessages;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SyserrNetstack = Gvx.Tcpip.SyserrNetstack;
using SysErr = Gvx.Syserr.Error;
using TransportAddress = Gvx.Sentry.Socket.Unix.Transport.Address;
using TransportPkg = Gvx.Sentry.Socket.Unix.Transport.Transport;
using UID = Gvx.Sentry.Kernel.Auth.UID;
using UnixControlMessages = Gvx.Sentry.Socket.Unix.Transport.ControlMessages;
using WriteOptions = Gvx.Sentry.Vfs.WriteOptions;

namespace Gvx.Sentry.Socket.Netlink;

/// <summary>A netlink socket protocol (Go: Protocol).</summary>
public interface IProtocol
{
    /// <summary>The Linux netlink protocol value.</summary>
    int Protocol();

    /// <summary>Whether this protocol may ever send messages.</summary>
    bool CanSend();

    /// <summary>Receives and processes a message or batch of messages.</summary>
    SysErr? Receive(IContext ctx, Socket s, ReadOnlyMemory<byte> buf);

    /// <summary>
    /// Processes one message from userspace. Messages added to ms go back to
    /// the socket when the result is null.
    /// </summary>
    SysErr? ProcessMessage(IContext ctx, Socket s, Message msg, MessageSet ms);
}

/// <summary>The NETLINK_ROUTE family (Go: RouteProtocol).</summary>
public interface IRouteProtocol : IProtocol
{
    void AddNewLinkMessage(MessageSet ms, int idx, Interface i);

    void AddDelLinkMessage(MessageSet ms, int idx, Interface i);

    void AddAddrMessage(MessageSet ms, ushort typ, int idx, Interface i, InterfaceAddr a);

    void AddRouteMessage(MessageSet ms, ushort typ, ushort nlFlags, InetRoute rt, byte[]? prefSrc);
}

/// <summary>Creates a protocol for a netlink socket (Go: Provider).</summary>
public delegate SysErr? ProtocolProvider(KTask t, out IProtocol? protocol);

/// <summary>
/// Produces the answer of a request with NLM_F_DUMP in chunks (Go: Dumper).
/// The socket calls the methods of one dumper one at a time.
/// </summary>
public interface IDumper
{
    /// <summary>
    /// Appends the next messages to chunk, stopping once it holds limit bytes.
    /// Returns whether more messages remain.
    /// </summary>
    SysErr? DumpChunk(IContext ctx, MessageSet chunk, int limit, out bool more);

    /// <summary>Releases the state of the dump; called once.</summary>
    void DumpDone();
}

/// <summary>Package-level functions of pkg/sentry/socket/netlink.</summary>
public static class Netlink
{
    // The first chunk of a dump: NLMSG_GOODSIZE on a 4 KiB page host.
    internal const int MinDumpChunkBytes = 3776;

    // The largest chunk: one 32 KiB skb less its shared info.
    internal const int MaxDumpChunkBytes = 32768 - 320;

    private static readonly Lock s_mu = new();
    private static readonly Dictionary<int, ProtocolProvider> s_protocols = [];
    private static bool s_registered;

    /// <summary>
    /// Registers the provider of a netlink protocol (Go: RegisterProvider).
    /// Throws if the protocol already has one.
    /// </summary>
    public static void RegisterProvider(int protocol, ProtocolProvider provider)
    {
        lock (s_mu)
        {
            if (s_protocols.ContainsKey(protocol))
            {
                throw new InvalidOperationException($"Netlink protocol {protocol} already provided");
            }
            s_protocols[protocol] = provider;
        }
    }

    internal static bool LookupProvider(int protocol, out ProtocolProvider? provider)
    {
        lock (s_mu)
        {
            return s_protocols.TryGetValue(protocol, out provider);
        }
    }

    /// <summary>
    /// Registers the AF_NETLINK socket provider and the route and uevent
    /// protocols, as the init functions of the Go packages do. Repeated calls
    /// do nothing.
    /// </summary>
    public static void Register()
    {
        lock (s_mu)
        {
            if (s_registered)
            {
                return;
            }
            s_registered = true;
        }
        SocketPkg.RegisterProvider(Linux.AF_NETLINK, new SocketProvider());
        RegisterProvider(Linux.NETLINK_ROUTE, Route.Protocol.NewProtocol);
        RegisterProvider(Linux.NETLINK_KOBJECT_UEVENT, Uevent.Protocol.NewProtocol);
        RegisterProvider(Linux.NETLINK_NETFILTER, Netfilter.Protocol.NewProtocol);
    }

    /// <summary>Extracts a SockAddrNetlink from b (Go: ExtractSockAddr).</summary>
    public static SysErr? ExtractSockAddr(ReadOnlySpan<byte> b, out SockAddrNetlink sa)
    {
        sa = default;
        if (b.Length < Linux.SockAddrNetlinkSize)
        {
            return Syserr.ErrBadAddress;
        }
        sa.Family = BinaryPrimitives.ReadUInt16LittleEndian(b);
        sa.PortID = BinaryPrimitives.ReadUInt32LittleEndian(b[4..]);
        sa.Groups = BinaryPrimitives.ReadUInt32LittleEndian(b[8..]);
        if (sa.Family != Linux.AF_NETLINK)
        {
            return Syserr.ErrInvalidArgument;
        }
        return null;
    }

    /// <summary>The size m takes in a datagram, with its padding (Go: MessageSize).</summary>
    public static int MessageSize(Message m) => (m.Buffer().Length + Linux.NLMSG_ALIGNTO - 1) & ~(Linux.NLMSG_ALIGNTO - 1);

    /// <summary>Adds a header-only capped error message (Go: DumpErrorMessage).</summary>
    public static void DumpErrorMessage(NetlinkMessageHeader hdr, MessageSet ms, SysErr err)
    {
        Message m = AppendAckMessage(ms, Linux.NLM_F_CAPPED, hdr.Seq);
        m.Put(new NetlinkErrorMessage { Error = -(int)err.ToLinux(), Header = hdr });
        ms.ContainsError = true;
        ms.Multi = false;
    }

    /// <summary>Adds a capped ack message (Go: DumpAckMessage).</summary>
    public static void DumpAckMessage(NetlinkMessageHeader hdr, MessageSet ms)
    {
        Message m = AppendAckMessage(ms, Linux.NLM_F_CAPPED, hdr.Seq);
        m.Put(new NetlinkErrorMessage { Error = 0, Header = hdr });
    }

    /// <summary>
    /// Adds an uncapped NLMSG_ERROR reply echoing the aligned request,
    /// whatever NETLINK_CAP_ACK says (Go: DumpErrorUncappedRaw).
    /// </summary>
    public static void DumpErrorUncappedRaw(ReadOnlySpan<byte> req, MessageSet ms, int linuxErrno) =>
        AppendErrorRaw(req, ms, linuxErrno, false);

    // An NLMSG_ERROR message built without AddMessage, so it never inherits
    // NLM_F_MULTI or changes ms.Seq (Go: appendAckMessage).
    internal static Message AppendAckMessage(MessageSet ms, ushort flags, uint seq)
    {
        Message m = Message.NewMessage(new NetlinkMessageHeader
        {
            Type = Linux.NLMSG_ERROR,
            Flags = flags,
            Seq = seq,
            PortID = (uint)ms.PortID,
        });
        ms.Messages.Add(m);
        return m;
    }

    // Writes an NLMSG_ERROR message as net/netlink/af_netlink.c:netlink_ack
    // does (Go: appendErrorRaw).
    internal static void AppendErrorRaw(ReadOnlySpan<byte> req, MessageSet ms, int linuxErrno, bool capAck)
    {
        if (!NlmsgPkg.PeekHeader(req, out NetlinkMessageHeader reqHdr))
        {
            return;
        }
        if (linuxErrno == 0)
        {
            Message ack = AppendAckMessage(ms, Linux.NLM_F_CAPPED, reqHdr.Seq);
            ack.Put(new NetlinkErrorMessage { Error = 0, Header = reqHdr });
            return;
        }
        bool validFull = reqHdr.Length >= Linux.NetlinkMessageHeaderSize && reqHdr.Length <= (ulong)req.Length;
        if (capAck || !validFull)
        {
            Message m = AppendAckMessage(ms, Linux.NLM_F_CAPPED, reqHdr.Seq);
            m.Put(new NetlinkErrorMessage { Error = -linuxErrno, Header = reqHdr });
        }
        else
        {
            ReadOnlySpan<byte> echo = req[..(int)reqHdr.Length];
            Message m = AppendAckMessage(ms, 0, reqHdr.Seq);
            m.Put(-linuxErrno);
            m.PutBytes(echo);
            int pad = (Linux.NLMSG_ALIGNTO - echo.Length % Linux.NLMSG_ALIGNTO) % Linux.NLMSG_ALIGNTO;
            if (pad > 0)
            {
                Span<byte> zero = stackalloc byte[Linux.NLMSG_ALIGNTO];
                zero.Clear();
                m.PutBytes(zero[..pad]);
            }
        }
        ms.ContainsError = true;
        ms.Multi = false;
    }

    // The NLMSG_DONE message with the given flags and dump_done_errno
    // payload (Go: newDoneMessage).
    internal static ReadOnlyMemory<byte> NewDoneMessage(int portID, uint seq, ushort flags, int errno)
    {
        Message m = Message.NewMessage(new NetlinkMessageHeader
        {
            Type = Linux.NLMSG_DONE,
            Flags = flags,
            Seq = seq,
            PortID = (uint)portID,
        });
        m.Put(errno);
        return m.Finalize();
    }
}

/// <summary>Credentials that stand for the kernel itself (Go: kernelSCM).</summary>
internal sealed class KernelSCM : Control.ISCMCredentials
{
    public static readonly KernelSCM Instance = new();

    public bool Equals(ICredentialsControlMessage other) => other is KernelSCM;

    public (ThreadID Pid, UID Uid, GID Gid) Credentials(KTask t) => (default, AuthPkg.RootUID, AuthPkg.RootGID);
}

/// <summary>The AF_NETLINK socket provider (Go: socketProvider).</summary>
internal sealed class SocketProvider : IProvider
{
    public SysErr? Socket(KTask t, SockType stype, long protocol, out FileDescription? fd)
    {
        fd = null;
        // Netlink sockets are datagram or raw; both behave the same.
        if (stype != Linux.SOCK_DGRAM && stype != Linux.SOCK_RAW)
        {
            return Syserr.ErrSocketNotSupported;
        }
        if (!Netlink.LookupProvider((int)protocol, out ProtocolProvider? provider))
        {
            return Syserr.ErrProtocolNotSupported;
        }
        SysErr? err = provider!(t, out IProtocol? p);
        if (err is not null)
        {
            return err;
        }
        err = global::Gvx.Sentry.Socket.Netlink.Socket.New(t, stype, p!, out Socket? s);
        if (err is not null)
        {
            return err;
        }
        Mount mnt = t.Kernel().SocketMount()!;
        Dentry d = SockfsPkg.NewDentry(t, mnt);
        try
        {
            Errno e = s!.Vfsfd.Init(s, Linux.O_RDWR, t.Credentials(), mnt, d, new FileDescriptionOptions
            {
                DenyPRead = true,
                DenyPWrite = true,
                UseDentryMetadata = true,
                SpecialFile = true,
            });
            if (e != Errno.NOERRNO)
            {
                return Syserr.FromError(e);
            }
        }
        finally
        {
            d.DecRef(t);
        }
        fd = s.Vfsfd;
        return null;
    }

    public SysErr? Pair(KTask t, SockType stype, long protocol, out FileDescription? fd1, out FileDescription? fd2)
    {
        fd1 = null;
        fd2 = null;
        return SyserrNetstack.ErrNotSupported;
    }
}

/// <summary>
/// The base netlink socket (Go: Socket). It only exchanges messages between
/// userspace and the kernel.
/// </summary>
public sealed class Socket : FileDescriptionImpl, ISocket, ICredentialer, INetlinkSocket
{
    private const int SizeOfInt32 = 4;

    // The send buffer bounds and default.
    private const uint MinSendBufferSize = 4 << 10;
    private const uint DefaultSendBufferSize = 16 * 1024;
    private const uint MaxSendBufferSize = 4 << 20;

    // The multicast groups that are supported.
    private const ulong SupportedGroups =
        1UL << (Linux.RTNLGRP_LINK - 1) |
        1UL << (Linux.RTNLGRP_IPV4_IFADDR - 1) |
        1UL << (Linux.RTNLGRP_IPV4_ROUTE - 1) |
        1UL << (Linux.RTNLGRP_IPV6_IFADDR - 1) |
        1UL << (Linux.RTNLGRP_IPV6_ROUTE - 1);

    // Bits of _nlFlags for SOL_NETLINK boolean options.
    private const uint NlFlagCapAck = 1 << 0;
    private const uint NlFlagExtAck = 1 << 1;
    private const uint NlFlagNoEnobufs = 1 << 2;

    private static readonly SysErr s_errNoFilter = Syserr.New("no filter attached", Errno.ENOENT);

    /// <summary>The file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly SendReceiveTimeout _timeouts = new();
    private readonly PortManager _ports;
    private readonly IProtocol _protocol;
    private readonly SockType _skType;

    // A datagram endpoint that buffers kernel to user messages.
    private readonly IEndpoint _ep;

    // The kernel's connection to _ep.
    private readonly ISender _connection;
    private readonly InetNamespace _netns;

    // The bitmap of joined multicast groups. Writes hold the table lock.
    private ulong _groups;

    private readonly Lock _mu = new();
    private bool _bound;
    private int _portID;
    private uint _sendBufferSize;
    private bool _filter;
    private uint _nlFlags;

    // The dump state (Go: dumpState).
    private readonly Lock _dumpMu = new();
    private IDumper? _dumpStarting;
    private IDumper? _dumpActive;
    private uint _dumpSeq;
    private int _dumpPortID;
    private int _dumpMaxRecvLen;
    private readonly List<ReadOnlyMemory<byte>[]> _dumpQueue = [];

    private Socket(PortManager ports, IProtocol protocol, SockType skType, IEndpoint ep, ISender connection, InetNamespace netns)
    {
        _ports = ports;
        _protocol = protocol;
        _skType = skType;
        _ep = ep;
        _connection = connection;
        _netns = netns;
        _sendBufferSize = DefaultSendBufferSize;
        InitLocks(new FileLocks());
    }

    /// <summary>Creates a socket (Go: New).</summary>
    public static SysErr? New(KTask t, SockType skType, IProtocol protocol, out Socket? s)
    {
        s = null;
        // A datagram endpoint buffers kernel to user messages.
        IEndpoint ep = TransportPkg.NewConnectionless(t);
        // Bind the endpoint so the kernel can connect to it. The address is
        // never exposed.
        SysErr? err = ep.Bind(new TransportAddress(new ByteString("dummy"u8)));
        if (err is not null)
        {
            ep.Close(t);
            return err;
        }
        err = ((IBoundEndpoint)ep).UnidirectionalConnect(t, out ISender? connection);
        if (err is not null)
        {
            ep.Close(t);
            return err;
        }
        s = new Socket(t.Kernel().NetlinkPorts(), protocol, skType, ep, connection!, t.GetNetworkNamespace()!);
        return null;
    }

    /// <summary>The network stack of the socket (Go: Stack).</summary>
    public IStack? Stack() => _netns.Stack();

    /// <summary>The network namespace of the socket (Go: NetworkNamespace).</summary>
    public InetNamespace NetworkNamespace() => _netns;

    public override void Release(IContext ctx)
    {
        CancelDump();
        if (Volatile.Read(ref _groups) != 0)
        {
            _netns.NetlinkMcastTable().WithTableLocked(() => _netns.NetlinkMcastTable().RemoveSocket(this));
        }
        KernelT.TaskFromContext(ctx)?.Kernel().DeleteSocket(Vfsfd);
        _connection.Release(ctx);
        _ep.Close(ctx);
        if (_bound)
        {
            _ports.Release(_protocol.Protocol(), _portID);
        }
        _netns.DecRef(ctx);
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override bool Epollable() => true;

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        return Errno.ENOTTY;
    }

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        var r = new EndpointReader();
        r.Reset(ctx, _ep, false, 0, false);
        try
        {
            Errno err = dst.CopyOutFrom(ctx, r, out n);
            r.Notify?.Invoke();
            r.Control.Release(ctx);
            return err;
        }
        finally
        {
            DumpAfterRecv(ctx, (int)dst.NumBytes, true);
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        if (opts.Flags != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        SysErr? err = SendMsgCore(ctx, src, [], 0, out long sn);
        n = sn;
        return err.ToError();
    }

    public override EventMask Readiness(EventMask mask)
    {
        // The endpoint holds messages to read; sends complete at once.
        EventMask ready = _ep.Readiness(mask);
        if ((mask & EventMask.WritableEvents) != 0)
        {
            ready |= EventMask.WritableEvents;
        }
        return ready;
    }

    public override Errno EventRegister(Entry e) => _ep.EventRegister(e);

    public override void EventUnregister(Entry e) => _ep.EventUnregister(e);

    public bool Passcred() => _ep.SocketOptions().GetPassCred();

    // The kernel peer needs no credentials.
    public bool ConnectedPasscred() => false;

    // Binds to a port, preferring port; 0 means the thread group ID.
    private SysErr? BindPortLocked(KTask t, int port)
    {
        if (_bound)
        {
            // Rebinding may not change the port.
            return port != _portID ? Syserr.ErrInvalidArgument : null;
        }
        if (port == 0)
        {
            port = t.ThreadGroup().ID().Value;
        }
        if (!_ports.Allocate(_protocol.Protocol(), port, out port))
        {
            return Syserr.ErrBusy;
        }
        _portID = port;
        _bound = true;
        return null;
    }

    private SysErr? CheckMcastSupport()
    {
        // Only ROUTE sockets support multicast, and only stacks that relay
        // interface events.
        if (Protocol() != Linux.NETLINK_ROUTE)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (Stack() is not IInterfaceEventPublisher)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        return null;
    }

    // Preconditions: the multicast table is locked.
    private SysErr? JoinGroups(ulong groups)
    {
        if ((groups & SupportedGroups) != groups)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (CheckMcastSupport() is { } err)
        {
            return err;
        }
        ulong old = Volatile.Read(ref _groups);
        Volatile.Write(ref _groups, groups);
        if (old == 0 && groups != 0)
        {
            _netns.NetlinkMcastTable().AddSocket(this);
        }
        else if (old != 0 && groups == 0)
        {
            _netns.NetlinkMcastTable().RemoveSocket(this);
        }
        return null;
    }

    // Preconditions: the multicast table is locked.
    private SysErr? JoinGroup(uint group)
    {
        if (group == 0 || group > 64)
        {
            return Syserr.ErrInvalidArgument;
        }
        ulong groups = 1UL << (int)(group - 1);
        if ((groups & SupportedGroups) != groups)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (CheckMcastSupport() is { } err)
        {
            return err;
        }
        ulong old = Volatile.Read(ref _groups);
        Volatile.Write(ref _groups, old | groups);
        if (old == 0)
        {
            _netns.NetlinkMcastTable().AddSocket(this);
        }
        return null;
    }

    // Preconditions: the multicast table is locked.
    private SysErr? LeaveGroup(uint group)
    {
        if (group == 0 || group > 64)
        {
            return Syserr.ErrInvalidArgument;
        }
        ulong groups = 1UL << (int)(group - 1);
        if ((groups & SupportedGroups) != groups)
        {
            return SyserrNetstack.ErrNotSupported;
        }
        if (CheckMcastSupport() is { } err)
        {
            return err;
        }
        ulong now = Volatile.Read(ref _groups) & ~groups;
        Volatile.Write(ref _groups, now);
        if (now == 0)
        {
            _netns.NetlinkMcastTable().RemoveSocket(this);
        }
        return null;
    }

    public int Protocol() => _protocol.Protocol();

    public ulong Groups() => Volatile.Read(ref _groups);

    private IRouteProtocol RouteProtocol(string what) =>
        _protocol as IRouteProtocol ?? throw new InvalidOperationException($"Non-ROUTE netlink socket (protocol {Protocol()}) cannot handle {what} events");

    public void HandleInterfaceChangeEvent(IContext ctx, int idx, Interface i)
    {
        IRouteProtocol rp = RouteProtocol("interface");
        // Multicast messages from the kernel leave nlmsg_pid at 0.
        var ms = MessageSet.NewMessageSet(0, 0);
        rp.AddNewLinkMessage(ms, idx, i);
        SendResponse(ctx, ms);
    }

    public void HandleInterfaceDeleteEvent(IContext ctx, int idx, Interface i)
    {
        IRouteProtocol rp = RouteProtocol("interface");
        var ms = MessageSet.NewMessageSet(0, 0);
        rp.AddDelLinkMessage(ms, idx, i);
        SendResponse(ctx, ms);
    }

    public void HandleAddressEvent(IContext ctx, int idx, Interface i, InterfaceAddr a, bool added)
    {
        IRouteProtocol rp = RouteProtocol("address");
        ushort typ = added ? (ushort)Linux.RTM_NEWADDR : (ushort)Linux.RTM_DELADDR;
        // IPv4 notifications carry the requester's port ID and sequence
        // number; IPv6 notifications leave both 0.
        NetlinkOrigin origin = default;
        if (a.Family == Linux.AF_INET)
        {
            origin = Inet.Inet.NetlinkOriginFromContext(ctx);
        }
        var ms = MessageSet.NewMessageSet(origin.PortID, origin.Seq);
        rp.AddAddrMessage(ms, typ, idx, i, a);
        SendResponse(ctx, ms);
    }

    public void HandleRouteEvent(IContext ctx, InetRoute rt, bool added, ushort nlFlags)
    {
        IRouteProtocol rp = RouteProtocol("route");
        ushort typ = added ? (ushort)Linux.RTM_NEWROUTE : (ushort)Linux.RTM_DELROUTE;
        NetlinkOrigin origin = Inet.Inet.NetlinkOriginFromContext(ctx);
        var ms = MessageSet.NewMessageSet(origin.PortID, origin.Seq);
        rp.AddRouteMessage(ms, typ, nlFlags, rt, null);
        SendResponse(ctx, ms);
    }

    public SysErr? Bind(KTask t, ReadOnlySpan<byte> sockaddr)
    {
        SysErr? err = Netlink.ExtractSockAddr(sockaddr, out SockAddrNetlink a);
        if (err is not null)
        {
            return err;
        }
        if (a.Groups != 0)
        {
            ulong groups = a.Groups;
            _netns.NetlinkMcastTable().WithTableLocked(() => err = JoinGroups(groups));
            if (err is not null)
            {
                return err;
            }
        }
        lock (_mu)
        {
            return BindPortLocked(t, (int)a.PortID);
        }
    }

    public SysErr? Connect(KTask t, ReadOnlySpan<byte> sockaddr, bool blocking)
    {
        SysErr? err = Netlink.ExtractSockAddr(sockaddr, out SockAddrNetlink a);
        if (err is not null)
        {
            return err;
        }
        // Connecting to multicast groups is not supported.
        if (a.Groups != 0)
        {
            return Syserr.ErrPermissionDenied;
        }
        lock (_mu)
        {
            if (a.PortID == 0)
            {
                // Connecting to the kernel binds an unbound socket.
                return _bound ? null : BindPortLocked(t, 0);
            }
        }
        // Only the kernel is a valid destination; Linux answers EPERM
        // without NL_CFG_F_NONROOT_SEND.
        return Syserr.ErrPermissionDenied;
    }

    public SysErr? Accept(KTask t, bool peerRequested, long flags, bool blocking, out int fd, out ISockAddr? peerAddr, out uint peerAddrLen)
    {
        fd = 0;
        peerAddr = null;
        peerAddrLen = 0;
        return SyserrNetstack.ErrNotSupported;
    }

    public SysErr? Listen(KTask t, long backlog) => SyserrNetstack.ErrNotSupported;

    public SysErr? Shutdown(KTask t, long how) => SyserrNetstack.ErrNotSupported;

    public SysErr? GetSockOpt(KTask t, long level, long name, Addr outPtr, long outLen, out IMarshallable? value)
    {
        value = null;
        switch (level)
        {
            case Linux.SOL_SOCKET:
                switch (name)
                {
                    case Linux.SO_SNDBUF:
                        lock (_mu)
                        {
                            value = OptBytes.Int32((int)_sendBufferSize);
                        }
                        return null;
                    case Linux.SO_RCVBUF:
                        // Receiving has no limit.
                        value = OptBytes.Int32(int.MaxValue);
                        return null;
                    case Linux.SO_PASSCRED:
                        value = OptBytes.Int32(Passcred() ? 1 : 0);
                        return null;
                    case Linux.SO_SNDTIMEO:
                        value = OptBytes.Of(Linux.NsecToTimeval(SendTimeout()));
                        return null;
                    case Linux.SO_RCVTIMEO:
                        value = OptBytes.Of(Linux.NsecToTimeval(RecvTimeout()));
                        return null;
                }
                break;
            case Linux.SOL_NETLINK:
                if (GetNetlinkSockOpt(name, outLen, out value, out SysErr? nerr))
                {
                    return nerr;
                }
                if (name == Linux.NETLINK_LIST_MEMBERSHIPS)
                {
                    value = new Memberships(Volatile.Read(ref _groups));
                    return null;
                }
                // NETLINK_BROADCAST_ERROR, NETLINK_DUMP_STRICT_CHK, and
                // NETLINK_PKTINFO are not supported.
                break;
        }
        return Syserr.ErrProtocolNotAvailable;
    }

    /// <summary>
    /// NETLINK_LIST_MEMBERSHIPS results, copied in whole 32-bit words by
    /// CopyOutN, as Linux netlink_getsockopt does (Go: memberships).
    /// </summary>
    public sealed class Memberships(ulong groups) : IMarshallable
    {
        public int SizeBytes() => 8;

        public Span<byte> MarshalBytes(Span<byte> dst)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(dst, groups);
            return dst[8..];
        }

        public ReadOnlySpan<byte> UnmarshalBytes(ReadOnlySpan<byte> src)
        {
            groups = BinaryPrimitives.ReadUInt64LittleEndian(src);
            return src[8..];
        }

        /// <summary>The bytes copied out for a buffer of limit bytes (Go: CopyOutN).</summary>
        public int CopyOutLimit(int limit) => Math.Min(SizeBytes(), limit / SizeOfInt32 * SizeOfInt32);
    }

    private static bool NetlinkOptBit(long name, out uint bit)
    {
        switch (name)
        {
            case Linux.NETLINK_CAP_ACK:
                bit = NlFlagCapAck;
                return true;
            case Linux.NETLINK_EXT_ACK:
                bit = NlFlagExtAck;
                return true;
            case Linux.NETLINK_NO_ENOBUFS:
                bit = NlFlagNoEnobufs;
                return true;
        }
        bit = 0;
        return false;
    }

    // SOL_NETLINK getsockopt of the boolean flags (Go: getNetlinkSockOpt).
    private bool GetNetlinkSockOpt(long name, long outLen, out IMarshallable? value, out SysErr? err)
    {
        value = null;
        err = null;
        if (!NetlinkOptBit(name, out uint bit))
        {
            return false;
        }
        if (outLen < SizeOfInt32)
        {
            err = Syserr.ErrInvalidArgument;
            return true;
        }
        bool set;
        lock (_mu)
        {
            set = (_nlFlags & bit) != 0;
        }
        value = OptBytes.Int32(set ? 1 : 0);
        return true;
    }

    // SOL_NETLINK setsockopt of the boolean flags (Go: setNetlinkSockOpt).
    private bool SetNetlinkSockOpt(long name, ReadOnlySpan<byte> opt)
    {
        if (!NetlinkOptBit(name, out uint bit))
        {
            return false;
        }
        uint val = opt.Length >= SizeOfInt32 ? BinaryPrimitives.ReadUInt32LittleEndian(opt) : 0;
        lock (_mu)
        {
            if (val != 0)
            {
                _nlFlags |= bit;
            }
            else
            {
                _nlFlags &= ~bit;
            }
        }
        return true;
    }

    /// <summary>Whether NETLINK_CAP_ACK is enabled (Go: CapAck).</summary>
    public bool CapAck()
    {
        lock (_mu)
        {
            return (_nlFlags & NlFlagCapAck) != 0;
        }
    }

    public SysErr? SetSockOpt(KTask t, long level, long name, ReadOnlySpan<byte> opt)
    {
        switch (level)
        {
            case Linux.SOL_SOCKET:
                switch (name)
                {
                    case Linux.SO_SNDBUF:
                    {
                        if (opt.Length < SizeOfInt32)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        uint size = Math.Clamp(BinaryPrimitives.ReadUInt32LittleEndian(opt), MinSendBufferSize, MaxSendBufferSize);
                        lock (_mu)
                        {
                            _sendBufferSize = size;
                        }
                        return null;
                    }
                    case Linux.SO_RCVBUF:
                        // Receiving has no limit; accept any value.
                        return opt.Length < SizeOfInt32 ? Syserr.ErrInvalidArgument : null;
                    case Linux.SO_PASSCRED:
                        if (opt.Length < SizeOfInt32)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        _ep.SocketOptions().SetPassCred(BinaryPrimitives.ReadUInt32LittleEndian(opt) != 0);
                        return null;
                    case Linux.SO_ATTACH_FILTER:
                        // Filtering is not supported; it is a no-op only for
                        // protocols that never send.
                        if (_protocol.CanSend())
                        {
                            return Syserr.ErrProtocolNotAvailable;
                        }
                        lock (_mu)
                        {
                            _filter = true;
                        }
                        return null;
                    case Linux.SO_DETACH_FILTER:
                    {
                        if (_protocol.CanSend())
                        {
                            return Syserr.ErrProtocolNotAvailable;
                        }
                        bool filter;
                        lock (_mu)
                        {
                            filter = _filter;
                            _filter = false;
                        }
                        return filter ? null : s_errNoFilter;
                    }
                    case Linux.SO_SNDTIMEO:
                    case Linux.SO_RCVTIMEO:
                    {
                        if (opt.Length < Linux.SizeOfTimeval)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        var v = new Timeval
                        {
                            Sec = BinaryPrimitives.ReadInt64LittleEndian(opt),
                            Usec = BinaryPrimitives.ReadInt64LittleEndian(opt[8..]),
                        };
                        if (v.Usec < 0 || v.Usec >= 1_000_000)
                        {
                            return Syserr.ErrDomain;
                        }
                        if (name == Linux.SO_SNDTIMEO)
                        {
                            SetSendTimeout(v.ToNsecCapped());
                        }
                        else
                        {
                            SetRecvTimeout(v.ToNsecCapped());
                        }
                        return null;
                    }
                }
                break;
            case Linux.SOL_NETLINK:
                if (SetNetlinkSockOpt(name, opt))
                {
                    return null;
                }
                switch (name)
                {
                    case Linux.NETLINK_ADD_MEMBERSHIP:
                    case Linux.NETLINK_DROP_MEMBERSHIP:
                    {
                        if (opt.Length < SizeOfInt32)
                        {
                            return Syserr.ErrInvalidArgument;
                        }
                        uint group = BinaryPrimitives.ReadUInt32LittleEndian(opt);
                        SysErr? err = null;
                        bool add = name == Linux.NETLINK_ADD_MEMBERSHIP;
                        _netns.NetlinkMcastTable().WithTableLocked(() => err = add ? JoinGroup(group) : LeaveGroup(group));
                        return err;
                    }
                }
                // NETLINK_BROADCAST_ERROR, NETLINK_DUMP_STRICT_CHK,
                // NETLINK_LISTEN_ALL_NSID, and NETLINK_PKTINFO are not
                // supported.
                break;
        }
        return Syserr.ErrProtocolNotAvailable;
    }

    public SysErr? GetSockName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        lock (_mu)
        {
            addr = new SockAddrNetlink { Family = Linux.AF_NETLINK, PortID = (uint)_portID };
        }
        addrLen = Linux.SockAddrNetlinkSize;
        return null;
    }

    public SysErr? GetPeerName(KTask t, out ISockAddr? addr, out uint addrLen)
    {
        // The peer is always the kernel.
        addr = new SockAddrNetlink { Family = Linux.AF_NETLINK, PortID = 0 };
        addrLen = Linux.SockAddrNetlinkSize;
        return null;
    }

    public SysErr? GetPeerCreds(KTask t, out IMarshallable? creds)
    {
        creds = null;
        return SyserrNetstack.ErrNotSupported;
    }

    public SysErr? RecvMsg(KTask t, IOSequence dst, long flags, bool haveDeadline, KTime deadline, bool senderRequested, ulong controlDataLen,
        out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out SocketControlMessages controlMessages)
    {
        var from = new SockAddrNetlink { Family = Linux.AF_NETLINK, PortID = 0 };
        uint fromLen = Linux.SockAddrNetlinkSize;
        bool trunc = (flags & Linux.MSG_TRUNC) != 0;
        bool peek = (flags & Linux.MSG_PEEK) != 0;
        var r = new EndpointReader();
        r.Reset(t, _ep, Passcred(), 0, peek);
        bool zeroDst = trunc && dst.Addrs.NumBytes == 0;

        Errno DoRead(out long rn)
        {
            // With MSG_TRUNC and a zero-length destination, read (or peek)
            // the message and report its full length.
            if (zeroDst)
            {
                rn = 0;
                return r.Truncate();
            }
            Errno e = dst.CopyOutFrom(t, r, out rn);
            r.Notify?.Invoke();
            r.Notify = null;
            return e;
        }

        SysErr? Finish(Errno err, long rn, out long n, out long msgFlags, out ISockAddr? senderAddr, out uint senderAddrLen, out SocketControlMessages cms)
        {
            msgFlags = 0;
            if (rn < r.MsgSize)
            {
                msgFlags |= Linux.MSG_TRUNC;
            }
            if (trunc)
            {
                rn = r.MsgSize;
            }
            if (TryParsePort(r.From.Addr.Span, out uint srcPort))
            {
                from.PortID = srcPort;
            }
            n = rn;
            senderAddr = from;
            senderAddrLen = fromLen;
            cms = new SocketControlMessages { Unix = r.Control };
            return Syserr.FromError(err);
        }

        try
        {
            Errno err = DoRead(out long n0);
            if (err != Errno.EWOULDBLOCK || (flags & Linux.MSG_DONTWAIT) != 0)
            {
                return Finish(err, n0, out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
            }

            // Block until a message arrives.
            Entry e = Entry.NewChannelEntry(EventMask.ReadableEvents, out Sync.Notification ch);
            EventRegister(e);
            try
            {
                while (true)
                {
                    err = DoRead(out long rn);
                    if (err != Errno.EWOULDBLOCK)
                    {
                        return Finish(err, rn, out n, out msgFlags, out senderAddr, out senderAddrLen, out controlMessages);
                    }
                    Errno berr = t.BlockWithDeadline(ch, haveDeadline, deadline);
                    if (berr != Errno.NOERRNO)
                    {
                        n = 0;
                        msgFlags = 0;
                        senderAddr = null;
                        senderAddrLen = 0;
                        controlMessages = default;
                        return berr == Errno.ETIMEDOUT ? Syserr.ErrTryAgain : Syserr.FromError(berr);
                    }
                }
            }
            finally
            {
                EventUnregister(e);
            }
        }
        finally
        {
            DumpAfterRecv(t, (int)dst.NumBytes, !peek);
        }
    }

    // strconv.ParseUint(s, 10, 32).
    private static bool TryParsePort(ReadOnlySpan<byte> s, out uint v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        ulong acc = 0;
        foreach (byte c in s)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
            acc = acc * 10 + (ulong)(c - '0');
            if (acc > uint.MaxValue)
            {
                return false;
            }
        }
        v = (uint)acc;
        return true;
    }

    private SysErr? SendBufs(IContext ctx, ReadOnlyMemory<byte>[] bufs, UnixControlMessages cms, uint srcPort)
    {
        var from = new TransportAddress(new ByteString(System.Text.Encoding.ASCII.GetBytes(srcPort.ToString(System.Globalization.CultureInfo.InvariantCulture))));
        SysErr? err = _connection.Send(ctx, bufs, cms, from, out _, out bool notify);
        // A full buffer drops the messages, as Linux does.
        if (err is not null && err != Syserr.ErrWouldBlock)
        {
            return err;
        }
        if (notify)
        {
            _connection.NotifyDataReady();
        }
        return null;
    }

    /// <summary>Sends the kernel's response messages in ms to userspace (Go: SendResponse).</summary>
    public SysErr? SendResponse(IContext ctx, MessageSet ms)
    {
        // Linux combines the messages into one datagram.
        var bufs = new ReadOnlyMemory<byte>[ms.Messages.Count];
        for (int i = 0; i < bufs.Length; i++)
        {
            bufs[i] = ms.Messages[i].Finalize();
        }
        var cms = new UnixControlMessages { Credentials = KernelSCM.Instance };
        if (bufs.Length > 0)
        {
            if (SendBufs(ctx, bufs, cms, 0) is { } err)
            {
                return err;
            }
        }
        // Multi-part answers end with NLMSG_DONE in its own datagram, even
        // when ms holds no messages.
        if (ms.Multi)
        {
            ReadOnlyMemory<byte> done = Netlink.NewDoneMessage(ms.PortID, ms.Seq, Linux.NLM_F_MULTI, 0);
            if (SendBufs(ctx, [done], cms, 0) is { } err)
            {
                return err;
            }
        }
        return null;
    }

    /// <summary>Adds an NLMSG_ERROR reply for raw request bytes, honoring NETLINK_CAP_ACK (Go: DumpErrorRaw).</summary>
    public void DumpErrorRaw(ReadOnlySpan<byte> req, MessageSet ms, int linuxErrno) => Netlink.AppendErrorRaw(req, ms, linuxErrno, CapAck());

    /// <summary>Adds an NLMSG_ERROR reply for msg, honoring NETLINK_CAP_ACK (Go: DumpError).</summary>
    public void DumpError(Message msg, MessageSet ms, SysErr err) => DumpErrorRaw(msg.Buffer().Span, ms, (int)err.ToLinux());

    /// <summary>Adds a capped NLMSG_ERROR acknowledgement for hdr (Go: DumpAck).</summary>
    public void DumpAck(NetlinkMessageHeader hdr, MessageSet ms)
    {
        Message m = Netlink.AppendAckMessage(ms, Linux.NLM_F_CAPPED, hdr.Seq);
        m.Put(new NetlinkErrorMessage { Error = 0, Header = hdr });
    }

    /// <summary>Hands each message in buf to the protocol (Go: ProcessMessages).</summary>
    public SysErr? ProcessMessages(IContext ctx, ReadOnlyMemory<byte> buf)
    {
        while (buf.Length > 0)
        {
            if (!NlmsgPkg.ParseMessage(buf, out Message? msg, out ReadOnlyMemory<byte> rest))
            {
                // Linux ignores messages that are too short.
                break;
            }
            buf = rest;
            NetlinkMessageHeader hdr = msg!.Header();

            // Control messages skip the protocol but honor NLM_F_ACK.
            if (hdr.Type < Linux.NLMSG_MIN_TYPE)
            {
                if ((hdr.Flags & Linux.NLM_F_ACK) == Linux.NLM_F_ACK)
                {
                    var ack = MessageSet.NewMessageSet(GetPortID(), hdr.Seq);
                    DumpAck(hdr, ack);
                    if (SendResponse(ctx, ack) is { } aerr)
                    {
                        return aerr;
                    }
                }
                continue;
            }

            var ms = MessageSet.NewMessageSet(GetPortID(), hdr.Seq);
            SysErr? err = StartDump(ctx, hdr, _protocol.ProcessMessage(ctx, this, msg, ms), out bool dumping);
            if (err is not null)
            {
                ms.Clear();
                ms.Multi = false;
                DumpError(msg, ms, err);
            }
            else if ((hdr.Flags & Linux.NLM_F_ACK) == Linux.NLM_F_ACK && !ms.Multi && !dumping && !ms.ContainsError)
            {
                // A started dump or an error message answers the request.
                DumpAck(hdr, ms);
            }
            if (SendResponse(ctx, ms) is { } serr)
            {
                return serr;
            }
        }
        return null;
    }

    // The core of SendMsg and Write (Go: sendMsg).
    private SysErr? SendMsgCore(IContext ctx, IOSequence src, ReadOnlySpan<byte> to, long flags, out long n)
    {
        n = 0;
        int dstPort = 0;
        int dstGroup = 0;
        if (to.Length != 0)
        {
            SysErr? aerr = Netlink.ExtractSockAddr(to, out SockAddrNetlink a);
            if (aerr is not null)
            {
                return aerr;
            }
            if (a.Groups != 0)
            {
                // Messages go to one group only; Linux picks the lowest.
                dstGroup = BitOperations.TrailingZeroCount(a.Groups) + 1;
                if (CheckMcastSupport() is { } merr)
                {
                    return merr;
                }
                if (!_netns.HasCapability(ctx, Linux.CAP_NET_ADMIN))
                {
                    return Syserr.ErrNotPermitted;
                }
            }
            dstPort = (int)a.PortID;
        }
        if (dstPort != 0)
        {
            // Non-kernel destinations are not supported, as without
            // NL_CFG_F_NONROOT_SEND.
            return Syserr.ErrPermissionDenied;
        }

        lock (_mu)
        {
            // An unbound socket gets a unique port ID, as netlink_sendmsg does.
            if (!_bound)
            {
                BindPortLocked(KernelT.TaskFromContext(ctx)!, 0);
            }
            // The whole message is copied in up front.
            if (src.NumBytes > _sendBufferSize)
            {
                return Syserr.ErrMessageTooLong;
            }
        }

        var buf = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, buf, out int cn);
        // EOF comes only from splice of a file; ignore it.
        if (err == GoErr.EOF)
        {
            err = Errno.NOERRNO;
        }
        if (err != Errno.NOERRNO)
        {
            // Do not partially consume messages.
            return Syserr.FromError(err);
        }

        if (dstGroup != 0)
        {
            uint srcPort = (uint)GetPortID();
            ReadOnlyMemory<byte>[] payload = [buf];
            _netns.NetlinkMcastTable().ForEachMcastSock(Protocol(), dstGroup, ns =>
            {
                if (ns == this)
                {
                    return;
                }
                var cms = new UnixControlMessages { Credentials = Control.Control.MakeCreds(KernelT.TaskFromContext(ctx)) };
                ((Socket)ns).SendBufs(ctx, payload, cms, srcPort);
            });
        }
        // The kernel is the only destination, so process the message now.
        if (_protocol.Receive(ctx, this, buf) is { } perr)
        {
            return perr;
        }
        n = cn;
        return null;
    }

    public SysErr? SendMsg(KTask t, IOSequence src, ReadOnlySpan<byte> to, long flags, bool haveDeadline, KTime deadline, SocketControlMessages controlMessages, out long n) =>
        SendMsgCore(t, src, to, flags, out n);

    public void SetRecvTimeout(long nanoseconds) => _timeouts.SetRecvTimeout(nanoseconds);

    public long RecvTimeout() => _timeouts.RecvTimeout();

    public void SetSendTimeout(long nanoseconds) => _timeouts.SetSendTimeout(nanoseconds);

    public long SendTimeout() => _timeouts.SendTimeout();

    public uint State() => _ep.State();

    public (long Family, SockType Type, long Protocol) Type() => (Linux.AF_NETLINK, _skType, _protocol.Protocol());

    /// <summary>The port ID of the socket (Go: GetPortID).</summary>
    public int GetPortID()
    {
        lock (_mu)
        {
            return _portID;
        }
    }

    // ---- dumps (dump_xplat.go) ----

    private int ChunkLimit() => Math.Min(Math.Max(_dumpMaxRecvLen, Netlink.MinDumpChunkBytes), Netlink.MaxDumpChunkBytes);

    /// <summary>
    /// Registers the dump that answers the request the protocol handles now
    /// (Go: StartDump). Fails with EBUSY while another dump runs.
    /// </summary>
    public SysErr? StartDump(IDumper d)
    {
        lock (_dumpMu)
        {
            if (_dumpActive is not null || _dumpStarting is not null)
            {
                return Syserr.ErrBusy;
            }
            _dumpStarting = d;
            return null;
        }
    }

    // Runs after the protocol handled a request; reports whether a dump
    // started (Go: startDump).
    private SysErr? StartDump(IContext ctx, NetlinkMessageHeader hdr, SysErr? handlerErr, out bool dumping)
    {
        dumping = false;
        int portID = GetPortID();
        lock (_dumpMu)
        {
            IDumper? starting = _dumpStarting;
            if (starting is null)
            {
                return handlerErr;
            }
            _dumpStarting = null;
            if (handlerErr is not null)
            {
                starting.DumpDone();
                return handlerErr;
            }
            _dumpActive = starting;
            _dumpSeq = hdr.Seq;
            _dumpPortID = portID;
            if (AdvanceDumpLocked(ctx, true) is { } err)
            {
                return err;
            }
            dumping = true;
            return null;
        }
    }

    // Sends the next chunk of a running dump once a read ends (Go: dumpAfterRecv).
    private void DumpAfterRecv(IContext ctx, int recvLen, bool consumed)
    {
        lock (_dumpMu)
        {
            _dumpMaxRecvLen = Math.Max(_dumpMaxRecvLen, recvLen);
            if (!consumed || (_dumpActive is null && _dumpQueue.Count == 0))
            {
                return;
            }
            AdvanceDumpLocked(ctx, false);
        }
    }

    // Stops a running dump when the socket closes (Go: cancelDump).
    private void CancelDump()
    {
        lock (_dumpMu)
        {
            _dumpStarting?.DumpDone();
            _dumpStarting = null;
            _dumpActive?.DumpDone();
            _dumpActive = null;
            _dumpQueue.Clear();
        }
    }

    // Preconditions: _dumpMu is held.
    private SysErr? AdvanceDumpLocked(IContext ctx, bool first)
    {
        if (FlushDumpQueueLocked(ctx) && _dumpActive is not null)
        {
            if (ProduceChunkLocked(ctx, first) is { } err)
            {
                return err;
            }
            FlushDumpQueueLocked(ctx);
        }
        return null;
    }

    // Preconditions: _dumpMu is held and _dumpActive is not null.
    private SysErr? ProduceChunkLocked(IContext ctx, bool first)
    {
        while (true)
        {
            var chunk = MessageSet.NewMessageSet(_dumpPortID, _dumpSeq);
            chunk.Multi = true;
            SysErr? err = _dumpActive!.DumpChunk(ctx, chunk, ChunkLimit(), out bool more);
            if (err is not null && first)
            {
                _dumpActive.DumpDone();
                _dumpActive = null;
                return err;
            }
            if (chunk.Messages.Count > 0 && err is null)
            {
                var bufs = new ReadOnlyMemory<byte>[chunk.Messages.Count];
                for (int i = 0; i < bufs.Length; i++)
                {
                    bufs[i] = chunk.Messages[i].Finalize();
                }
                _dumpQueue.Add(bufs);
            }
            first = false;
            if (err is not null || !more)
            {
                int errno = err is null ? 0 : -(int)err.ToLinux();
                _dumpQueue.Add([Netlink.NewDoneMessage(_dumpPortID, _dumpSeq, Linux.NLM_F_MULTI, errno)]);
                _dumpActive.DumpDone();
                _dumpActive = null;
                return null;
            }
            if (chunk.Messages.Count > 0)
            {
                return null;
            }
        }
    }

    // Queues waiting datagrams until one does not fit; reports whether the
    // dump queue is empty (Go: flushDumpQueueLocked).
    private bool FlushDumpQueueLocked(IContext ctx)
    {
        while (_dumpQueue.Count > 0)
        {
            if (!QueueDatagram(ctx, _dumpQueue[0]))
            {
                return false;
            }
            _dumpQueue.RemoveAt(0);
        }
        return true;
    }

    // Puts one datagram into the receive queue; false when it has no room.
    private bool QueueDatagram(IContext ctx, ReadOnlyMemory<byte>[] bufs)
    {
        var cms = new UnixControlMessages { Credentials = KernelSCM.Instance };
        SysErr? err = _connection.Send(ctx, bufs, cms, new TransportAddress(new ByteString("0"u8)), out _, out bool notify);
        if (err == Syserr.ErrWouldBlock)
        {
            return false;
        }
        // Any other error means the socket is closing: drop the datagram.
        if (notify)
        {
            _connection.NotifyDataReady();
        }
        return true;
    }
}
