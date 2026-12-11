// Port of pkg/sentry/socket/unix/transport/connectioned.go and
// connectionless.go.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using FdNotifier = Gvx.Fdnotifier.Fdnotifier;
using Gvx.Sentry.UniqueId;
using Gvx.Tcpip;
using Gvx.Waiter;
using SysErr = Gvx.Syserr.Error;
using TcpipError = Gvx.Tcpip.Error;

namespace Gvx.Sentry.Socket.Unix.Transport;

/// <summary>Constructors of Unix socket endpoints (Go package transport).</summary>
public static class Transport
{
    /// <summary>Creates an unconnected connection-oriented endpoint (Go NewConnectioned).</summary>
    public static IEndpoint NewConnectioned(IContext ctx, SockType stype, global::Gvx.Sentry.UniqueId.IProvider uid) => new ConnectionedEndpoint(stype, uid);

    /// <summary>Creates a connected pair of endpoints (Go NewPair).</summary>
    public static (IEndpoint A, IEndpoint B) NewPair(IContext ctx, SockType stype, global::Gvx.Sentry.UniqueId.IProvider uid)
    {
        var a = new ConnectionedEndpoint(stype, uid);
        var b = new ConnectionedEndpoint(stype, uid);
        var q1 = new MessageQueue(a.WaitQueue, b.WaitQueue, BaseEndpoint.DefaultBufferSize);
        var q2 = new MessageQueue(b.WaitQueue, a.WaitQueue, BaseEndpoint.DefaultBufferSize);
        bool stream = stype.Value == Linux.SOCK_STREAM;
        a.SetReceiver(stream ? new StreamQueueReceiver(q1) : new QueueReceiver(q1));
        b.SetReceiver(stream ? new StreamQueueReceiver(q2) : new QueueReceiver(q2));
        q2.IncRef();
        a.SetPeer(new QueueSender(b, q2));
        q1.IncRef();
        b.SetPeer(new QueueSender(a, q1));
        return (a, b);
    }

    /// <summary>Creates a connected endpoint over an external receiver and sender (Go NewExternal).</summary>
    public static IEndpoint NewExternal(SockType stype, global::Gvx.Sentry.UniqueId.IProvider uid, Queue wq, IReceiver receiver, ISender peer) =>
        new ConnectionedEndpoint(stype, uid, wq, receiver, peer);

    /// <summary>Creates an unbound connectionless endpoint (Go NewConnectionless).</summary>
    public static IEndpoint NewConnectionless(IContext ctx) => new ConnectionlessEndpoint();
}

/// <summary>A stream or seqpacket Unix socket endpoint (Go connectionedEndpoint).</summary>
public sealed partial class ConnectionedEndpoint : BaseEndpoint, IEndpoint, IBoundEndpoint, IConnectingEndpoint, IHostBoundEndpoint
{
    private readonly ulong _id;
    private readonly global::Gvx.Sentry.UniqueId.IProvider _idGenerator;
    private readonly SockType _stype;
    private ICredentialsControlMessage? _peerCreds;
    private AcceptQueue? _acceptedChan;
    private IBoundSocketFD? _boundSocketFD;

    // Go's buffered channel of accepted endpoints. Only non-blocking sends
    // and receives are used, so a bounded queue suffices.
    private sealed class AcceptQueue(long capacity)
    {
        public readonly Queue<ConnectionedEndpoint> Items = new();
        public readonly long Capacity = capacity;

        public bool TrySend(ConnectionedEndpoint ep)
        {
            if (Items.Count >= Capacity)
            {
                return false;
            }
            Items.Enqueue(ep);
            return true;
        }
    }

    internal ConnectionedEndpoint(SockType stype, global::Gvx.Sentry.UniqueId.IProvider uid)
        : base(new Queue())
    {
        _id = uid.UniqueID();
        _idGenerator = uid;
        _stype = stype;
        InitOptions(DefaultBufferSize);
    }

    internal ConnectionedEndpoint(SockType stype, global::Gvx.Sentry.UniqueId.IProvider uid, Queue wq, IReceiver receiver, ISender peer)
        : base(wq)
    {
        ReceiverField = receiver;
        PeerField = peer;
        _id = uid.UniqueID();
        _idGenerator = uid;
        _stype = stype;
        InitOptions(peer.SendMaxQueueSize());
    }

    private ConnectionedEndpoint(ConnectionedEndpoint listener)
        : base(new Queue())
    {
        PathField = listener.PathField;
        _id = listener._idGenerator.UniqueID();
        _idGenerator = listener._idGenerator;
        _stype = listener._stype;
        InitOptions(DefaultBufferSize);
    }

    internal void SetReceiver(IReceiver r) => ReceiverField = r;

    internal void SetPeer(ISender s) => PeerField = s;

    public ulong ID() => _id;

    public override SockType Type() => _stype;

    public Queue WaiterQueue() => WaitQueue;

    private bool IsStream => _stype.Value == Linux.SOCK_STREAM;

    private bool IsBound() => !PathField.IsEmpty && _acceptedChan is null;

    /// <summary>Reports whether the endpoint is listening.</summary>
    public bool Listening()
    {
        Lock();
        try
        {
            return ListeningLocked();
        }
        finally
        {
            Unlock();
        }
    }

    public bool ListeningLocked() => _acceptedChan is not null;

    public void Close(IContext ctx)
    {
        AcceptQueue? acceptedChan = null;
        ISender? c = null;
        IReceiver? r = null;
        Lock();
        if (Connected())
        {
            PeerField!.CloseSend();
            ReceiverField!.CloseRecv();
            if (ReceiverField.RecvQueuedSize() > 0)
            {
                PeerField.CloseUnread();
            }
            c = PeerField;
            r = ReceiverField;
            PeerField = null;
            ReceiverField = null;
        }
        else if (IsBound())
        {
            PathField = default;
        }
        else if (ListeningLocked())
        {
            acceptedChan = _acceptedChan;
            _acceptedChan = null;
            PathField = default;
        }
        Unlock();
        if (acceptedChan is not null)
        {
            while (acceptedChan.Items.TryDequeue(out ConnectionedEndpoint? n))
            {
                n.Lock();
                if (n.PeerField is QueueSender { Endpoint: ConnectionedEndpoint clientEP })
                {
                    clientEP.SocketOptions().SetLastError(ErrConnectionReset.Instance);
                    clientEP.WaitQueue.Notify(EventMask.EventErr);
                }
                n.Unlock();
                n.Close(ctx);
            }
        }
        if (c is not null)
        {
            c.NotifyStateChange();
            c.Release(ctx);
        }
        ResetBoundSocketFD(ctx);
        if (r is not null)
        {
            r.NotifyStateChange();
            r.Release(ctx);
        }
    }

    public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ce, Action<IReceiver, ISender> returnConnect)
    {
        if (ce.Type() != _stype)
        {
            return Syserr.ErrWrongProtocolForSocket;
        }
        if (ReferenceEquals(ce, this))
        {
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        if (_id < ce.ID())
        {
            Lock();
            ce.NestedLock();
        }
        else
        {
            ce.Lock();
            NestedLock();
        }
        if (ce.Connected())
        {
            NestedUnlock();
            ce.Unlock();
            return Syserr.ErrAlreadyConnected;
        }
        if (ce.ListeningLocked())
        {
            NestedUnlock();
            ce.Unlock();
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        if (!ListeningLocked())
        {
            NestedUnlock();
            ce.Unlock();
            return Syserr.ErrConnectionRefused;
        }
        var ne = new ConnectionedEndpoint(this);
        ne.SocketOptions().SetPassCred(SocketOptions().GetPassCred());
        ne._peerCreds = _peerCreds;
        var readQueue = new MessageQueue(ce.WaiterQueue(), ne.WaitQueue, DefaultBufferSize);
        ne.PeerField = new QueueSender((ISenderEndpoint)ce, readQueue);
        var writeQueue = new MessageQueue(ne.WaitQueue, ce.WaiterQueue(), SocketOptions().GetSendBufferSize());
        ne.ReceiverField = IsStream ? new StreamQueueReceiver(writeQueue) : new QueueReceiver(writeQueue);
        if (_acceptedChan!.TrySend(ne))
        {
            writeQueue.IncRef();
            var peer = new QueueSender(ne, writeQueue);
            readQueue.IncRef();
            if (IsStream)
            {
                if (ce is not ConnectionedEndpoint cep)
                {
                    // Go returns here with both locks held.
                    return SyserrNetstack.ErrInvalidEndpointState;
                }
                (ne._peerCreds, cep._peerCreds) = (cep._peerCreds, ne._peerCreds);
                returnConnect(new StreamQueueReceiver(readQueue), peer);
            }
            else
            {
                returnConnect(new QueueReceiver(readQueue), peer);
            }
            NestedUnlock();
            ce.Unlock();
            WaitQueue.Notify(EventMask.ReadableEvents);
            ce.WaiterQueue().Notify(EventMask.WritableEvents);
            return null;
        }
        NestedUnlock();
        ce.Unlock();
        ne.Close(ctx);
        return Syserr.ErrTryAgain;
    }

    public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender)
    {
        sender = null;
        return Syserr.ErrConnectionRefused;
    }

    public SysErr? Connect(IContext ctx, IBoundEndpoint server) =>
        server.BidirectionalConnect(ctx, this, (r, ce) =>
        {
            ReceiverField = r;
            PeerField = ce;
            long bufSz = PeerField.SetSendBufferSize(SocketOptions().GetSendBufferSize());
            if (bufSz != SocketOptions().GetSendBufferSize())
            {
                SocketOptions().SetSendBufferSize(bufSz, notify: false);
                SocketOptions().SetReceiveBufferSize(bufSz, notify: false);
            }
        });

    public SysErr? Listen(IContext ctx, long backlog)
    {
        Lock();
        try
        {
            if (ListeningLocked())
            {
                if (_acceptedChan!.Items.Count > backlog)
                {
                    return SyserrNetstack.ErrInvalidEndpointState;
                }
                var next = new AcceptQueue(backlog);
                foreach (ConnectionedEndpoint ep in _acceptedChan.Items)
                {
                    next.Items.Enqueue(ep);
                }
                _acceptedChan = next;
                if (_boundSocketFD is not null && _boundSocketFD.Listen(ctx, (int)backlog) is var err && err != Errno.NOERRNO)
                {
                    return Syserr.FromError(err);
                }
                return null;
            }
            if (!IsBound())
            {
                return SyserrNetstack.ErrInvalidEndpointState;
            }
            _acceptedChan = new AcceptQueue(backlog);
            if (_boundSocketFD is not null && _boundSocketFD.Listen(ctx, (int)backlog) is var err2 && err2 != Errno.NOERRNO)
            {
                return Syserr.FromError(err2);
            }
            return null;
        }
        finally
        {
            Unlock();
        }
    }

    public SysErr? Accept(IContext ctx, StrongBox<Address>? peerAddr, out IEndpoint? ep)
    {
        ep = null;
        Lock();
        if (!ListeningLocked())
        {
            Unlock();
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        SysErr? err = GetAcceptedEndpointLocked(ctx, out ConnectionedEndpoint? ne);
        Unlock();
        if (err is not null)
        {
            return err;
        }
        if (peerAddr is not null)
        {
            ne!.Lock();
            ISender? c = ne.PeerField;
            ne.Unlock();
            if (c is not null)
            {
                if (c.GetLocalAddress(out Address addr) is { } terr)
                {
                    return SyserrNetstack.TranslateNetstackError(terr);
                }
                peerAddr.Value = addr;
            }
        }
        ep = ne;
        return null;
    }

    private SysErr? GetAcceptedEndpointLocked(IContext ctx, out ConnectionedEndpoint? ne)
    {
        if (_acceptedChan!.Items.TryDequeue(out ne))
        {
            return null;
        }
        if (_boundSocketFD is null)
        {
            return Syserr.ErrWouldBlock;
        }
        Errno err = _boundSocketFD.Accept(ctx, out int nfd);
        if (err == Errno.EWOULDBLOCK)
        {
            return Syserr.ErrWouldBlock;
        }
        if (err != Errno.NOERRNO)
        {
            return Syserr.FromError(err);
        }
        var q = new Queue();
        SysErr? serr = SCMSender.NewSCMSender(nfd, q, PathField, out SCMSender? scme);
        if (serr is not null)
        {
            Interop.Posix.Close(nfd);
            return serr;
        }
        scme!.Init();
        ne = (ConnectionedEndpoint)Transport.NewExternal(_stype, _idGenerator, q, scme, scme);
        return null;
    }

    public SysErr? Bind(Address addr)
    {
        Lock();
        try
        {
            if (IsBound() || ListeningLocked())
            {
                return SyserrNetstack.ErrAlreadyBound;
            }
            if (addr.Addr.IsEmpty)
            {
                return SyserrNetstack.ErrBadLocalAddress;
            }
            PathField = addr.Addr;
            return null;
        }
        finally
        {
            Unlock();
        }
    }

    public override SysErr? SendMsg(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, IBoundEndpoint? to, out long n, out Action? notify)
    {
        if (IsStream && to is not null)
        {
            n = 0;
            notify = null;
            return SyserrNetstack.ErrNotSupported;
        }
        return base.SendMsg(ctx, data, c, to, out n, out notify);
    }

    private bool IsBoundSocketReadable() =>
        _boundSocketFD is not null &&
        (FdNotifier.NonBlockingPoll(_boundSocketFD.NotificationFD(), EventMask.ReadableEvents) & EventMask.ReadableEvents) != 0;

    public override SysErr? Shutdown(ShutdownFlags flags) =>
        ShutdownCore(flags, closePeerRead: _stype.Value == Linux.SOCK_STREAM || _stype.Value == Linux.SOCK_SEQPACKET);

    public EventMask Readiness(EventMask mask)
    {
        Lock();
        try
        {
            EventMask ready = 0;
            if (Connected())
            {
                if ((mask & EventMask.EventErr) != 0 && HasLastError())
                {
                    ready |= EventMask.EventErr;
                }
                if (ReceiverField is IHostReadiness hr)
                {
                    return ready | hr.HostReadiness(mask);
                }
                if ((mask & EventMask.ReadableEvents) != 0 && ReceiverField!.Readable())
                {
                    ready |= EventMask.ReadableEvents;
                }
                if ((mask & EventMask.WritableEvents) != 0 && PeerField!.Writable())
                {
                    ready |= EventMask.WritableEvents;
                }
                if ((mask & (EventMask.EventHUp | EventMask.EventRdHUp)) != 0 && ReceiverField!.IsRecvClosed())
                {
                    ready |= EventMask.EventRdHUp;
                    if ((mask & EventMask.EventHUp) != 0 && (PeerField!.IsSendClosed() || SendShutdown))
                    {
                        ready |= EventMask.EventHUp;
                    }
                }
            }
            else if (ListeningLocked())
            {
                if ((mask & EventMask.ReadableEvents) != 0 && (_acceptedChan!.Items.Count > 0 || IsBoundSocketReadable()))
                {
                    ready |= EventMask.ReadableEvents;
                }
            }
            return ready;
        }
        finally
        {
            Unlock();
        }
    }

    public uint State()
    {
        Lock();
        try
        {
            return Connected() ? (uint)Linux.SS_CONNECTED : (uint)Linux.SS_UNCONNECTED;
        }
        finally
        {
            Unlock();
        }
    }

    public override long OnSetSendBufferSize(long v)
    {
        Lock();
        try
        {
            return Connected() ? PeerField!.SetSendBufferSize(v) : v;
        }
        finally
        {
            Unlock();
        }
    }

    public override void WakeupWriters()
    {
    }

    public Errno SetBoundSocketFD(IContext ctx, IBoundSocketFD bsFD)
    {
        Lock();
        try
        {
            if (!PathField.IsEmpty || _boundSocketFD is not null)
            {
                bsFD.Close(ctx);
                return Errno.EINVAL;
            }
            _boundSocketFD = bsFD;
            FdNotifier.AddFD(bsFD.NotificationFD(), WaitQueue);
            return Errno.NOERRNO;
        }
        finally
        {
            Unlock();
        }
    }

    public void ResetBoundSocketFD(IContext ctx)
    {
        Lock();
        try
        {
            if (_boundSocketFD is null)
            {
                return;
            }
            FdNotifier.RemoveFD(_boundSocketFD.NotificationFD());
            _boundSocketFD.Close(ctx);
            _boundSocketFD = null;
        }
        finally
        {
            Unlock();
        }
    }

    public override Errno EventRegister(Entry we)
    {
        Errno err = base.EventRegister(we);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        UpdateBoundSocketFD();
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Entry we)
    {
        base.EventUnregister(we);
        UpdateBoundSocketFD();
    }

    private void UpdateBoundSocketFD()
    {
        IBoundSocketFD? bsFD;
        Lock();
        bsFD = _boundSocketFD;
        Unlock();
        if (bsFD is not null)
        {
            FdNotifier.UpdateFD(bsFD.NotificationFD());
        }
    }

    public override bool GetAcceptConn() => Listening();

    public ICredentialsControlMessage? PeerCreds()
    {
        Lock();
        try
        {
            return _peerCreds;
        }
        finally
        {
            Unlock();
        }
    }

    public void SetPeerCreds(ICredentialsControlMessage? creds)
    {
        Lock();
        try
        {
            _peerCreds = creds;
        }
        finally
        {
            Unlock();
        }
    }
}

/// <summary>A datagram Unix socket endpoint (Go connectionlessEndpoint).</summary>
public sealed partial class ConnectionlessEndpoint : BaseEndpoint, IEndpoint, IBoundEndpoint
{
    internal ConnectionlessEndpoint()
        : base(new Queue())
    {
        var q = new MessageQueue(WaitQueue, new Queue(), DefaultBufferSize);
        ReceiverField = new QueueReceiver(q);
        InitOptions(DefaultBufferSize);
    }

    private bool IsBound() => !PathField.IsEmpty;

    public void Close(IContext ctx)
    {
        Lock();
        ISender? peer = PeerField;
        PeerField = null;
        if (IsBound())
        {
            PathField = default;
        }
        ReceiverField!.CloseRecv();
        IReceiver r = ReceiverField;
        ReceiverField = null;
        Unlock();
        peer?.Release(ctx);
        r.NotifyStateChange();
        r.Release(ctx);
    }

    public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ce, Action<IReceiver, ISender> returnConnect) =>
        Syserr.ErrConnectionRefused;

    public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender)
    {
        sender = null;
        IReceiver? r;
        Lock();
        r = ReceiverField;
        Unlock();
        if (r is null)
        {
            return Syserr.ErrConnectionRefused;
        }
        MessageQueue q = ((QueueReceiver)r).ReadQueue;
        if (!q.TryIncRef())
        {
            return Syserr.ErrConnectionRefused;
        }
        sender = new QueueSender(this, q);
        return null;
    }

    public override SysErr? SendMsg(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, IBoundEndpoint? to, out long n, out Action? notify)
    {
        if (to is null)
        {
            return base.SendMsg(ctx, data, c, null, out n, out notify);
        }
        n = 0;
        notify = null;
        if (to.UnidirectionalConnect(ctx, out ISender? peer) is not null)
        {
            return SyserrNetstack.ErrInvalidEndpointState;
        }
        try
        {
            Lock();
            if (SendShutdown)
            {
                Unlock();
                return SyserrNetstack.ErrClosedForSend;
            }
            SysErr? err = peer!.Send(ctx, data, c, new Address(PathField), out n, out bool nt);
            Unlock();
            notify = nt ? peer.NotifyDataReadyAction : null;
            return err;
        }
        finally
        {
            peer!.Release(ctx);
        }
    }

    public override SockType Type() => new(Linux.SOCK_DGRAM);

    public SysErr? Connect(IContext ctx, IBoundEndpoint server)
    {
        if (server.UnidirectionalConnect(ctx, out ISender? peer) is { } err)
        {
            return err;
        }
        Lock();
        PeerField?.Release(ctx);
        PeerField = peer;
        Unlock();
        return null;
    }

    public override SysErr? Shutdown(ShutdownFlags flags) => ShutdownCore(flags, closePeerRead: false);

    public SysErr? Listen(IContext ctx, long backlog) => SyserrNetstack.ErrNotSupported;

    public SysErr? Accept(IContext ctx, StrongBox<Address>? peerAddr, out IEndpoint? ep)
    {
        ep = null;
        return SyserrNetstack.ErrNotSupported;
    }

    public ICredentialsControlMessage? PeerCreds() => null;

    public void SetPeerCreds(ICredentialsControlMessage? creds)
    {
    }

    public SysErr? Bind(Address addr)
    {
        Lock();
        try
        {
            if (IsBound())
            {
                return SyserrNetstack.ErrAlreadyBound;
            }
            if (addr.Addr.IsEmpty)
            {
                return SyserrNetstack.ErrBadLocalAddress;
            }
            PathField = addr.Addr;
            return null;
        }
        finally
        {
            Unlock();
        }
    }

    public EventMask Readiness(EventMask mask)
    {
        Lock();
        try
        {
            if (ReceiverField is null)
            {
                throw new InvalidOperationException("connectionlessEndpoint.Readiness called with receiver=nil");
            }
            EventMask ready = 0;
            if ((mask & EventMask.ReadableEvents) != 0 && ReceiverField.Readable())
            {
                ready |= EventMask.ReadableEvents;
            }
            if (Connected() && (mask & EventMask.WritableEvents) != 0 && PeerField!.Writable())
            {
                ready |= EventMask.WritableEvents;
            }
            if ((mask & (EventMask.EventHUp | EventMask.EventRdHUp)) != 0 && ReceiverField.IsRecvClosed())
            {
                ready |= EventMask.EventRdHUp;
                if ((mask & EventMask.EventHUp) != 0 && SendShutdown)
                {
                    ready |= EventMask.EventHUp;
                }
            }
            return ready;
        }
        finally
        {
            Unlock();
        }
    }

    public uint State()
    {
        Lock();
        try
        {
            return IsBound() ? (uint)Linux.SS_UNCONNECTED : Connected() ? (uint)Linux.SS_CONNECTING : (uint)Linux.SS_DISCONNECTING;
        }
        finally
        {
            Unlock();
        }
    }

    public override long OnSetSendBufferSize(long v)
    {
        Lock();
        try
        {
            return Connected() ? PeerField!.SetSendBufferSize(v) : v;
        }
        finally
        {
            Unlock();
        }
    }

    public override void WakeupWriters()
    {
    }
}
