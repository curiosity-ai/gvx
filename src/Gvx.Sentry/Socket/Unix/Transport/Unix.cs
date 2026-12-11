// Port of pkg/sentry/socket/unix/transport/unix.go and queue.go: the
// interfaces of Unix socket endpoints, control messages, message queues,
// queue receivers and senders, and the shared endpoint base.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Tcpip;
using Gvx.Waiter;
using HostLock = System.Threading.Lock;
using SysErr = Gvx.Syserr.Error;
using TcpipError = Gvx.Tcpip.Error;

namespace Gvx.Sentry.Socket.Unix.Transport;

/// <summary>A control message that passes file descriptors (Go RightsControlMessage).</summary>
public interface IRightsControlMessage
{
    /// <summary>Returns a copy that holds its own references.</summary>
    IRightsControlMessage Clone();

    /// <summary>Transfers the rights to a new message, as when sending.</summary>
    IRightsControlMessage TransferRights();

    /// <summary>Releases the held rights.</summary>
    void Release(IContext ctx);
}

/// <summary>A control message that passes credentials (Go CredentialsControlMessage).</summary>
public interface ICredentialsControlMessage
{
    /// <summary>Reports whether the two messages carry the same credentials.</summary>
    bool Equals(ICredentialsControlMessage other);
}

/// <summary>Gets and sets the peer's credentials (Go PeerCredentialer).</summary>
public interface IPeerCredentialer
{
    ICredentialsControlMessage? PeerCreds();

    void SetPeerCreds(ICredentialsControlMessage? creds);
}

/// <summary>Reports whether credentials are passed (Go Credentialer).</summary>
public interface ICredentialer
{
    /// <summary>Whether SO_PASSCRED is set on this endpoint.</summary>
    bool Passcred();

    /// <summary>Whether the connected peer has SO_PASSCRED set.</summary>
    bool ConnectedPasscred();
}

/// <summary>The control messages of a Unix socket message (Go ControlMessages).</summary>
public struct ControlMessages
{
    public IRightsControlMessage? Rights;

    public ICredentialsControlMessage? Credentials;

    /// <summary>Reports whether there are no control messages.</summary>
    public readonly bool Empty() => Rights is null && Credentials is null;

    /// <summary>Copies the messages; rights are cloned.</summary>
    public readonly ControlMessages Clone() => new() { Rights = Rights?.Clone(), Credentials = Credentials };

    /// <summary>Releases the rights and clears the messages.</summary>
    public void Release(IContext ctx)
    {
        Rights?.Release(ctx);
        this = default;
    }
}

/// <summary>The arguments of a receive (Go RecvArgs).</summary>
public struct RecvArgs
{
    /// <summary>Whether credentials are requested.</summary>
    public bool Creds;

    /// <summary>The number of rights requested.</summary>
    public long NumRights;

    /// <summary>Whether the data stays queued.</summary>
    public bool Peek;
}

/// <summary>The results of a receive (Go RecvOutput).</summary>
public struct RecvOutput
{
    /// <summary>The bytes copied to the buffers.</summary>
    public long RecvLen;

    /// <summary>The length of the message; larger than RecvLen when it was truncated.</summary>
    public long MsgLen;

    /// <summary>The sender's address.</summary>
    public Address Source;

    /// <summary>The control messages received.</summary>
    public ControlMessages Control;

    /// <summary>Whether control messages were dropped.</summary>
    public bool ControlTrunc;

    /// <summary>Rights the caller did not ask for; it must release them.</summary>
    public List<IRightsControlMessage>? UnusedRights;
}

/// <summary>A Unix socket address (Go Address). The bytes need not be UTF-8.</summary>
public readonly record struct Address(ByteString Addr);

/// <summary>A Unix socket endpoint (Go Endpoint).</summary>
public interface IEndpoint : ICredentialer, IPeerCredentialer, IWaitable
{
    /// <summary>Closes the endpoint.</summary>
    void Close(IContext ctx);

    /// <summary>
    /// Receives a message into data. notify, when not null, must run after
    /// any locks are released.
    /// </summary>
    SysErr? RecvMsg(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out Action? notify);

    /// <summary>Sends a message, to the endpoint to when it is not null.</summary>
    SysErr? SendMsg(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, IBoundEndpoint? to, out long n, out Action? notify);

    /// <summary>Connects to server.</summary>
    SysErr? Connect(IContext ctx, IBoundEndpoint server);

    /// <summary>Shuts down reading, writing, or both.</summary>
    SysErr? Shutdown(ShutdownFlags flags);

    /// <summary>Starts listening with the given backlog.</summary>
    SysErr? Listen(IContext ctx, long backlog);

    /// <summary>Accepts a connection; fills peerAddr when it is not null.</summary>
    SysErr? Accept(IContext ctx, StrongBox<Address>? peerAddr, out IEndpoint? ep);

    /// <summary>Binds the endpoint to address.</summary>
    SysErr? Bind(Address address);

    /// <summary>The socket type.</summary>
    SockType Type();

    TcpipError? GetLocalAddress(out Address addr);

    TcpipError? GetRemoteAddress(out Address addr);

    TcpipError? SetSockOpt(ISettableSocketOption opt);

    TcpipError? SetSockOptInt(SockOptInt opt, long v);

    TcpipError? GetSockOpt(IGettableSocketOption opt);

    TcpipError? GetSockOptInt(SockOptInt opt, out long v);

    /// <summary>The socket state (SS_*).</summary>
    uint State();

    /// <summary>Returns and clears the last error.</summary>
    TcpipError? LastError();

    /// <summary>The socket options.</summary>
    SocketOptions SocketOptions();
}

/// <summary>An endpoint that others can connect to (Go BoundEndpoint).</summary>
public interface IBoundEndpoint
{
    /// <summary>Connects a connection-oriented endpoint; returnConnect runs with both locks held.</summary>
    SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ep, Action<IReceiver, ISender> returnConnect);

    /// <summary>Connects a connectionless endpoint.</summary>
    SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender);

    bool Passcred();

    void Release(IContext ctx);
}

/// <summary>An endpoint backed by a host bound socket (Go HostBoundEndpoint).</summary>
public interface IHostBoundEndpoint
{
    Errno SetBoundSocketFD(IContext ctx, IBoundSocketFD bsFD);

    void ResetBoundSocketFD(IContext ctx);
}

/// <summary>A host bound socket (Go BoundSocketFD).</summary>
public interface IBoundSocketFD
{
    void Close(IContext ctx);

    int NotificationFD();

    Errno Listen(IContext ctx, int backlog);

    Errno Accept(IContext ctx, out int fd);
}

/// <summary>An endpoint that is connecting (Go ConnectingEndpoint).</summary>
public interface IConnectingEndpoint
{
    ulong ID();

    bool Passcred();

    SockType Type();

    TcpipError? GetLocalAddress(out Address addr);

    void Lock();

    void Unlock();

    void NestedLock();

    void NestedUnlock();

    bool Connected();

    bool ListeningLocked();

    Queue WaiterQueue();
}

/// <summary>The receiving side of a connection (Go Receiver).</summary>
public interface IReceiver
{
    SysErr? Recv(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out bool notify);

    void NotifyWriteSpace();

    void CloseRecv();

    void NotifyStateChange();

    bool IsRecvClosed();

    bool Readable();

    long RecvQueuedSize();

    long RecvMaxQueueSize();

    void Release(IContext ctx);

    /// <summary>A cached delegate of NotifyWriteSpace, so that notification does not allocate.</summary>
    Action NotifyWriteSpaceAction { get; }
}

/// <summary>A receiver whose readiness comes from the host (Go HostReadiness).</summary>
public interface IHostReadiness
{
    EventMask HostReadiness(EventMask mask);
}

/// <summary>The sending side of a connection (Go Sender).</summary>
public interface ISender
{
    bool Passcred();

    TcpipError? GetLocalAddress(out Address addr);

    SysErr? Send(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, Address from, out long n, out bool notify);

    void NotifyDataReady();

    void CloseSend();

    void NotifyStateChange();

    bool IsSendClosed();

    bool Writable();

    Errno EventUpdate();

    long SendQueuedSize();

    long SendMaxQueueSize();

    void Release(IContext ctx);

    void CloseUnread();

    long SetSendBufferSize(long v);

    /// <summary>A cached delegate of NotifyDataReady, so that notification does not allocate.</summary>
    Action NotifyDataReadyAction { get; }
}

/// <summary>A queued message (Go message).</summary>
internal sealed partial class Message
{
    public Memory<byte> Data;
    public ControlMessages Control;
    public Address Address;

    public long Length => Data.Length;

    public void Release(IContext ctx) => Control.Release(ctx);

    public Message Peek() => new() { Data = Data, Control = Control.Clone(), Address = Address };
}

/// <summary>A reference-counted message queue (Go queue).</summary>
internal sealed partial class MessageQueue : ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly HostLock _mu = new();
    private volatile bool _closed;
    private bool _unread;
    private long _used;
    private long _limit;
    private Queue<Message> _dataList = new();

    public MessageQueue(Queue readerWaiters, Queue writerWaiters, long limit)
    {
        ReaderWaiters = readerWaiters;
        WriterWaiters = writerWaiters;
        _limit = limit;
        _refs.InitRefs(this);
    }

    public Queue ReaderWaiters { get; }

    public Queue WriterWaiters { get; }

    public string RefType() => "transport.queue";

    public bool LogRefs() => false;

    public string LeakMessage() => $"[transport.queue] reference count of {_refs.ReadRefs()} instead of 0";

    public void IncRef() => _refs.IncRef(this);

    public bool TryIncRef() => _refs.TryIncRef(this);

    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Reset(ctx);
        }
    }

    public void Close()
    {
        lock (_mu)
        {
            _closed = true;
        }
    }

    public bool IsClosed => _closed;

    /// <summary>Drops every queued message.</summary>
    public void Reset(IContext ctx)
    {
        Queue<Message> dataList;
        lock (_mu)
        {
            dataList = _dataList;
            _dataList = new Queue<Message>();
            _used = 0;
        }
        foreach (Message m in dataList)
        {
            m.Release(ctx);
        }
    }

    public bool IsReadable()
    {
        lock (_mu)
        {
            return _closed || _dataList.Count > 0;
        }
    }

    private bool BufWritable() => 4 * _used < _limit;

    public bool IsWritable()
    {
        lock (_mu)
        {
            return _closed || BufWritable();
        }
    }

    /// <summary>
    /// Adds a message. With truncate set, a message that does not fit is cut
    /// and ErrWouldBlock is returned with the bytes queued.
    /// </summary>
    public SysErr? Enqueue(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, Address from, bool discardEmpty, bool truncate, out long l, out bool notify)
    {
        l = 0;
        notify = false;
        SysErr? err = null;
        _mu.Enter();
        if (_closed)
        {
            _mu.Exit();
            return SyserrNetstack.ErrClosedForSend;
        }
        foreach (ReadOnlyMemory<byte> d in data)
        {
            l += d.Length;
        }
        if (discardEmpty && l == 0)
        {
            _mu.Exit();
            c.Release(ctx);
            return null;
        }
        long free = _limit - _used;
        if (l > free && truncate)
        {
            if (free <= 0)
            {
                _mu.Exit();
                l = 0;
                return Syserr.ErrWouldBlock;
            }
            l = free;
            err = Syserr.ErrWouldBlock;
        }
        if (l > _limit)
        {
            _mu.Exit();
            l = 0;
            return Syserr.ErrMessageTooLong;
        }
        if (l > free)
        {
            _mu.Exit();
            l = 0;
            return Syserr.ErrWouldBlock;
        }
        byte[] v = l == 0 ? [] : GC.AllocateUninitializedArray<byte>(checked((int)l));
        Span<byte> b = v;
        for (int i = 0; i < data.Length && b.Length > 0; i++)
        {
            ReadOnlySpan<byte> src = data[i].Span;
            int n = Math.Min(src.Length, b.Length);
            src[..n].CopyTo(b);
            b = b[n..];
        }
        notify = true;
        _used += l;
        if (c.Rights is not null)
        {
            c.Rights = c.Rights.TransferRights();
        }
        _dataList.Enqueue(new Message { Data = v, Control = c, Address = from });
        _mu.Exit();
        return err;
    }

    private SysErr EmptyError() => !_closed ? Syserr.ErrWouldBlock : _unread ? Syserr.ErrConnectionReset : SyserrNetstack.ErrClosedForReceive;

    /// <summary>Removes the first message.</summary>
    public SysErr? Dequeue(out Message? e, out bool notify)
    {
        lock (_mu)
        {
            if (!_dataList.TryDequeue(out e))
            {
                notify = false;
                return EmptyError();
            }
            _used -= e.Length;
            notify = BufWritable();
            return null;
        }
    }

    /// <summary>Returns a copy of the first message without removing it.</summary>
    public SysErr? Peek(out Message? m)
    {
        lock (_mu)
        {
            if (!_dataList.TryPeek(out Message? front))
            {
                m = null;
                return EmptyError();
            }
            m = front.Peek();
            return null;
        }
    }

    public long QueuedSize()
    {
        lock (_mu)
        {
            return _used;
        }
    }

    public long MaxQueueSize()
    {
        lock (_mu)
        {
            return _limit;
        }
    }

    public void SetMaxQueueSize(long v)
    {
        lock (_mu)
        {
            _limit = v;
        }
    }

    public void CloseUnread()
    {
        lock (_mu)
        {
            _unread = true;
        }
    }
}

/// <summary>A receiver over a message queue (Go queueReceiver).</summary>
internal partial class QueueReceiver : IReceiver
{
    public QueueReceiver(MessageQueue readQueue)
    {
        ReadQueue = readQueue;
        NotifyWriteSpaceAction = NotifyWriteSpace;
    }

    public MessageQueue ReadQueue { get; }

    public Action NotifyWriteSpaceAction { get; }

    public virtual SysErr? Recv(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out bool notify)
    {
        output = default;
        notify = false;
        Message? m;
        SysErr? err = args.Peek ? ReadQueue.Peek(out m) : ReadQueue.Dequeue(out m, out notify);
        if (err is not null)
        {
            notify = false;
            return err;
        }
        ReadOnlySpan<byte> src = m!.Data.Span;
        long copied = 0;
        for (int i = 0; i < data.Length && src.Length > 0; i++)
        {
            Span<byte> dst = data[i].Span;
            int n = Math.Min(dst.Length, src.Length);
            src[..n].CopyTo(dst);
            copied += n;
            src = src[n..];
        }
        output = new RecvOutput { RecvLen = copied, MsgLen = m.Data.Length, Control = m.Control, Source = m.Address };
        return null;
    }

    public void NotifyWriteSpace() => ReadQueue.WriterWaiters.Notify(EventMask.WritableEvents);

    public void NotifyStateChange()
    {
        ReadQueue.ReaderWaiters.Notify(EventMask.ReadableEvents | EventMask.EventRdHUp | EventMask.EventHUp);
        ReadQueue.WriterWaiters.Notify(EventMask.WritableEvents | EventMask.EventHUp);
    }

    public void CloseRecv() => ReadQueue.Close();

    public bool IsRecvClosed() => ReadQueue.IsClosed;

    public virtual bool Readable() => ReadQueue.IsReadable();

    public virtual long RecvQueuedSize() => ReadQueue.QueuedSize();

    public virtual long RecvMaxQueueSize() => ReadQueue.MaxQueueSize();

    public virtual void Release(IContext ctx)
    {
        ReadQueue.Reset(ctx);
        ReadQueue.DecRef(ctx);
    }
}

/// <summary>A stream receiver that coalesces messages (Go streamQueueReceiver).</summary>
internal sealed partial class StreamQueueReceiver(MessageQueue readQueue) : QueueReceiver(readQueue)
{
    private readonly HostLock _mu = new();
    private Memory<byte> _buffer;

    // Go's buffer is nil until the first message loads; it stays non-nil after.
    private bool _bufferSet;
    private ControlMessages _control;
    private Address _addr;

    // Go: vecCopy. Copies buf into the buffers and advances both.
    private static long VecCopy(ref Span<Memory<byte>> data, ref Memory<byte> buf)
    {
        long copied = 0;
        while (data.Length > 0 && buf.Length > 0)
        {
            int n = Math.Min(data[0].Length, buf.Length);
            buf.Span[..n].CopyTo(data[0].Span);
            copied += n;
            buf = buf[n..];
            data[0] = data[0][n..];
            if (data[0].Length == 0)
            {
                data = data[1..];
            }
        }
        return copied;
    }

    public override bool Readable()
    {
        lock (_mu)
        {
            return _buffer.Length > 0 || ReadQueue.IsReadable();
        }
    }

    public override long RecvQueuedSize()
    {
        lock (_mu)
        {
            return _buffer.Length + ReadQueue.QueuedSize();
        }
    }

    public override long RecvMaxQueueSize() => 2 * ReadQueue.MaxQueueSize();

    public override SysErr? Recv(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out bool notify)
    {
        output = default;
        notify = false;
        lock (_mu)
        {
            if (_buffer.Length == 0)
            {
                if (ReadQueue.Dequeue(out Message? m, out bool n) is { } err)
                {
                    return err;
                }
                notify = n;
                _buffer = m!.Data;
                _bufferSet = true;
                _control = m.Control;
                _addr = m.Address;
            }
            long copied;
            if (args.Peek)
            {
                ControlMessages pc = _control.Clone();
                // As in Go, the copy advances the caller's buffer views but
                // keeps the buffered data.
                Span<Memory<byte>> view = data;
                Memory<byte> buf = _buffer;
                copied = VecCopy(ref view, ref buf);
                output = new RecvOutput { RecvLen = copied, MsgLen = copied, Control = pc, Source = _addr };
                return null;
            }
            copied = VecCopy(ref data, ref _buffer);
            ControlMessages c = _control;
            _control.Rights = null;
            if (!args.Creds)
            {
                c.Credentials = null;
            }
            var outp = default(RecvOutput);
            if (c.Rights is not null && args.NumRights == 0)
            {
                (outp.UnusedRights ??= []).Add(c.Rights);
                c.Rights = null;
                outp.ControlTrunc = true;
            }
            bool haveRights = c.Rights is not null;
            while (!haveRights && data.Length > 0)
            {
                if (ReadQueue.Dequeue(out Message? m, out bool n) is not null)
                {
                    break;
                }
                notify = notify || n;
                _buffer = m!.Data;
                _bufferSet = true;
                _control = m.Control;
                _addr = m.Address;
                if (args.Creds)
                {
                    if ((_control.Credentials is null) != (c.Credentials is null))
                    {
                        break;
                    }
                    if (_control.Credentials is not null && c.Credentials is not null && !_control.Credentials.Equals(c.Credentials))
                    {
                        break;
                    }
                }
                if (args.NumRights != 0 && c.Rights is not null && _control.Rights is not null)
                {
                    break;
                }
                long cpd = VecCopy(ref data, ref _buffer);
                copied += cpd;
                if (cpd == 0)
                {
                    break;
                }
                if (_control.Rights is not null)
                {
                    if (args.NumRights == 0)
                    {
                        outp.ControlTrunc = true;
                        (outp.UnusedRights ??= []).Add(_control.Rights);
                    }
                    else
                    {
                        c.Rights = _control.Rights;
                        haveRights = true;
                    }
                    _control.Rights = null;
                }
            }
            outp.MsgLen = copied;
            outp.RecvLen = copied;
            outp.Source = _addr;
            outp.Control = c;
            output = outp;
            return null;
        }
    }

    public override void Release(IContext ctx)
    {
        base.Release(ctx);
        _control.Release(ctx);
    }
}

/// <summary>What a queue sender needs from the endpoint it sends for.</summary>
internal interface ISenderEndpoint
{
    bool Passcred();

    TcpipError? GetLocalAddress(out Address addr);

    SockType Type();
}

/// <summary>A sender over a message queue (Go queueSender).</summary>
internal sealed partial class QueueSender : ISender
{
    public QueueSender(ISenderEndpoint endpoint, MessageQueue writeQueue)
    {
        Endpoint = endpoint;
        WriteQueue = writeQueue;
        NotifyDataReadyAction = NotifyDataReady;
    }

    public ISenderEndpoint Endpoint { get; }

    public MessageQueue WriteQueue { get; }

    public Action NotifyDataReadyAction { get; }

    public bool Passcred() => Endpoint.Passcred();

    public TcpipError? GetLocalAddress(out Address addr) => Endpoint.GetLocalAddress(out addr);

    public SysErr? Send(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, Address from, out long n, out bool notify)
    {
        bool stream = Endpoint.Type().Value == Linux.SOCK_STREAM;
        return WriteQueue.Enqueue(ctx, data, c, from, discardEmpty: stream, truncate: stream, out n, out notify);
    }

    public void NotifyDataReady() => WriteQueue.ReaderWaiters.Notify(EventMask.ReadableEvents);

    public void NotifyStateChange()
    {
        WriteQueue.ReaderWaiters.Notify(EventMask.ReadableEvents | EventMask.EventRdHUp | EventMask.EventHUp);
        WriteQueue.WriterWaiters.Notify(EventMask.WritableEvents | EventMask.EventHUp);
    }

    public void CloseSend() => WriteQueue.Close();

    public bool IsSendClosed() => WriteQueue.IsClosed;

    public bool Writable() => WriteQueue.IsWritable();

    public Errno EventUpdate() => Errno.NOERRNO;

    public long SendQueuedSize() => WriteQueue.QueuedSize();

    public long SendMaxQueueSize() => WriteQueue.MaxQueueSize();

    public void Release(IContext ctx) => WriteQueue.DecRef(ctx);

    public void CloseUnread() => WriteQueue.CloseUnread();

    public long SetSendBufferSize(long v)
    {
        WriteQueue.SetMaxQueueSize(v);
        return v;
    }
}

/// <summary>The stack handler of Unix sockets; Unix sockets have no stack (Go stackHandler).</summary>
internal sealed class StackHandler : IStackHandler
{
    public static readonly StackHandler Instance = new();

    public TcpipError? Option(object option) => throw new InvalidOperationException("unimplemented");

    public TcpipError? TransportProtocolOption(TransportProtocolNumber proto, IGettableTransportProtocolOption option) =>
        throw new InvalidOperationException("unimplemented");
}

/// <summary>State and behavior shared by Unix socket endpoints (Go baseEndpoint).</summary>
public abstract partial class BaseEndpoint : DefaultSocketOptionsHandler, ISenderEndpoint
{
    internal const long MinimumBufferSize = 4 << 10;
    internal const long DefaultBufferSize = 208 << 10;
    internal const long MaxBufferSize = 4 << 20;

    private static readonly SendBufferSizeOption s_sendLimits = new() { Min = MinimumBufferSize, Default = DefaultBufferSize, Max = MaxBufferSize };
    private static readonly ReceiveBufferSizeOption s_receiveLimits = new() { Min = MinimumBufferSize, Default = DefaultBufferSize, Max = MaxBufferSize };

    private readonly HostLock _mu = new();
    private readonly HostLock _lastErrorMu = new();
    private readonly SocketOptions _ops = new();
    private TcpipError? _lastError;

    private protected BaseEndpoint(Queue waitQueue) => WaitQueue = waitQueue;

    /// <summary>The queue of waiters for this endpoint's events.</summary>
    public Queue WaitQueue { get; }

    private protected IReceiver? ReceiverField;
    private protected ISender? PeerField;
    private protected ByteString PathField;
    private protected bool SendShutdown;

    /// <summary>Takes the endpoint lock.</summary>
    public void Lock() => _mu.Enter();

    /// <summary>Releases the endpoint lock.</summary>
    public void Unlock() => _mu.Exit();

    /// <summary>Takes the endpoint lock as the second of two endpoint locks.</summary>
    public void NestedLock() => _mu.Enter();

    /// <summary>Releases a nested endpoint lock.</summary>
    public void NestedUnlock() => _mu.Exit();

    // Go: the ops.InitHandler call of NewConnectioned and of the afterLoad hooks.
    private protected void InitHandler() =>
        _ops.InitHandler(this, StackHandler.Instance, static _ => s_sendLimits, static _ => s_receiveLimits);

    private protected void InitOptions(long sendBufferSize)
    {
        InitHandler();
        _ops.SetSendBufferSize(sendBufferSize, notify: false);
        _ops.SetReceiveBufferSize(DefaultBufferSize, notify: false);
    }

    public virtual Errno EventRegister(Entry we)
    {
        WaitQueue.EventRegister(we);
        ISender? c;
        lock (_mu)
        {
            c = PeerField;
        }
        if (c is not null)
        {
            Errno err = c.EventUpdate();
            if (err != Errno.NOERRNO)
            {
                WaitQueue.EventUnregister(we);
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    public virtual void EventUnregister(Entry we)
    {
        WaitQueue.EventUnregister(we);
        ISender? c;
        lock (_mu)
        {
            c = PeerField;
        }
        c?.EventUpdate();
    }

    public bool Passcred() => _ops.GetPassCred();

    public bool ConnectedPasscred()
    {
        lock (_mu)
        {
            return PeerField is not null && PeerField.Passcred();
        }
    }

    /// <summary>Reports whether the endpoint is connected. Call with the lock held.</summary>
    public bool Connected() => ReceiverField is not null && PeerField is not null;

    public SysErr? RecvMsg(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out Action? notify)
    {
        output = default;
        notify = null;
        IReceiver? receiver;
        lock (_mu)
        {
            receiver = ReceiverField;
        }
        if (receiver is null)
        {
            return Syserr.ErrNotConnected;
        }
        SysErr? err = receiver.Recv(ctx, data, args, out RecvOutput o, out bool n);
        if (err is not null)
        {
            if ((err == SyserrNetstack.ErrClosedForReceive || err == Syserr.ErrWouldBlock) && LastError() is { } lastErr)
            {
                return SyserrNetstack.TranslateNetstackError(lastErr);
            }
            return err;
        }
        output = o;
        notify = n ? receiver.NotifyWriteSpaceAction : null;
        return null;
    }

    public virtual SysErr? SendMsg(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, IBoundEndpoint? to, out long n, out Action? notify)
    {
        n = 0;
        notify = null;
        _mu.Enter();
        if (!Connected())
        {
            _mu.Exit();
            return Syserr.ErrNotConnected;
        }
        if (to is not null)
        {
            _mu.Exit();
            return Syserr.ErrAlreadyConnected;
        }
        if (SendShutdown)
        {
            _mu.Exit();
            return SyserrNetstack.ErrClosedForSend;
        }
        ISender peer = PeerField!;
        SysErr? err = peer.Send(ctx, data, c, new Address(PathField), out n, out bool nt);
        _mu.Exit();
        notify = nt ? peer.NotifyDataReadyAction : null;
        return err;
    }

    public TcpipError? SetSockOpt(ISettableSocketOption opt) => null;

    public TcpipError? SetSockOptInt(SockOptInt opt, long v)
    {
        Log.Warningf($"Unsupported socket option: {(long)opt}");
        return null;
    }

    public TcpipError? GetSockOptInt(SockOptInt opt, out long v)
    {
        v = -1;
        switch (opt)
        {
            case SockOptInt.ReceiveQueueSizeOption:
            {
                long q;
                lock (_mu)
                {
                    if (!Connected())
                    {
                        return ErrNotConnected.Instance;
                    }
                    q = ReceiverField!.RecvQueuedSize();
                }
                if (q < 0)
                {
                    return ErrQueueSizeNotSupported.Instance;
                }
                v = q;
                return null;
            }
            case SockOptInt.SendQueueSizeOption:
            {
                long q;
                lock (_mu)
                {
                    if (!Connected())
                    {
                        return ErrNotConnected.Instance;
                    }
                    q = PeerField!.SendQueuedSize();
                }
                if (q < 0)
                {
                    return ErrQueueSizeNotSupported.Instance;
                }
                v = q;
                return null;
            }
            default:
                Log.Warningf($"Unsupported socket option: {(long)opt}");
                return ErrUnknownProtocolOption.Instance;
        }
    }

    public TcpipError? GetSockOpt(IGettableSocketOption opt)
    {
        Log.Warningf($"Unsupported socket option: {opt.GetType().Name}");
        return ErrUnknownProtocolOption.Instance;
    }

    public override TcpipError? LastError()
    {
        lock (_lastErrorMu)
        {
            TcpipError? err = _lastError;
            _lastError = null;
            return err;
        }
    }

    public override void UpdateLastError(TcpipError? err)
    {
        lock (_lastErrorMu)
        {
            _lastError = err;
        }
    }

    private protected bool HasLastError()
    {
        lock (_lastErrorMu)
        {
            return _lastError is not null;
        }
    }

    public SocketOptions SocketOptions() => _ops;

    public virtual SysErr? Shutdown(ShutdownFlags flags) => ShutdownCore(flags, closePeerRead: true);

    private protected SysErr? ShutdownCore(ShutdownFlags flags, bool closePeerRead)
    {
        _mu.Enter();
        if (!Connected())
        {
            _mu.Exit();
            return Syserr.ErrNotConnected;
        }
        IReceiver r = ReceiverField!;
        ISender c = PeerField!;
        bool shutdownRead = (flags & ShutdownFlags.ShutdownRead) != 0;
        bool shutdownWrite = (flags & ShutdownFlags.ShutdownWrite) != 0;
        if (shutdownRead)
        {
            r.CloseRecv();
        }
        if (shutdownWrite)
        {
            SendShutdown = true;
            if (c is IHostReadiness || closePeerRead)
            {
                c.CloseSend();
            }
        }
        _mu.Exit();
        if (shutdownRead)
        {
            r.NotifyStateChange();
        }
        if (shutdownWrite)
        {
            if (closePeerRead)
            {
                c.NotifyStateChange();
            }
            else
            {
                WaitQueue.Notify(EventMask.WritableEvents | EventMask.EventHUp);
            }
        }
        return null;
    }

    public TcpipError? GetLocalAddress(out Address addr)
    {
        lock (_mu)
        {
            addr = new Address(PathField);
        }
        return null;
    }

    public TcpipError? GetRemoteAddress(out Address addr)
    {
        ISender? c;
        lock (_mu)
        {
            c = PeerField;
        }
        if (c is not null)
        {
            return c.GetLocalAddress(out addr);
        }
        addr = default;
        return ErrNotConnected.Instance;
    }

    /// <summary>Releases bound-endpoint references; a no-op for socket endpoints.</summary>
    public void Release(IContext ctx)
    {
    }

    public abstract SockType Type();
}
