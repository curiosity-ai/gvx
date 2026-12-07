// Port of pkg/tcpip/socketops.go.
//
// Pending: SockError.Payload and the payload argument of QueueLocalErr hold a
// *buffer.View in Go; they return when pkg/buffer is ported. The intrusive
// sockErrorList becomes a Queue, which keeps the same FIFO order.

using System.Threading;

namespace Gvx.Tcpip;

/// <summary>Endpoint callbacks for socket level options (tcpip.SocketOptionsHandler).</summary>
public interface ISocketOptionsHandler
{
    /// <summary>Invoked when SO_REUSEADDR is set.</summary>
    void OnReuseAddressSet(bool v);

    /// <summary>Invoked when SO_REUSEPORT is set.</summary>
    void OnReusePortSet(bool v);

    /// <summary>Invoked when SO_KEEPALIVE is set.</summary>
    void OnKeepAliveSet(bool v);

    /// <summary>Invoked when TCP_NODELAY is set; v is the inverse of TCP_NODELAY.</summary>
    void OnDelayOptionSet(bool v);

    /// <summary>Invoked when TCP_CORK is set.</summary>
    void OnCorkOptionSet(bool v);

    /// <summary>Invoked when TCP_QUICKACK is set.</summary>
    void OnQuickAckSet(bool v);

    /// <summary>Invoked when SO_ERROR is read.</summary>
    Error? LastError();

    /// <summary>Updates the endpoint specific last error.</summary>
    void UpdateLastError(Error? err);

    /// <summary>Reports whether the NIC is valid for SO_BINDTODEVICE.</summary>
    bool HasNIC(int v);

    /// <summary>Invoked when the send buffer size changes; returns the size actually set.</summary>
    long OnSetSendBufferSize(long v);

    /// <summary>Invoked by SO_RCVBUF and SO_RCVBUFFORCE; may return a callback to run after the update.</summary>
    long OnSetReceiveBufferSize(long v, long oldSz, out Action? postSet);

    /// <summary>Notifies writers after the send buffer size changes.</summary>
    void WakeupWriters();

    /// <summary>Reports whether the socket is a listening TCP socket.</summary>
    bool GetAcceptConn();
}

/// <summary>No-op handler implementations (tcpip.DefaultSocketOptionsHandler). Derive and override.</summary>
public class DefaultSocketOptionsHandler : ISocketOptionsHandler
{
    public virtual void OnReuseAddressSet(bool v)
    {
    }

    public virtual void OnReusePortSet(bool v)
    {
    }

    public virtual void OnKeepAliveSet(bool v)
    {
    }

    public virtual void OnDelayOptionSet(bool v)
    {
    }

    public virtual void OnCorkOptionSet(bool v)
    {
    }

    public virtual void OnQuickAckSet(bool v)
    {
    }

    public virtual Error? LastError() => null;

    public virtual void UpdateLastError(Error? err)
    {
    }

    public virtual bool HasNIC(int v) => false;

    public virtual long OnSetSendBufferSize(long v) => v;

    public virtual void WakeupWriters()
    {
    }

    public virtual long OnSetReceiveBufferSize(long v, long oldSz, out Action? postSet)
    {
        postSet = null;
        return v;
    }

    public virtual bool GetAcceptConn() => false;
}

/// <summary>Access to stack options (tcpip.StackHandler).</summary>
public interface IStackHandler
{
    /// <summary>Retrieves a stack wide option.</summary>
    Error? Option(object option);

    /// <summary>Retrieves a transport protocol option.</summary>
    Error? TransportProtocolOption(TransportProtocolNumber proto, IGettableTransportProtocolOption option);
}

/// <summary>tcpip.GetSendBufferLimits.</summary>
public delegate SendBufferSizeOption GetSendBufferLimits(IStackHandler so);

/// <summary>tcpip.GetReceiveBufferLimits.</summary>
public delegate ReceiveBufferSizeOption GetReceiveBufferLimits(IStackHandler so);

/// <summary>Stack buffer limit helpers.</summary>
public static partial class Tcpip
{
    /// <summary>GetStackSendBufferLimits: the default, min and max send buffer sizes. Throws (Go panics) on error.</summary>
    public static SendBufferSizeOption GetStackSendBufferLimits(IStackHandler so)
    {
        var ss = new SendBufferSizeOption();
        Error? err = so.Option(ss);
        return err is null ? ss : throw new InvalidOperationException($"s.Option({ss}) = {err}");
    }

    /// <summary>GetStackReceiveBufferLimits: the default, min and max receive buffer sizes. Throws (Go panics) on error.</summary>
    public static ReceiveBufferSizeOption GetStackReceiveBufferLimits(IStackHandler so)
    {
        var ss = new ReceiveBufferSizeOption();
        Error? err = so.Option(ss);
        return err is null ? ss : throw new InvalidOperationException($"s.Option({ss}) = {err}");
    }
}

/// <summary>The origin of a socket error.</summary>
public enum SockErrOrigin : byte
{
    /// <summary>An unknown error origin.</summary>
    SockExtErrorOriginNone = 0,

    /// <summary>A local error.</summary>
    SockExtErrorOriginLocal,

    /// <summary>An IPv4 ICMP error.</summary>
    SockExtErrorOriginICMP,

    /// <summary>An IPv6 ICMP error.</summary>
    SockExtErrorOriginICMP6,
}

/// <summary>Methods of SockErrOrigin.</summary>
public static class SockErrOriginExtensions
{
    /// <summary>Reports whether the error came from an ICMP error.</summary>
    public static bool IsICMPErr(this SockErrOrigin origin) =>
        origin is SockErrOrigin.SockExtErrorOriginICMP or SockErrOrigin.SockExtErrorOriginICMP6;
}

/// <summary>The cause of a socket error (tcpip.SockErrorCause).</summary>
public interface ISockErrorCause
{
    SockErrOrigin Origin();

    byte Type();

    byte Code();

    uint Info();
}

/// <summary>A socket error that originated from the local host.</summary>
public sealed class LocalSockError(uint info) : ISockErrorCause
{
    public SockErrOrigin Origin() => SockErrOrigin.SockExtErrorOriginLocal;

    public byte Type() => 0;

    public byte Code() => 0;

    public uint Info() => info;
}

/// <summary>An entry in the per-socket error queue (tcpip.SockError). Payload is pending pkg/buffer.</summary>
public sealed class SockError
{
    /// <summary>The error caused by the errant packet.</summary>
    public Error? Err;

    /// <summary>The detailed cause of the error.</summary>
    public ISockErrorCause? Cause;

    /// <summary>The original destination address of the errant packet.</summary>
    public FullAddress Dst;

    /// <summary>The original sender address of the errant packet.</summary>
    public FullAddress Offender;

    /// <summary>The network protocol used to transmit the packet.</summary>
    public NetworkProtocolNumber NetProto;
}

/// <summary>SOL_SOCKET, SOL_IP, SOL_IPV6 and SOL_TCP option values (tcpip.SocketOptions).</summary>
public sealed class SocketOptions
{
    private ISocketOptionsHandler _handler = null!;
    private IStackHandler _stackHandler = null!;
    private GetSendBufferLimits _getSendBufferLimits = null!;
    private GetReceiveBufferLimits _getReceiveBufferLimits = null!;

    private int _broadcastEnabled;
    private int _passCredEnabled;
    private int _noChecksumEnabled;
    private int _reuseAddressEnabled;
    private int _reusePortEnabled;
    private int _keepAliveEnabled;
    private int _multicastLoopEnabled;
    private int _receiveTOSEnabled;
    private int _receiveTTLEnabled;
    private int _receiveHopLimitEnabled;
    private int _receiveTClassEnabled;
    private int _receivePacketInfoEnabled;
    private int _receiveIPv6PacketInfoEnabled;
    private int _hdrIncludedEnabled;
    private int _v6OnlyEnabled;
    private int _quickAckEnabled;
    private int _delayOptionEnabled;
    private int _corkOptionEnabled;
    private int _receiveOriginalDstAddress;
    private int _ipv4RecvErrEnabled;
    private int _ipv6RecvErrEnabled;

    private readonly Lock _errQueueMu = new();
    private readonly Queue<SockError> _errQueue = new();

    private int _bindToDevice;
    private long _sendBufferSize;
    private long _receiveBufferSize;
    private int _rcvlowat;
    private uint _experimentOptionValue;
    private uint _mark;

    private readonly Lock _mu = new();
    private LingerOption _linger;

    /// <summary>Initializes the handlers. Call before any other method.</summary>
    public void InitHandler(ISocketOptionsHandler handler, IStackHandler stack, GetSendBufferLimits getSendBufferLimits, GetReceiveBufferLimits getReceiveBufferLimits)
    {
        _handler = handler;
        _stackHandler = stack;
        _getSendBufferLimits = getSendBufferLimits;
        _getReceiveBufferLimits = getReceiveBufferLimits;
    }

    private static bool Load(ref int f) => Volatile.Read(ref f) != 0;

    private static void Store(ref int f, bool v) => Volatile.Write(ref f, v ? 1 : 0);

    /// <summary>Sets the last error for a socket.</summary>
    public void SetLastError(Error? err) => _handler.UpdateLastError(err);

    public bool GetBroadcast() => Load(ref _broadcastEnabled);

    public void SetBroadcast(bool v) => Store(ref _broadcastEnabled, v);

    public bool GetPassCred() => Load(ref _passCredEnabled);

    public void SetPassCred(bool v) => Store(ref _passCredEnabled, v);

    public bool GetNoChecksum() => Load(ref _noChecksumEnabled);

    public void SetNoChecksum(bool v) => Store(ref _noChecksumEnabled, v);

    public bool GetReuseAddress() => Load(ref _reuseAddressEnabled);

    public void SetReuseAddress(bool v)
    {
        Store(ref _reuseAddressEnabled, v);
        _handler.OnReuseAddressSet(v);
    }

    public bool GetReusePort() => Load(ref _reusePortEnabled);

    public void SetReusePort(bool v)
    {
        Store(ref _reusePortEnabled, v);
        _handler.OnReusePortSet(v);
    }

    public bool GetKeepAlive() => Load(ref _keepAliveEnabled);

    public void SetKeepAlive(bool v)
    {
        Store(ref _keepAliveEnabled, v);
        _handler.OnKeepAliveSet(v);
    }

    public bool GetMulticastLoop() => Load(ref _multicastLoopEnabled);

    public void SetMulticastLoop(bool v) => Store(ref _multicastLoopEnabled, v);

    public bool GetReceiveTOS() => Load(ref _receiveTOSEnabled);

    public void SetReceiveTOS(bool v) => Store(ref _receiveTOSEnabled, v);

    public bool GetReceiveTTL() => Load(ref _receiveTTLEnabled);

    public void SetReceiveTTL(bool v) => Store(ref _receiveTTLEnabled, v);

    public bool GetReceiveHopLimit() => Load(ref _receiveHopLimitEnabled);

    public void SetReceiveHopLimit(bool v) => Store(ref _receiveHopLimitEnabled, v);

    public bool GetReceiveTClass() => Load(ref _receiveTClassEnabled);

    public void SetReceiveTClass(bool v) => Store(ref _receiveTClassEnabled, v);

    public bool GetReceivePacketInfo() => Load(ref _receivePacketInfoEnabled);

    public void SetReceivePacketInfo(bool v) => Store(ref _receivePacketInfoEnabled, v);

    public bool GetIPv6ReceivePacketInfo() => Load(ref _receiveIPv6PacketInfoEnabled);

    public void SetIPv6ReceivePacketInfo(bool v) => Store(ref _receiveIPv6PacketInfoEnabled, v);

    public bool GetHeaderIncluded() => Load(ref _hdrIncludedEnabled);

    public void SetHeaderIncluded(bool v) => Store(ref _hdrIncludedEnabled, v);

    public bool GetV6Only() => Load(ref _v6OnlyEnabled);

    /// <summary>Sets IPV6_V6ONLY. The backing endpoint must be in its initial state.</summary>
    public void SetV6Only(bool v) => Store(ref _v6OnlyEnabled, v);

    public bool GetQuickAck() => Load(ref _quickAckEnabled);

    public void SetQuickAck(bool v)
    {
        Store(ref _quickAckEnabled, v);
        _handler.OnQuickAckSet(v);
    }

    public bool GetDelayOption() => Load(ref _delayOptionEnabled);

    public void SetDelayOption(bool v)
    {
        Store(ref _delayOptionEnabled, v);
        _handler.OnDelayOptionSet(v);
    }

    /// <summary>Sets the delay option without notifying the endpoint (only for unconnected endpoints).</summary>
    public void SetDelayOptionNoNotify(bool v) => Store(ref _delayOptionEnabled, v);

    public bool GetCorkOption() => Load(ref _corkOptionEnabled);

    public void SetCorkOption(bool v)
    {
        Store(ref _corkOptionEnabled, v);
        _handler.OnCorkOptionSet(v);
    }

    public bool GetReceiveOriginalDstAddress() => Load(ref _receiveOriginalDstAddress);

    public void SetReceiveOriginalDstAddress(bool v) => Store(ref _receiveOriginalDstAddress, v);

    public bool GetIPv4RecvError() => Load(ref _ipv4RecvErrEnabled);

    public void SetIPv4RecvError(bool v)
    {
        Store(ref _ipv4RecvErrEnabled, v);
        if (!v)
        {
            PruneErrQueue();
        }
    }

    public bool GetIPv6RecvError() => Load(ref _ipv6RecvErrEnabled);

    public void SetIPv6RecvError(bool v)
    {
        Store(ref _ipv6RecvErrEnabled, v);
        if (!v)
        {
            PruneErrQueue();
        }
    }

    public Error? GetLastError() => _handler.LastError();

    /// <summary>SO_OOBINLINE is always on.</summary>
    public bool GetOutOfBandInline() => true;

    /// <summary>Disabling SO_OOBINLINE is not supported; the call is ignored.</summary>
    public void SetOutOfBandInline(bool v)
    {
    }

    public LingerOption GetLinger()
    {
        lock (_mu)
        {
            return _linger;
        }
    }

    public void SetLinger(LingerOption linger)
    {
        lock (_mu)
        {
            _linger = linger;
        }
    }

    public ushort GetExperimentOptionValue() => (ushort)Volatile.Read(ref _experimentOptionValue);

    public void SetExperimentOptionValue(ushort v) => Volatile.Write(ref _experimentOptionValue, v);

    private void PruneErrQueue()
    {
        lock (_errQueueMu)
        {
            _errQueue.Clear();
        }
    }

    /// <summary>Dequeues the front of the error queue, or returns null if it is empty.</summary>
    public SockError? DequeueErr()
    {
        lock (_errQueueMu)
        {
            return _errQueue.TryDequeue(out SockError? e) ? e : null;
        }
    }

    /// <summary>Returns the front of the error queue, or null if it is empty.</summary>
    public SockError? PeekErr()
    {
        lock (_errQueueMu)
        {
            return _errQueue.TryPeek(out SockError? e) ? e : null;
        }
    }

    /// <summary>Appends err to the error queue.</summary>
    public void QueueErr(SockError err)
    {
        lock (_errQueueMu)
        {
            _errQueue.Enqueue(err);
        }
    }

    /// <summary>Queues a local error. The Go payload argument is pending pkg/buffer.</summary>
    public void QueueLocalErr(Error err, NetworkProtocolNumber net, uint info, FullAddress dst) =>
        QueueErr(new SockError { Err = err, Cause = new LocalSockError(info), Dst = dst, NetProto = net });

    public int GetBindToDevice() => Volatile.Read(ref _bindToDevice);

    /// <summary>Binds the socket to a device; zero removes the binding.</summary>
    public Error? SetBindToDevice(int bindToDevice)
    {
        if (bindToDevice != 0 && !_handler.HasNIC(bindToDevice))
        {
            return ErrUnknownDevice.Instance;
        }
        Volatile.Write(ref _bindToDevice, bindToDevice);
        return null;
    }

    public long GetSendBufferSize() => Volatile.Read(ref _sendBufferSize);

    /// <summary>The [min, max) range of allowable send buffer sizes.</summary>
    public (long Min, long Max) SendBufferLimits()
    {
        SendBufferSizeOption limits = _getSendBufferLimits(_stackHandler);
        return (limits.Min, limits.Max);
    }

    /// <summary>Sets the send buffer size, notifying the handler if notify is set.</summary>
    public void SetSendBufferSize(long sendBufferSize, bool notify)
    {
        if (notify)
        {
            sendBufferSize = _handler.OnSetSendBufferSize(sendBufferSize);
        }
        Volatile.Write(ref _sendBufferSize, sendBufferSize);
        if (notify)
        {
            _handler.WakeupWriters();
        }
    }

    public long GetReceiveBufferSize() => Volatile.Read(ref _receiveBufferSize);

    /// <summary>The [min, max) range of allowable receive buffer sizes.</summary>
    public (long Min, long Max) ReceiveBufferLimits()
    {
        ReceiveBufferSizeOption limits = _getReceiveBufferLimits(_stackHandler);
        return (limits.Min, limits.Max);
    }

    /// <summary>Sets the receive buffer size, notifying the handler if notify is set.</summary>
    public void SetReceiveBufferSize(long receiveBufferSize, bool notify)
    {
        Action? postSet = null;
        if (notify)
        {
            long oldSz = Volatile.Read(ref _receiveBufferSize);
            receiveBufferSize = _handler.OnSetReceiveBufferSize(receiveBufferSize, oldSz, out postSet);
        }
        Volatile.Write(ref _receiveBufferSize, receiveBufferSize);
        postSet?.Invoke();
    }

    /// <summary>Returns 1, the default, until SO_RCVLOWAT is fully supported (as in Go).</summary>
    public int GetRcvlowat() => 1;

    public Error? SetRcvlowat(int rcvlowat)
    {
        Volatile.Write(ref _rcvlowat, rcvlowat);
        return null;
    }

    public bool GetAcceptConn() => _handler.GetAcceptConn();

    public uint GetMark() => Volatile.Read(ref _mark);

    public void SetMark(uint v) => Volatile.Write(ref _mark, v);
}
