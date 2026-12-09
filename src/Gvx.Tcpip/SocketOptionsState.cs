// The saved fields of pkg/tcpip.SocketOptions (tcpip_state_autogen.go), for
// checkpoints: the sentry's state model reads and writes them through
// SocketOptions.SaveState and LoadState.

namespace Gvx.Tcpip;

/// <summary>
/// The saved fields of a <see cref="SocketOptions"/>, in Go field order.
/// Boolean options hold 0 or 1, as Go's atomicbitops.Uint32 does.
/// </summary>
public struct SocketOptionsState
{
    public uint BroadcastEnabled;
    public uint PassCredEnabled;
    public uint NoChecksumEnabled;
    public uint ReuseAddressEnabled;
    public uint ReusePortEnabled;
    public uint KeepAliveEnabled;
    public uint MulticastLoopEnabled;
    public uint ReceiveTOSEnabled;
    public uint ReceiveTTLEnabled;
    public uint ReceiveHopLimitEnabled;
    public uint ReceiveTClassEnabled;
    public uint ReceivePacketInfoEnabled;
    public uint ReceiveIPv6PacketInfoEnabled;
    public uint HdrIncludedEnabled;
    public uint V6OnlyEnabled;
    public uint QuickAckEnabled;
    public uint DelayOptionEnabled;
    public uint CorkOptionEnabled;
    public uint ReceiveOriginalDstAddress;
    public uint Ipv4RecvErrEnabled;
    public uint Ipv6RecvErrEnabled;

    /// <summary>The error queue, oldest first.</summary>
    public SockError[] ErrQueue;

    public int BindToDevice;
    public long SendBufferSize;
    public long ReceiveBufferSize;
    public int Rcvlowat;
    public uint ExperimentOptionValue;
    public uint Mark;
    public LingerOption Linger;
}

public sealed partial class SocketOptions
{
    /// <summary>The saved fields. The handlers are not saved: Go's afterLoad hooks set them again.</summary>
    public SocketOptionsState SaveState()
    {
        SockError[] errQueue;
        lock (_errQueueMu)
        {
            errQueue = [.. _errQueue];
        }
        LingerOption linger;
        lock (_mu)
        {
            linger = _linger;
        }
        return new SocketOptionsState
        {
            BroadcastEnabled = (uint)Volatile.Read(ref _broadcastEnabled),
            PassCredEnabled = (uint)Volatile.Read(ref _passCredEnabled),
            NoChecksumEnabled = (uint)Volatile.Read(ref _noChecksumEnabled),
            ReuseAddressEnabled = (uint)Volatile.Read(ref _reuseAddressEnabled),
            ReusePortEnabled = (uint)Volatile.Read(ref _reusePortEnabled),
            KeepAliveEnabled = (uint)Volatile.Read(ref _keepAliveEnabled),
            MulticastLoopEnabled = (uint)Volatile.Read(ref _multicastLoopEnabled),
            ReceiveTOSEnabled = (uint)Volatile.Read(ref _receiveTOSEnabled),
            ReceiveTTLEnabled = (uint)Volatile.Read(ref _receiveTTLEnabled),
            ReceiveHopLimitEnabled = (uint)Volatile.Read(ref _receiveHopLimitEnabled),
            ReceiveTClassEnabled = (uint)Volatile.Read(ref _receiveTClassEnabled),
            ReceivePacketInfoEnabled = (uint)Volatile.Read(ref _receivePacketInfoEnabled),
            ReceiveIPv6PacketInfoEnabled = (uint)Volatile.Read(ref _receiveIPv6PacketInfoEnabled),
            HdrIncludedEnabled = (uint)Volatile.Read(ref _hdrIncludedEnabled),
            V6OnlyEnabled = (uint)Volatile.Read(ref _v6OnlyEnabled),
            QuickAckEnabled = (uint)Volatile.Read(ref _quickAckEnabled),
            DelayOptionEnabled = (uint)Volatile.Read(ref _delayOptionEnabled),
            CorkOptionEnabled = (uint)Volatile.Read(ref _corkOptionEnabled),
            ReceiveOriginalDstAddress = (uint)Volatile.Read(ref _receiveOriginalDstAddress),
            Ipv4RecvErrEnabled = (uint)Volatile.Read(ref _ipv4RecvErrEnabled),
            Ipv6RecvErrEnabled = (uint)Volatile.Read(ref _ipv6RecvErrEnabled),
            ErrQueue = errQueue,
            BindToDevice = Volatile.Read(ref _bindToDevice),
            SendBufferSize = Volatile.Read(ref _sendBufferSize),
            ReceiveBufferSize = Volatile.Read(ref _receiveBufferSize),
            Rcvlowat = Volatile.Read(ref _rcvlowat),
            ExperimentOptionValue = Volatile.Read(ref _experimentOptionValue),
            Mark = Volatile.Read(ref _mark),
            Linger = linger,
        };
    }

    /// <summary>Restores the saved fields. Call InitHandler as well, as Go's afterLoad hooks do.</summary>
    public void LoadState(in SocketOptionsState st)
    {
        _broadcastEnabled = (int)st.BroadcastEnabled;
        _passCredEnabled = (int)st.PassCredEnabled;
        _noChecksumEnabled = (int)st.NoChecksumEnabled;
        _reuseAddressEnabled = (int)st.ReuseAddressEnabled;
        _reusePortEnabled = (int)st.ReusePortEnabled;
        _keepAliveEnabled = (int)st.KeepAliveEnabled;
        _multicastLoopEnabled = (int)st.MulticastLoopEnabled;
        _receiveTOSEnabled = (int)st.ReceiveTOSEnabled;
        _receiveTTLEnabled = (int)st.ReceiveTTLEnabled;
        _receiveHopLimitEnabled = (int)st.ReceiveHopLimitEnabled;
        _receiveTClassEnabled = (int)st.ReceiveTClassEnabled;
        _receivePacketInfoEnabled = (int)st.ReceivePacketInfoEnabled;
        _receiveIPv6PacketInfoEnabled = (int)st.ReceiveIPv6PacketInfoEnabled;
        _hdrIncludedEnabled = (int)st.HdrIncludedEnabled;
        _v6OnlyEnabled = (int)st.V6OnlyEnabled;
        _quickAckEnabled = (int)st.QuickAckEnabled;
        _delayOptionEnabled = (int)st.DelayOptionEnabled;
        _corkOptionEnabled = (int)st.CorkOptionEnabled;
        _receiveOriginalDstAddress = (int)st.ReceiveOriginalDstAddress;
        _ipv4RecvErrEnabled = (int)st.Ipv4RecvErrEnabled;
        _ipv6RecvErrEnabled = (int)st.Ipv6RecvErrEnabled;
        lock (_errQueueMu)
        {
            _errQueue.Clear();
            foreach (SockError e in st.ErrQueue ?? [])
            {
                _errQueue.Enqueue(e);
            }
        }
        _bindToDevice = st.BindToDevice;
        _sendBufferSize = st.SendBufferSize;
        _receiveBufferSize = st.ReceiveBufferSize;
        _rcvlowat = st.Rcvlowat;
        _experimentOptionValue = st.ExperimentOptionValue;
        _mark = st.Mark;
        lock (_mu)
        {
            _linger = st.Linger;
        }
    }
}
