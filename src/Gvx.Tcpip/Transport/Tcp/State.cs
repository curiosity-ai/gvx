// Port of pkg/tcpip/transport/tcp/state.go, the EndpointState type and the
// Stats types of endpoint.go.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Time;
using TSOffset = Gvx.Tcpip.Internal.Tcp.TSOffset;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>Receives a snapshot of an endpoint after each handled segment (TCPProbeFunc).</summary>
public delegate void TCPProbeFunc(TCPEndpointState s);

/// <summary>The CUBIC congestion control state (TCPCubicState).</summary>
public struct TCPCubicState
{
    public double WLastMax;
    public double WMax;
    public MonotonicTime T;
    public Duration TimeSinceLastCongestion;
    public double C;
    public double K;
    public double Beta;
    public double WC;
    public double WEst;
    public Value EndSeq;
    public Duration CurrRTT;
    public Duration LastRTT;
    public ulong SampleCount;
    public MonotonicTime LastAck;
    public MonotonicTime RoundStart;
}

/// <summary>The RACK loss detection state (TCPRACKState).</summary>
public struct TCPRACKState
{
    public MonotonicTime XmitTime;
    public Value EndSequence;
    public Value FACK;
    public Duration RTT;
    public bool Reord;
    public bool DSACKSeen;
    public Duration ReoWnd;
    public byte ReoWndIncr;
    public sbyte ReoWndPersist;
    public Value RTTSeq;
}

/// <summary>The four-tuple of an endpoint (TCPEndpointID).</summary>
public struct TCPEndpointID
{
    public ushort LocalPort;
    public Address LocalAddress;
    public ushort RemotePort;
    public Address RemoteAddress;
}

/// <summary>The fast recovery state of a sender (TCPFastRecoveryState).</summary>
public struct TCPFastRecoveryState
{
    public bool Active;
    public Value First;
    public Value Last;
    public long MaxCwnd;
    public Value HighRxt;
    public Value RescueRxt;
}

/// <summary>The receiver state (TCPReceiverState).</summary>
public struct TCPReceiverState
{
    public Value RcvNxt;
    public Value RcvAcc;
    public byte RcvWndScale;
    public long PendingBufUsed;
}

/// <summary>The round-trip time estimate (TCPRTTState).</summary>
public struct TCPRTTState
{
    public Duration SRTT;
    public Duration RTTVar;
    public bool SRTTInited;
}

/// <summary>The sender state (TCPSenderState).</summary>
public struct TCPSenderState
{
    public MonotonicTime LastSendTime;
    public long DupAckCount;
    public long SndCwnd;
    public long Ssthresh;
    public long SndCAAckCount;
    public long Outstanding;
    public long SackedOut;
    public Size SndWnd;
    public Value SndUna;
    public Value SndNxt;
    public Value RTTMeasureSeqNum;
    public MonotonicTime RTTMeasureTime;
    public bool Closed;
    public Duration RTO;
    public TCPRTTState RTTState;
    public long MaxPayloadSize;
    public byte SndWndScale;
    public Value MaxSentAck;
    public TCPFastRecoveryState FastRecovery;
    public TCPCubicState Cubic;
    public TCPRACKState RACKState;
    public uint RetransmitTS;
    public bool SpuriousRecovery;
}

/// <summary>The SACK state of an endpoint (TCPSACKInfo).</summary>
public struct TCPSACKInfo
{
    public SACKBlock[]? Blocks;
    public SACKBlock[]? ReceivedBlocks;
    public Value MaxSACKED;
}

/// <summary>The receive buffer auto-tuning state (RcvBufAutoTuneParams).</summary>
public struct RcvBufAutoTuneParams
{
    public MonotonicTime MeasureTime;
    public long CopiedBytes;
    public long PrevCopiedBytes;
    public long RcvBufSize;
    public Duration RTT;
    public Duration RTTVar;
    public Value RTTMeasureSeqNumber;
    public MonotonicTime RTTMeasureTime;
    public bool Disabled;
}

/// <summary>The receive buffer state (TCPRcvBufState).</summary>
public struct TCPRcvBufState
{
    public long RcvBufUsed;
    public RcvBufAutoTuneParams RcvAutoParams;
    public bool RcvClosed;
}

/// <summary>The send buffer state (TCPSndBufState).</summary>
public struct TCPSndBufState
{
    public long SndBufSize;
    public long SndBufUsed;
    public bool SndClosed;
    public long PacketTooBigCount;
    public long SndMTU;
    public uint AutoTuneSndBufDisabled;
}

/// <summary>The state an endpoint shares with its snapshot (TCPEndpointStateInner).</summary>
public struct TCPEndpointStateInner
{
    public TSOffset TSOffset;
    public bool SACKPermitted;
    public bool SendTSOk;
    public uint RecentTS;
}

/// <summary>A snapshot of an endpoint (TCPEndpointState).</summary>
public sealed class TCPEndpointState
{
    public TCPEndpointStateInner Inner;
    public TCPEndpointID ID;
    public MonotonicTime SegTime;
    public TCPRcvBufState RcvBufState;
    public TCPSndBufState SndBufState;
    public TCPSACKInfo SACK;
    public TCPReceiverState Receiver;
    public TCPSenderState Sender;
}

/// <summary>The TCP states (EndpointState), numbered as Linux numbers them.</summary>
public enum EndpointState : byte
{
    StateEstablished = 1,
    StateSynSent,
    StateSynRecv,
    StateFinWait1,
    StateFinWait2,
    StateTimeWait,
    StateClose,
    StateCloseWait,
    StateLastAck,
    StateListen,
    StateClosing,

    /// <summary>The endpoint was created; an internal state.</summary>
    StateInitial,

    /// <summary>The endpoint is bound; an internal state.</summary>
    StateBound,

    /// <summary>Connect was called but the SYN was not sent; an internal state.</summary>
    StateConnecting,

    /// <summary>The endpoint failed; an internal state.</summary>
    StateError,
}

/// <summary>The predicates of EndpointState.</summary>
public static class EndpointStateExtensions
{
    /// <summary>Reports whether the endpoint is connected (connected).</summary>
    public static bool Connected(this EndpointState s) => s switch
    {
        EndpointState.StateEstablished or EndpointState.StateFinWait1 or EndpointState.StateFinWait2 or EndpointState.StateTimeWait
            or EndpointState.StateCloseWait or EndpointState.StateLastAck or EndpointState.StateClosing => true,
        _ => false,
    };

    /// <summary>Reports whether the endpoint is connecting (connecting).</summary>
    public static bool Connecting(this EndpointState s) =>
        s is EndpointState.StateConnecting or EndpointState.StateSynSent or EndpointState.StateSynRecv;

    /// <summary>Reports whether the state is internal (internal).</summary>
    public static bool Internal(this EndpointState s) =>
        s is EndpointState.StateInitial or EndpointState.StateBound or EndpointState.StateConnecting or EndpointState.StateError;

    /// <summary>Reports whether the endpoint is in a handshake (handshake).</summary>
    public static bool Handshake(this EndpointState s) => s is EndpointState.StateSynSent or EndpointState.StateSynRecv;

    /// <summary>Reports whether the endpoint is closed (closed).</summary>
    public static bool Closed(this EndpointState s) => s is EndpointState.StateClose or EndpointState.StateError;

    /// <summary>The Linux-style name of the state (String).</summary>
    public static string String(this EndpointState s) => s switch
    {
        EndpointState.StateInitial => "INITIAL",
        EndpointState.StateBound => "BOUND",
        EndpointState.StateConnecting => "CONNECTING",
        EndpointState.StateError => "ERROR",
        EndpointState.StateEstablished => "ESTABLISHED",
        EndpointState.StateSynSent => "SYN-SENT",
        EndpointState.StateSynRecv => "SYN-RCVD",
        EndpointState.StateFinWait1 => "FIN-WAIT1",
        EndpointState.StateFinWait2 => "FIN-WAIT2",
        EndpointState.StateTimeWait => "TIME-WAIT",
        EndpointState.StateClose => "CLOSED",
        EndpointState.StateCloseWait => "CLOSE-WAIT",
        EndpointState.StateLastAck => "LAST-ACK",
        EndpointState.StateListen => "LISTEN",
        EndpointState.StateClosing => "CLOSING",
        _ => throw new InvalidOperationException("unreachable"),
    };
}

/// <summary>Segment receive errors of an endpoint (tcp.ReceiveErrors, which embeds tcpip.ReceiveErrors).</summary>
public sealed class ReceiveErrors
{
    /// <summary>The embedded tcpip.ReceiveErrors.</summary>
    public readonly Gvx.Tcpip.ReceiveErrors Base = new();
    public readonly StatCounter SegmentQueueDropped = new();
    public readonly StatCounter ChecksumErrors = new();
    public readonly StatCounter ListenOverflowSynDrop = new();
    public readonly StatCounter ListenOverflowAckDrop = new();
    public readonly StatCounter ZeroRcvWindowState = new();
    public readonly StatCounter WantZeroRcvWindow = new();
}

/// <summary>Segment send errors of an endpoint (tcp.SendErrors, which embeds tcpip.SendErrors).</summary>
public sealed class SendErrors
{
    /// <summary>The embedded tcpip.SendErrors.</summary>
    public readonly Gvx.Tcpip.SendErrors Base = new();
    public readonly StatCounter SegmentSendToNetworkFailed = new();
    public readonly StatCounter SynSendToNetworkFailed = new();
    public readonly StatCounter Retransmits = new();
    public readonly StatCounter FastRetransmit = new();
    public readonly StatCounter Timeouts = new();
}

/// <summary>The counters of a TCP endpoint (tcp.Stats).</summary>
public sealed class Stats : IEndpointStats
{
    public readonly StatCounter SegmentsReceived = new();
    public readonly StatCounter SegmentsSent = new();
    public readonly StatCounter FailedConnectionAttempts = new();
    public readonly ReceiveErrors ReceiveErrors = new();
    public readonly ReadErrors ReadErrors = new();
    public readonly SendErrors SendErrors = new();
    public readonly WriteErrors WriteErrors = new();

    /// <summary>Marks the type as endpoint stats.</summary>
    public void IsEndpointStats()
    {
    }
}
