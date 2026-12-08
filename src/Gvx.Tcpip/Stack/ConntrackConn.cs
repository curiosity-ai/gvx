// Port of the connection type of pkg/tcpip/stack/conntrack.go
// (conn, FillConnTrackInfo, finalize), conntrack_xplat.go (extState,
// snapshots, expiry, the ctnetlink Stack API, and connection marks),
// conntrack_proto_xplat.go (the Linux TCP, UDP, and ICMP timeout state
// machines), and conntrack_limits_xplat.go (timeouts and nf_conntrack_max).

using System.Runtime.CompilerServices;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Transport.Tcpconntrack;
using Gvx.Time;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>What one direction of a TCP connection has shown the tracker (stack.tcpSeen).</summary>
internal struct TcpSeen
{
    internal uint End;
    internal bool Init;
    internal bool Unacked;
    internal uint MaxAck;
    internal bool AckSet;
}

[InlineArray(2)]
internal struct TcpSeenPair
{
    private TcpSeen _e0;
}

/// <summary>The Linux view of the state of a TCP connection (stack.tcpTrack).</summary>
internal struct TcpTrack
{
    internal byte State;
    internal bool SimultaneousOpen;
    internal bool PickedUp;
    internal TcpSeenPair Seen;
    internal byte Retrans;
    internal byte LastDir;
    internal uint LastSeq;
    internal uint LastAck;
    internal uint LastEnd;
    internal ushort LastWin;
}

/// <summary>The state that selects the timeout of a connection (stack.connProto).</summary>
internal struct ConnProto
{
    internal TcpTrack Tcp;
    internal bool Assured;
    internal MonotonicTime StreamAt;
}

/// <summary>The timeout and protocol state of a connection (stack.extState).</summary>
internal struct ExtState
{
    internal Duration Timeout;
    internal bool Dying;
    internal ConnProto Proto;
}

/// <summary>Connection tracking information of a packet (stack.ConnTrackInfo).</summary>
public struct ConnTrackInfo
{
    public ConnTrackState State;
    public ConnTrackDirection Direction;
    public Address SrcAddr;
    public Address DstAddr;
    public ushort SrcPort;
    public ushort DstPort;
    public NetworkProtocolNumber NetProto;
    public TransportProtocolNumber TransProto;
    public Duration Expiration;
    public uint PseudoID;
    public ulong Bytes;
    public ulong Packets;
}

/// <summary>Options of FillConnTrackInfo (stack.ConnTrackInfoOpts).</summary>
public struct ConnTrackInfoOpts
{
    public bool FillState;
    public bool UseReplyDir;
    public bool FillPseudoID;
    public bool FillExpiration;
}

/// <summary>A tracked connection (stack.conn).</summary>
internal sealed partial class Conn
{
    internal readonly ConnTrack Ct;

    /// <summary>The tuple of the original direction; immutable.</summary>
    internal readonly ConnTuple Original;

    /// <summary>The tuple of the reply direction; NAT rewrites it before finalize.</summary>
    internal readonly ConnTuple Reply;

    // finalizeOnce: OnceLock serializes, OnceDone records the first run.
    internal readonly Lock OnceLock = new();
    internal bool OnceDone;
    private uint _finalizeResult;

    // Mu guards SourceManip and DestinationManip.
    internal RWMutex Mu;
    internal ManipType SourceManip;
    internal ManipType DestinationManip;

    // StateMu guards Tcb, LastUsed, ReplySeen, and Ext.
    internal RWMutex StateMu;
    internal TCB Tcb;
    internal MonotonicTime LastUsed;
    internal bool ReplySeen;
    internal ExtState Ext;

    // connAtomics: Released becomes 1 when the table gives back the place.
    internal int Released;
    internal uint MarkValue;

    internal Conn(ConnTrack ct, in TupleID tid, MonotonicTime now, ExtState ext)
    {
        Ct = ct;
        Original = new ConnTuple(this, reply: false) { TupleID = tid };
        Reply = new ConnTuple(this, reply: true) { TupleID = tid.Reply() };
        LastUsed = now;
        Ext = ext;
    }

    internal FinalizeResult GetFinalizeResult() => (FinalizeResult)Volatile.Read(ref _finalizeResult);

    internal void SetFinalizeResult(FinalizeResult r) => Volatile.Write(ref _finalizeResult, (uint)r);

    /// <summary>Reports whether the connection expired at now (timedOut, timedOutAt).</summary>
    internal bool TimedOut(MonotonicTime now)
    {
        StateMu.RLock();
        bool r = Ext.Dying || !now.Before(LastUsed.Add(Ext.Timeout));
        StateMu.RUnlock();
        return r;
    }

    /// <summary>The time until the connection expires, or 0 after expiry (expiresIn, remainingTime).</summary>
    internal Duration ExpiresIn()
    {
        StateMu.RLock();
        MonotonicTime expires = LastUsed.Add(Ext.Timeout);
        bool dying = Ext.Dying;
        StateMu.RUnlock();
        Duration left = expires.Sub(Ct.Clock.NowMonotonic());
        if (dying || left.Nanoseconds() < 0)
        {
            return default;
        }
        return left;
    }

    /// <summary>
    /// Attempts to finalize the connection and reports whether it succeeded
    /// (finalize). Concurrent callers wait for the one that does the work.
    /// </summary>
    internal bool Finalize()
    {
        if (!Volatile.Read(ref OnceDone))
        {
            lock (OnceLock)
            {
                if (!OnceDone)
                {
                    try
                    {
                        if (GetFinalizeResult() == 0)
                        {
                            SetFinalizeResult(Ct.Finalize(this));
                        }
                    }
                    finally
                    {
                        Volatile.Write(ref OnceDone, true);
                    }
                }
            }
        }

        FinalizeResult res = GetFinalizeResult();
        return res switch
        {
            FinalizeResult.FinalizeResultSuccess => true,
            FinalizeResult.FinalizeResultConflict => false,
            _ => throw new InvalidOperationException($"unhandled result = {(uint)res}"),
        };
    }

    /// <summary>The state of a TCP connection from its TCB (getTCPConnTrackState).</summary>
    private ConnTrackState GetTCPConnTrackState(bool useReplyDir)
    {
        StateMu.RLock();
        Result tcbState = Tcb.State();
        StateMu.RUnlock();
        return tcbState switch
        {
            Result.ResultConnecting => ConnTrackState.ConnTrackStateNew,
            Result.ResultAlive or Result.ResultReset or Result.ResultClosedByOriginator or Result.ResultClosedByResponder =>
                useReplyDir ? ConnTrackState.ConnTrackStateEstablishedReply : ConnTrackState.ConnTrackStateEstablished,
            _ => ConnTrackState.ConnTrackStateInvalid,
        };
    }

    /// <summary>The tracking state of the connection (getConnTrackState).</summary>
    private ConnTrackState GetConnTrackState(bool useReplyDir)
    {
        if (Original.TupleID.TransProto == TCPProtocolNumber)
        {
            return GetTCPConnTrackState(useReplyDir);
        }
        StateMu.RLock();
        bool replySeen = ReplySeen;
        StateMu.RUnlock();
        if (useReplyDir)
        {
            return ConnTrackState.ConnTrackStateEstablishedReply;
        }
        return replySeen ? ConnTrackState.ConnTrackStateEstablished : ConnTrackState.ConnTrackStateNew;
    }

    /// <summary>Fills the tracking information of the connection (FillConnTrackInfo).</summary>
    internal bool FillConnTrackInfo(in ConnTrackInfoOpts opts, ref ConnTrackInfo info)
    {
        ConnTrackState state = ConnTrackState.ConnTrackStateInvalid;
        if (opts.FillState)
        {
            state = GetConnTrackState(opts.UseReplyDir);
        }
        ConnTrackDirection dir = ConnTrackDirection.ConnTrackDirectionOriginal;
        ConnTuple t = Original;
        if (opts.UseReplyDir)
        {
            t = Reply;
            dir = ConnTrackDirection.ConnTrackDirectionReply;
        }
        TupleID tID = t.TupleID;
        uint pID = 0;
        if (opts.FillPseudoID)
        {
            // A pseudo ID like Linux nf_ct_get_id.
            pID = ConnTrack.TupleHash(Original.TupleID, Ct.NftIDSeed);
        }
        Duration expires = default;
        if (opts.FillExpiration)
        {
            expires = ExpiresIn();
        }
        info.State = state;
        info.Direction = dir;
        info.SrcAddr = tID.SrcAddr;
        info.DstAddr = tID.DstAddr;
        info.SrcPort = tID.SrcPortOrEchoRequestIdent;
        info.DstPort = tID.DstPortOrEchoReplyIdent;
        info.NetProto = tID.NetProto;
        info.TransProto = tID.TransProto;
        info.Expiration = expires;
        info.PseudoID = pID;
        return true;
    }

    /// <summary>Advances the TCB and the timeout state for pkt (update, updateState).</summary>
    internal void UpdateState(PacketBuffer pkt, bool reply)
    {
        StateMu.Lock();
        try
        {
            if (Ext.Dying)
            {
                return;
            }
            if (pkt.TransportProtocolNumber != Original.TupleID.TransProto)
            {
                // An ICMP error matches the tuple without renewing the timeout.
                return;
            }

            MonotonicTime now = Ct.Clock.NowMonotonic();

            if (pkt.TransportProtocolNumber == TCPProtocolNumber)
            {
                var tcpHeader = new TCP(pkt.TransportHeader().Slice());
                int dataLen = pkt.Data().Size();
                // Advance the TCB so TrackLocked can check a RST against the window.
                if (Tcb.IsEmpty())
                {
                    Tcb.Init(tcpHeader, dataLen);
                }
                else if (reply)
                {
                    Tcb.UpdateStateReply(tcpHeader, dataLen);
                }
                else
                {
                    Tcb.UpdateStateOriginal(tcpHeader, dataLen);
                }
            }

            if (ConnTrackTCP.TrackLocked(this, pkt, reply, now) && reply)
            {
                // Linux sets IPS_SEEN_REPLY after tracking, so the first reply
                // still takes the unassured path.
                ReplySeen = true;
            }
        }
        finally
        {
            StateMu.Unlock();
        }
    }

    /// <summary>Makes the connection invisible to lookups and lets the reaper remove it (expire).</summary>
    internal void Expire()
    {
        StateMu.Lock();
        Ext.Dying = true;
        StateMu.Unlock();
    }

    /// <summary>Reports whether the TCP state is TIME_WAIT or CLOSE (closedTCP).</summary>
    internal bool ClosedTCP()
    {
        StateMu.RLock();
        byte s = Ext.Proto.Tcp.State;
        StateMu.RUnlock();
        return s == ConntrackConsts.TCPTimeWait || s == ConntrackConsts.TCPClose;
    }

    /// <summary>Reports whether the connection is assured (assured).</summary>
    internal bool Assured()
    {
        StateMu.RLock();
        bool a = Ext.Proto.Assured;
        StateMu.RUnlock();
        return a;
    }

    /// <summary>A snapshot of the connection at now (snapshot).</summary>
    internal ConntrackEntry Snapshot(MonotonicTime now)
    {
        Mu.RLock();
        TupleID replyID = Reply.TupleID;
        ManipType sourceManip = SourceManip, destinationManip = DestinationManip;
        Mu.RUnlock();

        StateMu.RLock();
        MonotonicTime lastUsed = LastUsed;
        Duration timeout = Ext.Timeout;
        bool dying = Ext.Dying;
        bool replySeen = ReplySeen, assured = Ext.Proto.Assured;
        byte tcpState = Ext.Proto.Tcp.State;
        StateMu.RUnlock();

        var e = new ConntrackEntry
        {
            ID = ConnTrack.TupleHash(Original.TupleID, Ct.NftIDSeed),
            Original = ConntrackTuple.Of(Original.TupleID),
            Reply = ConntrackTuple.Of(replyID),
            Status = ConntrackConsts.StatusConfirmed,
            Mark = Volatile.Read(ref MarkValue),
        };
        if (replySeen)
        {
            e.Status |= ConntrackConsts.StatusSeenReply;
        }
        if (sourceManip == ManipType.ManipPerformed)
        {
            e.Status |= ConntrackConsts.StatusSrcNAT;
        }
        if (destinationManip == ManipType.ManipPerformed)
        {
            e.Status |= ConntrackConsts.StatusDstNAT;
        }
        if (sourceManip != ManipType.ManipNotPerformed)
        {
            e.Status |= ConntrackConsts.StatusSrcNATDone;
        }
        if (destinationManip != ManipType.ManipNotPerformed)
        {
            e.Status |= ConntrackConsts.StatusDstNATDone;
        }
        if (e.Original.TransProto == TCPProtocolNumber)
        {
            e.HasTCPState = true;
            e.TCPState = tcpState;
        }
        if (assured)
        {
            e.Status |= ConntrackConsts.StatusAssured;
        }
        Duration left = lastUsed.Add(timeout).Sub(now);
        if (left.Nanoseconds() > 0 && !dying)
        {
            e.Timeout = left;
        }
        return e;
    }
}

/// <summary>Constants of conntrack_xplat.go: IPS_* status bits and TCP_CONNTRACK_* states.</summary>
public static class ConntrackConsts
{
    public const uint StatusSeenReply = 1 << 1;
    public const uint StatusAssured = 1 << 2;
    public const uint StatusConfirmed = 1 << 3;
    public const uint StatusSrcNAT = 1 << 4;
    public const uint StatusDstNAT = 1 << 5;
    public const uint StatusSrcNATDone = 1 << 7;
    public const uint StatusDstNATDone = 1 << 8;

    public const byte TCPNone = 0;
    public const byte TCPSynSent = 1;
    public const byte TCPSynRecv = 2;
    public const byte TCPEstablished = 3;
    public const byte TCPFinWait = 4;
    public const byte TCPCloseWait = 5;
    public const byte TCPLastAck = 6;
    public const byte TCPTimeWait = 7;
    public const byte TCPClose = 8;

    /// <summary>The state after the reply SYN of a simultaneous open.</summary>
    public const byte TCPSynSent2 = 9;
}

/// <summary>One direction of a tracked connection (stack.ConntrackTuple).</summary>
public record struct ConntrackTuple
{
    public NetworkProtocolNumber NetProto;
    public TransportProtocolNumber TransProto;
    public Address Src;
    public Address Dst;
    public ushort SrcPort;
    public ushort DstPort;

    internal static ConntrackTuple Of(in TupleID id) => new()
    {
        NetProto = id.NetProto,
        TransProto = id.TransProto,
        Src = id.SrcAddr,
        Dst = id.DstAddr,
        SrcPort = id.SrcPortOrEchoRequestIdent,
        DstPort = id.DstPortOrEchoReplyIdent,
    };
}

/// <summary>A snapshot of one confirmed connection (stack.ConntrackEntry).</summary>
public record struct ConntrackEntry
{
    /// <summary>Identifies the connection for its whole life.</summary>
    public uint ID;
    public ConntrackTuple Original;
    public ConntrackTuple Reply;

    /// <summary>ConntrackConsts.Status* bits.</summary>
    public uint Status;

    /// <summary>The time until the entry expires.</summary>
    public Duration Timeout;

    /// <summary>True for TCP; TCPState then holds a ConntrackConsts.TCP* value.</summary>
    public bool HasTCPState;
    public byte TCPState;

    /// <summary>The connection mark.</summary>
    public uint Mark;
}

/// <summary>Names one timeout of the connection tracker (stack.ConntrackTimeout).</summary>
public enum ConntrackTimeout : long
{
    ConntrackTimeoutGeneric,
    ConntrackTimeoutTCPSynSent,
    ConntrackTimeoutTCPSynRecv,
    ConntrackTimeoutTCPEstablished,
    ConntrackTimeoutTCPFinWait,
    ConntrackTimeoutTCPCloseWait,
    ConntrackTimeoutTCPLastAck,
    ConntrackTimeoutTCPTimeWait,
    ConntrackTimeoutTCPClose,
    ConntrackTimeoutTCPMaxRetrans,
    ConntrackTimeoutTCPUnacknowledged,
    ConntrackTimeoutUDP,
    ConntrackTimeoutUDPStream,
    ConntrackTimeoutICMP,
    ConntrackTimeoutICMPv6,

    /// <summary>The timeout of a TCP simultaneous open; no sysctl names it.</summary>
    ConntrackTimeoutTCPSynSent2,

    NumConntrackTimeouts,
}

[InlineArray((int)ConntrackTimeout.NumConntrackTimeouts)]
internal struct ConntrackTimeouts
{
    private Duration _e0;
}

/// <summary>An immutable set of timeouts; a change builds a new set (stack.conntrackConfig).</summary>
internal sealed class ConntrackConfig
{
    internal ConntrackTimeouts Timeouts;
    internal byte TcpMaxRetrans;

    /// <summary>The Linux defaults (defaultConntrackConfig).</summary>
    internal static readonly ConntrackConfig Default = MakeDefault();

    private static ConntrackConfig MakeDefault()
    {
        var c = new ConntrackConfig { TcpMaxRetrans = 3 };
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutGeneric] = 600 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPSynSent] = 2 * Duration.Minute;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPSynRecv] = 60 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPEstablished] = 5 * 24 * Duration.Hour;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPFinWait] = 2 * Duration.Minute;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPCloseWait] = 60 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPLastAck] = 30 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPTimeWait] = 2 * Duration.Minute;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPClose] = 10 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPMaxRetrans] = 5 * Duration.Minute;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPUnacknowledged] = 5 * Duration.Minute;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutUDP] = 30 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutUDPStream] = 120 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutICMP] = 30 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutICMPv6] = 30 * Duration.Second;
        c.Timeouts[(int)ConntrackTimeout.ConntrackTimeoutTCPSynSent2] = 2 * Duration.Minute;
        return c;
    }

    internal ConntrackConfig Clone() => (ConntrackConfig)MemberwiseClone();

    internal Duration this[ConntrackTimeout t] => Timeouts[(int)t];
}

/// <summary>The limit nf_conntrack_max, shared by the stacks of one kernel (stack.ConntrackLimit).</summary>
public sealed class ConntrackLimit
{
    private uint _max;

    /// <summary>A limit with the value max; 0 means no limit (NewConntrackLimit).</summary>
    public static ConntrackLimit NewConntrackLimit(uint max) => new() { _max = max };

    /// <summary>The limit; 0 means no limit.</summary>
    public uint Max() => Volatile.Read(ref _max);

    public void SetMax(uint max) => Volatile.Write(ref _max, max);
}

public sealed partial class ConnTrack
{
    /// <summary>The initial value of nf_conntrack_max (DefaultConntrackMax).</summary>
    public const int DefaultConntrackMax = 262144;

    /// <summary>The number of hash buckets of a table (ConntrackBucketCount).</summary>
    public const int ConntrackBucketCount = NumBuckets;

    private ConntrackConfig? _cfg;
    private ConntrackLimit? _limit;
    private int _count;

    /// <summary>The Linux default of the timeout (DefaultConntrackTimeout).</summary>
    public static Duration DefaultConntrackTimeout(ConntrackTimeout t) => ConntrackConfig.Default[t];

    /// <summary>The timeouts of the table; the Linux defaults until a write (config).</summary>
    internal ConntrackConfig Config() => Volatile.Read(ref _cfg) ?? ConntrackConfig.Default;

    /// <summary>Replaces the timeouts with the result of change (updateConfig).</summary>
    internal void UpdateConfig<TState>(TState state, Action<ConntrackConfig, TState> change)
    {
        while (true)
        {
            ConntrackConfig? old = Volatile.Read(ref _cfg);
            ConntrackConfig next = (old ?? ConntrackConfig.Default).Clone();
            change(next, state);
            if (Interlocked.CompareExchange(ref _cfg, next, old) == old)
            {
                return;
            }
        }
    }

    internal ConntrackLimit? Limit
    {
        get => Volatile.Read(ref _limit);
        set => Volatile.Write(ref _limit, value);
    }

    internal int Count => Volatile.Read(ref _count);

    /// <summary>The limit on the connections, or 0 for none (maxEntries).</summary>
    private uint MaxEntries() => Limit?.Max() ?? 0;

    /// <summary>The timeout of a new connection until its first packet refreshes it (initialTimeout).</summary>
    private static Duration InitialTimeout(ConntrackConfig cfg, TransportProtocolNumber transProto) => transProto switch
    {
        TCPProtocolNumber => cfg[ConntrackTimeout.ConntrackTimeoutTCPSynSent],
        UDPProtocolNumber => cfg[ConntrackTimeout.ConntrackTimeoutUDP],
        ICMPv4ProtocolNumber => cfg[ConntrackTimeout.ConntrackTimeoutICMP],
        ICMPv6ProtocolNumber => cfg[ConntrackTimeout.ConntrackTimeoutICMPv6],
        _ => cfg[ConntrackTimeout.ConntrackTimeoutGeneric],
    };

    /// <summary>The timeout and protocol state of a new connection (newConnState).</summary>
    internal ExtState NewConnState(TransportProtocolNumber transProto, MonotonicTime now) => new()
    {
        Timeout = InitialTimeout(Config(), transProto),
        Proto = new ConnProto { StreamAt = now.Add(ConnTrackTCP.UdpStreamDelay) },
    };
}

/// <summary>The Linux timeout state machines of conntrack_proto_xplat.go.</summary>
internal static class ConnTrackTCP
{
    // Pseudo states of the transition table.
    private const byte TcpInvalid = 10;
    private const byte TcpIgnore = 11;

    // Packet classes (enum tcp_bit_set).
    private const int TcpSyn = 0;
    private const int TcpSynAck = 1;
    private const int TcpFin = 2;
    private const int TcpAck = 3;
    private const int TcpRst = 4;
    private const int TcpNone = 5;

    private const int TcpDirOriginal = 0;
    private const int TcpDirReply = 1;

    private const byte sNO = ConntrackConsts.TCPNone;
    private const byte sSS = ConntrackConsts.TCPSynSent;
    private const byte sSR = ConntrackConsts.TCPSynRecv;
    private const byte sES = ConntrackConsts.TCPEstablished;
    private const byte sFW = ConntrackConsts.TCPFinWait;
    private const byte sCW = ConntrackConsts.TCPCloseWait;
    private const byte sLA = ConntrackConsts.TCPLastAck;
    private const byte sTW = ConntrackConsts.TCPTimeWait;
    private const byte sCL = ConntrackConsts.TCPClose;
    private const byte sS2 = ConntrackConsts.TCPSynSent2;
    private const byte sIV = TcpInvalid;
    private const byte sIG = TcpIgnore;
    private const int NTCP = sS2 + 1;

    /// <summary>The time a UDP flow with a reply stays unassured (udpStreamDelay).</summary>
    internal static readonly Duration UdpStreamDelay = 2 * Duration.Second;

    // tcp_conntracks of Linux, flattened as [dir][class][state].
    private static ReadOnlySpan<byte> TcpTransitions =>
    [
        // Original direction.
        sSS, sSS, sIG, sIG, sIG, sIG, sIG, sSS, sSS, sS2,
        sIV, sIV, sSR, sIV, sIV, sIV, sIV, sIV, sIV, sSR,
        sIV, sIV, sFW, sFW, sLA, sLA, sLA, sTW, sCL, sIV,
        sES, sIV, sES, sES, sCW, sCW, sTW, sTW, sCL, sIV,
        sIV, sCL, sCL, sCL, sCL, sCL, sCL, sCL, sCL, sCL,
        sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV,

        // Reply direction.
        sIV, sS2, sIV, sIV, sIV, sIV, sIV, sSS, sIV, sS2,
        sIV, sSR, sIG, sIG, sIG, sIG, sIG, sIG, sIG, sSR,
        sIV, sIV, sFW, sFW, sLA, sLA, sLA, sTW, sCL, sIV,
        sIV, sIG, sSR, sES, sCW, sCW, sTW, sTW, sCL, sIG,
        sIV, sCL, sCL, sCL, sCL, sCL, sCL, sCL, sCL, sCL,
        sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV, sIV,
    ];

    private static byte Transition(int dir, int cls, int state) => TcpTransitions[((dir * 6) + cls) * NTCP + state];

    private static ConntrackTimeout StateTimeout(byte state) => state switch
    {
        sSS => ConntrackTimeout.ConntrackTimeoutTCPSynSent,
        sSR => ConntrackTimeout.ConntrackTimeoutTCPSynRecv,
        sES => ConntrackTimeout.ConntrackTimeoutTCPEstablished,
        sFW => ConntrackTimeout.ConntrackTimeoutTCPFinWait,
        sCW => ConntrackTimeout.ConntrackTimeoutTCPCloseWait,
        sLA => ConntrackTimeout.ConntrackTimeoutTCPLastAck,
        sTW => ConntrackTimeout.ConntrackTimeoutTCPTimeWait,
        sCL => ConntrackTimeout.ConntrackTimeoutTCPClose,
        sS2 => ConntrackTimeout.ConntrackTimeoutTCPSynSent2,
        // The zero value of tcpStateTimeout is ConntrackTimeoutGeneric.
        _ => ConntrackTimeout.ConntrackTimeoutGeneric,
    };

    /// <summary>The packet class of the flags, as get_conntrack_index (tcpClass).</summary>
    private static int TcpClass(TCPFlags flags)
    {
        if ((flags & TCPFlagRst).Value != 0)
        {
            return TcpRst;
        }
        if ((flags & TCPFlagSyn).Value != 0)
        {
            return (flags & TCPFlagAck).Value != 0 ? TcpSynAck : TcpSyn;
        }
        if ((flags & TCPFlagFin).Value != 0)
        {
            return TcpFin;
        }
        if ((flags & TCPFlagAck).Value != 0)
        {
            return TcpAck;
        }
        return TcpNone;
    }

    /// <summary>Reports whether a TCP packet may create a connection: a SYN or a pickup ACK (startsTCPConn).</summary>
    internal static bool StartsTCPConn(TCPFlags flags) => Transition(TcpDirOriginal, TcpClass(flags), sNO) < sIV;

    private static bool TcpAfter(uint a, uint b) => (int)(a - b) > 0;

    private static void RefreshLocked(Conn cn, MonotonicTime now, Duration timeout)
    {
        cn.LastUsed = now;
        cn.Ext.Timeout = timeout;
    }

    /// <summary>
    /// Moves the connection to the state the packet causes and sets its
    /// timeout. Reports false for a packet Linux calls invalid (trackLocked).
    /// </summary>
    internal static bool TrackLocked(Conn cn, PacketBuffer pkt, bool reply, MonotonicTime now)
    {
        ConntrackConfig cfg = cn.Ct.Config();
        switch (pkt.TransportProtocolNumber)
        {
            case TCPProtocolNumber:
                return TrackTCPLocked(cn, cfg, pkt, reply, now);
            case UDPProtocolNumber:
                TrackUDPLocked(cn, cfg, now);
                break;
            case ICMPv4ProtocolNumber:
                RefreshLocked(cn, now, cfg[ConntrackTimeout.ConntrackTimeoutICMP]);
                break;
            case ICMPv6ProtocolNumber:
                RefreshLocked(cn, now, cfg[ConntrackTimeout.ConntrackTimeoutICMPv6]);
                break;
            default:
                RefreshLocked(cn, now, cfg[ConntrackTimeout.ConntrackTimeoutGeneric]);
                break;
        }
        return true;
    }

    private static void TrackUDPLocked(Conn cn, ConntrackConfig cfg, MonotonicTime now)
    {
        if (!cn.ReplySeen)
        {
            RefreshLocked(cn, now, cfg[ConntrackTimeout.ConntrackTimeoutUDP]);
            return;
        }
        Duration timeout = cfg[ConntrackTimeout.ConntrackTimeoutUDP];
        if (now.After(cn.Ext.Proto.StreamAt))
        {
            timeout = cfg[ConntrackTimeout.ConntrackTimeoutUDPStream];
            cn.Ext.Proto.Assured = true;
        }
        RefreshLocked(cn, now, timeout);
    }

    /// <summary>nf_conntrack_tcp_packet (trackTCPLocked).</summary>
    private static bool TrackTCPLocked(Conn cn, ConntrackConfig cfg, PacketBuffer pkt, bool reply, MonotonicTime now)
    {
        ref TcpTrack tr = ref cn.Ext.Proto.Tcp;
        var hdr = new TCP(pkt.TransportHeader().Slice());
        TCPFlags flags = hdr.Flags();
        int dir = reply ? TcpDirReply : TcpDirOriginal;
        int cls = TcpClass(flags);
        byte old = tr.State;
        byte next = Transition(dir, cls, old);
        if (old == sNO)
        {
            // A first packet that is not a SYN picks up a mid-stream connection.
            tr.PickedUp = cls != TcpSyn;
        }

        switch (next)
        {
            case TcpInvalid:
                return false;
            case TcpIgnore:
                return true;
            case sSS:
                // A SYN on a closed connection reopens the tuple; the caller
                // replaced that connection already.
                if (old >= sTW)
                {
                    return true;
                }
                break;
            case sS2:
                tr.SimultaneousOpen = true;
                break;
            case sSR:
                if (reply && cls == TcpAck && tr.SimultaneousOpen)
                {
                    next = sES;
                }
                break;
            case sCL:
                if (cls == TcpRst)
                {
                    switch (RstVerdictLocked(cn, hdr, reply, old))
                    {
                        case RstVerdict.Invalid:
                            return false;
                        case RstVerdict.Ignore:
                            return true;
                        case RstVerdict.KeepState:
                            next = old;
                            break;
                    }
                }
                break;
        }

        TrackWindowLocked(cn, hdr, pkt.Data().Size(), dir, cls);
        tr.State = next;

        Duration timeout = cfg[StateTimeout(next)];
        Duration maxRetrans = cfg[ConntrackTimeout.ConntrackTimeoutTCPMaxRetrans];
        Duration unacked = cfg[ConntrackTimeout.ConntrackTimeoutTCPUnacknowledged];
        if (tr.Retrans >= cfg.TcpMaxRetrans && timeout > maxRetrans)
        {
            timeout = maxRetrans;
        }
        else if (cls == TcpRst)
        {
            timeout = cfg[ConntrackTimeout.ConntrackTimeoutTCPClose];
        }
        else if ((tr.Seen[0].Unacked || tr.Seen[1].Unacked) && timeout > unacked)
        {
            timeout = unacked;
        }
        else if (tr.LastWin == 0 && timeout > maxRetrans)
        {
            timeout = maxRetrans;
        }

        if (!cn.ReplySeen)
        {
            if ((flags & TCPFlagRst).Value != 0)
            {
                // The only answer to the SYN is a RST: Linux deletes the entry.
                cn.Ext.Dying = true;
                return true;
            }
            if (cls == TcpSyn && old == sSS)
            {
                // A repeated SYN does not renew the timeout.
                return true;
            }
            // A mid-stream pickup without a reply must not get the long timeout.
            if (next == sES && timeout > unacked)
            {
                timeout = unacked;
            }
        }
        else if (!cn.Ext.Proto.Assured && (old == sSR || old == sES) && next == sES)
        {
            cn.Ext.Proto.Assured = true;
        }
        RefreshLocked(cn, now, timeout);
        return true;
    }

    private enum RstVerdict
    {
        Close,
        KeepState,
        Ignore,
        Invalid,
    }

    /// <summary>What a RST does to the state of a connection (rstVerdictLocked).</summary>
    private static RstVerdict RstVerdictLocked(Conn cn, TCP hdr, bool reply, byte old)
    {
        ref TcpTrack tr = ref cn.Ext.Proto.Tcp;
        if (!tr.PickedUp)
        {
            if (cn.Tcb.State() == Result.ResultReset || (!reply && old == sSS))
            {
                return RstVerdict.Close;
            }
            return RstVerdict.Ignore;
        }
        int dir = reply ? TcpDirReply : TcpDirOriginal;
        ref TcpSeen peer = ref tr.Seen[1 - dir];
        if (!peer.AckSet)
        {
            return RstVerdict.Close;
        }
        uint seq = hdr.SequenceNumber();
        if (TcpAfter(peer.MaxAck, seq))
        {
            return RstVerdict.Invalid;
        }
        if (seq == peer.MaxAck || old != sES)
        {
            return RstVerdict.Close;
        }
        return RstVerdict.KeepState;
    }

    /// <summary>Records sent and acknowledged data and counts repeated ACKs (trackWindowLocked).</summary>
    private static void TrackWindowLocked(Conn cn, TCP hdr, int dataLen, int dir, int cls)
    {
        ref TcpTrack tr = ref cn.Ext.Proto.Tcp;
        ref TcpSeen sender = ref tr.Seen[dir];
        ref TcpSeen receiver = ref tr.Seen[1 - dir];
        TCPFlags flags = hdr.Flags();
        uint seq = hdr.SequenceNumber();
        ushort win = hdr.WindowSize();
        uint end = seq + (uint)dataLen;
        if ((flags & TCPFlagSyn).Value != 0)
        {
            end++;
        }
        if ((flags & TCPFlagFin).Value != 0)
        {
            end++;
        }
        uint ack = hdr.AckNumber();
        bool hasAck = (flags & TCPFlagAck).Value != 0;
        if (!hasAck)
        {
            ack = receiver.End;
        }

        if (!sender.Init)
        {
            sender.Init = true;
            sender.End = end;
        }
        else if (TcpAfter(end, sender.End))
        {
            sender.End = end;
            sender.Unacked = true;
        }
        if (hasAck && (!sender.AckSet || TcpAfter(ack, sender.MaxAck)))
        {
            sender.MaxAck = ack;
            sender.AckSet = true;
        }
        if (receiver.Init && ack == receiver.End)
        {
            receiver.Unacked = false;
        }

        if (cls != TcpAck)
        {
            return;
        }
        if ((byte)dir == tr.LastDir && tr.LastSeq == seq && tr.LastAck == ack && tr.LastEnd == end && tr.LastWin == win)
        {
            tr.Retrans++;
            return;
        }
        tr.LastDir = (byte)dir;
        tr.LastSeq = seq;
        tr.LastAck = ack;
        tr.LastEnd = end;
        tr.LastWin = win;
        tr.Retrans = 0;
    }
}
