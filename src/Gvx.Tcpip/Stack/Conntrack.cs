// Port of pkg/tcpip/stack/conntrack.go, tuple_list.go, and the table parts of
// conntrack_xplat.go and conntrack_limits_xplat.go (admission, reserve,
// release, early drop, and discard of unconfirmed connections).
//
// Go embeds the two tuples in the connection; here each tuple is an object
// that the connection owns, so the intrusive bucket lists link tuples as Go
// does. Lookups take the same locks as Go and allocate nothing.

using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Gvx.Sync;
using Gvx.Tcpip.Hash.Jenkins;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Transport.Tcpconntrack;
using Gvx.Time;
using static Gvx.Tcpip.Header.Header;

namespace Gvx.Tcpip.Stack;

/// <summary>The state of a tracked connection (stack.ConnTrackState).</summary>
public enum ConnTrackState : long
{
    ConnTrackStateInvalid = -1,
    ConnTrackStateEstablished = 0,
    ConnTrackStateNew = 2,
    ConnTrackStateEstablishedReply = 3,
}

/// <summary>The direction of a tracked connection (stack.ConnTrackDirection).</summary>
public enum ConnTrackDirection : byte
{
    ConnTrackDirectionOriginal = 0,
    ConnTrackDirectionReply = 1,
}

/// <summary>Identifies a trackable connection in one direction (stack.tupleID).</summary>
internal struct TupleID : IEquatable<TupleID>
{
    internal Address SrcAddr;

    // The source port in the original direction doubles as the ident of an
    // Echo Request, as Linux uses the socket port for ping sockets.
    internal ushort SrcPortOrEchoRequestIdent;
    internal Address DstAddr;

    // The destination port in the reply direction doubles as the ident of
    // an Echo Reply.
    internal ushort DstPortOrEchoReplyIdent;
    internal TransportProtocolNumber TransProto;
    internal NetworkProtocolNumber NetProto;

    /// <summary>The tuple of the reply direction (reply).</summary>
    internal readonly TupleID Reply() => new()
    {
        SrcAddr = DstAddr,
        SrcPortOrEchoRequestIdent = DstPortOrEchoReplyIdent,
        DstAddr = SrcAddr,
        DstPortOrEchoReplyIdent = SrcPortOrEchoRequestIdent,
        TransProto = TransProto,
        NetProto = NetProto,
    };

    public readonly bool Equals(TupleID o) =>
        SrcPortOrEchoRequestIdent == o.SrcPortOrEchoRequestIdent && DstPortOrEchoReplyIdent == o.DstPortOrEchoReplyIdent &&
        TransProto == o.TransProto && NetProto == o.NetProto && SrcAddr == o.SrcAddr && DstAddr == o.DstAddr;

    public override readonly bool Equals(object? obj) => obj is TupleID t && Equals(t);

    public override readonly int GetHashCode() => HashCode.Combine(SrcAddr, SrcPortOrEchoRequestIdent, DstAddr, DstPortOrEchoReplyIdent, TransProto, NetProto);
}

/// <summary>One direction of a connection, linked into a bucket list (stack.tuple).</summary>
internal sealed class ConnTuple(Conn conn, bool reply)
{
    internal ConnTuple? Next;
    internal ConnTuple? Prev;

    /// <summary>The connection the tuple belongs to.</summary>
    internal readonly Conn Conn = conn;

    /// <summary>True iff the tuple's direction is opposite that of the first packet.</summary>
    internal readonly bool Reply = reply;

    internal TupleID TupleID;
}

internal enum ManipType : long
{
    ManipNotPerformed,
    ManipPerformed,
    ManipPerformedNoop,
}

internal enum FinalizeResult : uint
{
    FinalizeResultSuccess = 1,
    FinalizeResultConflict,
}

/// <summary>The random source of the table (stack.connTrackRNG).</summary>
public interface IConnTrackRNG
{
    uint Uint32();
}

/// <summary>Adapts a GoRand to IConnTrackRNG.</summary>
public sealed class GoRandConnTrackRNG(MathRand.GoRand rand) : IConnTrackRNG
{
    public uint Uint32() => rand.Uint32();
}

/// <summary>A bucket of the connection table (stack.bucket).</summary>
internal struct ConnBucket
{
    internal RWMutex Mu;
    private ConnTuple? _head;
    private ConnTuple? _tail;

    internal readonly ConnTuple? Front() => _head;

    internal void PushFront(ConnTuple e)
    {
        e.Next = _head;
        e.Prev = null;
        if (_head is not null)
        {
            _head.Prev = e;
        }
        else
        {
            _tail = e;
        }
        _head = e;
    }

    /// <summary>Unlinks e, as ilist.List.Remove does: it trusts that e is in the list.</summary>
    internal void Remove(ConnTuple e)
    {
        ConnTuple? linkPrev = e.Prev;
        ConnTuple? linkNext = e.Next;
        if (linkPrev is not null)
        {
            linkPrev.Next = linkNext;
        }
        else if (_head == e)
        {
            _head = linkNext;
        }
        if (linkNext is not null)
        {
            linkNext.Prev = linkPrev;
        }
        else if (_tail == e)
        {
            _tail = linkPrev;
        }
        e.Next = null;
        e.Prev = null;
    }

    /// <summary>The live tuple equal to tid, under a read lock (connForTID).</summary>
    internal ConnTuple? ConnForTID(in TupleID tid, MonotonicTime now)
    {
        Mu.RLock();
        try
        {
            return ConnForTIDRLocked(tid, now);
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal readonly ConnTuple? ConnForTIDRLocked(in TupleID tid, MonotonicTime now)
    {
        for (ConnTuple? other = _head; other is not null; other = other.Next)
        {
            if (tid.Equals(other.TupleID) && !other.Conn.TimedOut(now))
            {
                return other;
            }
        }
        return null;
    }
}

/// <summary>The outcome of GetTupleID (stack.getTupleIDDisposition).</summary>
internal enum GetTupleIDDisposition
{
    NotOK,
    OKAndAllowNewConn,
    OKAndDontAllowNewConn,
}

/// <summary>
/// Tracks the connections created for NAT rules (stack.ConnTrack). Each
/// bucket has its own lock; a thread that locks buckets[i] may only lock
/// buckets[j] with i &lt; j.
/// </summary>
public sealed partial class ConnTrack
{
    /// <summary>The number of hash buckets (numBuckets).</summary>
    internal const int NumBuckets = 1 << 14;

    // Immutable seed of the bucket hash.
    internal uint Seed;

    // Immutable seed of the nftables tuple IDs.
    internal uint NftIDSeed;

    internal IClock Clock;
    internal IConnTrackRNG Rng;

    // _mu protects the bucket array but not the buckets.
    private RWMutex _mu;
    private ConnBucket[] _buckets = [];

    internal ConnTrack(IClock clock, IConnTrackRNG rng, uint seed)
    {
        Clock = clock;
        Rng = rng;
        Seed = seed;
    }

    /// <summary>Allocates the buckets (init).</summary>
    internal void Init()
    {
        _mu.Lock();
        _buckets = new ConnBucket[NumBuckets];
        _mu.Unlock();
    }

    /// <summary>Creates and initializes a table (NewConnTrack). A null seed draws one from rng.</summary>
    public static ConnTrack NewConnTrack(IClock clock, IConnTrackRNG rng, uint? seed)
    {
        uint s = seed ?? rng.Uint32();
        var ct = new ConnTrack(clock, rng, s) { NftIDSeed = rng.Uint32() };
        ct.Init();
        return ct;
    }

    /// <summary>Creates a table and a reaper that removes unused connections (NewConnTrackWithReaper).</summary>
    public static (ConnTrack Ct, ITimer Reaper) NewConnTrackWithReaper(IClock clock, IConnTrackRNG rng, uint? seed)
    {
        ConnTrack ct = NewConnTrack(clock, rng, seed);
        var state = new ReaperState(ct, Duration.Second);
        state.Timer = ct.Clock.AfterFunc(state.Interval, state.Run);
        return (ct, state.Timer);
    }

    /// <summary>The state of a reaper timer: the next bucket and interval.</summary>
    internal sealed class ReaperState(ConnTrack ct, Duration interval)
    {
        internal int Bucket;
        internal Duration Interval = interval;
        internal ITimer? Timer;

        internal void Run()
        {
            (Bucket, Interval) = ct.ReapUnused(Bucket, Interval);
            Timer!.Reset(Interval);
        }
    }

    internal ConnBucket[] TableBuckets()
    {
        _mu.RLock();
        ConnBucket[] b = _buckets;
        _mu.RUnlock();
        return b;
    }

    /// <summary>The bucket index of tid (bucket).</summary>
    internal int Bucket(in TupleID id) => BucketWithTableLength(id, _buckets.Length);

    internal int BucketWithTableLength(in TupleID id, int tableLength)
    {
        uint h = TupleHash(id, Seed);
        return (int)((long)h % tableLength);
    }

    /// <summary>The jenkins hash of the tuple fields (tupleHash).</summary>
    internal static uint TupleHash(in TupleID id, uint seed)
    {
        Span<byte> buf = stackalloc byte[2 * 16 + 8];
        ReadOnlySpan<byte> src = id.SrcAddr.AsSlice();
        ReadOnlySpan<byte> dst = id.DstAddr.AsSlice();
        src.CopyTo(buf);
        int n = src.Length;
        dst.CopyTo(buf[n..]);
        n += dst.Length;
        BinaryPrimitives.WriteUInt16LittleEndian(buf[n..], id.SrcPortOrEchoRequestIdent);
        BinaryPrimitives.WriteUInt16LittleEndian(buf[(n + 2)..], id.DstPortOrEchoReplyIdent);
        BinaryPrimitives.WriteUInt16LittleEndian(buf[(n + 4)..], (ushort)id.TransProto);
        BinaryPrimitives.WriteUInt16LittleEndian(buf[(n + 6)..], (ushort)id.NetProto);
        var h = new Sum32(seed);
        h.Write(buf[..(n + 8)]);
        return h.Hash();
    }

    /// <summary>The tuple of a TCP or UDP packet (getTupleIDForRegularPacket).</summary>
    private static TupleID RegularTupleID(PacketBuffer pkt, ushort srcPort, ushort dstPort) => new()
    {
        SrcAddr = IPTablesNat.NetworkSource(pkt),
        SrcPortOrEchoRequestIdent = srcPort,
        DstAddr = IPTablesNat.NetworkDestination(pkt),
        DstPortOrEchoReplyIdent = dstPort,
        TransProto = pkt.TransportProtocolNumber,
        NetProto = pkt.NetworkProtocolNumber,
    };

    private static TupleID EchoTupleID(PacketBuffer pkt, ushort ident, bool request)
    {
        var tid = new TupleID
        {
            SrcAddr = IPTablesNat.NetworkSource(pkt),
            DstAddr = IPTablesNat.NetworkDestination(pkt),
            TransProto = pkt.TransportProtocolNumber,
            NetProto = pkt.NetworkProtocolNumber,
        };
        if (request)
        {
            tid.SrcPortOrEchoRequestIdent = ident;
        }
        else
        {
            tid.DstPortOrEchoReplyIdent = ident;
        }
        return tid;
    }

    /// <summary>The tuple of the packet that an ICMP error carries (getTupleIDForPacketInICMPError).</summary>
    private static bool ICMPErrorTupleID(PacketBuffer pkt, NetworkProtocolNumber netProto, int netLen, TransportProtocolNumber transProto, out TupleID tid)
    {
        tid = default;
        if (!pkt.GetEmbeddedNetAndTransHeaders(netLen, netProto, transProto, out EmbeddedHeaders h))
        {
            return false;
        }
        tid = new TupleID
        {
            SrcAddr = h.DestinationAddress(),
            SrcPortOrEchoRequestIdent = h.DestinationPort(),
            DstAddr = h.SourceAddress(),
            DstPortOrEchoReplyIdent = h.SourcePort(),
            TransProto = transProto,
            NetProto = netProto,
        };
        return true;
    }

    /// <summary>The tuple of the packet and whether it may create a connection (getTupleID).</summary>
    internal static GetTupleIDDisposition GetTupleID(PacketBuffer pkt, out TupleID tid)
    {
        tid = default;
        switch (pkt.TransportProtocolNumber)
        {
            case TCPProtocolNumber:
            {
                Span<byte> th = pkt.TransportHeader().Slice();
                if (th.Length >= TCPMinimumSize)
                {
                    var t = new TCP(th);
                    tid = RegularTupleID(pkt, t.SourcePort(), t.DestinationPort());
                    return GetTupleIDDisposition.OKAndAllowNewConn;
                }
                break;
            }
            case UDPProtocolNumber:
            {
                Span<byte> th = pkt.TransportHeader().Slice();
                if (th.Length >= UDPMinimumSize)
                {
                    var u = new UDP(th);
                    tid = RegularTupleID(pkt, u.SourcePort(), u.DestinationPort());
                    return GetTupleIDDisposition.OKAndAllowNewConn;
                }
                break;
            }
            case ICMPv4ProtocolNumber:
            {
                Span<byte> th = pkt.TransportHeader().Slice();
                if (th.Length < ICMPv4MinimumSize)
                {
                    return GetTupleIDDisposition.NotOK;
                }
                var icmp = new ICMPv4(th);
                switch (icmp.Type())
                {
                    case ICMPv4Type.ICMPv4Echo:
                        tid = EchoTupleID(pkt, icmp.Ident(), request: true);
                        return GetTupleIDDisposition.OKAndAllowNewConn;
                    case ICMPv4Type.ICMPv4EchoReply:
                        // A reply is never the first packet of a connection.
                        tid = EchoTupleID(pkt, icmp.Ident(), request: false);
                        return GetTupleIDDisposition.OKAndDontAllowNewConn;
                    case ICMPv4Type.ICMPv4DstUnreachable:
                    case ICMPv4Type.ICMPv4TimeExceeded:
                    case ICMPv4Type.ICMPv4ParamProblem:
                        break;
                    default:
                        // Unsupported ICMP type for NAT-ing.
                        return GetTupleIDDisposition.NotOK;
                }
                if (!pkt.Data().PullUp(IPv4MinimumSize, out Span<byte> h))
                {
                    return GetTupleIDDisposition.NotOK;
                }
                var ipv4 = new IPv4(h);
                if (ipv4.HeaderLength() > IPv4MinimumSize)
                {
                    // TODO(https://gvisor.dev/issue/6765): Handle IPv4 options.
                    return GetTupleIDDisposition.NotOK;
                }
                if (ICMPErrorTupleID(pkt, IPv4ProtocolNumber, IPv4MinimumSize, ipv4.TransportProtocol(), out tid))
                {
                    // An ICMP error never creates a connection.
                    return GetTupleIDDisposition.OKAndDontAllowNewConn;
                }
                break;
            }
            case ICMPv6ProtocolNumber:
            {
                Span<byte> th = pkt.TransportHeader().Slice();
                if (th.Length < ICMPv6MinimumSize)
                {
                    return GetTupleIDDisposition.NotOK;
                }
                var icmp = new ICMPv6(th);
                switch (icmp.Type())
                {
                    case ICMPv6Type.ICMPv6EchoRequest:
                        tid = EchoTupleID(pkt, icmp.Ident(), request: true);
                        return GetTupleIDDisposition.OKAndAllowNewConn;
                    case ICMPv6Type.ICMPv6EchoReply:
                        tid = EchoTupleID(pkt, icmp.Ident(), request: false);
                        return GetTupleIDDisposition.OKAndDontAllowNewConn;
                    case ICMPv6Type.ICMPv6DstUnreachable:
                    case ICMPv6Type.ICMPv6PacketTooBig:
                    case ICMPv6Type.ICMPv6TimeExceeded:
                    case ICMPv6Type.ICMPv6ParamProblem:
                        break;
                    default:
                        return GetTupleIDDisposition.NotOK;
                }
                if (!pkt.Data().PullUp(IPv6MinimumSize, out Span<byte> h))
                {
                    return GetTupleIDDisposition.NotOK;
                }
                // TODO(https://gvisor.dev/issue/6789): Handle extension headers.
                if (ICMPErrorTupleID(pkt, IPv6ProtocolNumber, IPv6MinimumSize, (TransportProtocolNumber)new IPv6(h).NextHeader(), out tid))
                {
                    return GetTupleIDDisposition.OKAndDontAllowNewConn;
                }
                break;
            }
        }
        tid = default;
        return GetTupleIDDisposition.NotOK;
    }

    /// <summary>Reports whether the transport header and checksum of pkt are valid, as getConnAndUpdate checks them.</summary>
    private static bool TransportValid(PacketBuffer pkt, in TupleID tid, bool skipChecksumValidation)
    {
        bool skip = pkt.RXChecksumValidated || skipChecksumValidation;
        switch (pkt.TransportProtocolNumber)
        {
            case TCPProtocolNumber:
            {
                // header.TCPValid without the payload checksum closure.
                var hdr = new TCP(pkt.TransportHeader().Slice());
                int offset = hdr.DataOffset();
                if (offset < TCPMinimumSize || offset > hdr.AsSpan().Length)
                {
                    return false;
                }
                if (skip)
                {
                    return true;
                }
                PacketData data = pkt.Data();
                return hdr.IsChecksumValid(tid.SrcAddr, tid.DstAddr, data.Checksum(), (ushort)data.Size());
            }
            case UDPProtocolNumber:
            {
                // header.UDPValid without the payload checksum closure.
                var hdr = new UDP(pkt.TransportHeader().Slice());
                PacketData data = pkt.Data();
                ushort payloadSize = (ushort)data.Size();
                ushort length = hdr.Length();
                if (length > (ushort)(payloadSize + UDPMinimumSize) || length < UDPMinimumSize)
                {
                    return false;
                }
                if (skip || (pkt.NetworkProtocolNumber == IPv4ProtocolNumber && hdr.Checksum() == 0))
                {
                    return true;
                }
                return hdr.IsChecksumValid(tid.SrcAddr, tid.DstAddr, data.Checksum());
            }
        }
        return true;
    }

    /// <summary>Gets or creates the connection of pkt and updates its state (getConnAndUpdate).</summary>
    internal ConnTuple? GetConnAndUpdate(PacketBuffer pkt, bool skipChecksumValidation)
    {
        bool full = false;
        return GetConnAndUpdateFull(pkt, skipChecksumValidation, ref full);
    }

    /// <summary>
    /// Gets or creates the connection of pkt and updates its state. Sets full
    /// when a new connection does not fit the table (getConnAndUpdateFull).
    /// </summary>
    internal ConnTuple? GetConnAndUpdateFull(PacketBuffer pkt, bool skipChecksumValidation, ref bool full)
    {
        ConnTuple? t = GetOrCreate(pkt, skipChecksumValidation, ref full);
        t?.Conn.UpdateState(pkt, t.Reply);
        return t;
    }

    private ConnTuple? GetOrCreate(PacketBuffer pkt, bool skipChecksumValidation, ref bool full)
    {
        bool allowNewConn;
        switch (GetTupleID(pkt, out TupleID tid))
        {
            case GetTupleIDDisposition.NotOK:
                return null;
            case GetTupleIDDisposition.OKAndAllowNewConn:
                allowNewConn = true;
                break;
            default:
                allowNewConn = false;
                break;
        }

        // Skip bad packets; their protocol rejects them later.
        if (!TransportValid(pkt, tid, skipChecksumValidation))
        {
            return null;
        }

        _mu.RLock();
        ConnBucket[] buckets = _buckets;
        int idx = Bucket(tid);
        _mu.RUnlock();
        ref ConnBucket bkt = ref buckets[idx];

        MonotonicTime now = Clock.NowMonotonic();
        ExpireClosedOnSYN(pkt, tid, ref bkt, now);
        if (bkt.ConnForTID(tid, now) is { } found)
        {
            return found;
        }

        if (!allowNewConn || !AdmitNewConn(pkt, tid, now, ref full))
        {
            return null;
        }

        bkt.Mu.Lock();
        try
        {
            // A connection may have arrived between the lookup and the lock.
            if (bkt.ConnForTIDRLocked(tid, now) is { } raced)
            {
                CancelReserve();
                return raced;
            }

            // The first packet of the connection. Only the original tuple
            // goes in the table now: NAT may change the reply tuple until the
            // packet passes every hook. See Conn.Finalize.
            var conn = new Conn(this, tid, now, NewConnState(tid.TransProto, now));
            bkt.PushFront(conn.Original);
            return conn.Original;
        }
        finally
        {
            bkt.Mu.Unlock();
        }
    }

    /// <summary>Gets the connection of pkt and sets the packet's tuple (GetConnAndUpdatePkt).</summary>
    public void GetConnAndUpdatePkt(PacketBuffer pkt, bool skipChecksumValidation) =>
        pkt.Tuple = GetConnAndUpdate(pkt, skipChecksumValidation);

    /// <summary>The live tuple equal to tid (connForTID).</summary>
    internal ConnTuple? ConnForTID(in TupleID tid)
    {
        _mu.RLock();
        ConnBucket[] buckets = _buckets;
        int idx = Bucket(tid);
        _mu.RUnlock();
        return buckets[idx].ConnForTID(tid, Clock.NowMonotonic());
    }

    /// <summary>Inserts the reply tuple of cn, or removes cn on a clash (finalize).</summary>
    internal FinalizeResult Finalize(Conn cn)
    {
        ConnBucket[] buckets = TableBuckets();
        {
            TupleID tid = cn.Reply.TupleID;
            int id = BucketWithTableLength(tid, buckets.Length);
            ref ConnBucket bkt = ref buckets[id];
            bkt.Mu.Lock();
            ConnTuple? t = bkt.ConnForTIDRLocked(tid, Clock.NowMonotonic());
            if (t is null)
            {
                bkt.PushFront(cn.Reply);
                bkt.Mu.Unlock();
                return FinalizeResult.FinalizeResultSuccess;
            }
            bkt.Mu.Unlock();

            if (t.Conn == cn)
            {
                // The reply tuple equals the original tuple: the source
                // address and port equal the destination's.
                return FinalizeResult.FinalizeResultSuccess;
            }
        }

        // Another connection owns the reply tuple. Remove the original.
        // TODO(https://gvisor.dev/issue/6850): Handle this clash better.
        {
            TupleID tid = cn.Original.TupleID;
            ref ConnBucket bkt = ref buckets[BucketWithTableLength(tid, buckets.Length)];
            bkt.Mu.Lock();
            try
            {
                bkt.Remove(cn.Original);
                Release(cn);
            }
            finally
            {
                bkt.Mu.Unlock();
            }
        }
        return FinalizeResult.FinalizeResultConflict;
    }

    /// <summary>
    /// Reaps a fraction of the table and returns the next bucket and the
    /// interval to the next run (reapUnused).
    /// </summary>
    internal (int Next, Duration Interval) ReapUnused(int start, Duration prevInterval)
    {
        const int fractionPerReaping = 128;
        const int maxExpiredPct = 50;
        Duration maxFullTraversal = 60 * Duration.Second;
        Duration minInterval = 10 * Duration.Millisecond;
        Duration maxInterval = maxFullTraversal / fractionPerReaping;

        MonotonicTime now = Clock.NowMonotonic();
        int checkedCount = 0;
        int expired = 0;
        int idx = 0;
        _mu.RLock();
        try
        {
            ConnBucket[] buckets = _buckets;
            for (int i = 0; i < buckets.Length / fractionPerReaping; i++)
            {
                idx = (i + start) % buckets.Length;
                ref ConnBucket bkt = ref buckets[idx];
                bkt.Mu.Lock();
                for (ConnTuple? tuple = bkt.Front(); tuple is not null;)
                {
                    // ReapTupleLocked unlinks the tuple, so read next first.
                    ConnTuple? nextTuple = tuple.Next;
                    checkedCount++;
                    if (ReapTupleLocked(tuple, idx, ref bkt, now))
                    {
                        expired++;
                    }
                    tuple = nextTuple;
                }
                bkt.Mu.Unlock();
            }
        }
        finally
        {
            _mu.RUnlock();
        }
        // buckets[idx] is done.
        idx++;

        // Reschedule quickly when the table has gone stale.
        int expiredPct = 0;
        if (checkedCount != 0)
        {
            expiredPct = expired * 100 / checkedCount;
        }
        if (expiredPct > maxExpiredPct)
        {
            return (idx, minInterval);
        }
        Duration interval = prevInterval + minInterval;
        if (interval <= maxInterval)
        {
            return (idx, interval);
        }
        return (idx, maxInterval);
    }

    /// <summary>
    /// Removes a timed out tuple and its reply from the table and reports
    /// whether the connection timed out (reapTupleLocked). The caller holds
    /// the read lock of the table and the write lock of bkt.
    /// </summary>
    private bool ReapTupleLocked(ConnTuple reapingTuple, int bktID, ref ConnBucket bkt, MonotonicTime now)
    {
        Conn cn = reapingTuple.Conn;
        if (!cn.TimedOut(now))
        {
            return false;
        }

        ConnTuple otherTuple = reapingTuple.Reply ? cn.Original : cn.Reply;
        int otherTupleBktID = Bucket(otherTuple.TupleID);
        bool replyTupleInserted = cn.GetFinalizeResult() == FinalizeResult.FinalizeResultSuccess;

        // Lock order: reap both tuples only if the other comes later.
        if (bktID > otherTupleBktID && replyTupleInserted)
        {
            return true;
        }

        bkt.Remove(reapingTuple);

        if (!replyTupleInserted)
        {
            // The other tuple is the reply, which is not in the table yet.
            Release(cn);
            return true;
        }

        if (bktID == otherTupleBktID)
        {
            bkt.Remove(otherTuple);
        }
        else
        {
            ref ConnBucket otherTupleBkt = ref _buckets[otherTupleBktID];
            otherTupleBkt.Mu.Lock();
            otherTupleBkt.Remove(otherTuple);
            otherTupleBkt.Mu.Unlock();
        }

        Release(cn);
        return true;
    }

    /// <summary>The original destination of a redirected connection (originalDst).</summary>
    internal Error? OriginalDst(TransportEndpointID epID, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, out Address addr, out ushort port)
    {
        addr = default;
        port = 0;
        // The reply's original destination is the original address.
        var tid = new TupleID
        {
            SrcAddr = epID.LocalAddress,
            SrcPortOrEchoRequestIdent = epID.LocalPort,
            DstAddr = epID.RemoteAddress,
            DstPortOrEchoReplyIdent = epID.RemotePort,
            TransProto = transProto,
            NetProto = netProto,
        };
        ConnTuple? t = ConnForTID(tid);
        if (t is null)
        {
            return ErrNoSuchFile.Instance;
        }
        Conn cn = t.Conn;
        cn.Mu.RLock();
        try
        {
            if (cn.DestinationManip == ManipType.ManipNotPerformed)
            {
                return ErrInvalidOptionValue.Instance;
            }
            addr = cn.Original.TupleID.DstAddr;
            port = cn.Original.TupleID.DstPortOrEchoReplyIdent;
            return null;
        }
        finally
        {
            cn.Mu.RUnlock();
        }
    }

    /// <summary>The priority of the conntrack hook (NfConnTrackPriority).</summary>
    public static (int Priority, bool Ok) NfConnTrackPriority(NFHook hook) => hook switch
    {
        NFHook.NFPrerouting => (-200, true),
        NFHook.NFInput => (int.MaxValue, true),
        NFHook.NFPostrouting => (int.MaxValue, true),
        NFHook.NFOutput => (-200, true),
        _ => (0, false),
    };

    // ---- conntrack_xplat.go: admission ----

    /// <summary>Looks up or creates the connection of pkt; full reports a table that cannot take it (trackPacket).</summary>
    internal ConnTuple? TrackPacket(PacketBuffer pkt, bool skipChecksumValidation, out bool full)
    {
        full = false;
        return GetConnAndUpdateFull(pkt, skipChecksumValidation, ref full);
    }

    private int BucketIndex(in TupleID tid)
    {
        _mu.RLock();
        try
        {
            return Bucket(tid);
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>Validates the first packet and reserves a place in the table (admitNewConn).</summary>
    private bool AdmitNewConn(PacketBuffer pkt, in TupleID tid, MonotonicTime now, ref bool full)
    {
        // Linux creates a TCP entry only for a SYN or a mid-stream pickup ACK.
        if (pkt.TransportProtocolNumber == TCPProtocolNumber &&
            !ConnTrackTCP.StartsTCPConn(new TCP(pkt.TransportHeader().Slice()).Flags()))
        {
            return false;
        }
        if (!Reserve(BucketIndex(tid), now))
        {
            full = true;
            return false;
        }
        return true;
    }

    /// <summary>Gives back a reserved place when another thread inserted the tuple first (cancelReserve).</summary>
    private void CancelReserve() => Interlocked.Decrement(ref _count);

    /// <summary>Lets a SYN reopen a TCP tuple in TIME_WAIT or CLOSE, as Linux does (expireClosedOnSYN).</summary>
    private static void ExpireClosedOnSYN(PacketBuffer pkt, in TupleID tid, ref ConnBucket bkt, MonotonicTime now)
    {
        // An ICMP error about a TCP connection carries no TCP header of its own.
        if (pkt.TransportProtocolNumber != TCPProtocolNumber)
        {
            return;
        }
        Span<byte> th = pkt.TransportHeader().Slice();
        TCPFlags flags = TCPFlagSyn | TCPFlagAck | TCPFlagRst | TCPFlagFin;
        if (th.Length < TCPMinimumSize || (new TCP(th).Flags() & flags) != TCPFlagSyn)
        {
            return;
        }
        if (bkt.ConnForTID(tid, now) is { } t && t.Conn.ClosedTCP())
        {
            t.Conn.Expire();
        }
    }

    // ---- conntrack_limits_xplat.go: the entry limit ----

    /// <summary>
    /// Counts a new connection against nf_conntrack_max and evicts one when
    /// the table is full. Returns false when none can leave (reserve).
    /// </summary>
    private bool Reserve(int hashBucket, MonotonicTime now)
    {
        int n = Interlocked.Increment(ref _count);
        uint max = MaxEntries();
        if (max != 0 && (uint)n > max)
        {
            if (!EarlyDrop(hashBucket, now))
            {
                Interlocked.Decrement(ref _count);
                ConnTrackCold.TableFull();
                return false;
            }
        }
        return true;
    }

    /// <summary>Gives the place of a removed connection back to the count, once (release).</summary>
    internal void Release(Conn cn)
    {
        if (Interlocked.CompareExchange(ref cn.Released, 1, 0) == 0)
        {
            Interlocked.Decrement(ref _count);
        }
    }

    /// <summary>The number of buckets an early drop reads (conntrackEvictionRange).</summary>
    private const int ConntrackEvictionRange = 8;

    /// <summary>Removes the evictable connections of the first bucket that has any (earlyDrop).</summary>
    private bool EarlyDrop(int start, MonotonicTime now)
    {
        ConnBucket[] buckets = TableBuckets();
        List<Conn>? conns = null;
        for (int i = 0; i < ConntrackEvictionRange; i++)
        {
            bool removed = false;
            conns?.Clear();
            Evictable(ref buckets[(start + i) % buckets.Length], now, ref conns);
            if (conns is not null)
            {
                foreach (Conn cn in conns)
                {
                    if (RemoveConn(cn))
                    {
                        removed = true;
                    }
                }
            }
            if (removed)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The confirmed connections an early drop may remove (evictable).</summary>
    private static void Evictable(ref ConnBucket bkt, MonotonicTime now, ref List<Conn>? conns)
    {
        bkt.Mu.RLock();
        try
        {
            for (ConnTuple? t = bkt.Front(); t is not null; t = t.Next)
            {
                Conn cn = t.Conn;
                if (cn.GetFinalizeResult() != FinalizeResult.FinalizeResultSuccess)
                {
                    continue;
                }
                if (cn.TimedOut(now) || !cn.Assured())
                {
                    (conns ??= []).Add(cn);
                }
            }
        }
        finally
        {
            bkt.Mu.RUnlock();
        }
    }

    /// <summary>Removes both tuples of a confirmed connection; false if already removed (removeConn).</summary>
    private bool RemoveConn(Conn cn)
    {
        ConnBucket[] buckets = TableBuckets();
        cn.Mu.RLock();
        TupleID replyID = cn.Reply.TupleID;
        cn.Mu.RUnlock();
        int orig = BucketWithTableLength(cn.Original.TupleID, buckets.Length);
        int repl = BucketWithTableLength(replyID, buckets.Length);
        int lo = Math.Min(orig, repl), hi = Math.Max(orig, repl);

        buckets[lo].Mu.Lock();
        if (hi != lo)
        {
            buckets[hi].Mu.Lock();
        }
        try
        {
            if (Volatile.Read(ref cn.Released) != 0)
            {
                return false;
            }
            buckets[orig].Remove(cn.Original);
            // A connection with equal original and reply tuples has no reply
            // tuple in the table. See Finalize.
            if (!cn.Original.TupleID.Equals(replyID))
            {
                buckets[repl].Remove(cn.Reply);
            }
            Release(cn);
            return true;
        }
        finally
        {
            if (hi != lo)
            {
                buckets[hi].Mu.Unlock();
            }
            buckets[lo].Mu.Unlock();
        }
    }

    /// <summary>Ends the unconfirmed connection of a dropped packet and returns false (dropUnconfirmed).</summary>
    internal bool DropUnconfirmed(PacketBuffer pkt)
    {
        if (pkt.Tuple is { } t)
        {
            pkt.Tuple = null;
            DiscardUnconfirmed(t.Conn);
        }
        return false;
    }

    /// <summary>Removes the original tuple of a connection that was never finalized (discardUnconfirmed).</summary>
    private void DiscardUnconfirmed(Conn cn)
    {
        if (cn.OnceDone)
        {
            return;
        }
        lock (cn.OnceLock)
        {
            if (cn.OnceDone)
            {
                return;
            }
            try
            {
                if (cn.GetFinalizeResult() != 0)
                {
                    return;
                }
                cn.SetFinalizeResult(FinalizeResult.FinalizeResultConflict);
                ConnBucket[] buckets = TableBuckets();
                ref ConnBucket bkt = ref buckets[BucketWithTableLength(cn.Original.TupleID, buckets.Length)];
                bkt.Mu.Lock();
                // The reaper may have removed a timed out connection; it does
                // so under this lock.
                if (Volatile.Read(ref cn.Released) == 0)
                {
                    bkt.Remove(cn.Original);
                    Release(cn);
                }
                bkt.Mu.Unlock();
            }
            finally
            {
                Volatile.Write(ref cn.OnceDone, true);
            }
        }
    }

    /// <summary>Calls visit for each confirmed live connection until it returns false (forEachConfirmed).</summary>
    internal void ForEachConfirmed<TVisitor>(ref TVisitor visit)
        where TVisitor : IConnVisitor, allows ref struct
    {
        ConnBucket[] buckets = TableBuckets();
        MonotonicTime now = Clock.NowMonotonic();
        for (int i = 0; i < buckets.Length; i++)
        {
            if (!ForEachConfirmedInBucket(ref buckets[i], now, ref visit))
            {
                return;
            }
        }
    }

    /// <summary>Visits the confirmed live connections whose original tuple is in the bucket (forEachConfirmedInBucket).</summary>
    internal static bool ForEachConfirmedInBucket<TVisitor>(ref ConnBucket bkt, MonotonicTime now, ref TVisitor visit)
        where TVisitor : IConnVisitor, allows ref struct
    {
        bkt.Mu.RLock();
        try
        {
            for (ConnTuple? t = bkt.Front(); t is not null; t = t.Next)
            {
                Conn cn = t.Conn;
                if (t.Reply || cn.GetFinalizeResult() != FinalizeResult.FinalizeResultSuccess || cn.TimedOut(now))
                {
                    continue;
                }
                if (!visit.Visit(cn, now))
                {
                    return false;
                }
            }
            return true;
        }
        finally
        {
            bkt.Mu.RUnlock();
        }
    }

    /// <summary>The confirmed connection that owns the tuple in either direction (confirmedForTuple).</summary>
    internal Conn? ConfirmedForTuple(in ConntrackTuple t)
    {
        ConnTuple? tup = ConnForTID(new TupleID
        {
            SrcAddr = t.Src,
            SrcPortOrEchoRequestIdent = t.SrcPort,
            DstAddr = t.Dst,
            DstPortOrEchoReplyIdent = t.DstPort,
            TransProto = t.TransProto,
            NetProto = t.NetProto,
        });
        if (tup is null || tup.Conn.GetFinalizeResult() != FinalizeResult.FinalizeResultSuccess)
        {
            return null;
        }
        return tup.Conn;
    }
}

/// <summary>Visits tracked connections without a delegate (the visit callback of forEachConfirmed).</summary>
internal interface IConnVisitor
{
    bool Visit(Conn cn, MonotonicTime now);
}

/// <summary>Cold logging of the connection table.</summary>
internal static class ConnTrackCold
{
    private static readonly ILogger TableFullLog = Log.BasicRateLimitedLogger(Duration.Minute.Nanoseconds());

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void TableFull() => TableFullLog.Warningf($"nf_conntrack: table full, dropping packet");

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal static void Warn(string msg) => Log.Warningf($"{msg}");
}
