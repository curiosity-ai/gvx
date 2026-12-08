// Port of pkg/tcpip/transport/tcpconntrack/tcp_conntrack.go.
//
// Go switches handler function pointers after the SYN-ACK. The port keeps a
// phase flag instead, and records which stream saw the first FIN as an enum
// rather than a pointer into the TCB.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;

namespace Gvx.Tcpip.Transport.Tcpconntrack;

/// <summary>The result of a TCB state update (tcpconntrack.Result).</summary>
public enum Result : long
{
    /// <summary>The segment should be dropped.</summary>
    ResultDrop,

    /// <summary>The connection is still being established.</summary>
    ResultConnecting,

    /// <summary>The connection is established.</summary>
    ResultAlive,

    /// <summary>The connection was reset.</summary>
    ResultReset,

    /// <summary>The responder closed the connection first.</summary>
    ResultClosedByResponder,

    /// <summary>The originator closed the connection first.</summary>
    ResultClosedByOriginator,
}

/// <summary>One direction of a tracked TCP connection (tcpconntrack.stream).</summary>
internal struct Stream : IEquatable<Stream>
{
    public Value Una;
    public Value Nxt;
    public Value End;
    public bool FinSeen;
    public Value Fin;
    public bool RstSeen;
    public long ShiftCnt;

    public readonly bool Acceptable(Value segSeq, Size segLen) => Header.Header.Acceptable(segSeq, segLen, Una, End);

    public readonly bool Closed() => FinSeen && Fin.LessThan(Una);

    public readonly Size RwndSize() => Una.Size(End);

    public readonly Size WindowSize(TCP tcp) => new(TcpConntrackMath.Shl(tcp.WindowSize(), ShiftCnt));

    public readonly bool Equals(Stream o) =>
        Una == o.Una && Nxt == o.Nxt && End == o.End && FinSeen == o.FinSeen && Fin == o.Fin && RstSeen == o.RstSeen && ShiftCnt == o.ShiftCnt;

    public override readonly bool Equals(object? obj) => obj is Stream s && Equals(s);

    public override readonly int GetHashCode() => HashCode.Combine(Una, Nxt, End, Fin, ShiftCnt);
}

internal static class TcpConntrackMath
{
    /// <summary>Go uint32 shift: counts of 32 or more give 0; negative counts panic.</summary>
    public static uint Shl(uint v, long n)
    {
        if (n < 0)
        {
            throw new OverflowException("negative shift amount");
        }
        return n >= 32 ? 0 : v << (int)n;
    }
}

/// <summary>A TCP control block that tracks a connection seen in both directions (tcpconntrack.TCB).</summary>
public struct TCB
{
    private const int MaxWindowShift = 14;

    private enum FirstFin : byte
    {
        None,
        Original,
        Reply,
    }

    private Stream _reply;
    private Stream _original;
    private bool _established;
    private FirstFin _firstFin;
    private Result _state;

    /// <summary>Starts tracking from the initial SYN.</summary>
    public Result Init(TCP initialSyn, long dataLen)
    {
        _established = false;
        var iss = new Value(initialSyn.SequenceNumber());
        _original.Una = iss;
        _original.Nxt = iss.Add(LogicalLenSyn(initialSyn, dataLen));
        _original.End = _original.Nxt;
        _reply.ShiftCnt = Header.Header.ParseSynOptions(initialSyn.Options(), isAck: false).WS;
        _reply.Una = default;
        _reply.Nxt = default;
        _reply.End = new Value(initialSyn.WindowSize());
        _state = Result.ResultConnecting;
        return _state;
    }

    /// <summary>Updates the state with a segment from the responder.</summary>
    public Result UpdateStateReply(TCP tcp, long dataLen)
    {
        Result st = _established ? AdaptResult(Update(tcp, ref _reply, ref _original, FirstFin.Reply, dataLen)) : SynSentStateReply(tcp, dataLen);
        if (st != Result.ResultDrop)
        {
            _state = st;
        }
        return st;
    }

    /// <summary>Updates the state with a segment from the originator.</summary>
    public Result UpdateStateOriginal(TCP tcp, long dataLen)
    {
        Result st = _established ? AdaptResult(Update(tcp, ref _original, ref _reply, FirstFin.Original, dataLen)) : SynSentStateOriginal(tcp);
        if (st != Result.ResultDrop)
        {
            _state = st;
        }
        return st;
    }

    /// <summary>The current state.</summary>
    public readonly Result State() => _state;

    /// <summary>Reports whether the connection is neither reset nor closed in both directions.</summary>
    public readonly bool IsAlive() => !_reply.RstSeen && !_original.RstSeen && (!_reply.Closed() || !_original.Closed());

    /// <summary>The next sequence number the originator sends.</summary>
    public readonly Value OriginalSendSequenceNumber() => _original.Nxt;

    /// <summary>The next sequence number the responder sends.</summary>
    public readonly Value ReplySendSequenceNumber() => _reply.Nxt;

    /// <summary>Reports whether the TCB has its zero value.</summary>
    public readonly bool IsEmpty() =>
        _reply.Equals(default) && _original.Equals(default) && _firstFin == FirstFin.None && _state == Result.ResultDrop;

    private readonly Result AdaptResult(Result r)
    {
        if (r != Result.ResultAlive || !_reply.Closed() || !_original.Closed())
        {
            return r;
        }
        return _firstFin == FirstFin.Original ? Result.ResultClosedByOriginator : Result.ResultClosedByResponder;
    }

    private Result SynSentStateReply(TCP tcp, long dataLen)
    {
        TCPFlags flags = tcp.Flags();
        bool ackPresent = (flags & Header.Header.TCPFlagAck) != default;
        var ack = new Value(tcp.AckNumber());
        if (ackPresent && !new Value(ack.Raw - 1).InRange(_original.Una, _original.Nxt))
        {
            return Result.ResultConnecting;
        }
        if ((flags & Header.Header.TCPFlagRst) != default)
        {
            if (ackPresent)
            {
                _reply.RstSeen = true;
                return Result.ResultReset;
            }
            return Result.ResultConnecting;
        }
        if ((flags & Header.Header.TCPFlagSyn) == default)
        {
            return Result.ResultConnecting;
        }

        _original.ShiftCnt = Header.Header.ParseSynOptions(tcp.Options(), ackPresent).WS;
        if (_original.ShiftCnt != -1 && _reply.ShiftCnt != -1)
        {
            if (_original.ShiftCnt > MaxWindowShift)
            {
                _original.ShiftCnt = MaxWindowShift;
            }
            if (_reply.ShiftCnt > MaxWindowShift)
            {
                // Upstream clamps the original stream here, not the reply stream.
                _original.ShiftCnt = MaxWindowShift;
            }
        }
        else
        {
            _original.ShiftCnt = 0;
            _reply.ShiftCnt = 0;
        }

        var irs = new Value(tcp.SequenceNumber());
        _reply.Una = irs;
        _reply.Nxt = irs.Add(LogicalLen(tcp, dataLen, new Size(_reply.End.Raw)));
        _reply.End = new Value(TcpConntrackMath.Shl(_reply.End.Raw, _reply.ShiftCnt));
        _reply.End.UpdateForward(new Size(irs.Raw));

        Size windowSize = _original.WindowSize(tcp);
        _original.End = _original.Una.Add(windowSize);
        if (ackPresent)
        {
            if (_original.Una.LessThan(ack))
            {
                _original.Una = ack;
            }
            Value end = ack.Add(windowSize);
            if (_original.End.LessThan(end))
            {
                _original.End = end;
            }
        }
        _established = true;
        return Result.ResultAlive;
    }

    private Result SynSentStateOriginal(TCP tcp)
    {
        if (tcp.Flags() != Header.Header.TCPFlagSyn || tcp.SequenceNumber() != _original.Una.Raw)
        {
            return Result.ResultDrop;
        }
        var wnd = new Value(tcp.WindowSize());
        if (wnd.Raw > _reply.End.Raw)
        {
            _reply.End = wnd;
        }
        return Result.ResultConnecting;
    }

    private Result Update(TCP tcp, ref Stream reply, ref Stream original, FirstFin replyId, long dataLen)
    {
        var s = new Value(tcp.SequenceNumber());
        if (!reply.Acceptable(s, new Size((uint)dataLen)))
        {
            return Result.ResultAlive;
        }
        TCPFlags flags = tcp.Flags();
        if ((flags & Header.Header.TCPFlagRst) != default)
        {
            reply.RstSeen = true;
            return Result.ResultReset;
        }
        if ((flags & Header.Header.TCPFlagAck) == default || (flags & Header.Header.TCPFlagSyn) != default)
        {
            return Result.ResultAlive;
        }
        var ack = new Value(tcp.AckNumber());
        if (original.Nxt.LessThan(ack))
        {
            return Result.ResultAlive;
        }
        if (original.Una.LessThan(ack))
        {
            original.Una = ack;
        }
        Value oend = ack.Add(original.WindowSize(tcp));
        if (original.End.LessThan(oend))
        {
            original.End = oend;
        }
        Value end = s.Add(LogicalLen(tcp, dataLen, reply.RwndSize()));
        if (reply.Nxt.LessThan(end))
        {
            reply.Nxt = end;
        }
        if ((flags & Header.Header.TCPFlagFin) != default && !reply.FinSeen)
        {
            reply.FinSeen = true;
            reply.Fin = new Value(end.Raw - 1);
            if (_firstFin == FirstFin.None)
            {
                _firstFin = replyId;
            }
        }
        return Result.ResultAlive;
    }

    private static Size LogicalLenSyn(TCP tcp, long dataLen)
    {
        uint length = (uint)dataLen;
        TCPFlags flags = tcp.Flags();
        if ((flags & Header.Header.TCPFlagSyn) != default)
        {
            length++;
        }
        if ((flags & Header.Header.TCPFlagFin) != default)
        {
            length++;
        }
        return new Size(length);
    }

    private static Size LogicalLen(TCP tcp, long dataLen, Size windowSize)
    {
        Size length = LogicalLenSyn(tcp, dataLen);
        return length.Raw > windowSize.Raw ? windowSize : length;
    }
}
