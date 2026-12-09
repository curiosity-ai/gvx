// Port of pkg/tcpip/transport/tcp/rcv.go.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>Reasons to send an ACK soon (ackFlags).</summary>
[Flags]
internal enum AckFlags : byte
{
    None = 0,

    /// <summary>Send an ACK now.</summary>
    AckNow = 1 << 0,

    /// <summary>A segment with PSH or smaller than the MSS arrived.</summary>
    AckPushed = 1 << 1,

    /// <summary>Two such segments arrived.</summary>
    AckPushed2 = 1 << 2,
}

/// <summary>The receiving half of a connection (receiver).</summary>
internal sealed class Receiver
{
    internal TCPReceiverState St;
    internal Endpoint Ep;

    // The receive window advertised last, scaled.
    internal Size _rcvWnd;

    // The RcvNxt when the window was last advertised (RFC 9293 RCV.WUP).
    internal Value _rcvWUP;

    // The buffer used when the window was last advertised.
    internal long _prevBufUsed;

    internal bool Closed;

    // Out-of-order segments, ordered by sequence number.
    internal readonly SegmentHeap PendingRcvdSegments = new();

    internal MonotonicTime LastRcvdAckTime;
    internal bool _delayedACK;
    internal int _quickAcks;
    internal long _rcvMSS;
    internal long _lastSegSize;
    internal AckFlags AckFlagsValue;
    internal bool Pingpong;
    internal MonotonicTime ResponseDeadline;

    /// <summary>Creates a receiver for a checkpoint load, which sets its fields.</summary>
    internal Receiver(Endpoint ep) => Ep = ep;

    /// <summary>Creates a receiver after the handshake (newReceiver).</summary>
    internal Receiver(Endpoint ep, Value irs, Size rcvWnd, byte rcvWndScale)
    {
        MonotonicTime now = ep.Stack.Clock().NowMonotonic();
        Ep = ep;
        St.RcvNxt = new Value(irs.Raw + 1);
        St.RcvAcc = irs.Add(new Size(rcvWnd.Raw + 1));
        St.RcvWndScale = rcvWndScale;
        _rcvWnd = rcvWnd;
        _rcvWUP = new Value(irs.Raw + 1);
        LastRcvdAckTime = now;
        _delayedACK = ep.Protocol.DelayedACKEnabled();
        _quickAcks = Tcp.MaxQuickAcks;
        _rcvMSS = Math.Min((long)ep.Amss, H.TCPDefaultMSS);
        Pingpong = !ep.Ops.GetQuickAck();
        ResponseDeadline = now;
    }

    /// <summary>Reports whether the ACK may wait for the delayed ACK timer (shouldDelayAck).</summary>
    internal bool ShouldDelayAck()
    {
        if (!_delayedACK)
        {
            return false;
        }
        if (_quickAcks > 0 && !Pingpong)
        {
            _quickAcks--;
            return false;
        }
        long unacked = Ep.Snd!.St.MaxSentAck.Size(St.RcvNxt).Raw;
        return unacked <= _rcvMSS && PendingRcvdSegments.Len() == 0 && (AckFlagsValue & AckFlags.AckNow) == 0;
    }

    /// <summary>ACKs after a read when enough data was consumed (ackAfterRead).</summary>
    internal void AckAfterRead()
    {
        if (St.RcvNxt == Ep.Snd!.St.MaxSentAck)
        {
            return;
        }
        long unacked = Ep.Snd.St.MaxSentAck.Size(St.RcvNxt).Raw;
        bool pushed = (AckFlagsValue & AckFlags.AckPushed2) != 0 || ((AckFlagsValue & AckFlags.AckPushed) != 0 && !Pingpong);
        if (unacked > _rcvMSS || (pushed && Ep.ReceiveBufferUsed() == 0))
        {
            Ep.Snd.SendAck();
        }
    }

    /// <summary>Estimates the peer's MSS from segment sizes, as Linux does (measureRcvMSS).</summary>
    private void MeasureRcvMSS(Segment s)
    {
        long lastSegSize = _lastSegSize;
        _lastSegSize = 0;
        long size = s.PayloadSize();
        if (s.Pkt.GROSegmentSize != 0)
        {
            size = s.Pkt.GROSegmentSize;
        }
        if (size >= _rcvMSS)
        {
            _rcvMSS = Math.Min(size, (long)Ep.Amss);
            if (s.Flags.Contains(H.TCPFlagPsh))
            {
                AckFlagsValue |= AckFlags.AckPushed;
            }
            return;
        }
        size += s.Options.Length;
        if (size >= H.TCPDefaultMSS || (size >= H.TCPMinimumMSS
            && !s.Flags.Intersects(H.TCPFlagFin | H.TCPFlagSyn | H.TCPFlagPsh | H.TCPFlagUrg)))
        {
            if (Ep.Inner.SendTSOk)
            {
                size -= H.TCPOptionTSLength + 2;
            }
            _lastSegSize = size;
            if (size == lastSegSize)
            {
                _rcvMSS = size;
                return;
            }
        }
        if ((AckFlagsValue & AckFlags.AckPushed) != 0)
        {
            AckFlagsValue |= AckFlags.AckPushed2;
        }
        AckFlagsValue |= AckFlags.AckPushed;
    }

    /// <summary>Reports whether a segment falls in the receive window (acceptable).</summary>
    internal bool Acceptable(Value segSeq, Size segLen) => H.Acceptable(segSeq, segLen, St.RcvNxt, St.RcvNxt.Add(_rcvWnd));

    private Size CurrentWindow()
    {
        Value endOfWnd = _rcvWUP.Add(_rcvWnd);
        if (endOfWnd.LessThan(St.RcvNxt))
        {
            return default;
        }
        return St.RcvNxt.Size(endOfWnd);
    }

    /// <summary>The ACK number and scaled window to send; it may grow the window (getSendParams).</summary>
    internal (Value RcvNxt, Size RcvWnd) GetSendParams()
    {
        Size newWnd = Ep.SelectWindow();
        Size curWnd = CurrentWindow();
        long unackLen = Ep.Snd!.St.MaxSentAck.Size(St.RcvNxt).Raw;
        long bufUsed = Ep.ReceiveBufferUsed();

        // Grow the window when the application consumes data, or when the
        // peer has more than a segment of overhead unacknowledged.
        bool toGrow = unackLen >= Tcp.SegOverheadSize || bufUsed <= _prevBufUsed;
        if (!toGrow || newWnd.Raw <= curWnd.Raw)
        {
            if (newWnd.Raw == 0)
            {
                Ep.StatsValue.ReceiveErrors.WantZeroRcvWindow.Increment();
            }
            newWnd = curWnd;
        }

        // Reopen a zero window only past the ACK threshold (silly window avoidance).
        if (_rcvWnd.Raw == 0 && newWnd.Raw != 0)
        {
            lock (Ep.RcvQueueMu)
            {
                (bool crossed, bool above) = Ep.WindowCrossedACKThresholdLocked((int)newWnd.Raw, (int)Ep.Ops.GetReceiveBufferSize());
                if (!crossed && !above)
                {
                    newWnd = default;
                }
            }
        }

        _rcvWUP = St.RcvNxt;
        _prevBufUsed = bufUsed;
        uint scaledWnd = Math.Min(newWnd.Raw >> St.RcvWndScale, ushort.MaxValue);

        // Round up so the scaled window never shrinks below the current one.
        if (scaledWnd << St.RcvWndScale < curWnd.Raw)
        {
            scaledWnd++;
        }
        if (scaledWnd == 0)
        {
            Ep.StatsValue.ReceiveErrors.ZeroRcvWindowState.Increment();
        }
        _rcvWnd = new Size(scaledWnd << St.RcvWndScale);
        St.RcvAcc = St.RcvNxt.Add(_rcvWnd);
        return (St.RcvNxt, new Size(scaledWnd));
    }

    internal void NonZeroWindow() => Ep.Snd!.SendAck();

    /// <summary>Consumes an in-order segment; false means it is out of order (consumeSegment).</summary>
    private bool ConsumeSegment(Segment s, Value segSeq, Size segLen, SACKBlock duplicate)
    {
        if (segLen.Raw > 0)
        {
            if (!St.RcvNxt.InWindow(segSeq, segLen))
            {
                return false;
            }
            // Trim data already received.
            if (segSeq.LessThan(St.RcvNxt))
            {
                Size diff = segSeq.Size(St.RcvNxt);
                segLen = new Size(segLen.Raw - diff.Raw);
                segSeq = segSeq.Add(diff);
                s.SequenceNumber = s.SequenceNumber.Add(diff);
                s.TrimFront(diff);
            }
            Ep.ReadyToRead(s);
        }
        else if (segSeq != St.RcvNxt)
        {
            return false;
        }

        St.RcvNxt = segSeq.Add(segLen);
        if (St.RcvAcc.LessThan(St.RcvNxt))
        {
            St.RcvAcc = St.RcvNxt;
        }

        Tcp.TrimSACKBlockList(ref Ep.Sack, St.RcvNxt);

        if (s.Flags.Contains(H.TCPFlagFin))
        {
            St.RcvNxt = new Value(St.RcvNxt.Raw + 1);

            if (duplicate.Start != duplicate.End)
            {
                Ep.Snd!.SendDSACK(duplicate);
            }
            else
            {
                Ep.Snd!.SendAck();
            }

            Closed = true;
            Ep.ReadyToRead(null);

            switch (Ep.EndpointState())
            {
                case TcpState.StateEstablished:
                    Ep.SetEndpointState(TcpState.StateCloseWait);
                    break;
                case TcpState.StateFinWait1:
                    if (s.Flags.Contains(H.TCPFlagAck) && Ep.Snd.FinSent && s.AckNumber == Ep.Snd.St.SndNxt)
                    {
                        Ep.SetEndpointState(TcpState.StateTimeWait);
                    }
                    else
                    {
                        Ep.SetEndpointState(TcpState.StateClosing);
                    }
                    break;
                case TcpState.StateFinWait2:
                    Ep.SetEndpointState(TcpState.StateTimeWait);
                    break;
            }

            // Drop pending segments past the FIN, except s itself.
            int first = 0;
            if (PendingRcvdSegments.Len() != 0 && PendingRcvdSegments[0] == s)
            {
                first = 1;
            }
            for (int i = first; i < PendingRcvdSegments.Len(); i++)
            {
                St.PendingBufUsed -= PendingRcvdSegments[i].SegMemSize();
                PendingRcvdSegments[i].DecRef();
            }
            PendingRcvdSegments.Truncate(first);

            Ep.UpdateConnDirectionStateRcvClosed();
            return true;
        }

        // An ACK of our FIN.
        if (s.Flags.Contains(H.TCPFlagAck) && Ep.Snd!.FinSent && s.AckNumber == Ep.Snd.St.SndNxt)
        {
            switch (Ep.EndpointState())
            {
                case TcpState.StateFinWait1:
                    Ep.SetEndpointState(TcpState.StateFinWait2);
                    Ep.MaybeStartFinWait2TimerLocked();
                    Ep.WaiterQueue.Notify(EventMask.EventInternal);
                    break;
                case TcpState.StateClosing:
                    Ep.SetEndpointState(TcpState.StateTimeWait);
                    break;
                case TcpState.StateLastAck:
                    Ep.TransitionToStateCloseLocked();
                    break;
            }
        }
        return true;
    }

    /// <summary>Samples the RTT for receive buffer auto-tuning (updateRTT).</summary>
    private void UpdateRTT(MonotonicTime rcvdTime)
    {
        lock (Ep.RcvQueueMu)
        {
            ref RcvBufAutoTuneParams p = ref Ep.RcvBuf.RcvAutoParams;
            if (p.RTTMeasureTime == default)
            {
                p.RTTMeasureTime = rcvdTime;
                p.RTTMeasureSeqNumber = St.RcvNxt.Add(_rcvWnd);
                return;
            }
            if (St.RcvNxt.LessThan(p.RTTMeasureSeqNumber))
            {
                return;
            }
            Duration rtt = rcvdTime.Sub(p.RTTMeasureTime);
            if (p.RTT == Duration.Zero || rtt < p.RTT)
            {
                p.RTT = rtt;
            }
            p.RTTMeasureTime = rcvdTime;
            p.RTTMeasureSeqNumber = St.RcvNxt.Add(_rcvWnd);
        }
    }

    /// <summary>Checks a segment in a closing state; it may abort the connection (handleRcvdSegmentClosing).</summary>
    private Error? HandleRcvdSegmentClosing(Segment s, TcpState state, bool closed, out bool drop)
    {
        drop = false;
        bool rcvClosed;
        lock (Ep.RcvQueueMu)
        {
            rcvClosed = Ep.RcvBuf.RcvClosed || Closed;
        }

        bool checkFinWait = false;
        switch (state)
        {
            case TcpState.StateCloseWait:
            case TcpState.StateClosing:
            case TcpState.StateLastAck:
                if (!s.SequenceNumber.LessThanEq(St.RcvNxt))
                {
                    // Data after the FIN is acceptable but ignored.
                    drop = true;
                    return null;
                }
                checkFinWait = true;
                break;
            case TcpState.StateFinWait1:
            case TcpState.StateFinWait2:
                checkFinWait = true;
                break;
        }

        if (checkFinWait)
        {
            // An ACK of data we did not send gets a challenge ACK.
            if (Ep.Snd!.St.SndNxt.LessThan(s.AckNumber))
            {
                Ep.Snd.MaybeSendOutOfWindowAck(s);
                drop = true;
                return null;
            }

            // Linux resets when data arrives after the receive side closed.
            Value endDataSeq = s.SequenceNumber.Add(new Size((uint)s.PayloadSize()));
            if (state != TcpState.StateCloseWait && rcvClosed && St.RcvNxt.LessThan(endDataSeq))
            {
                drop = true;
                return ErrConnectionAborted.Instance;
            }
            if (state != TcpState.StateFinWait1
                && !(s.SequenceNumber.Add(s.LogicalLen()).LessThanEq(St.RcvNxt) || s.LogicalLen().Raw == 0)
                && closed
                && (!s.Flags.Contains(H.TCPFlagFin) || s.SequenceNumber.Add(s.LogicalLen()).Raw != St.RcvNxt.Raw + 1))
            {
                // New data after close, other than the peer's FIN, resets.
                drop = true;
                return ErrConnectionAborted.Instance;
            }
        }

        // Drop data that will never be read once reading is shut down.
        Value segEnd = s.SequenceNumber.Add(new Size((uint)s.PayloadSize()));
        if (rcvClosed && !segEnd.LessThanEq(St.RcvNxt))
        {
            drop = true;
            return null;
        }
        return null;
    }

    /// <summary>Handles the data and FIN of a received segment (handleRcvdSegment).</summary>
    internal Error? HandleRcvdSegment(Segment s, out bool drop)
    {
        drop = false;
        TcpState state = Ep.EndpointState();
        bool closed = Ep.ClosedFlag;

        var segLen = new Size((uint)s.PayloadSize());
        Value segSeq = s.SequenceNumber;

        // A segment below RcvNxt is a duplicate to report with D-SACK.
        SACKBlock duplicate = default;
        if (Ep.Inner.SACKPermitted && segSeq.LessThan(St.RcvNxt))
        {
            duplicate = new SACKBlock(segSeq, segSeq.Add(new Size(Math.Min(s.LogicalLen().Raw, segSeq.Size(St.RcvNxt).Raw))));
        }

        // RFC 9293: ACK unacceptable segments and drop them.
        if (!Acceptable(segSeq, segLen))
        {
            // RFC 7323 section 4.3: update TS.Recent for a zero-window probe at RcvNxt.
            if (segSeq == St.RcvNxt && Ep.Inner.SendTSOk && s.ParsedOptions.TS)
            {
                Ep.UpdateRecentTimestamp(s.ParsedOptions.TSVal, Ep.Snd!.St.MaxSentAck, segSeq);
            }
            if (duplicate.Start != duplicate.End)
            {
                Ep.Snd!.SendDSACK(duplicate);
            }
            else
            {
                Ep.Snd!.MaybeSendOutOfWindowAck(s);
            }
            drop = true;
            return null;
        }

        if (state != TcpState.StateEstablished)
        {
            Error? err = HandleRcvdSegmentClosing(s, state, closed, out bool cdrop);
            if (cdrop || err is not null)
            {
                drop = cdrop;
                return err;
            }
        }

        // Keepalive uses the time of the last segment.
        LastRcvdAckTime = s.RcvdTime;

        if (segLen.Raw > 0)
        {
            ResponseDeadline = s.RcvdTime.Add(Tcp.DelayedAckTimeout);
            MeasureRcvMSS(s);
        }

        if (!ConsumeSegment(s, segSeq, segLen, duplicate))
        {
            if (segLen.Raw > 0 || s.Flags.Contains(H.TCPFlagFin))
            {
                // Queue out-of-order data while it uses under 3/4 of the buffer.
                long rcvBufSize = Ep.Ops.GetReceiveBufferSize();
                if (rcvBufSize > 0 && St.PendingBufUsed + segLen.Raw < rcvBufSize - rcvBufSize / 4)
                {
                    lock (Ep.RcvQueueMu)
                    {
                        St.PendingBufUsed += s.SegMemSize();
                    }
                    s.IncRef();
                    PendingRcvdSegments.Push(s);
                    Tcp.UpdateSACKBlocks(ref Ep.Sack, segSeq, segSeq.Add(segLen), St.RcvNxt);
                }

                // RFC 5681 section 3.2: ACK out-of-order segments immediately.
                Ep.Snd!.SendAck();
            }
            return null;
        }

        // Sample the RTT for receive buffer auto-tuning.
        if (segLen.Raw > 0)
        {
            UpdateRTT(s.RcvdTime);
        }

        // Consume pending segments that are now in order.
        bool hadGap = PendingRcvdSegments.Len() > 0;
        while (!Closed && PendingRcvdSegments.Len() > 0)
        {
            Segment ps = PendingRcvdSegments[0];
            var psLen = new Size((uint)ps.PayloadSize());
            Value psSeq = ps.SequenceNumber;

            // Skip segments that are fully below RcvNxt.
            if (!psSeq.Add(new Size(psLen.Raw - 1)).LessThan(St.RcvNxt) && !ConsumeSegment(ps, psSeq, psLen, duplicate))
            {
                break;
            }

            PendingRcvdSegments.Pop();
            lock (Ep.RcvQueueMu)
            {
                St.PendingBufUsed -= ps.SegMemSize();
            }
            ps.DecRef();
        }

        // RFC 5681 section 4.2: ACK at once when a gap fills.
        if (hadGap && PendingRcvdSegments.Len() == 0 && !Closed)
        {
            AckFlagsValue |= AckFlags.AckNow;
        }

        if (duplicate.Start != duplicate.End && !Closed)
        {
            Ep.Snd!.SendDSACK(duplicate);
        }
        return null;
    }

    /// <summary>Handles a segment in TIME-WAIT (handleTimeWaitSegment).</summary>
    internal (bool ResetTimeWait, bool NewSyn) HandleTimeWaitSegment(Segment s)
    {
        Value segSeq = s.SequenceNumber;
        var segLen = new Size((uint)s.PayloadSize());

        // RFC 1337: ignore RSTs in TIME-WAIT.
        if (s.Flags.Contains(H.TCPFlagRst))
        {
            return (false, false);
        }

        // RFC 6191: a SYN above RcvNxt may reuse the tuple.
        if (s.Flags.Contains(H.TCPFlagSyn) && St.RcvNxt.LessThan(segSeq))
        {
            return (false, true);
        }

        if (!s.Flags.Contains(H.TCPFlagAck))
        {
            return (false, false);
        }

        if (Ep.Inner.SendTSOk && s.ParsedOptions.TS)
        {
            Ep.UpdateRecentTimestamp(s.ParsedOptions.TSVal, Ep.Snd!.St.MaxSentAck, segSeq);
        }

        // A retransmitted FIN: ACK it and restart the timer.
        if (segSeq.Add(new Size(1)) == St.RcvNxt && s.Flags.Contains(H.TCPFlagFin))
        {
            Ep.Snd!.SendAck();
            return (true, false);
        }

        // RFC 9293: ACK unexpected segments in TIME-WAIT.
        if (segSeq != St.RcvNxt || segLen.Raw != 0)
        {
            Ep.Snd!.SendAck();
        }
        return (false, false);
    }
}
