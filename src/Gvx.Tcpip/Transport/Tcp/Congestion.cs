// Port of pkg/tcpip/transport/tcp/reno.go, reno_recovery.go,
// sack_recovery.go, cubic.go, and the rackControl half of rack.go.
//
// Go's math.Cbrt is a portable algorithm; .NET's Math.Cbrt calls the C
// library, which may differ in the last bit. GoMathCbrt ports Go's.

using Gvx.Tcpip.Seqnum;
using Gvx.Time;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>NewReno congestion control per RFC 5681 (renoState).</summary>
internal sealed class RenoState(Sender s) : ICongestionControl
{
    private long UpdateSlowStart(long packetsAcked)
    {
        long newcwnd = s.St.SndCwnd + packetsAcked;
        if (newcwnd >= s.St.Ssthresh)
        {
            newcwnd = s.St.Ssthresh;
            s.St.SndCAAckCount = 0;
        }
        packetsAcked -= newcwnd - s.St.SndCwnd;
        s.St.SndCwnd = newcwnd;
        return packetsAcked;
    }

    private void UpdateCongestionAvoidance(long packetsAcked)
    {
        s.St.SndCAAckCount += packetsAcked;
        if (s.St.SndCAAckCount >= s.St.SndCwnd)
        {
            long increase = s.St.SndCAAckCount / s.St.SndCwnd;
            s.St.SndCAAckCount %= s.St.SndCwnd;
            s.St.SndCwnd += increase;
        }
    }

    private void ReduceSlowStartThreshold()
    {
        s.St.Ssthresh = s.St.Outstanding / 2;
        if (s.St.Ssthresh < 2)
        {
            s.St.Ssthresh = 2;
        }
    }

    public void Update(long packetsAcked, Duration rtt, MonotonicTime ackTime)
    {
        if (s.St.SndCwnd < s.St.Ssthresh)
        {
            packetsAcked = UpdateSlowStart(packetsAcked);
            if (packetsAcked == 0)
            {
                return;
            }
        }
        UpdateCongestionAvoidance(packetsAcked);
    }

    public void HandleLossDetected() => ReduceSlowStartThreshold();

    public void HandleRTOExpired()
    {
        ReduceSlowStartThreshold();
        s.St.SndCwnd = 1;
    }

    public void PostRecovery()
    {
    }

    public void HandleWindowRestart() => s.St.SndCAAckCount = 0;
}

/// <summary>NewReno loss recovery per RFC 6582 (renoRecovery).</summary>
internal sealed class RenoRecovery(Sender snd) : ILossRecovery
{
    public void DoRecovery(Segment rcvdSeg, bool fastRetransmit)
    {
        Value ack = rcvdSeg.AckNumber;
        if (!ack.InRange(snd.St.SndUna, new Value(snd.St.SndNxt.Raw + 1)))
        {
            return;
        }

        // A duplicate ACK inflates the window (RFC 6582 section 3.2 step 4).
        if (rcvdSeg.LogicalLen().Raw != 0 || snd.St.SndWnd != rcvdSeg.Window)
        {
            return;
        }
        if (!fastRetransmit && ack == snd.St.FastRecovery.First)
        {
            if (snd.St.SndCwnd < snd.St.FastRecovery.MaxCwnd)
            {
                snd.St.SndCwnd++;
            }
            return;
        }

        // A partial ACK retransmits the next unacknowledged segment.
        snd.St.FastRecovery.First = ack;
        snd.St.DupAckCount = 0;
        snd.ResendSegment();
    }
}

/// <summary>SACK loss recovery per RFC 6675 (sackRecovery).</summary>
internal sealed class SackRecovery(Sender snd) : ILossRecovery
{
    private bool HandleSACKRecovery(long limit, Value end)
    {
        bool dataSent = false;
        snd.SetPipe();

        long smss = snd.Ep.Scoreboard!.SMSS();
        if (limit > smss)
        {
            limit = smss;
        }

        Segment? nextSegHint = snd.WriteList.Front();
        while (snd.St.Outstanding < snd.St.SndCwnd)
        {
            Segment? nextSeg = snd.NextSeg(nextSegHint, out nextSegHint, out bool rescueRtx);
            if (nextSeg is null)
            {
                return dataSent;
            }
            if (!Sender.IsAssignedSequenceNumber(nextSeg) || snd.St.SndNxt.LessThanEq(nextSeg.SequenceNumber))
            {
                // New data.
                if (!snd.MaybeSendSegment(nextSeg, limit, end))
                {
                    return dataSent;
                }
                dataSent = true;
                snd.St.Outstanding++;
                snd.UpdateWriteNext(nextSeg.Next());
                continue;
            }

            // A retransmission: RFC 6675 section 5 step C.
            snd.St.Outstanding++;
            dataSent = true;
            snd.SendSegment(nextSeg);

            Value segEnd = nextSeg.SequenceNumber.Add(nextSeg.LogicalLen());
            if (rescueRtx)
            {
                snd.St.FastRecovery.RescueRxt = snd.St.FastRecovery.Last;
            }
            else
            {
                snd.St.FastRecovery.HighRxt = new Value(segEnd.Raw - 1);
            }
        }
        return dataSent;
    }

    public void DoRecovery(Segment rcvdSeg, bool fastRetransmit)
    {
        if (fastRetransmit)
        {
            snd.ResendSegment();
        }

        // Ignore ACKs outside the window.
        Value ack = rcvdSeg.AckNumber;
        if (!ack.InRange(snd.St.SndUna, new Value(snd.St.SndNxt.Raw + 1)))
        {
            return;
        }

        Value end = snd.St.SndUna.Add(snd.St.SndWnd);
        bool dataSent = HandleSACKRecovery(snd.St.MaxPayloadSize, end);
        snd.PostXmit(dataSent, true);
    }
}

/// <summary>CUBIC congestion control per RFC 8312 with HyStart (cubicState).</summary>
internal sealed class CubicState : ICongestionControl
{
    // HyStart constants.
    private static readonly Duration MinRTTThresh = 4 * Duration.Millisecond;
    private static readonly Duration MaxRTTThresh = 16 * Duration.Millisecond;
    private const long MinRTTDivisor = 8;
    private const ulong NRTTSample = 8;
    private static readonly Duration AckDelta = 2 * Duration.Millisecond;

    // effectivelyInfinity marks an unset RTT.
    private static readonly Duration EffectivelyInfinity = new(long.MaxValue);

    internal TCPCubicState St;
    internal double _cwndEpoch;
    internal long _numCongestionEvents;
    internal readonly Sender _s;

    /// <summary>Creates a cubic state for a checkpoint load, which sets its fields.</summary>
    internal CubicState(Sender s, bool restoring)
    {
        _ = restoring;
        _s = s;
    }

    internal CubicState(Sender s)
    {
        MonotonicTime now = s.Ep.Stack.Clock().NowMonotonic();
        _s = s;
        St.T = now;
        St.Beta = 0.7;
        St.C = 0.4;
        St.EndSeq = s.St.SndNxt;
        St.LastRTT = EffectivelyInfinity;
        St.CurrRTT = EffectivelyInfinity;
        St.LastAck = now;
        St.RoundStart = now;
    }

    private void EnterCongestionAvoidance()
    {
        // RFC 8312 section 4.7 and 4.8.
        _cwndEpoch = _s.St.SndCwnd;
        St.K = Tcp.GoMathCbrt(Math.Max(St.WMax - _cwndEpoch, 0) / St.C);
        St.T = _s.Ep.Stack.Clock().NowMonotonic();
        St.WEst = _cwndEpoch;
        _s.St.SndCAAckCount = 0;
    }

    private void UpdateHyStart(Duration rtt, MonotonicTime ackTime)
    {
        if (rtt < Duration.Zero)
        {
            return;
        }
        MonotonicTime now = ackTime;
        if (St.EndSeq.LessThan(_s.St.SndUna))
        {
            BeginHyStartRound(now);
        }

        // ACK train detection.
        if (now.Sub(St.LastAck) < AckDelta && St.LastRTT < EffectivelyInfinity)
        {
            St.LastAck = now;
            Duration thresh = St.LastRTT / 2;
            if (now.Sub(St.RoundStart) > thresh)
            {
                _s.St.Ssthresh = _s.St.SndCwnd;
            }
        }

        // Delay increase detection.
        if (rtt < St.CurrRTT)
        {
            St.CurrRTT = rtt;
        }
        St.SampleCount++;
        if (St.SampleCount >= NRTTSample && St.LastRTT < EffectivelyInfinity)
        {
            Duration div = St.LastRTT / MinRTTDivisor;
            Duration thresh = MaxRTTThresh < div ? MaxRTTThresh : div;
            if (thresh < MinRTTThresh)
            {
                thresh = MinRTTThresh;
            }
            if (St.CurrRTT >= St.LastRTT + thresh)
            {
                _s.St.Ssthresh = _s.St.SndCwnd;
            }
        }
    }

    private void BeginHyStartRound(MonotonicTime now)
    {
        St.EndSeq = _s.St.SndNxt;
        St.SampleCount = 0;
        St.LastRTT = St.CurrRTT;
        St.CurrRTT = EffectivelyInfinity;
        St.LastAck = now;
        St.RoundStart = now;
    }

    private long UpdateSlowStart(long packetsAcked)
    {
        long newcwnd = _s.St.SndCwnd + packetsAcked;
        bool enterCA = false;
        if (newcwnd >= _s.St.Ssthresh)
        {
            newcwnd = _s.St.Ssthresh;
            enterCA = true;
        }
        packetsAcked -= newcwnd - _s.St.SndCwnd;
        _s.St.SndCwnd = newcwnd;
        if (enterCA)
        {
            // WMax is the window at the first exit from slow start.
            if (_numCongestionEvents == 0)
            {
                St.WMax = _s.St.SndCwnd;
                if (St.WLastMax == 0)
                {
                    St.WLastMax = St.WMax;
                }
            }
            EnterCongestionAvoidance();
        }
        return packetsAcked;
    }

    public void Update(long packetsAcked, Duration rtt, MonotonicTime ackTime)
    {
        bool slowStart = _s.St.SndCwnd < _s.St.Ssthresh;
        if (_s.St.Ssthresh == Tcp.InitialSsthresh && slowStart)
        {
            UpdateHyStart(rtt, ackTime);
        }
        if (slowStart)
        {
            packetsAcked = UpdateSlowStart(packetsAcked);
            if (packetsAcked == 0)
            {
                return;
            }
        }
        Duration srtt;
        lock (_s.Rtt.Mu)
        {
            srtt = _s.Rtt.State.SRTT;
        }
        _s.St.SndCwnd = GetCwnd(packetsAcked, _s.St.SndCwnd, srtt);
    }

    private double CubicCwnd(double t) => St.C * (t * t * t) + Math.Max(St.WMax, _cwndEpoch);

    private long GetCwnd(long packetsAcked, long sndCwnd, Duration srtt)
    {
        if (packetsAcked == 0)
        {
            return sndCwnd;
        }

        Duration elapsed = _s.Ep.Stack.Clock().NowMonotonic().Sub(St.T);
        double elapsedSeconds = elapsed.Seconds();

        // RFC 8312 section 4.1 equation 1.
        St.WC = CubicCwnd(elapsedSeconds - St.K);

        // RFC 8312 section 4.2: the TCP-friendly estimate.
        double cwnd = sndCwnd;
        double alpha = 3 * (1 - St.Beta) / (1 + St.Beta);
        if (St.WEst >= St.WLastMax)
        {
            alpha = 1;
        }
        St.WEst += alpha * packetsAcked / cwnd;
        if (St.WC < St.WEst)
        {
            _s.St.SndCAAckCount = 0;
            return Math.Max(sndCwnd, Tcp.GoFloatToInt64(St.WEst));
        }

        // RFC 8312 sections 4.3 and 4.4: grow toward W_cubic(t+RTT).
        double tEst = (elapsed + srtt).Seconds();
        double wtRtt = CubicCwnd(tEst - St.K);
        long acksPerSegment = long.MaxValue;
        double delta = wtRtt - cwnd;
        if (delta > 0)
        {
            long count = Tcp.GoFloatToInt64(cwnd / delta);
            if (count < long.MaxValue)
            {
                acksPerSegment = Math.Max(count, 2);
            }
        }
        if (_s.St.SndCAAckCount >= acksPerSegment)
        {
            _s.St.SndCAAckCount = 0;
            sndCwnd++;
        }
        _s.St.SndCAAckCount += packetsAcked;
        sndCwnd += _s.St.SndCAAckCount / acksPerSegment;
        _s.St.SndCAAckCount %= acksPerSegment;
        return sndCwnd;
    }

    public void HandleLossDetected()
    {
        _numCongestionEvents++;
        St.T = _s.Ep.Stack.Clock().NowMonotonic();
        St.WLastMax = St.WMax;
        St.WMax = _s.St.SndCwnd;
        FastConvergence();
        ReduceSlowStartThreshold();
    }

    public void HandleRTOExpired()
    {
        St.T = _s.Ep.Stack.Clock().NowMonotonic();
        _numCongestionEvents = 0;
        St.WLastMax = St.WMax;
        St.WMax = _s.St.SndCwnd;
        FastConvergence();
        ReduceSlowStartThreshold();
        _s.St.SndCwnd = 1;
    }

    private void FastConvergence()
    {
        // RFC 8312 section 4.6.
        if (St.WMax < St.WLastMax)
        {
            St.WLastMax = St.WMax;
            St.WMax = St.WMax * (1.0 + St.Beta) / 2.0;
        }
        else
        {
            St.WLastMax = St.WMax;
        }
    }

    public void PostRecovery() => EnterCongestionAvoidance();

    public void HandleWindowRestart()
    {
        if (_s.St.SndCwnd >= _s.St.Ssthresh)
        {
            EnterCongestionAvoidance();
        }
    }

    private void ReduceSlowStartThreshold() =>
        _s.St.Ssthresh = Math.Max(Tcp.GoFloatToInt64(_s.St.SndCwnd * St.Beta), 2);
}

/// <summary>The RACK loss detection state of a sender (rackControl).</summary>
internal sealed class RackControl
{
    internal TCPRACKState St;

    // Whether the sender left recovery since the reorder window was set.
    internal bool _exitedRecovery;

    // The minimum RTT seen.
    internal Duration _minRTT;

    // Whether a tail loss probe retransmission is outstanding.
    internal bool TlpRxtOut;

    // SndNxt when the probe was retransmitted.
    internal Value TlpHighRxt;

    // The sequence number of the ACK that acknowledged the probe.
    internal Value TlpAckSeq;

    internal Sender _snd = null!;

    internal void Init(Sender snd, Value iss)
    {
        St.FACK = iss;
        St.EndSequence = iss;
        St.RTTSeq = iss;
        St.ReoWndIncr = 1;
        _snd = snd;
    }

    /// <summary>Updates the RACK state from an acknowledged segment (update).</summary>
    internal void Update(Segment seg, Segment ackSeg)
    {
        Duration rtt = ackSeg.RcvdTime.Sub(seg.XmitTime);

        // Ignore samples that may come from the original transmission.
        if (seg.XmitCount > 1)
        {
            if (ackSeg.ParsedOptions.TS && ackSeg.ParsedOptions.TSEcr != 0)
            {
                uint retransmitTS = _snd.Ep.TsVal(seg.XmitTime);
                if (new Value(ackSeg.ParsedOptions.TSEcr).LessThan(new Value(retransmitTS)))
                {
                    return;
                }
            }
            if (rtt < _minRTT)
            {
                return;
            }
        }

        St.RTT = rtt;

        if (rtt < _minRTT || _minRTT == Duration.Zero)
        {
            _minRTT = rtt;
        }

        // RFC 8985 section 6.2 step 2: track the most recent transmission.
        Value endSeq = seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize()));
        if (St.XmitTime.Before(seg.XmitTime) || (seg.XmitTime == St.XmitTime && St.EndSequence.LessThan(endSeq)))
        {
            St.XmitTime = seg.XmitTime;
            St.EndSequence = endSeq;
        }
    }

    /// <summary>Detects reordering per RFC 8985 section 6.2 step 3 (detectReorder).</summary>
    internal void DetectReorder(Segment seg)
    {
        Value endSeq = seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize()));
        if (St.FACK.LessThan(endSeq))
        {
            St.FACK = endSeq;
            return;
        }
        if (endSeq.LessThan(St.FACK) && seg.XmitCount == 1)
        {
            St.Reord = true;
        }
    }

    internal void SetDSACKSeen(bool dsackSeen) => St.DSACKSeen = dsackSeen;

    /// <summary>Adapts the reorder window per RFC 8985 section 6.2 step 4 (updateRACKReorderWindow).</summary>
    internal void UpdateRACKReorderWindow()
    {
        bool dsackSeen = St.DSACKSeen;
        Sender snd = _snd;

        // Ignore a D-SACK before the round that raised the window ends.
        if (snd.St.SndUna.LessThan(St.RTTSeq))
        {
            dsackSeen = false;
        }

        if (dsackSeen)
        {
            St.ReoWndIncr++;
            St.RTTSeq = snd.St.SndNxt;
            St.ReoWndPersist = Tcp.TcpRACKRecoveryThreshold;
        }
        else if (_exitedRecovery)
        {
            St.ReoWndPersist--;
            if (St.ReoWndPersist <= 0)
            {
                St.ReoWndIncr = 1;
            }
            _exitedRecovery = false;
        }

        if (!St.Reord)
        {
            if (snd.State is CongestionControlState.RTORecovery or CongestionControlState.SACKRecovery)
            {
                St.ReoWnd = Duration.Zero;
                return;
            }
            if (snd.St.SackedOut >= Tcp.NDupAckThreshold)
            {
                St.ReoWnd = Duration.Zero;
                return;
            }
        }

        Duration srtt;
        lock (snd.Rtt.Mu)
        {
            srtt = snd.Rtt.State.SRTT;
        }
        St.ReoWnd = new Duration(_minRTT.Nanoseconds() / 4 * St.ReoWndIncr);
        if (srtt < St.ReoWnd)
        {
            St.ReoWnd = srtt;
        }
    }

    internal void ExitRecovery() => _exitedRecovery = true;

    /// <summary>Marks segments lost per RFC 8985 section 6.2 step 5 (detectLoss).</summary>
    internal int DetectLoss(MonotonicTime rcvTime)
    {
        Duration timeout = Duration.Zero;
        int numLost = 0;
        Duration clockResolution = _snd.Ep.Stack.ClockResolution();
        for (Segment? seg = _snd.WriteList.Front(); seg is not null && seg.XmitCount != 0; seg = seg.Next())
        {
            if (_snd.Ep.Scoreboard!.IsSACKED(seg.SackBlock()))
            {
                continue;
            }
            if (seg.Lost && seg.XmitCount == 1)
            {
                numLost++;
                continue;
            }

            Value endSeq = seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize()));
            if (seg.XmitTime.Before(St.XmitTime) || (seg.XmitTime == St.XmitTime && endSeq.LessThan(St.EndSequence)))
            {
                Duration timeRemaining = seg.XmitTime.Sub(rcvTime) + St.RTT + St.ReoWnd + clockResolution;
                if (timeRemaining < Duration.Zero || (timeRemaining == Duration.Zero && clockResolution == Duration.Zero))
                {
                    seg.Lost = true;
                    numLost++;
                }
                else
                {
                    Duration timeWait = timeRemaining;
                    if (clockResolution > Duration.Zero)
                    {
                        timeWait += clockResolution;
                    }
                    if (timeWait > timeout)
                    {
                        timeout = timeWait;
                    }
                }
            }
        }

        if (timeout != Duration.Zero && !_snd.ReorderTimer.Enabled())
        {
            _snd.ReorderTimer.Enable(timeout);
        }
        return numLost;
    }

    /// <summary>Detects losses when the reorder timer fires (reorderTimerExpired).</summary>
    internal Error? ReorderTimerExpired()
    {
        if (_snd.ReorderTimer.IsUninitialized() || !_snd.ReorderTimer.CheckExpiration())
        {
            return null;
        }
        if (DetectLoss(_snd.ReorderTimer.Target) > 0)
        {
            Recover(false);
        }
        return null;
    }

    /// <summary>Retransmits lost segments per RFC 8985 section 7 (recover).</summary>
    internal void Recover(bool retransmitHead)
    {
        Sender snd = _snd;
        if (!snd.St.FastRecovery.Active)
        {
            // Skip writeNext past segments already sent.
            Segment? next = snd.WriteNext;
            while (next is not null && next.XmitCount != 0)
            {
                next = next.Next();
            }
            if (next != snd.WriteNext)
            {
                snd.UpdateWriteNext(next);
            }

            snd.Cc.HandleLossDetected();
            snd.EnterRecovery();
            retransmitHead = snd.WriteList.Front()!.Lost;
        }

        if (retransmitHead)
        {
            snd.ResendSegment();
        }

        bool dataSent = false;
        for (Segment? seg = snd.WriteList.Front(); seg is not null && seg.XmitCount > 0; seg = seg.Next())
        {
            if (seg == snd.WriteNext)
            {
                break;
            }
            if (!seg.Lost)
            {
                continue;
            }

            // A segment SACKed after it was marked lost need not be resent.
            if (snd.Ep.Scoreboard!.IsSACKED(seg.SackBlock()))
            {
                seg.Lost = false;
                continue;
            }

            if (snd.St.Outstanding >= snd.St.SndCwnd)
            {
                break;
            }

            if (!snd.MaybeSendSegment(seg, snd.Ep.Scoreboard.SMSS(), snd.St.SndUna.Add(snd.St.SndWnd)))
            {
                break;
            }
            dataSent = true;
            snd.St.Outstanding += Sender.PCount(seg, snd.St.MaxPayloadSize);
        }

        snd.PostXmit(dataSent, true);
    }
}

public static partial class Tcp
{
    // The worst case delayed ACK timeout for the probe timeout (wcDelayedACKTimeout).
    internal static readonly Duration WcDelayedACKTimeout = 200 * Duration.Millisecond;

    // The smallest probe timeout addition (tcpTimeoutMin).
    internal static readonly Duration TcpTimeoutMin = 2 * Duration.Millisecond;

    // The rounds the reorder window persists (tcpRACKRecoveryThreshold).
    internal const sbyte TcpRACKRecoveryThreshold = 16;

    /// <summary>Go's math.Cbrt (cbrt.go), which .NET's Math.Cbrt may differ from in the last bit.</summary>
    internal static double GoMathCbrt(double x)
    {
        const double b1 = 715094163;
        const double b2 = 696219795;
        const double c = 5.42857142857142815906e-01;
        const double d = -7.05306122448979611050e-01;
        const double e = 1.41428571428571436819e+00;
        const double f = 1.60714285714285720630e+00;
        const double g = 3.57142857142857150787e-01;
        const double smallestNormal = 2.22507385850720138309e-308;

        if (x == 0 || double.IsNaN(x) || double.IsInfinity(x))
        {
            return x;
        }

        bool sign = false;
        if (x < 0)
        {
            x = -x;
            sign = true;
        }

        // Rough cube root to 5 bits.
        double t = BitConverter.UInt64BitsToDouble(BitConverter.DoubleToUInt64Bits(x) / 3 + ((ulong)b1 << 32));
        if (x < smallestNormal)
        {
            // Subnormal number.
            t = 1UL << 54;
            t *= x;
            t = BitConverter.UInt64BitsToDouble(BitConverter.DoubleToUInt64Bits(t) / 3 + ((ulong)b2 << 32));
        }

        // New cube root to 23 bits.
        double r = t * t / x;
        double s = c + r * t;
        t *= g + f / (s + e + d / s);

        // Chop to 22 bits, make larger than cbrt(x).
        t = BitConverter.UInt64BitsToDouble((BitConverter.DoubleToUInt64Bits(t) & (0xFFFFFFFFCUL << 28)) + (1UL << 30));

        // One step newton iteration to 53 bits with error less than 0.667ulps.
        s = t * t;
        r = x / s;
        double w = t + t;
        r = (r - t) / (w + r);
        t = t + t * r;

        if (sign)
        {
            t = -t;
        }
        return t;
    }
}
