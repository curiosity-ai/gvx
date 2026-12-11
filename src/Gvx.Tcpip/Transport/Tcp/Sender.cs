// Port of pkg/tcpip/transport/tcp/snd.go and the sender half of rack.go
// (shouldSchedulePTO, schedulePTO, probeTimerExpired, detectTLPRecovery).
//
// Go's protectedWriteList keeps a map of the segments in the list to catch
// misuse; the port keeps a flag on each segment.

using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>A congestion control algorithm (congestionControl).</summary>
internal interface ICongestionControl
{
    void HandleLossDetected();

    void HandleRTOExpired();

    void HandleWindowRestart();

    void Update(long packetsAcked, Duration rtt, MonotonicTime ackTime);

    void PostRecovery();
}

/// <summary>A loss recovery algorithm (lossRecovery).</summary>
internal interface ILossRecovery
{
    void DoRecovery(Segment rcvdSeg, bool fastRetransmit);
}

/// <summary>The write list of a sender, which rejects double inserts (protectedWriteList).</summary>
internal struct ProtectedWriteList
{
    internal SegmentList List;

    internal readonly Segment? Front() => List.Front();

    internal readonly Segment? Back() => List.Back();

    internal void Remove(Segment seg)
    {
        if (!seg.InWriteList)
        {
            throw new InvalidOperationException("segment not found write list");
        }
        List.Remove(seg);
        seg.InWriteList = false;
    }

    internal void PushBack(Segment seg)
    {
        if (seg.InWriteList)
        {
            throw new InvalidOperationException("segment already in write list");
        }
        List.PushBack(seg);
        seg.InWriteList = true;
    }

    internal void InsertAfter(Segment before, Segment seg)
    {
        if (seg.InWriteList)
        {
            throw new InvalidOperationException("segment already in write list");
        }
        List.InsertAfter(before, seg);
        seg.InWriteList = true;
    }
}

/// <summary>The RTT estimate and its lock (rtt).</summary>
internal sealed class RttState
{
    internal readonly Lock Mu = new();
    internal TCPRTTState State;
}

/// <summary>The sending half of a connection (sender).</summary>
internal sealed partial class Sender
{
    internal TCPSenderState St;
    internal readonly Endpoint Ep;

    // Whether the FIN was sent.
    internal bool FinSent;

    // The end of the last sent segment smaller than the MSS, for Nagle.
    internal Value SmallSegmentEnd;

    internal ILossRecovery Lr = null!;
    internal MonotonicTime FirstRetransmittedSegXmitTime;
    internal bool ZeroWindowProbing;
    internal uint UnackZeroWindowProbes;
    internal Segment? WriteNext;
    internal ProtectedWriteList WriteList;
    internal readonly TcpTimer ResendTimer = new();
    internal readonly RttState Rtt = new();
    internal Duration MinRTO;
    internal Duration MaxRTO;
    internal uint MaxRetries;
    internal bool Gso;
    internal CongestionControlState State;
    internal ICongestionControl Cc = null!;
    internal readonly RackControl Rc = new();
    internal readonly TcpTimer ReorderTimer = new();
    internal readonly TcpTimer ProbeTimer = new();
    internal bool SpuriousRecovery;
    internal uint RetransmitTS;
    internal bool StartCork;
    internal readonly TcpTimer CorkTimer = new();
    internal readonly TcpTimer AckTimer = new();

    internal Sender(Endpoint ep) => Ep = ep;

    /// <summary>Creates the sender of ep after the handshake (initSender).</summary>
    internal static void InitSender(Endpoint ep, Value iss, Value irs, Size sndWnd, ushort mss, long sndWndScale)
    {
        long maxPayloadSize = mss - ep.MaxOptionSize();
        var issPlus1 = new Value(iss.Raw + 1);
        var s = new Sender(ep);
        s.St.SndWnd = sndWnd;
        s.St.SndUna = issPlus1;
        s.St.SndNxt = issPlus1;
        s.St.RTTMeasureSeqNum = issPlus1;
        s.St.LastSendTime = ep.Stack.Clock().NowMonotonic();
        s.St.MaxPayloadSize = maxPayloadSize;
        s.St.MaxSentAck = new Value(irs.Raw + 1);
        s.St.FastRecovery.Last = iss;
        s.St.FastRecovery.HighRxt = iss;
        s.St.FastRecovery.RescueRxt = iss;
        s.St.RTO = Duration.Second;
        s.SmallSegmentEnd = issPlus1;
        s.Gso = ep.Gso.Type != GSOType.GSONone;
        ep.Snd = s;

        if (s.Gso)
        {
            ep.Gso.MSS = (ushort)maxPayloadSize;
        }

        s.Cc = s.InitCongestionControl(ep.Cc);
        s.Lr = s.InitLossRecovery();
        s.Rc.Init(s, iss);

        if (sndWndScale > 0)
        {
            s.St.SndWndScale = (byte)sndWndScale;
        }

        IClock clock = ep.Stack.Clock();
        s.ResendTimer.Init(clock, ep.TimerHandler(s.RetransmitTimerExpired));
        s.ReorderTimer.Init(clock, ep.TimerHandler(s.Rc.ReorderTimerExpired));
        s.ProbeTimer.Init(clock, ep.TimerHandler(s.ProbeTimerExpired));
        s.CorkTimer.Init(clock, ep.TimerHandler(s.CorkTimerExpired));
        s.AckTimer.Init(clock, ep.TimerHandler(s.AckTimerExpired));

        s.UpdateMaxPayloadSize((int)ep.Route!.MTU(), 0);
        ep.Scoreboard = SACKScoreboard.NewSACKScoreboard((ushort)s.St.MaxPayloadSize, iss);

        var minRTO = new TCPMinRTOOption();
        Error? err = ep.Stack.TransportProtocolOption(Tcp.ProtocolNumber, minRTO);
        if (err is not null)
        {
            throw new InvalidOperationException($"unable to get minRTO from stack: {err}");
        }
        s.MinRTO = minRTO.Value;

        var maxRTO = new TCPMaxRTOOption();
        err = ep.Stack.TransportProtocolOption(Tcp.ProtocolNumber, maxRTO);
        if (err is not null)
        {
            throw new InvalidOperationException($"unable to get maxRTO from stack: {err}");
        }
        s.MaxRTO = maxRTO.Value;

        var maxRetries = new TCPMaxRetriesOption();
        err = ep.Stack.TransportProtocolOption(Tcp.ProtocolNumber, maxRetries);
        if (err is not null)
        {
            throw new InvalidOperationException($"unable to get maxRetries from stack: {err}");
        }
        s.MaxRetries = (uint)maxRetries.Value;
    }

    internal ICongestionControl InitCongestionControl(string congestionControlName)
    {
        St.SndCwnd = Tcp.InitialCwnd;
        St.Ssthresh = Tcp.InitialSsthresh;
        return congestionControlName switch
        {
            Tcp.CcCubic => new CubicState(this),
            _ => new RenoState(this),
        };
    }

    private ILossRecovery InitLossRecovery() => Ep.Inner.SACKPermitted ? new SackRecovery(this) : new RenoRecovery(this);

    /// <summary>Shrinks the MSS for a smaller MTU; count is the number of lost packets (updateMaxPayloadSize).</summary>
    internal void UpdateMaxPayloadSize(int mtu, int count)
    {
        long m = mtu - H.TCPMinimumSize;
        m -= Ep.MaxOptionSize();

        // Only shrink the MSS.
        if (m >= St.MaxPayloadSize)
        {
            return;
        }
        if (m <= 0)
        {
            m = 1;
        }

        long oldMSS = St.MaxPayloadSize;
        St.MaxPayloadSize = m;
        if (Gso)
        {
            Ep.Gso.MSS = (ushort)m;
        }

        if (count == 0)
        {
            // updateMaxPayloadSize is also called on the first send.
            return;
        }

        Ep.Scoreboard!.SetSMSS((ushort)m);

        St.Outstanding -= count;
        if (St.Outstanding < 0)
        {
            St.Outstanding = 0;
        }

        // Rewind writeNext to the first segment larger than the new MSS.
        Segment? nextSeg = WriteNext;
        for (Segment? seg = WriteList.Front(); seg is not null; seg = seg.Next())
        {
            if (seg == WriteNext)
            {
                break;
            }
            if (nextSeg == WriteNext && seg.PayloadSize() > m)
            {
                nextSeg = seg;
            }
            if (Ep.Inner.SACKPermitted && Ep.Scoreboard.IsSACKED(seg.SackBlock()))
            {
                St.SackedOut -= PCount(seg, oldMSS);
                St.SackedOut += PCount(seg, St.MaxPayloadSize);
            }
        }

        UpdateWriteNext(nextSeg);
        SendData();
    }

    internal void SendAck() => SendEmptyAck(St.SndNxt, Ep.CurrentSACKBlocks(H.TCPFlagAck));

    /// <summary>Sends an ACK with a D-SACK block first (sendDSACK).</summary>
    internal void SendDSACK(SACKBlock duplicate)
    {
        Span<SACKBlock> blocks = stackalloc SACKBlock[1 + Tcp.MaxSACKBlocks];
        blocks[0] = duplicate;
        ReadOnlySpan<SACKBlock> cur = Ep.CurrentSACKBlocks(H.TCPFlagAck);
        int n = Math.Min(cur.Length, Tcp.MaxSACKBlocks);
        cur[..n].CopyTo(blocks[1..]);
        SendEmptyAck(St.SndNxt, blocks[..(1 + n)]);
    }

    /// <summary>Updates the RTO from an RTT sample per RFC 6298 and RFC 7323 (updateRTO).</summary>
    internal void UpdateRTO(Duration rtt)
    {
        if (rtt < Duration.Zero)
        {
            return;
        }
        Rtt.Mu.Enter();
        if (!Rtt.State.SRTTInited)
        {
            Rtt.State.RTTVar = rtt / 2;
            Rtt.State.SRTT = rtt;
            Rtt.State.SRTTInited = true;
        }
        else
        {
            Duration diff = Rtt.State.SRTT - rtt;
            if (diff < Duration.Zero)
            {
                diff = -diff;
            }
            if (!Ep.Inner.SendTSOk)
            {
                Rtt.State.RTTVar = (3 * Rtt.State.RTTVar + diff) / 4;
                Rtt.State.SRTT = (7 * Rtt.State.SRTT + rtt) / 8;
            }
            else
            {
                // RFC 7323 Appendix G: scale alpha and beta by the expected
                // number of samples per RTT.
                if (St.Outstanding == 0)
                {
                    Rtt.Mu.Exit();
                    return;
                }
                double expectedSamples = Math.Ceiling(St.Outstanding / 2.0);
                const double alpha = 0.125;
                const double beta = 0.25;
                double alphaPrime = alpha / expectedSamples;
                double betaPrime = beta / expectedSamples;
                double rttVar = (1 - betaPrime) * Rtt.State.RTTVar.Seconds() + betaPrime * diff.Seconds();
                double srtt = (1 - alphaPrime) * Rtt.State.SRTT.Seconds() + alphaPrime * rtt.Seconds();
                Rtt.State.RTTVar = new Duration(Tcp.GoFloatToInt64(rttVar * Duration.SecondNs));
                Rtt.State.SRTT = new Duration(Tcp.GoFloatToInt64(srtt * Duration.SecondNs));
            }
        }

        if (Rtt.State.SRTT < Tcp.MinSRTT)
        {
            Rtt.State.SRTT = Tcp.MinSRTT;
        }

        St.RTO = Rtt.State.SRTT + 4 * Rtt.State.RTTVar;
        St.RTTState = Rtt.State;
        Rtt.Mu.Exit();

        if (St.RTO < MinRTO)
        {
            St.RTO = MinRTO;
        }
        if (St.RTO > MaxRTO)
        {
            St.RTO = MaxRTO;
        }
    }

    /// <summary>Retransmits the first segment of the write list (resendSegment).</summary>
    internal void ResendSegment()
    {
        Segment? seg = WriteList.Front();
        if (seg is null)
        {
            return;
        }
        if (seg.PayloadSize() > St.MaxPayloadSize)
        {
            SplitSeg(seg, (int)St.MaxPayloadSize);
        }

        // RFC 6675 section 5: HighRxt is the highest retransmitted sequence number.
        St.FastRecovery.HighRxt = new Value(seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize())).Raw - 1);
        St.FastRecovery.RescueRxt = new Value(seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize())).Raw - 1);
        SendSegment(seg);
        if (WriteNext == seg)
        {
            UpdateWriteNext(seg.Next());
        }
        Ep.Stack.StatsValue.TCP.FastRetransmit.Increment();
        Ep.StatsValue.SendErrors.FastRetransmit.Increment();

        SetPipe();
    }

    /// <summary>Retransmits on RTO expiry with exponential backoff (retransmitTimerExpired).</summary>
    internal Error? RetransmitTimerExpired()
    {
        if (ResendTimer.IsUninitialized() || !ResendTimer.CheckExpiration())
        {
            return null;
        }

        if (WriteList.Front() is null)
        {
            return null;
        }

        Ep.Stack.StatsValue.TCP.Timeouts.Increment();
        Ep.StatsValue.SendErrors.Timeouts.Increment();

        // A TLP retransmission is no longer outstanding after an RTO.
        Rc.TlpRxtOut = false;

        Duration uto = Ep.UserTimeout;

        if (FirstRetransmittedSegXmitTime == default)
        {
            FirstRetransmittedSegXmitTime = WriteList.Front()!.XmitTime;
        }

        Duration elapsed = Ep.Stack.Clock().NowMonotonic().Sub(FirstRetransmittedSegXmitTime);
        Duration remaining = MaxRTO;
        if (uto != Duration.Zero)
        {
            remaining = uto - elapsed;
        }

        if (remaining <= Duration.Zero || UnackZeroWindowProbes >= MaxRetries)
        {
            Ep.Stack.StatsValue.TCP.EstablishedTimedout.Increment();
            return ErrTimeout.Instance;
        }

        // RFC 6298 section 5.5: back off the timer.
        St.RTO *= 2;
        if (St.RTO > MaxRTO)
        {
            St.RTO = MaxRTO;
        }
        if (St.RTO > remaining)
        {
            St.RTO = remaining;
        }

        // A window probe when everything is acknowledged and the window is closed.
        if (ZeroWindowProbing && St.SndUna == St.SndNxt)
        {
            SendZeroWindowProbe();
            return null;
        }

        St.FastRecovery.Last = new Value(St.SndNxt.Raw - 1);

        if (St.FastRecovery.Active)
        {
            LeaveRecovery();
        }

        StartSpuriousRecoveryDetection();
        State = CongestionControlState.RTORecovery;
        Cc.HandleRTOExpired();

        St.Outstanding = 0;

        // RFC 6675 section 5.1: forget SACK information on an RTO.
        Ep.Scoreboard!.Reset();
        UpdateWriteNext(WriteList.Front());

        if (ZeroWindowProbing)
        {
            SendZeroWindowProbe();
            return null;
        }

        Segment? seg = WriteNext;
        if (seg is not null && seg.XmitCount > MaxRetries)
        {
            Ep.Stack.StatsValue.TCP.EstablishedTimedout.Increment();
            return ErrTimeout.Instance;
        }

        SendData();
        return null;
    }

    /// <summary>The number of MSS-sized packets in seg (pCount).</summary>
    internal static long PCount(Segment seg, long maxPayloadSize)
    {
        int size = seg.PayloadSize();
        if (size == 0)
        {
            return 1;
        }
        return (size - 1) / maxPayloadSize + 1;
    }

    /// <summary>Splits seg so that it carries at most size bytes (splitSeg).</summary>
    internal void SplitSeg(Segment seg, int size)
    {
        if (seg.PayloadSize() <= size)
        {
            return;
        }
        Segment nSeg = seg.Clone();
        nSeg.Pkt.Data().TrimFront(size);
        nSeg.SequenceNumber = nSeg.SequenceNumber.Add(new Size((uint)size));
        WriteList.InsertAfter(seg, nSeg);

        // The PSH flag stays only on the last segment.
        if (seg.PayloadSize() > St.MaxPayloadSize)
        {
            seg.Flags ^= H.TCPFlagPsh;
        }
        seg.Pkt.Data().CapLength(size);
    }

    /// <summary>The next segment to send in SACK recovery per RFC 6675 NextSeg (NextSeg).</summary>
    internal Segment? NextSeg(Segment? nextSegHint, out Segment? hint, out bool rescueRtx)
    {
        hint = null;
        rescueRtx = false;
        Segment? s3 = null;
        Segment? s4 = null;
        for (Segment? seg = nextSegHint; seg is not null; seg = seg.Next())
        {
            // Stop at unsent segments.
            if (!IsAssignedSequenceNumber(seg) || St.SndNxt.LessThanEq(seg.SequenceNumber))
            {
                hint = null;
                break;
            }
            Value segSeq = seg.SequenceNumber;
            ushort smss = Ep.Scoreboard!.SMSS();
            if (seg.PayloadSize() > smss)
            {
                SplitSeg(seg, smss);
            }

            if (!Ep.Scoreboard.IsSACKED(new SACKBlock(segSeq, segSeq.Add(new Size(1)))))
            {
                // Rule 1: a lost segment above HighRxt.
                if (St.FastRecovery.HighRxt.LessThan(segSeq) && segSeq.LessThan(Ep.Scoreboard.MaxSACKED()))
                {
                    if (Ep.Scoreboard.IsLost(segSeq))
                    {
                        hint = seg.Next();
                        return seg;
                    }
                    // Rule 3: an unsacked segment above HighRxt.
                    if (s3 is null)
                    {
                        s3 = seg;
                        hint = seg.Next();
                    }
                }

                // Rule 4: a rescue retransmission.
                if (St.FastRecovery.RescueRxt.LessThan(new Value(St.SndUna.Raw - 1)))
                {
                    if (s4 is not null)
                    {
                        if (s4.SequenceNumber.LessThan(segSeq))
                        {
                            s4 = seg;
                        }
                    }
                    else
                    {
                        s4 = seg;
                    }
                }
            }
        }

        // Rule 2: new data.
        for (Segment? seg = WriteNext; seg is not null; seg = seg.Next())
        {
            if (IsAssignedSequenceNumber(seg) && seg.SequenceNumber.LessThan(St.SndNxt))
            {
                continue;
            }
            hint = null;
            return seg;
        }

        if (s3 is not null)
        {
            return s3;
        }

        hint = null;
        rescueRtx = true;
        return s4;
    }

    /// <summary>Sends seg if the window, Nagle, and cork allow it (maybeSendSegment).</summary>
    internal bool MaybeSendSegment(Segment seg, long limit, Value end)
    {
        bool newData = !IsAssignedSequenceNumber(seg);
        if (newData)
        {
            if (seg.PayloadSize() != 0)
            {
                long available = St.SndNxt.Size(end).Raw;
                if (available > limit)
                {
                    available = limit;
                }

                // Coalesce segments that fit.
                bool nextTooBig = false;
                for (Segment? nSeg = seg.Next(); nSeg is not null && nSeg.PayloadSize() != 0; nSeg = seg.Next())
                {
                    if (seg.PayloadSize() + nSeg.PayloadSize() > available)
                    {
                        nextTooBig = true;
                        break;
                    }
                    seg.Merge(nSeg);
                    WriteList.Remove(nSeg);
                    nSeg.DecRef();
                }
                if (!nextTooBig)
                {
                    bool nagle = St.Outstanding > 0 && Ep.Ops.GetDelayOption()
                        && St.SndUna.LessThan(SmallSegmentEnd) && !St.SndNxt.LessThan(SmallSegmentEnd);
                    bool cork = Ep.Ops.GetCorkOption();
                    if (nagle || cork)
                    {
                        long full = Math.Min(seg.PayloadSize(), available) / St.MaxPayloadSize * St.MaxPayloadSize;
                        if (full != 0)
                        {
                            limit = Math.Min(limit, full);
                            if (cork)
                            {
                                StartCork = false;
                                CorkTimer.Disable();
                            }
                        }
                        else if (seg.PayloadSize() < available)
                        {
                            if (nagle)
                            {
                                return false;
                            }
                            if (!StartCork)
                            {
                                StartCork = true;
                                CorkTimer.Enable(Tcp.MinRTO);
                            }
                            return false;
                        }
                    }
                }
            }

            seg.SequenceNumber = St.SndNxt;
        }

        Value segEnd;
        if (seg.PayloadSize() == 0)
        {
            if (WriteList.Back() != seg)
            {
                throw new InvalidOperationException("FIN segments must be the final segment in the write list.");
            }
            seg.Flags = H.TCPFlagAck | H.TCPFlagFin;
            segEnd = seg.SequenceNumber.Add(new Size(1));
            FinSent = true;
        }
        else
        {
            if ((seg.Flags & H.TCPFlagFin).Value != 0)
            {
                throw new InvalidOperationException("Netstack queues FIN segments without data.");
            }

            if (!seg.SequenceNumber.LessThan(end))
            {
                return false;
            }

            long available = seg.SequenceNumber.Size(end).Raw;
            if (available == 0)
            {
                return false;
            }

            // RFC 9293: with data in flight, send only full segments or the whole segment.
            if (St.SndUna != St.SndNxt)
            {
                if (available < seg.PayloadSize() && available < St.MaxPayloadSize)
                {
                    return false;
                }
            }

            if (available > limit)
            {
                available = limit;
            }

            if (Ep.Gso.Type == GSOType.GSONone && available > St.MaxPayloadSize)
            {
                available = St.MaxPayloadSize;
            }

            if (newData)
            {
                seg.Flags = H.TCPFlagAck | H.TCPFlagPsh;
            }

            if (seg.PayloadSize() > available)
            {
                SplitSeg(seg, (int)available);
                if (newData)
                {
                    seg.Next()!.Flags = default;
                }
            }

            segEnd = seg.SequenceNumber.Add(new Size((uint)seg.PayloadSize()));
        }

        if (!seg.InWriteList)
        {
            throw new InvalidOperationException("attempted to send segment not in write list");
        }

        SendSegment(seg);

        if (St.SndNxt.LessThan(segEnd))
        {
            St.SndNxt = segEnd;
            if (seg.PayloadSize() % St.MaxPayloadSize != 0)
            {
                SmallSegmentEnd = segEnd;
            }
        }
        return true;
    }

    private static readonly byte[] ZeroProbeJunk = [0];

    /// <summary>Sends one byte at SND.UNA-1 to probe a zero window (sendZeroWindowProbe).</summary>
    internal void SendZeroWindowProbe()
    {
        UnackZeroWindowProbes++;
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions
        {
            Payload = Gvx.Buffer.MakeWithData(ZeroProbeJunk),
            Mark = Ep.Ops.GetMark(),
        });
        try
        {
            SendSegmentFromPacketBuffer(pkt, H.TCPFlagAck, new Value(St.SndUna.Raw - 1));
        }
        finally
        {
            pkt.DecRef();
        }
        ResendTimer.Enable(St.RTO);
    }

    internal void EnableZeroWindowProbing()
    {
        if (!ZeroWindowProbing || !ResendTimer.Enabled())
        {
            ResendTimer.Enable(St.RTO);
        }
        ZeroWindowProbing = true;
        if (FirstRetransmittedSegXmitTime == default)
        {
            FirstRetransmittedSegXmitTime = Ep.Stack.Clock().NowMonotonic();
        }
    }

    internal void DisableZeroWindowProbing()
    {
        ZeroWindowProbing = false;
        UnackZeroWindowProbes = 0;
        FirstRetransmittedSegXmitTime = default;
        ResendTimer.Disable();
    }

    /// <summary>Arms the probe, resend, or keepalive timer after a transmit (postXmit).</summary>
    internal void PostXmit(bool dataSent, bool shouldScheduleProbe)
    {
        if (dataSent)
        {
            Ep.DisableKeepaliveTimer();
        }

        if (WriteNext is not null && St.SndWnd.Raw == 0)
        {
            EnableZeroWindowProbing();
        }

        if (St.SndUna == St.SndNxt)
        {
            Ep.ResetKeepaliveTimer(false);
        }
        else
        {
            if (shouldScheduleProbe && ShouldSchedulePTO())
            {
                SchedulePTO();
            }
            else if (!ResendTimer.Enabled())
            {
                ProbeTimer.Disable();
                ResendTimer.Enable(St.RTO);
            }
        }
    }

    /// <summary>Sends as much queued data as the windows allow (sendData).</summary>
    internal void SendData()
    {
        long limit = St.MaxPayloadSize;
        if (Gso)
        {
            limit = (long)(Ep.Gso.MaxSize - H.TCPTotalHeaderMaximumSize - 1);
        }
        Value end = St.SndUna.Add(St.SndWnd);

        // RFC 5681 section 4.1: restart the window after an idle RTO.
        if (!St.FastRecovery.Active && State != CongestionControlState.RTORecovery && Ep.Stack.Clock().NowMonotonic().Sub(St.LastSendTime) > St.RTO)
        {
            if (St.SndCwnd > Tcp.InitialCwnd)
            {
                St.SndCwnd = Tcp.InitialCwnd;
                Cc.HandleWindowRestart();
            }
        }

        bool dataSent = false;
        for (Segment? seg = WriteNext; seg is not null && St.Outstanding < St.SndCwnd; seg = seg.Next())
        {
            ulong cwndLimit = (ulong)(St.SndCwnd - St.Outstanding) * (ulong)St.MaxPayloadSize;
            if (cwndLimit < (ulong)limit)
            {
                limit = (long)cwndLimit;
            }
            if (IsAssignedSequenceNumber(seg) && Ep.Inner.SACKPermitted && Ep.Scoreboard!.IsSACKED(seg.SackBlock()))
            {
                // Skip segments already SACKed after an RTO.
                UpdateWriteNext(seg.Next());
                continue;
            }
            if (!MaybeSendSegment(seg, limit, end))
            {
                break;
            }
            dataSent = true;
            St.Outstanding += PCount(seg, St.MaxPayloadSize);
            UpdateWriteNext(seg.Next());
        }

        PostXmit(dataSent, true);
    }

    /// <summary>Enters fast recovery (enterRecovery).</summary>
    internal void EnterRecovery()
    {
        St.FastRecovery.Active = true;
        // RFC 6582 section 3.2 step 2: inflate cwnd by three segments.
        St.SndCwnd = St.Ssthresh + 3;
        St.SackedOut = 0;
        St.DupAckCount = 0;
        St.FastRecovery.First = St.SndUna;
        St.FastRecovery.Last = new Value(St.SndNxt.Raw - 1);
        St.FastRecovery.MaxCwnd = St.SndCwnd + St.Outstanding;
        St.FastRecovery.HighRxt = St.SndUna;
        St.FastRecovery.RescueRxt = St.SndUna;

        StartSpuriousRecoveryDetection();
        if (Ep.Inner.SACKPermitted)
        {
            State = CongestionControlState.SACKRecovery;
            Ep.Stack.StatsValue.TCP.SACKRecovery.Increment();
            if (Rc.TlpRxtOut)
            {
                Ep.Stack.StatsValue.TCP.TLPRecovery.Increment();
            }
            Rc.TlpRxtOut = false;
            return;
        }
        State = CongestionControlState.FastRecovery;
        Ep.Stack.StatsValue.TCP.FastRecovery.Increment();
    }

    internal void LeaveRecovery()
    {
        St.FastRecovery.Active = false;
        St.FastRecovery.MaxCwnd = 0;
        St.DupAckCount = 0;

        // RFC 6582 section 3.2 step 3: deflate cwnd.
        St.SndCwnd = St.Ssthresh;
        Cc.PostRecovery();
    }

    internal static bool IsAssignedSequenceNumber(Segment seg) => seg.Flags.Value != 0;

    /// <summary>Computes the pipe of RFC 6675 section 4 into Outstanding (SetPipe).</summary>
    internal void SetPipe()
    {
        if (!Ep.Inner.SACKPermitted || !St.FastRecovery.Active)
        {
            return;
        }
        long pipe = 0;
        var smss = new Size(Ep.Scoreboard!.SMSS());
        for (Segment? s1 = WriteList.Front(); s1 is not null && s1.PayloadSize() != 0 && IsAssignedSequenceNumber(s1); s1 = s1.Next())
        {
            // A segment may span several MSS-sized units after an MSS change.
            Value segEnd = s1.SequenceNumber.Add(new Size((uint)s1.PayloadSize()));
            for (Value startSeq = s1.SequenceNumber; startSeq.LessThan(segEnd); startSeq = startSeq.Add(smss))
            {
                Value endSeq = startSeq.Add(smss);
                if (segEnd.LessThan(endSeq))
                {
                    endSeq = segEnd;
                }
                var sb = new SACKBlock(startSeq, endSeq);
                if (!s1.SequenceNumber.LessThan(St.SndNxt))
                {
                    break;
                }
                if (Ep.Scoreboard.IsSACKED(sb))
                {
                    continue;
                }
                if (!Ep.Scoreboard.IsRangeLost(sb))
                {
                    pipe++;
                }
                if (s1.SequenceNumber.LessThanEq(St.FastRecovery.HighRxt))
                {
                    pipe++;
                }
            }
        }
        St.Outstanding = pipe;
    }

    private bool ShouldEnterRecovery() =>
        St.DupAckCount >= Tcp.NDupAckThreshold
        || (Ep.Inner.SACKPermitted && (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) == 0 && Ep.Scoreboard!.IsLost(St.SndUna));

    /// <summary>Counts duplicate ACKs and enters recovery at the threshold (detectLoss).</summary>
    private bool DetectLoss(Segment seg)
    {
        if (Ep.Inner.SACKPermitted && (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
        {
            // RACK detects loss; with reordering seen, ignore duplicate ACKs.
            if (Rc.St.Reord)
            {
                return false;
            }
        }

        if (!IsDupAck(seg))
        {
            St.DupAckCount = 0;
            return false;
        }

        St.DupAckCount++;

        if (!ShouldEnterRecovery())
        {
            // RFC 6675 section 5 step 4: limited transmit.
            St.FastRecovery.HighRxt = new Value(St.SndUna.Raw - 1);
            SetPipe();
            State = CongestionControlState.Disorder;
            return false;
        }

        // RFC 6582 section 3.2 step 2: do not re-enter recovery for the same window.
        if (!St.FastRecovery.Last.LessThan(new Value(seg.AckNumber.Raw - 1)))
        {
            St.DupAckCount = 0;
            return false;
        }
        Cc.HandleLossDetected();
        EnterRecovery();
        return true;
    }

    /// <summary>Reports whether seg is a duplicate ACK (isDupAck).</summary>
    private bool IsDupAck(Segment seg)
    {
        // With SACK, an ACK counts only if it carries new SACK information.
        if (Ep.Inner.SACKPermitted && !seg.HasNewSACKInfo)
        {
            return false;
        }
        return St.SndUna != St.SndNxt
            && seg.LogicalLen().Raw == 0
            && !seg.Flags.Intersects(H.TCPFlagFin | H.TCPFlagSyn)
            && seg.AckNumber == St.SndUna
            && St.SndWnd == seg.Window;
    }

    /// <summary>Marks segments covered by received SACK blocks for RACK (walkSACK).</summary>
    private bool WalkSACK(Segment rcvdSeg)
    {
        Rc.SetDSACKSeen(false);

        bool hasDSACK = false;
        int idx = 0;
        int n = rcvdSeg.ParsedOptions.SACKBlocks.Count;
        if (Tcp.CheckDSACK(rcvdSeg))
        {
            SACKBlock dsackBlock = rcvdSeg.ParsedOptions.SACKBlocks[0];
            ulong numDSACK = (ulong)(dsackBlock.End.Raw - dsackBlock.Start.Raw) / (ulong)St.MaxPayloadSize;
            if (numDSACK < 1)
            {
                numDSACK = 1;
            }
            Ep.Stack.StatsValue.TCP.SegmentsAckedWithDSACK.IncrementBy(numDSACK);
            Rc.SetDSACKSeen(true);
            idx = 1;
            n--;
            hasDSACK = true;
        }

        if (n == 0)
        {
            return hasDSACK;
        }

        // Sort the blocks by start, descending. Go's sort.Slice is an
        // insertion sort for up to 12 elements; a segment has at most four.
        Span<SACKBlock> sackBlocks = stackalloc SACKBlock[n];
        for (int i = 0; i < n; i++)
        {
            sackBlocks[i] = rcvdSeg.ParsedOptions.SACKBlocks[idx + i];
        }
        for (int i = 1; i < n; i++)
        {
            for (int j = i; j > 0 && sackBlocks[j - 1].Start.LessThan(sackBlocks[j].Start); j--)
            {
                (sackBlocks[j], sackBlocks[j - 1]) = (sackBlocks[j - 1], sackBlocks[j]);
            }
        }

        Segment? seg = WriteList.Front();
        foreach (SACKBlock sb in sackBlocks)
        {
            while (seg is not null && seg.SequenceNumber.LessThan(sb.End) && seg.XmitCount != 0)
            {
                if (sb.Start.LessThanEq(seg.SequenceNumber) && !seg.Acked)
                {
                    Rc.Update(seg, rcvdSeg);
                    Rc.DetectReorder(seg);
                    seg.Acked = true;
                    St.SackedOut += PCount(seg, St.MaxPayloadSize);
                }
                seg = seg.Next();
            }
        }
        return hasDSACK;
    }

    /// <summary>Records the timestamp to detect spurious recovery (startSpuriousRecoveryDetection).</summary>
    private void StartSpuriousRecoveryDetection()
    {
        if (InRecovery())
        {
            return;
        }
        SpuriousRecovery = false;
        RetransmitTS = Ep.TsValNow();
    }

    /// <summary>Detects a spurious recovery from timestamps per RFC 3522 (detectSpuriousRecovery).</summary>
    private void DetectSpuriousRecovery(bool hasDSACK, uint tsEchoReply)
    {
        if (SpuriousRecovery)
        {
            return;
        }
        if (!new Value(tsEchoReply).LessThan(new Value(RetransmitTS)))
        {
            return;
        }
        if (hasDSACK)
        {
            return;
        }
        ulong numDSACK = Ep.Stack.StatsValue.TCP.SegmentsAckedWithDSACK.Value();
        if (numDSACK == 0 && St.SndUna == St.SndNxt)
        {
            return;
        }
        SpuriousRecovery = true;
        Ep.Stack.StatsValue.TCP.SpuriousRecovery.Increment();
        if (State == CongestionControlState.RTORecovery)
        {
            Ep.Stack.StatsValue.TCP.SpuriousRTORecovery.Increment();
        }
    }

    internal bool InRecovery() =>
        State is CongestionControlState.RTORecovery or CongestionControlState.FastRecovery or CongestionControlState.SACKRecovery;

    /// <summary>Handles the ACK and window of a received segment (handleRcvdSegment).</summary>
    internal void HandleRcvdSegment(Segment rcvdSeg)
    {
        Duration bestRTT = Tcp.UnknownRTT;

        // Karn's algorithm without timestamps: sample only unretransmitted data.
        if (!rcvdSeg.ParsedOptions.TS && St.RTTMeasureSeqNum.LessThan(rcvdSeg.AckNumber))
        {
            bestRTT = rcvdSeg.RcvdTime.Sub(St.RTTMeasureTime);
            UpdateRTO(bestRTT);
            St.RTTMeasureSeqNum = St.SndNxt;
        }

        if (Ep.Inner.SendTSOk && rcvdSeg.ParsedOptions.TS)
        {
            Ep.UpdateRecentTimestamp(rcvdSeg.ParsedOptions.TSVal, St.MaxSentAck, rcvdSeg.SequenceNumber);
        }

        bool hasDSACK = false;
        if (Ep.Inner.SACKPermitted)
        {
            ReadOnlySpan<SACKBlock> blocks = rcvdSeg.ParsedOptions.SACKBlocks.AsSpan();
            foreach (SACKBlock sb in blocks)
            {
                // RFC 6675 section 5: ignore blocks below the ACK or outside the window.
                if (rcvdSeg.AckNumber.LessThan(sb.Start) && St.SndUna.LessThan(sb.Start) && sb.End.LessThanEq(St.SndNxt) && !Ep.Scoreboard!.IsSACKED(sb))
                {
                    Ep.Scoreboard.Insert(sb);
                    rcvdSeg.HasNewSACKInfo = true;
                }
            }

            if ((Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
            {
                hasDSACK = WalkSACK(rcvdSeg);
            }
            SetPipe();
        }

        Value ack = rcvdSeg.AckNumber;
        bool fastRetransmit = false;
        if (St.FastRecovery.Active)
        {
            // RFC 6582 section 3.2 step 3: a full ACK ends recovery.
            if (new Value(ack.Raw - 1).InRange(St.SndUna, St.SndNxt) && St.FastRecovery.Last.LessThan(ack))
            {
                LeaveRecovery();
            }
        }
        else
        {
            fastRetransmit = DetectLoss(rcvdSeg);
        }

        if ((Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
        {
            DetectTLPRecovery(ack, rcvdSeg);
        }

        St.SndWnd = rcvdSeg.Window;

        // Stop probing once the window opens and the ACK is acceptable.
        if (ZeroWindowProbing && rcvdSeg.Window.Raw > 0 && (ack == St.SndUna || new Value(ack.Raw - 1).InRange(St.SndUna, St.SndNxt)))
        {
            DisableZeroWindowProbing();
        }

        // A reply to a zero window probe with the window still closed.
        if (ZeroWindowProbing && UnackZeroWindowProbes > 0 && ack == St.SndUna)
        {
            UnackZeroWindowProbes--;
            return;
        }

        if (new Value(ack.Raw - 1).InRange(St.SndUna, St.SndNxt))
        {
            St.DupAckCount = 0;

            // RFC 7323 section 4.1: sample the RTT from the echoed timestamp.
            if (Ep.Inner.SendTSOk && rcvdSeg.ParsedOptions.TSEcr != 0)
            {
                Duration tsRTT = Ep.Elapsed(rcvdSeg.RcvdTime, rcvdSeg.ParsedOptions.TSEcr);
                UpdateRTO(tsRTT);
                if (bestRTT == Tcp.UnknownRTT)
                {
                    bestRTT = tsRTT;
                }
            }

            if (ShouldSchedulePTO())
            {
                SchedulePTO();
            }
            else
            {
                // RFC 6298 section 5.3: restart the timer on new data acknowledged.
                ProbeTimer.Disable();
                ResendTimer.Enable(St.RTO);
            }

            // Remove acknowledged data from the write list.
            Size acked = St.SndUna.Size(ack);
            St.SndUna = ack;

            Size ackLeft = acked;
            long originalOutstanding = St.Outstanding;
            while (ackLeft.Raw > 0)
            {
                Segment? seg = WriteList.Front();
                if (seg is null)
                {
                    throw new InvalidOperationException($"invalid state: there are {ackLeft.Raw} unacknowledged bytes left, but the write list is empty");
                }
                Size datalen = seg.LogicalLen();

                if (datalen.Raw > ackLeft.Raw)
                {
                    long prevCount = PCount(seg, St.MaxPayloadSize);
                    seg.TrimFront(ackLeft);
                    seg.SequenceNumber = seg.SequenceNumber.Add(ackLeft);
                    St.Outstanding -= prevCount - PCount(seg, St.MaxPayloadSize);
                    break;
                }

                if (WriteNext == seg)
                {
                    UpdateWriteNext(seg.Next());
                }

                // Update RACK for segments acknowledged by the cumulative ACK.
                if (Ep.Inner.SACKPermitted && !seg.Acked && (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
                {
                    Rc.Update(seg, rcvdSeg);
                    Rc.DetectReorder(seg);
                }

                WriteList.Remove(seg);

                // SACKed segments already left the pipe.
                if (!Ep.Inner.SACKPermitted || !Ep.Scoreboard!.IsSACKED(seg.SackBlock()))
                {
                    St.Outstanding -= PCount(seg, St.MaxPayloadSize);
                }
                else
                {
                    St.SackedOut -= PCount(seg, St.MaxPayloadSize);
                }
                seg.DecRef();
                ackLeft = new Size(ackLeft.Raw - datalen.Raw);
            }

            Ep.Scoreboard!.Delete(St.SndUna);

            if (InRecovery() && Ep.Inner.SendTSOk && rcvdSeg.ParsedOptions.TS && rcvdSeg.ParsedOptions.TSEcr != 0)
            {
                DetectSpuriousRecovery(hasDSACK, rcvdSeg.ParsedOptions.TSEcr);
            }

            // Congestion control updates outside fast recovery only.
            if (!St.FastRecovery.Active)
            {
                Cc.Update(originalOutstanding - St.Outstanding, bestRTT, rcvdSeg.RcvdTime);
                if (St.FastRecovery.Last.LessThan(St.SndUna))
                {
                    State = CongestionControlState.Open;
                    if ((Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
                    {
                        Rc.ExitRecovery();
                    }
                    ReorderTimer.Disable();
                }
            }

            Ep.UpdateSndBufferUsage(acked.Raw);

            // A shrinking MSS may push Outstanding below zero.
            if (St.Outstanding < 0)
            {
                St.Outstanding = 0;
            }

            SetPipe();

            // RFC 6298 section 5.2: stop the timer when everything is acknowledged.
            if (St.SndUna == St.SndNxt)
            {
                St.Outstanding = 0;
                FirstRetransmittedSegXmitTime = default;
                ResendTimer.Disable();
                ProbeTimer.Disable();
            }
        }

        if (Ep.Inner.SACKPermitted && (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0)
        {
            Rc.UpdateRACKReorderWindow();

            // RFC 8985 section 6.2: detect loss after the reorder window update.
            if (Rc.DetectLoss(rcvdSeg.RcvdTime) > 0 || St.FastRecovery.Active)
            {
                Rc.Recover(fastRetransmit);
            }
        }

        if (St.FastRecovery.Active && (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) == 0)
        {
            Lr.DoRecovery(rcvdSeg, fastRetransmit);
            // With SACK, DoRecovery already sent new data.
            if (Ep.Inner.SACKPermitted)
            {
                return;
            }
        }

        SendData();
    }

    /// <summary>Sends seg and records its transmit time (sendSegment).</summary>
    internal Error? SendSegment(Segment seg)
    {
        if (seg.XmitCount > 0)
        {
            St.RTTMeasureSeqNum = St.SndNxt;
            ulong packets = (ulong)PCount(seg, St.MaxPayloadSize);
            Ep.CountRetransmits(packets);
            if (St.SndCwnd < St.Ssthresh)
            {
                Ep.Stack.StatsValue.TCP.SlowStartRetransmits.IncrementBy(packets);
            }
        }
        seg.XmitTime = Ep.Stack.Clock().NowMonotonic();
        seg.XmitCount++;
        seg.Lost = false;

        Error? err = SendSegmentFromPacketBuffer(seg.Pkt, seg.Flags, seg.SequenceNumber);

        // RFC 6675 section 6: arm the timer for a failed send or a retransmitted head.
        if (seg.PayloadSize() != 0)
        {
            if (err is not null)
            {
                if (!ResendTimer.Enabled())
                {
                    ResendTimer.Enable(St.RTO);
                }
            }
            else if (St.FastRecovery.Active && Ep.Inner.SACKPermitted && seg.XmitCount > 1 && seg == WriteList.Front())
            {
                ProbeTimer.Disable();
                ResendTimer.Enable(St.RTO);
            }
        }
        return err;
    }

    /// <summary>Sends a clone of pkt with the current ACK and window (sendSegmentFromPacketBuffer).</summary>
    internal Error? SendSegmentFromPacketBuffer(PacketBuffer pkt, TCPFlags flags, Value seq)
    {
        St.LastSendTime = Ep.Stack.Clock().NowMonotonic();
        if (seq == St.RTTMeasureSeqNum)
        {
            St.RTTMeasureTime = St.LastSendTime;
        }

        (Value rcvNxt, Size rcvWnd) = Ep.Rcv!.GetSendParams();

        bool hasData = pkt.Data().Size() != 0;
        pkt = pkt.Clone();
        try
        {
            Error? err = Ep.SendRaw(pkt, flags, seq, rcvNxt, rcvWnd, Ep.CurrentSACKBlocks(flags));
            if (err is not null)
            {
                return err;
            }
        }
        finally
        {
            pkt.DecRef();
        }

        // Every sent segment carries an ACK.
        St.MaxSentAck = rcvNxt;
        AckTimer.Disable();
        Ep.Rcv.AckFlagsValue = 0;
        if (hasData && St.LastSendTime.Before(Ep.Rcv.ResponseDeadline))
        {
            Ep.Rcv.Pingpong = true;
        }
        return null;
    }

    /// <summary>Sends an ACK without data (sendEmptyAck).</summary>
    internal Error? SendEmptyAck(Value seq, ReadOnlySpan<SACKBlock> sackBlocks)
    {
        St.LastSendTime = Ep.Stack.Clock().NowMonotonic();
        if (seq == St.RTTMeasureSeqNum)
        {
            St.RTTMeasureTime = St.LastSendTime;
        }

        (Value rcvNxt, Size rcvWnd) = Ep.Rcv!.GetSendParams();
        Error? err = Ep.SendEmptyRaw(H.TCPFlagAck, seq, rcvNxt, rcvWnd, sackBlocks);
        if (err is not null)
        {
            return err;
        }
        St.MaxSentAck = rcvNxt;
        AckTimer.Disable();
        Ep.Rcv.AckFlagsValue = 0;
        return null;
    }

    /// <summary>ACKs an out-of-window segment, rate limiting ACKs for empty segments (maybeSendOutOfWindowAck).</summary>
    internal void MaybeSendOutOfWindowAck(Segment seg)
    {
        if (seg.PayloadSize() > 0 || Ep.AllowOutOfWindowAck())
        {
            SendAck();
        }
    }

    /// <summary>Moves writeNext, keeping a reference to it (updateWriteNext).</summary>
    internal void UpdateWriteNext(Segment? seg)
    {
        WriteNext?.DecRef();
        seg?.IncRef();
        WriteNext = seg;
    }

    /// <summary>Sends a delayed ACK (ackTimerExpired).</summary>
    internal Error? AckTimerExpired()
    {
        if (AckTimer.IsUninitialized() || !AckTimer.CheckExpiration())
        {
            return null;
        }
        if (Ep.EndpointState().Connected() && Ep.Rcv!.St.RcvNxt != St.MaxSentAck)
        {
            Ep.Rcv.Pingpong = false;
            Ep.Stack.StatsValue.TCP.DelayedACKs.Increment();
            SendAck();
        }
        return null;
    }

    /// <summary>Sends corked data when the cork timer fires (corkTimerExpired).</summary>
    internal Error? CorkTimerExpired()
    {
        if (CorkTimer.IsUninitialized() || !CorkTimer.CheckExpiration())
        {
            return null;
        }
        Segment? seg = WriteNext;
        if (seg is null)
        {
            return null;
        }
        seg.SequenceNumber = St.SndNxt;
        seg.Flags = H.TCPFlagAck | H.TCPFlagPsh;
        SendData();
        return null;
    }

    // ---- rack.go: tail loss probes ----

    /// <summary>Reports whether to arm a tail loss probe instead of the RTO (shouldSchedulePTO).</summary>
    internal bool ShouldSchedulePTO() =>
        (Ep.TcpRecovery.Value & TCPRecovery.TCPRACKLossDetection) != 0
        && Ep.Inner.SACKPermitted
        && State != CongestionControlState.RTORecovery && State != CongestionControlState.SACKRecovery
        && Ep.Scoreboard!.Sacked().Raw == 0;

    /// <summary>Arms the probe timer for RFC 8985 section 7.2 (schedulePTO).</summary>
    internal void SchedulePTO()
    {
        Duration pto = Duration.Second;
        lock (Rtt.Mu)
        {
            if (Rtt.State.SRTTInited && Rtt.State.SRTT > Duration.Zero)
            {
                pto = Rtt.State.SRTT * 2;
                if (St.Outstanding == 1)
                {
                    pto += Tcp.WcDelayedACKTimeout;
                }
                else
                {
                    pto += Tcp.TcpTimeoutMin;
                }
            }
        }

        MonotonicTime now = Ep.Stack.Clock().NowMonotonic();
        if (ResendTimer.Enabled())
        {
            if (now.Add(pto).After(ResendTimer.Target))
            {
                pto = ResendTimer.Target.Sub(now);
            }
            ResendTimer.Disable();
        }
        ProbeTimer.Enable(pto);
    }

    /// <summary>Sends a tail loss probe (probeTimerExpired).</summary>
    internal Error? ProbeTimerExpired()
    {
        if (ProbeTimer.IsUninitialized() || !ProbeTimer.CheckExpiration())
        {
            return null;
        }

        bool dataSent = false;
        if (WriteNext is not null && WriteNext.XmitCount == 0 && St.Outstanding < St.SndCwnd)
        {
            dataSent = MaybeSendSegment(WriteNext, Ep.Scoreboard!.SMSS(), St.SndUna.Add(St.SndWnd));
            if (dataSent)
            {
                St.Outstanding += PCount(WriteNext, St.MaxPayloadSize);
                UpdateWriteNext(WriteNext.Next());
            }
        }

        if (!dataSent && !Rc.TlpRxtOut)
        {
            Segment? highestSeqXmit;
            for (highestSeqXmit = WriteList.Front(); highestSeqXmit is not null; highestSeqXmit = highestSeqXmit.Next())
            {
                if (highestSeqXmit.XmitCount == 0)
                {
                    highestSeqXmit = null;
                    break;
                }
                if (highestSeqXmit.Next() is null || highestSeqXmit.Next()!.XmitCount == 0)
                {
                    break;
                }
            }

            if (highestSeqXmit is not null)
            {
                dataSent = MaybeSendSegment(highestSeqXmit, Ep.Scoreboard!.SMSS(), St.SndUna.Add(St.SndWnd));
                if (dataSent)
                {
                    Rc.TlpRxtOut = true;
                    Rc.TlpHighRxt = St.SndNxt;
                }
            }
        }

        PostXmit(dataSent, false);
        return null;
    }

    /// <summary>Detects whether a tail loss probe repaired a loss (detectTLPRecovery).</summary>
    private void DetectTLPRecovery(Value ack, Segment rcvdSeg)
    {
        Value end = Rc.TlpHighRxt;
        if (!Ep.Inner.SACKPermitted || !Rc.TlpRxtOut || ack.LessThan(end))
        {
            return;
        }

        ReadOnlySpan<SACKBlock> blocks = rcvdSeg.ParsedOptions.SACKBlocks.AsSpan();
        if (blocks.Length != 0 && blocks[0].End == end && blocks[0].Start.LessThan(end))
        {
            // A D-SACK of the probe: the original was not lost.
            Rc.TlpRxtOut = false;
            return;
        }

        if (ack == end)
        {
            if (St.SndUna.LessThan(ack) || Rc.TlpAckSeq.LessThan(rcvdSeg.SequenceNumber))
            {
                Rc.TlpAckSeq = rcvdSeg.SequenceNumber;
            }
            else if (ack == St.SndUna && rcvdSeg.LogicalLen().Raw == 0 && rcvdSeg.Window.Raw != 0 && rcvdSeg.Window == St.SndWnd && blocks.Length == 0)
            {
                // A duplicate ACK: both the original and the probe arrived.
                Rc.TlpRxtOut = false;
            }
            return;
        }

        // The probe repaired a loss: reduce the window once.
        Rc.TlpRxtOut = false;
        Cc.HandleLossDetected();
        St.SndCwnd = St.Ssthresh;
        Cc.PostRecovery();
        St.FastRecovery.Last = new Value(St.SndNxt.Raw - 1);
        State = CongestionControlState.Open;
        if (Ep.Scoreboard!.MaxEnd(out Value maxEnd) && ack.LessThan(maxEnd))
        {
            State = CongestionControlState.Disorder;
        }
        Ep.Stack.StatsValue.TCP.TLPRecovery.Increment();
    }
}

public static partial class Tcp
{
    /// <summary>The smallest retransmission timeout (MinRTO).</summary>
    public static readonly Duration MinRTO = 200 * Duration.Millisecond;

    /// <summary>The largest retransmission timeout (MaxRTO).</summary>
    public static readonly Duration MaxRTO = 120 * Duration.Second;

    /// <summary>The smallest smoothed RTT (MinSRTT).</summary>
    public static readonly Duration MinSRTT = Duration.Millisecond;

    /// <summary>The initial congestion window in packets (InitialCwnd).</summary>
    public const int InitialCwnd = 10;

    // The duplicate ACK threshold (nDupAckThreshold).
    internal const int NDupAckThreshold = 3;

    /// <summary>The default retransmission limit (MaxRetries).</summary>
    public const int MaxRetries = 15;

    /// <summary>The initial slow start threshold (InitialSsthresh).</summary>
    public const long InitialSsthresh = long.MaxValue;

    // An unknown RTT sample (unknownRTT).
    internal static readonly Duration UnknownRTT = new(-1);

    // The delayed ACK timeout (delayedAckTimeout).
    internal static readonly Duration DelayedAckTimeout = 40 * Duration.Millisecond;

    // The number of quick ACKs after a connection starts (maxQuickAcks).
    internal const int MaxQuickAcks = 16;

    /// <summary>Reports whether the first SACK block is a D-SACK per RFC 2883 (checkDSACK).</summary>
    internal static bool CheckDSACK(Segment rcvdSeg)
    {
        int n = rcvdSeg.ParsedOptions.SACKBlocks.Count;
        if (n == 0)
        {
            return false;
        }
        SACKBlock sb = rcvdSeg.ParsedOptions.SACKBlocks[0];
        if (sb.End.LessThan(sb.Start))
        {
            return false;
        }
        if (sb.Start.LessThan(rcvdSeg.AckNumber))
        {
            return true;
        }
        if (n > 1)
        {
            SACKBlock sb1 = rcvdSeg.ParsedOptions.SACKBlocks[1];
            if (sb1.End.LessThan(sb1.Start))
            {
                return false;
            }
            if (sb.End.LessThanEq(sb1.End) && sb1.Start.LessThanEq(sb.Start))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Go's float64 to int64 conversion on amd64: truncation, with
    /// math.MinInt64 for NaN and out-of-range values. .NET saturates instead.
    /// </summary>
    internal static long GoFloatToInt64(double v)
    {
        if (double.IsNaN(v) || v >= 9223372036854775808.0 || v < -9223372036854775808.0)
        {
            return long.MinValue;
        }
        return (long)v;
    }
}
