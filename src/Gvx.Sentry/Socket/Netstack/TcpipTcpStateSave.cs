// Converts TCP endpoints to the checkpoint state model: the save side of the
// stateify code of pkg/tcpip/transport/tcp (tcp_state_autogen.go,
// endpoint_state.go's beforeSave, saveState, and saveEndpoints, and
// segment_state.go's saveOptions).

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using MHdr = Gvx.Sentry.StateModel.Tcpip.Header;
using MITcp = Gvx.Sentry.StateModel.Tcpip.Internal.Tcp;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using MTcp = Gvx.Sentry.StateModel.Tcpip.Transport.Tcp;
using S = Gvx.Sentry.StateModel.ModelSaver;
using TcpEndpoint = Gvx.Tcpip.Transport.Tcp.Endpoint;
using TcpSegment = Gvx.Tcpip.Transport.Tcp.Segment;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The save side of the TCP endpoint state model.</summary>
internal static class TcpipTcpSave
{
    private static MT.MonotonicTime Mono(MonotonicTime t) => TcpipSave.Mono(t);

    private static void Counter(ModelSaver s, StatCounter c, MT.StatCounter m)
    {
        s.Add(c, m);
        m.count = S.U64(c.Value());
    }

    private static void Stats(ModelSaver s, Gvx.Tcpip.Transport.Tcp.Stats st, MTcp.Stats m)
    {
        Counter(s, st.SegmentsReceived, m.SegmentsReceived);
        Counter(s, st.SegmentsSent, m.SegmentsSent);
        Counter(s, st.FailedConnectionAttempts, m.FailedConnectionAttempts);
        Counter(s, st.ReceiveErrors.Base.ReceiveBufferOverflow, m.ReceiveErrors.ReceiveErrors_.ReceiveBufferOverflow);
        Counter(s, st.ReceiveErrors.Base.MalformedPacketsReceived, m.ReceiveErrors.ReceiveErrors_.MalformedPacketsReceived);
        Counter(s, st.ReceiveErrors.Base.ClosedReceiver, m.ReceiveErrors.ReceiveErrors_.ClosedReceiver);
        Counter(s, st.ReceiveErrors.Base.ChecksumErrors, m.ReceiveErrors.ReceiveErrors_.ChecksumErrors);
        Counter(s, st.ReceiveErrors.SegmentQueueDropped, m.ReceiveErrors.SegmentQueueDropped);
        Counter(s, st.ReceiveErrors.ChecksumErrors, m.ReceiveErrors.ChecksumErrors);
        Counter(s, st.ReceiveErrors.ListenOverflowSynDrop, m.ReceiveErrors.ListenOverflowSynDrop);
        Counter(s, st.ReceiveErrors.ListenOverflowAckDrop, m.ReceiveErrors.ListenOverflowAckDrop);
        Counter(s, st.ReceiveErrors.ZeroRcvWindowState, m.ReceiveErrors.ZeroRcvWindowState);
        Counter(s, st.ReceiveErrors.WantZeroRcvWindow, m.ReceiveErrors.WantZeroRcvWindow);
        Counter(s, st.ReadErrors.ReadClosed, m.ReadErrors.ReadClosed);
        Counter(s, st.ReadErrors.InvalidEndpointState, m.ReadErrors.InvalidEndpointState);
        Counter(s, st.ReadErrors.NotConnected, m.ReadErrors.NotConnected);
        Counter(s, st.SendErrors.Base.SendToNetworkFailed, m.SendErrors.SendErrors_.SendToNetworkFailed);
        Counter(s, st.SendErrors.Base.NoRoute, m.SendErrors.SendErrors_.NoRoute);
        Counter(s, st.SendErrors.SegmentSendToNetworkFailed, m.SendErrors.SegmentSendToNetworkFailed);
        Counter(s, st.SendErrors.SynSendToNetworkFailed, m.SendErrors.SynSendToNetworkFailed);
        Counter(s, st.SendErrors.Retransmits, m.SendErrors.Retransmits);
        Counter(s, st.SendErrors.FastRetransmit, m.SendErrors.FastRetransmit);
        Counter(s, st.SendErrors.Timeouts, m.SendErrors.Timeouts);
        Counter(s, st.WriteErrors.WriteClosed, m.WriteErrors.WriteClosed);
        Counter(s, st.WriteErrors.InvalidEndpointState, m.WriteErrors.InvalidEndpointState);
        Counter(s, st.WriteErrors.InvalidArgs, m.WriteErrors.InvalidArgs);
    }

    internal static MTcp.TCPRTTState Rtt(in TCPRTTState r) => new() { SRTT = r.SRTT.Nanoseconds(), RTTVar = r.RTTVar.Nanoseconds(), SRTTInited = r.SRTTInited };

    private static MTcp.TCPCubicState Cubic(in TCPCubicState c) => new()
    {
        WLastMax = c.WLastMax,
        WMax = c.WMax,
        T = Mono(c.T),
        TimeSinceLastCongestion = c.TimeSinceLastCongestion.Nanoseconds(),
        C = c.C,
        K = c.K,
        Beta = c.Beta,
        WC = c.WC,
        WEst = c.WEst,
        EndSeq = c.EndSeq.Raw,
        CurrRTT = c.CurrRTT.Nanoseconds(),
        LastRTT = c.LastRTT.Nanoseconds(),
        SampleCount = c.SampleCount,
        LastAck = Mono(c.LastAck),
        RoundStart = Mono(c.RoundStart),
    };

    private static MTcp.TCPRACKState Rack(in TCPRACKState r) => new()
    {
        XmitTime = Mono(r.XmitTime),
        EndSequence = r.EndSequence.Raw,
        FACK = r.FACK.Raw,
        RTT = r.RTT.Nanoseconds(),
        Reord = r.Reord,
        DSACKSeen = r.DSACKSeen,
        ReoWnd = r.ReoWnd.Nanoseconds(),
        ReoWndIncr = r.ReoWndIncr,
        ReoWndPersist = r.ReoWndPersist,
        RTTSeq = r.RTTSeq.Raw,
    };

    private static MTcp.TCPSenderState SenderState(in TCPSenderState t) => new()
    {
        LastSendTime = Mono(t.LastSendTime),
        DupAckCount = t.DupAckCount,
        SndCwnd = t.SndCwnd,
        Ssthresh = t.Ssthresh,
        SndCAAckCount = t.SndCAAckCount,
        Outstanding = t.Outstanding,
        SackedOut = t.SackedOut,
        SndWnd = t.SndWnd.Raw,
        SndUna = t.SndUna.Raw,
        SndNxt = t.SndNxt.Raw,
        RTTMeasureSeqNum = t.RTTMeasureSeqNum.Raw,
        RTTMeasureTime = Mono(t.RTTMeasureTime),
        Closed = t.Closed,
        RTO = t.RTO.Nanoseconds(),
        RTTState = Rtt(t.RTTState),
        MaxPayloadSize = t.MaxPayloadSize,
        SndWndScale = t.SndWndScale,
        MaxSentAck = t.MaxSentAck.Raw,
        FastRecovery = new MTcp.TCPFastRecoveryState
        {
            Active = t.FastRecovery.Active,
            First = t.FastRecovery.First.Raw,
            Last = t.FastRecovery.Last.Raw,
            MaxCwnd = t.FastRecovery.MaxCwnd,
            HighRxt = t.FastRecovery.HighRxt.Raw,
            RescueRxt = t.FastRecovery.RescueRxt.Raw,
        },
        Cubic = Cubic(t.Cubic),
        RACKState = Rack(t.RACKState),
        RetransmitTS = t.RetransmitTS,
        SpuriousRecovery = t.SpuriousRecovery,
    };

    // A protocol number slice; slices that share an array in the port share
    // it in the model, as Go's boundNetProtos and effectiveNetProtos do.
    private static GoSlice<uint> NetProtos(ModelSaver s, NetworkProtocolNumber[]? a)
    {
        if (a is null)
        {
            return default;
        }
        if (!s.TryGet(a, out uint[] m))
        {
            m = s.Add(a, a.Select(p => (uint)p).ToArray());
        }
        return m;
    }

    private static MHdr.TCPSynOptions SynOpts(in Gvx.Tcpip.Header.TCPSynOptions o) => new()
    {
        MSS = o.MSS,
        WS = o.WS,
        TS = o.TS,
        TSVal = o.TSVal,
        TSEcr = o.TSEcr,
        SACKPermitted = o.SACKPermitted,
        Flags = o.Flags.Value,
    };

    private static MTcp.SegmentList List(ModelSaver s, TcpSegment? front)
    {
        var l = default(MTcp.SegmentList);
        for (TcpSegment? seg = front; seg is not null; seg = seg.Next())
        {
            MTcp.Segment m = Seg(s, seg);
            l.head ??= m;
            l.tail = m;
        }
        return l;
    }

    // Go's lists link their elements through the elements: each segment's
    // model holds its neighbors, which belong to the same list.
    private static MTcp.Segment Seg(ModelSaver s, TcpSegment seg)
    {
        if (s.TryGet(seg, out MTcp.Segment m))
        {
            return m;
        }
        m = s.Add(seg, new MTcp.Segment());
        m.segmentEntry = new MTcp.SegmentEntry
        {
            next = seg.NextSeg is null ? null : Seg(s, seg.NextSeg),
            prev = seg.PrevSeg is null ? null : Seg(s, seg.PrevSeg),
        };
        m.segmentRefs = new MTcp.SegmentRefs { refCount = S.I64(Interlocked.Read(ref seg._refs)) };
        m.ep = seg.Ep is null ? null : Endpoint(s, seg.Ep);
        m.qFlags = (byte)seg.QFlags;
        m.pkt = TcpipEndpointSave.Packet(s, seg.Pkt);
        m.sequenceNumber = seg.SequenceNumber.Raw;
        m.ackNumber = seg.AckNumber.Raw;
        m.flags = seg.Flags.Value;
        m.window = seg.Window.Raw;
        m.csum = seg.Csum;
        m.csumValid = seg.CsumValid;
        Gvx.Tcpip.Header.SACKBlock[]? blocks = seg.ParsedOptions.SACKBlocks.ToArray();
        m.parsedOptions = new MHdr.TCPOptions
        {
            TS = seg.ParsedOptions.TS,
            TSVal = seg.ParsedOptions.TSVal,
            TSEcr = seg.ParsedOptions.TSEcr,
            SACKBlocks = blocks is null ? default(GoSlice<MHdr.SACKBlock>) : blocks.Select(b => new MHdr.SACKBlock { Start = b.Start.Raw, End = b.End.Raw }).ToArray(),
        };
        // Go's saveOptions copies the options into a new slice of the same
        // capacity, never nil.
        var opts = new byte[Math.Max(seg.OptionsCap, seg.Options.Length)];
        seg.Options.CopyTo(opts);
        m.options = new GoSlice<byte>(opts, seg.Options.Length);
        m.hasNewSACKInfo = seg.HasNewSACKInfo;
        m.rcvdTime = Mono(seg.RcvdTime);
        m.xmitTime = Mono(seg.XmitTime);
        m.xmitCount = seg.XmitCount;
        m.acked = seg.Acked;
        m.dataMemSize = seg.DataMemSize;
        m.lost = seg.Lost;
        return m;
    }

    private static MTcp.Handshake? Handshake(ModelSaver s, Handshake? h)
    {
        if (h is null)
        {
            return null;
        }
        if (s.TryGet(h, out MTcp.Handshake m))
        {
            return m;
        }
        m = s.Add(h, new MTcp.Handshake());
        m.ep = Endpoint(s, h.Ep);
        m.listenEP = h.ListenEP is null ? null : Endpoint(s, h.ListenEP);
        m.state = (long)h.State;
        m.active = h.Active;
        m.flags = h.Flags.Value;
        m.ackNum = h.AckNum.Raw;
        m.iss = h.Iss.Raw;
        m.rcvWnd = h.RcvWnd.Raw;
        m.sndWnd = h.SndWnd.Raw;
        m.mss = h.Mss;
        m.sndWndScale = h.SndWndScale;
        m.rcvWndScale = h.RcvWndScale;
        m.startTime = Mono(h.StartTime);
        m.deferAccept = h.DeferAccept.Nanoseconds();
        m.acked = h.Acked;
        m.sendSYNOpts = SynOpts(h.SendSYNOpts);
        m.sampleRTTWithTSOnly = h.SampleRTTWithTSOnly;
        return m;
    }

    private static MTcp.Receiver? Receiver(ModelSaver s, Receiver? r)
    {
        if (r is null)
        {
            return null;
        }
        if (s.TryGet(r, out MTcp.Receiver m))
        {
            return m;
        }
        m = s.Add(r, new MTcp.Receiver());
        m.TCPReceiverState = new MTcp.TCPReceiverState
        {
            RcvNxt = r.St.RcvNxt.Raw,
            RcvAcc = r.St.RcvAcc.Raw,
            RcvWndScale = r.St.RcvWndScale,
            PendingBufUsed = r.St.PendingBufUsed,
        };
        m.ep = Endpoint(s, r.Ep);
        m.rcvWnd = r._rcvWnd.Raw;
        m.rcvWUP = r._rcvWUP.Raw;
        m.prevBufUsed = r._prevBufUsed;
        m.closed = r.Closed;
        if (r.PendingRcvdSegments.Len() != 0)
        {
            var pending = new MTcp.Segment?[r.PendingRcvdSegments.Len()];
            for (int i = 0; i < pending.Length; i++)
            {
                pending[i] = Seg(s, r.PendingRcvdSegments[i]);
            }
            m.pendingRcvdSegments = pending;
        }
        m.lastRcvdAckTime = Mono(r.LastRcvdAckTime);
        m.delayedACK = r._delayedACK;
        m.quickAcks = r._quickAcks;
        m.rcvMSS = r._rcvMSS;
        m.lastSegSize = r._lastSegSize;
        m.ackFlags = (byte)r.AckFlagsValue;
        m.pingpong = r.Pingpong;
        m.responseDeadline = Mono(r.ResponseDeadline);
        return m;
    }

    private static MTcp.Sender? Sender(ModelSaver s, Sender? snd)
    {
        if (snd is null)
        {
            return null;
        }
        if (s.TryGet(snd, out MTcp.Sender m))
        {
            return m;
        }
        m = s.Add(snd, new MTcp.Sender());
        m.TCPSenderState = SenderState(snd.St);
        m.ep = Endpoint(s, snd.Ep);
        m.finSent = snd.FinSent;
        m.smallSegmentEnd = snd.SmallSegmentEnd.Raw;
        m.lr = snd.Lr switch
        {
            RenoRecovery r => s.TryGet(r, out MTcp.RenoRecovery mr) ? mr : s.Add(r, new MTcp.RenoRecovery { s = m }),
            SackRecovery r => s.TryGet(r, out MTcp.SackRecovery mr) ? mr : s.Add(r, new MTcp.SackRecovery { s = m }),
            _ => throw new StateException($"TCP loss recovery {snd.Lr.GetType().Name} is not saved by the port"),
        };
        m.firstRetransmittedSegXmitTime = Mono(snd.FirstRetransmittedSegXmitTime);
        m.writeNext = snd.WriteNext is null ? null : Seg(s, snd.WriteNext);
        var set = new Dictionary<MTcp.Segment, GoEmpty>(ReferenceEqualityComparer.Instance);
        m.writeList = new MTcp.ProtectedWriteList { writeList = List(s, snd.WriteList.Front()), set = set };
        for (TcpSegment? seg = snd.WriteList.Front(); seg is not null; seg = seg.Next())
        {
            set[Seg(s, seg)] = default;
        }
        lock (snd.Rtt.Mu)
        {
            m.rtt = new MTcp.Rtt { TCPRTTState = Rtt(snd.Rtt.State) };
        }
        m.minRTO = snd.MinRTO.Nanoseconds();
        m.maxRTO = snd.MaxRTO.Nanoseconds();
        m.maxRetries = snd.MaxRetries;
        m.gso = snd.Gso;
        m.state = (long)snd.State;
        m.cc = snd.Cc switch
        {
            RenoState r => s.TryGet(r, out MTcp.RenoState mr) ? mr : s.Add(r, new MTcp.RenoState { s = m }),
            CubicState c => s.TryGet(c, out MTcp.CubicState mc) ? mc : s.Add(c, new MTcp.CubicState
            {
                TCPCubicState = Cubic(c.St),
                cwndEpoch = c._cwndEpoch,
                numCongestionEvents = c._numCongestionEvents,
                s = m,
            }),
            _ => throw new StateException($"TCP congestion control {snd.Cc.GetType().Name} is not saved by the port"),
        };
        RackControl rc = snd.Rc;
        m.rc = new MTcp.RackControl
        {
            TCPRACKState = Rack(rc.St),
            exitedRecovery = rc._exitedRecovery,
            minRTT = rc._minRTT.Nanoseconds(),
            tlpRxtOut = rc.TlpRxtOut,
            tlpHighRxt = rc.TlpHighRxt.Raw,
            tlpAckSeq = rc.TlpAckSeq.Raw,
            snd = rc._snd is null ? null : Sender(s, rc._snd),
        };
        m.spuriousRecovery = snd.SpuriousRecovery;
        m.retransmitTS = snd.RetransmitTS;
        m.startCork = snd.StartCork;
        return m;
    }

    /// <summary>The model of a TCP endpoint, after Go's beforeSave.</summary>
    internal static MTcp.Endpoint Endpoint(ModelSaver s, TcpEndpoint e)
    {
        if (s.TryGet(e, out MTcp.Endpoint m))
        {
            return m;
        }
        e.BeforeSave();
        m = s.Add(e, new MTcp.Endpoint());
        m.TCPEndpointStateInner = new MTcp.TCPEndpointStateInner
        {
            TSOffset = new MITcp.TSOffset { milliseconds = e.Inner.TSOffset.Milliseconds },
            SACKPermitted = e.Inner.SACKPermitted,
            SendTSOk = e.Inner.SendTSOk,
            RecentTS = e.Inner.RecentTS,
        };
        TransportEndpointInfo info = e.TEInfo;
        m.TransportEndpointInfo = new MS.TransportEndpointInfo
        {
            NetProto = (uint)info.NetProto,
            TransProto = (uint)info.TransProto,
            ID = TcpipEndpointSave.Id(info.ID),
            BindNICID = (int)info.BindNICID,
            BindAddr = TcpipSave.Addr(info.BindAddr),
            RegisterNICID = (int)info.RegisterNICID,
        };
        m.stack = TcpipSave.Stack(s, e.Stack);
        m.protocol = (MTcp.Protocol?)s.Iface(e.Protocol);
        m.waiterQueue = global::Gvx.Sentry.Kernel.KernelModelExtensions.ToModel(e.WaiterQueue, s);
        m.hardError = Gvx.Sentry.Socket.Unix.Transport.TransportState.ErrorModel(e.HardError);
        lock (e.LastErrorMu)
        {
            m.lastError = Gvx.Sentry.Socket.Unix.Transport.TransportState.ErrorModel(e._lastError);
        }
        lock (e.RcvQueueMu)
        {
            RcvBufAutoTuneParams p = e.RcvBuf.RcvAutoParams;
            m.TCPRcvBufState = new MTcp.TCPRcvBufState
            {
                RcvBufUsed = e.RcvBuf.RcvBufUsed,
                RcvAutoParams = new MTcp.RcvBufAutoTuneParams
                {
                    MeasureTime = Mono(p.MeasureTime),
                    CopiedBytes = p.CopiedBytes,
                    PrevCopiedBytes = p.PrevCopiedBytes,
                    RcvBufSize = p.RcvBufSize,
                    RTT = p.RTT.Nanoseconds(),
                    RTTVar = p.RTTVar.Nanoseconds(),
                    RTTMeasureSeqNumber = p.RTTMeasureSeqNumber.Raw,
                    RTTMeasureTime = Mono(p.RTTMeasureTime),
                    Disabled = p.Disabled,
                },
                RcvClosed = e.RcvBuf.RcvClosed,
            };
            m.rcvQueue = List(s, e.RcvQueue.Front());
        }
        m.rcvMemUsed = S.I64(Interlocked.Read(ref e._rcvMemUsed));
        m.ownedByUser = S.U32((uint)Volatile.Read(ref e._ownedByUser));
        m.state = (byte)e.EndpointState();
        m.connectionDirectionState = S.U32(Volatile.Read(ref e._connectionDirectionState));
        m.isPortReserved = e.IsPortReserved;
        m.isRegistered = e.IsRegistered;
        m.boundNICID = (int)e.BoundNICID;
        m.ipv4TTL = e.Ipv4TTL;
        m.ipv6HopLimit = e.Ipv6HopLimit;
        m.isConnectNotified = e.IsConnectNotified;
        m.h = Handshake(s, e.Hsk);
        m.portFlags = TcpipEndpointSave.PortFlags(e.PortFlags);
        m.boundBindToDevice = (int)e.BoundBindToDevice;
        m.boundPortFlags = TcpipEndpointSave.PortFlags(e.BoundPortFlags);
        m.boundDest = TcpipEndpointSave.Full(e.BoundDest);
        m.boundAddr = TcpipSave.Addr(e.BoundAddr);
        m.boundNetProtos = NetProtos(s, e.BoundNetProtos);
        m.effectiveNetProtos = NetProtos(s, e.EffectiveNetProtos);
        m.recentTSTime = Mono(e.RecentTSTime);
        m.shutdownFlags = (long)e.ShutdownFlagsValue;
        m.tcpRecovery = e.TcpRecovery.Value;
        m.sack = new MTcp.SACKInfo { NumBlocks = e.Sack.NumBlocks };
        for (int i = 0; i < m.sack.Blocks.Length; i++)
        {
            m.sack.Blocks[i] = new MHdr.SACKBlock { Start = e.Sack.Blocks[i].Start.Raw, End = e.Sack.Blocks[i].End.Raw };
        }
        m.scoreboard = e.Scoreboard is null ? null
            : s.TryGet(e.Scoreboard, out MTcp.SACKScoreboard sb) ? sb
            : s.Add(e.Scoreboard, new MTcp.SACKScoreboard { smss = e.Scoreboard._smss, maxSACKED = e.Scoreboard._maxSACKED.Raw });
        lock (e.SegmentQueue.Mu)
        {
            m.segmentQueue = new MTcp.SegmentQueue
            {
                list = List(s, e.SegmentQueue.List.Front()),
                ep = m,
                frozen = e.SegmentQueue._frozen,
                memUsed = e.SegmentQueue._memUsed,
            };
        }
        m.userMSS = e.UserMSS;
        m.maxSynRetries = e.MaxSynRetries;
        m.windowClamp = e.WindowClamp;
        lock (e.SndQueueMu)
        {
            TCPSndBufState q = e.SndQueue;
            m.sndQueueInfo = new MTcp.SndQueueInfo
            {
                TCPSndBufState = new MTcp.TCPSndBufState
                {
                    SndBufSize = q.SndBufSize,
                    SndBufUsed = q.SndBufUsed,
                    SndClosed = q.SndClosed,
                    PacketTooBigCount = q.PacketTooBigCount,
                    SndMTU = q.SndMTU,
                    AutoTuneSndBufDisabled = S.U32(q.AutoTuneSndBufDisabled),
                },
            };
        }
        m.cc = S.S(e.Cc);
        m.ccSetBySockOpt = e.CcSetBySockOpt;
        lock (e.KeepaliveState.Mu)
        {
            m.keepalive = new MTcp.Keepalive
            {
                idle = e.KeepaliveState.Idle.Nanoseconds(),
                interval = e.KeepaliveState.Interval.Nanoseconds(),
                count = e.KeepaliveState.Count,
                unacked = e.KeepaliveState.Unacked,
            };
        }
        m.userTimeout = e.UserTimeout.Nanoseconds();
        m.deferAccept = e.DeferAccept.Nanoseconds();
        lock (e.AcceptMu)
        {
            // Go's saveEndpoints makes a slice of the completed connections.
            m.acceptQueue = new MTcp.AcceptQueue
            {
                endpoints = e.AcceptQueueValue.Endpoints.Select(n => (MTcp.Endpoint?)Endpoint(s, n)).ToArray(),
                pendingEndpoints = e.AcceptQueueValue.PendingEndpoints is { } pending
                    ? pending.ToDictionary(n => Endpoint(s, n), _ => default(GoEmpty))
                    : null,
                capacity = e.AcceptQueueValue.Capacity,
            };
        }
        m.rcv = Receiver(s, e.Rcv);
        m.snd = Sender(s, e.Snd);
        m.connectingAddress = TcpipSave.Addr(e.ConnectingAddress);
        m.amss = e.Amss;
        m.sendTOS = e.SendTOS;
        GSO g = e.Gso;
        m.gso = new MS.GSO { Type = (long)g.Type, NeedsCsum = g.NeedsCsum, CsumOffset = g.CsumOffset, MSS = g.MSS, L3HdrLen = g.L3HdrLen, MaxSize = g.MaxSize };
        Stats(s, e.StatsValue, m.stats);
        m.tcpLingerTimeout = e.TcpLingerTimeout.Nanoseconds();
        m.closed = e.ClosedFlag;
        m.txHash = e.TxHash;
        m.owner = s.Iface(e.Owner);
        TcpipEndpointSave.Options(s, e.Ops, m.ops, m);
        m.lastOutOfWindowAckTime = Mono(e.LastOutOfWindowAckTime);
        m.pmtud = (long)e.Pmtud;
        m.terminateAtRestore = e.TerminateAtRestore;
        return m;
    }

    /// <summary>
    /// The resumable endpoints of a stack's model: those a previous load
    /// left, then the dangling endpoints. Go's encoder reaches the kernel's
    /// dangling endpoints before the stack, so their beforeSave has added them
    /// to the list it saves; it reaches every other endpoint later.
    /// </summary>
    internal static object?[]? Resumable(ModelSaver s, Gvx.Tcpip.Stack.Stack st)
    {
        var dangling = new List<Gvx.Tcpip.Stack.IResumableEndpoint>();
        foreach (IEndpoint ep in Gvx.Tcpip.Tcpip.GetDanglingEndpoints())
        {
            if (ep is TcpEndpoint te && te.Stack == st)
            {
                dangling.Add(te);
            }
        }
        Gvx.Tcpip.Stack.IResumableEndpoint[] eps = st.SavedResumableEndpoints(dangling);
        return eps.Length == 0 ? null : eps.Select(e => s.Iface(e)).ToArray();
    }

    /// <summary>
    /// The models of the dangling TCP endpoints of a kernel whose root stack
    /// is st (Go: Kernel.saveDanglingEndpoints, which saves the process-wide
    /// set; a sandbox process holds one kernel). Never nil, as in Go.
    /// </summary>
    internal static object?[] Dangling(ModelSaver s, Gvx.Tcpip.Stack.Stack? st)
    {
        var eps = new List<object?>();
        foreach (IEndpoint ep in Gvx.Tcpip.Tcpip.GetDanglingEndpoints())
        {
            if (st is not null && ep is TcpEndpoint te && te.Stack == st)
            {
                eps.Add(s.Iface(te));
            }
        }
        return [.. eps];
    }
}
