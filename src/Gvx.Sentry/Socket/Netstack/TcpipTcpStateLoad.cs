// Loads TCP endpoints from the checkpoint state model: the load side of
// TcpipTcpStateSave.cs (Go: the stateify load code of
// pkg/tcpip/transport/tcp, endpoint_state.go's loadState, afterLoad, and
// loadEndpoints, and segment_state.go's loadOptions). Each endpoint
// registers with its stack as Go's afterLoad does; Stack.Restore calls its
// Restore, which reconnects it.

using Gvx.Sentry.StateModel;
using Gvx.State;
using Gvx.Tcpip;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Time;
using MS = Gvx.Sentry.StateModel.Tcpip.Stack;
using MT = Gvx.Sentry.StateModel.Tcpip;
using MTcp = Gvx.Sentry.StateModel.Tcpip.Transport.Tcp;
using TcpEndpoint = Gvx.Tcpip.Transport.Tcp.Endpoint;
using TcpSegment = Gvx.Tcpip.Transport.Tcp.Segment;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using TransportState = Gvx.Sentry.Socket.Unix.Transport.TransportState;

namespace Gvx.Sentry.Socket.Netstack;

/// <summary>The load side of the TCP endpoint state model.</summary>
internal static class TcpipTcpLoad
{
    private static MonotonicTime Mono(in MT.MonotonicTime t) => TcpipLoad.Mono(t);

    private static void Counter(ModelLoader l, StatCounter c, MT.StatCounter m) => TcpipStatsModel.Counter(l, c, m);

    private static void Stats(ModelLoader l, Gvx.Tcpip.Transport.Tcp.Stats st, MTcp.Stats m)
    {
        Counter(l, st.SegmentsReceived, m.SegmentsReceived);
        Counter(l, st.SegmentsSent, m.SegmentsSent);
        Counter(l, st.FailedConnectionAttempts, m.FailedConnectionAttempts);
        Counter(l, st.ReceiveErrors.Base.ReceiveBufferOverflow, m.ReceiveErrors.ReceiveErrors_.ReceiveBufferOverflow);
        Counter(l, st.ReceiveErrors.Base.MalformedPacketsReceived, m.ReceiveErrors.ReceiveErrors_.MalformedPacketsReceived);
        Counter(l, st.ReceiveErrors.Base.ClosedReceiver, m.ReceiveErrors.ReceiveErrors_.ClosedReceiver);
        Counter(l, st.ReceiveErrors.Base.ChecksumErrors, m.ReceiveErrors.ReceiveErrors_.ChecksumErrors);
        Counter(l, st.ReceiveErrors.SegmentQueueDropped, m.ReceiveErrors.SegmentQueueDropped);
        Counter(l, st.ReceiveErrors.ChecksumErrors, m.ReceiveErrors.ChecksumErrors);
        Counter(l, st.ReceiveErrors.ListenOverflowSynDrop, m.ReceiveErrors.ListenOverflowSynDrop);
        Counter(l, st.ReceiveErrors.ListenOverflowAckDrop, m.ReceiveErrors.ListenOverflowAckDrop);
        Counter(l, st.ReceiveErrors.ZeroRcvWindowState, m.ReceiveErrors.ZeroRcvWindowState);
        Counter(l, st.ReceiveErrors.WantZeroRcvWindow, m.ReceiveErrors.WantZeroRcvWindow);
        Counter(l, st.ReadErrors.ReadClosed, m.ReadErrors.ReadClosed);
        Counter(l, st.ReadErrors.InvalidEndpointState, m.ReadErrors.InvalidEndpointState);
        Counter(l, st.ReadErrors.NotConnected, m.ReadErrors.NotConnected);
        Counter(l, st.SendErrors.Base.SendToNetworkFailed, m.SendErrors.SendErrors_.SendToNetworkFailed);
        Counter(l, st.SendErrors.Base.NoRoute, m.SendErrors.SendErrors_.NoRoute);
        Counter(l, st.SendErrors.SegmentSendToNetworkFailed, m.SendErrors.SegmentSendToNetworkFailed);
        Counter(l, st.SendErrors.SynSendToNetworkFailed, m.SendErrors.SynSendToNetworkFailed);
        Counter(l, st.SendErrors.Retransmits, m.SendErrors.Retransmits);
        Counter(l, st.SendErrors.FastRetransmit, m.SendErrors.FastRetransmit);
        Counter(l, st.SendErrors.Timeouts, m.SendErrors.Timeouts);
        Counter(l, st.WriteErrors.WriteClosed, m.WriteErrors.WriteClosed);
        Counter(l, st.WriteErrors.InvalidEndpointState, m.WriteErrors.InvalidEndpointState);
        Counter(l, st.WriteErrors.InvalidArgs, m.WriteErrors.InvalidArgs);
    }

    private static TCPRTTState Rtt(in MTcp.TCPRTTState r) => new() { SRTT = new Duration(r.SRTT), RTTVar = new Duration(r.RTTVar), SRTTInited = r.SRTTInited };

    private static TCPCubicState Cubic(in MTcp.TCPCubicState c) => new()
    {
        WLastMax = c.WLastMax,
        WMax = c.WMax,
        T = Mono(c.T),
        TimeSinceLastCongestion = new Duration(c.TimeSinceLastCongestion),
        C = c.C,
        K = c.K,
        Beta = c.Beta,
        WC = c.WC,
        WEst = c.WEst,
        EndSeq = new Value(c.EndSeq),
        CurrRTT = new Duration(c.CurrRTT),
        LastRTT = new Duration(c.LastRTT),
        SampleCount = c.SampleCount,
        LastAck = Mono(c.LastAck),
        RoundStart = Mono(c.RoundStart),
    };

    private static TCPRACKState Rack(in MTcp.TCPRACKState r) => new()
    {
        XmitTime = Mono(r.XmitTime),
        EndSequence = new Value(r.EndSequence),
        FACK = new Value(r.FACK),
        RTT = new Duration(r.RTT),
        Reord = r.Reord,
        DSACKSeen = r.DSACKSeen,
        ReoWnd = new Duration(r.ReoWnd),
        ReoWndIncr = r.ReoWndIncr,
        ReoWndPersist = r.ReoWndPersist,
        RTTSeq = new Value(r.RTTSeq),
    };

    private static TCPSenderState SenderState(in MTcp.TCPSenderState t) => new()
    {
        LastSendTime = Mono(t.LastSendTime),
        DupAckCount = t.DupAckCount,
        SndCwnd = t.SndCwnd,
        Ssthresh = t.Ssthresh,
        SndCAAckCount = t.SndCAAckCount,
        Outstanding = t.Outstanding,
        SackedOut = t.SackedOut,
        SndWnd = new Size(t.SndWnd),
        SndUna = new Value(t.SndUna),
        SndNxt = new Value(t.SndNxt),
        RTTMeasureSeqNum = new Value(t.RTTMeasureSeqNum),
        RTTMeasureTime = Mono(t.RTTMeasureTime),
        Closed = t.Closed,
        RTO = new Duration(t.RTO),
        RTTState = Rtt(t.RTTState),
        MaxPayloadSize = t.MaxPayloadSize,
        SndWndScale = t.SndWndScale,
        MaxSentAck = new Value(t.MaxSentAck),
        FastRecovery = new TCPFastRecoveryState
        {
            Active = t.FastRecovery.Active,
            First = new Value(t.FastRecovery.First),
            Last = new Value(t.FastRecovery.Last),
            MaxCwnd = t.FastRecovery.MaxCwnd,
            HighRxt = new Value(t.FastRecovery.HighRxt),
            RescueRxt = new Value(t.FastRecovery.RescueRxt),
        },
        Cubic = Cubic(t.Cubic),
        RACKState = Rack(t.RACKState),
        RetransmitTS = t.RetransmitTS,
        SpuriousRecovery = t.SpuriousRecovery,
    };

    // Appends the segments of a saved list, following their links.
    private static void List(ModelLoader l, in MTcp.SegmentList m, Action<TcpSegment> pushBack)
    {
        for (MTcp.Segment? s = m.head; s is not null; s = s.segmentEntry.next)
        {
            pushBack(Seg(l, s));
        }
    }

    private static TcpSegment Seg(ModelLoader l, MTcp.Segment m) => l.Obj(m, _ => TcpSegment.NewSegment(), (seg, m) =>
    {
        seg._refs = m.segmentRefs.refCount.value;
        seg.Ep = Endpoint(l, m.ep);
        seg.QFlags = (QueueFlags)m.qFlags;
        seg.Pkt = TcpipEndpointLoad.Packet(l, m.pkt) ?? throw new StateException("a TCP segment without a packet");
        seg.SequenceNumber = new Value(m.sequenceNumber);
        seg.AckNumber = new Value(m.ackNumber);
        seg.Flags = new Gvx.Tcpip.Header.TCPFlags(m.flags);
        seg.Window = new Size(m.window);
        seg.Csum = m.csum;
        seg.CsumValid = m.csumValid;
        var opts = new Gvx.Tcpip.Header.TCPOptions { TS = m.parsedOptions.TS, TSVal = m.parsedOptions.TSVal, TSEcr = m.parsedOptions.TSEcr };
        if (m.parsedOptions.SACKBlocks.Array is not null)
        {
            ReadOnlySpan<Gvx.Sentry.StateModel.Tcpip.Header.SACKBlock> blocks = m.parsedOptions.SACKBlocks.Span;
            opts.SACKBlocks.Reset(blocks.Length);
            for (int i = 0; i < blocks.Length; i++)
            {
                opts.SACKBlocks.Set(i, new Gvx.Tcpip.Header.SACKBlock(new Value(blocks[i].Start), new Value(blocks[i].End)));
            }
        }
        seg.ParsedOptions = opts;
        seg.SetOptions(m.options.Span);
        seg.OptionsCap = m.options.Array?.Length ?? 0;
        seg.HasNewSACKInfo = m.hasNewSACKInfo;
        seg.RcvdTime = Mono(m.rcvdTime);
        seg.XmitTime = Mono(m.xmitTime);
        seg.XmitCount = m.xmitCount;
        seg.Acked = m.acked;
        seg.DataMemSize = (int)m.dataMemSize;
        seg.Lost = m.lost;
    })!;

    // A protocol number slice; slices that share an array share it live.
    private static NetworkProtocolNumber[]? NetProtos(ModelLoader l, GoSlice<uint> m)
    {
        if (m.Array is null)
        {
            return null;
        }
        if (m.Length != m.Array.Length)
        {
            return [.. m.Span.ToArray().Select(p => (NetworkProtocolNumber)p)];
        }
        if (!l.TryGet(m.Array, out NetworkProtocolNumber[] live))
        {
            live = l.Add(m.Array, m.Array.Select(p => (NetworkProtocolNumber)p).ToArray());
        }
        return live;
    }

    private static Handshake? Handshake(ModelLoader l, MTcp.Handshake? m) => l.Obj(m, _ => new Handshake(), (h, m) =>
    {
        h.Ep = Endpoint(l, m.ep) ?? throw new StateException("a TCP handshake without an endpoint");
        h.ListenEP = Endpoint(l, m.listenEP);
        h.State = (HandshakeState)m.state;
        h.Active = m.active;
        h.Flags = new Gvx.Tcpip.Header.TCPFlags(m.flags);
        h.AckNum = new Value(m.ackNum);
        h.Iss = new Value(m.iss);
        h.RcvWnd = new Size(m.rcvWnd);
        h.SndWnd = new Size(m.sndWnd);
        h.Mss = m.mss;
        h.SndWndScale = m.sndWndScale;
        h.RcvWndScale = m.rcvWndScale;
        h.StartTime = Mono(m.startTime);
        h.DeferAccept = new Duration(m.deferAccept);
        h.Acked = m.acked;
        h.SendSYNOpts = new Gvx.Tcpip.Header.TCPSynOptions
        {
            MSS = m.sendSYNOpts.MSS,
            WS = m.sendSYNOpts.WS,
            TS = m.sendSYNOpts.TS,
            TSVal = m.sendSYNOpts.TSVal,
            TSEcr = m.sendSYNOpts.TSEcr,
            SACKPermitted = m.sendSYNOpts.SACKPermitted,
            Flags = new Gvx.Tcpip.Header.TCPFlags(m.sendSYNOpts.Flags),
        };
        h.SampleRTTWithTSOnly = m.sampleRTTWithTSOnly;
    });

    private static Receiver? Receiver(ModelLoader l, MTcp.Receiver? m) => l.Obj(m, m => new Receiver(Endpoint(l, m.ep)!), (r, m) =>
    {
        r.St = new TCPReceiverState
        {
            RcvNxt = new Value(m.TCPReceiverState.RcvNxt),
            RcvAcc = new Value(m.TCPReceiverState.RcvAcc),
            RcvWndScale = m.TCPReceiverState.RcvWndScale,
            PendingBufUsed = m.TCPReceiverState.PendingBufUsed,
        };
        r._rcvWnd = new Size(m.rcvWnd);
        r._rcvWUP = new Value(m.rcvWUP);
        r._prevBufUsed = m.prevBufUsed;
        r.Closed = m.closed;
        foreach (MTcp.Segment? s in m.pendingRcvdSegments.Span)
        {
            r.PendingRcvdSegments.AppendLoaded(Seg(l, s ?? throw new StateException("a nil pending TCP segment")));
        }
        r.LastRcvdAckTime = Mono(m.lastRcvdAckTime);
        r._delayedACK = m.delayedACK;
        r._quickAcks = (int)m.quickAcks;
        r._rcvMSS = m.rcvMSS;
        r._lastSegSize = m.lastSegSize;
        r.AckFlagsValue = (AckFlags)m.ackFlags;
        r.Pingpong = m.pingpong;
        r.ResponseDeadline = Mono(m.responseDeadline);
    });

    private static Sender? Sender(ModelLoader l, MTcp.Sender? m) => l.Obj(m, m => new Sender(Endpoint(l, m.ep)!), (snd, m) =>
    {
        snd.St = SenderState(m.TCPSenderState);
        snd.FinSent = m.finSent;
        snd.SmallSegmentEnd = new Value(m.smallSegmentEnd);
        snd.Lr = m.lr switch
        {
            MTcp.RenoRecovery r => l.Obj(r, r => new RenoRecovery(Sender(l, r.s)!), (_, _) => { })!,
            MTcp.SackRecovery r => l.Obj(r, r => new SackRecovery(Sender(l, r.s)!), (_, _) => { })!,
            _ => throw new StateException($"TCP loss recovery {m.lr?.GetType().Name ?? "nil"} is not restored by the port"),
        };
        snd.FirstRetransmittedSegXmitTime = Mono(m.firstRetransmittedSegXmitTime);
        snd.WriteNext = m.writeNext is null ? null : Seg(l, m.writeNext);
        List(l, m.writeList.writeList, s => snd.WriteList.PushBack(s));
        snd.Rtt.State = Rtt(m.rtt.TCPRTTState);
        snd.MinRTO = new Duration(m.minRTO);
        snd.MaxRTO = new Duration(m.maxRTO);
        snd.MaxRetries = m.maxRetries;
        snd.Gso = m.gso;
        snd.State = (CongestionControlState)m.state;
        snd.Cc = m.cc switch
        {
            MTcp.RenoState r => l.Obj(r, r => new RenoState(Sender(l, r.s)!), (_, _) => { })!,
            MTcp.CubicState c => l.Obj(c, c => new CubicState(Sender(l, c.s)!, true), (live, c) =>
            {
                live.St = Cubic(c.TCPCubicState);
                live._cwndEpoch = c.cwndEpoch;
                live._numCongestionEvents = c.numCongestionEvents;
            })!,
            _ => throw new StateException($"TCP congestion control {m.cc?.GetType().Name ?? "nil"} is not restored by the port"),
        };
        RackControl rc = snd.Rc;
        rc.St = Rack(m.rc.TCPRACKState);
        rc._exitedRecovery = m.rc.exitedRecovery;
        rc._minRTT = new Duration(m.rc.minRTT);
        rc.TlpRxtOut = m.rc.tlpRxtOut;
        rc.TlpHighRxt = new Value(m.rc.tlpHighRxt);
        rc.TlpAckSeq = new Value(m.rc.tlpAckSeq);
        rc._snd = Sender(l, m.rc.snd)!;
        snd.SpuriousRecovery = m.spuriousRecovery;
        snd.RetransmitTS = m.retransmitTS;
        snd.StartCork = m.startCork;
    });

    /// <summary>The live TCP endpoint of a model.</summary>
    internal static TcpEndpoint? Endpoint(ModelLoader l, MTcp.Endpoint? m) => l.Obj(m, m =>
    {
        TcpipStack st = TcpipLoad.Stack(l, m.stack ?? throw new StateException("a TCP endpoint without a stack"));
        return new TcpEndpoint(st, TcpProtocol.FromStack(st), TransportState.LoadWaiterQueue(l, m.waiterQueue), true);
    }, (e, m) =>
    {
        e.Inner = new TCPEndpointStateInner
        {
            TSOffset = Gvx.Tcpip.Internal.Tcp.TSOffset.NewTSOffset(m.TCPEndpointStateInner.TSOffset.milliseconds),
            SACKPermitted = m.TCPEndpointStateInner.SACKPermitted,
            SendTSOk = m.TCPEndpointStateInner.SendTSOk,
            RecentTS = m.TCPEndpointStateInner.RecentTS,
        };
        e.TEInfo = new TransportEndpointInfo
        {
            NetProto = (NetworkProtocolNumber)m.TransportEndpointInfo.NetProto,
            TransProto = (TransportProtocolNumber)m.TransportEndpointInfo.TransProto,
            ID = TcpipEndpointLoad.Id(m.TransportEndpointInfo.ID),
            BindNICID = (NICID)m.TransportEndpointInfo.BindNICID,
            BindAddr = TcpipLoad.Addr(m.TransportEndpointInfo.BindAddr),
            RegisterNICID = (NICID)m.TransportEndpointInfo.RegisterNICID,
        };
        e.HardError = TransportState.ErrorFromModel(m.hardError);
        lock (e.LastErrorMu)
        {
            e._lastError = TransportState.ErrorFromModel(m.lastError);
        }
        lock (e.RcvQueueMu)
        {
            MTcp.RcvBufAutoTuneParams p = m.TCPRcvBufState.RcvAutoParams;
            e.RcvBuf = new TCPRcvBufState
            {
                RcvBufUsed = m.TCPRcvBufState.RcvBufUsed,
                RcvAutoParams = new RcvBufAutoTuneParams
                {
                    MeasureTime = Mono(p.MeasureTime),
                    CopiedBytes = p.CopiedBytes,
                    PrevCopiedBytes = p.PrevCopiedBytes,
                    RcvBufSize = p.RcvBufSize,
                    RTT = new Duration(p.RTT),
                    RTTVar = new Duration(p.RTTVar),
                    RTTMeasureSeqNumber = new Value(p.RTTMeasureSeqNumber),
                    RTTMeasureTime = Mono(p.RTTMeasureTime),
                    Disabled = p.Disabled,
                },
                RcvClosed = m.TCPRcvBufState.RcvClosed,
            };
            List(l, m.rcvQueue, s => e.RcvQueue.PushBack(s));
        }
        e._rcvMemUsed = m.rcvMemUsed.value;
        e._ownedByUser = (int)m.ownedByUser.value;
        e._connectionDirectionState = m.connectionDirectionState.value;
        e.IsPortReserved = m.isPortReserved;
        e.IsRegistered = m.isRegistered;
        e.BoundNICID = (NICID)m.boundNICID;
        e.Ipv4TTL = m.ipv4TTL;
        e.Ipv6HopLimit = m.ipv6HopLimit;
        e.IsConnectNotified = m.isConnectNotified;
        e.Hsk = Handshake(l, m.h);
        e.PortFlags = TcpipEndpointLoad.PortFlags(m.portFlags);
        e.BoundBindToDevice = (NICID)m.boundBindToDevice;
        e.BoundPortFlags = TcpipEndpointLoad.PortFlags(m.boundPortFlags);
        e.BoundDest = TcpipEndpointLoad.Full(m.boundDest);
        e.BoundAddr = TcpipLoad.Addr(m.boundAddr);
        e.BoundNetProtos = NetProtos(l, m.boundNetProtos);
        e.EffectiveNetProtos = NetProtos(l, m.effectiveNetProtos);
        e.RecentTSTime = Mono(m.recentTSTime);
        e.ShutdownFlagsValue = (ShutdownFlags)m.shutdownFlags;
        e.TcpRecovery.Value = m.tcpRecovery;
        e.Sack.NumBlocks = m.sack.NumBlocks;
        for (int i = 0; i < m.sack.Blocks.Length; i++)
        {
            e.Sack.Blocks[i] = new Gvx.Tcpip.Header.SACKBlock(new Value(m.sack.Blocks[i].Start), new Value(m.sack.Blocks[i].End));
        }
        if (m.delay != 0)
        {
            throw new StateException("the TCP delay field is not restored by the port");
        }
        e.Scoreboard = m.scoreboard is null ? null
            : l.Obj(m.scoreboard, sb => SACKScoreboard.NewSACKScoreboard(sb.smss, new Value(sb.maxSACKED)), (_, _) => { });
        if (m.segmentQueue.ep is not null && m.segmentQueue.ep != m)
        {
            throw new StateException("a TCP segment queue of another endpoint is not restored by the port");
        }
        lock (e.SegmentQueue.Mu)
        {
            List(l, m.segmentQueue.list, s => e.SegmentQueue.List.PushBack(s));
            e.SegmentQueue._frozen = m.segmentQueue.frozen;
            e.SegmentQueue._memUsed = m.segmentQueue.memUsed;
        }
        e.UserMSS = m.userMSS;
        e.MaxSynRetries = m.maxSynRetries;
        e.WindowClamp = m.windowClamp;
        lock (e.SndQueueMu)
        {
            MTcp.TCPSndBufState q = m.sndQueueInfo.TCPSndBufState;
            e.SndQueue = new TCPSndBufState
            {
                SndBufSize = q.SndBufSize,
                SndBufUsed = q.SndBufUsed,
                SndClosed = q.SndClosed,
                PacketTooBigCount = q.PacketTooBigCount,
                SndMTU = q.SndMTU,
                AutoTuneSndBufDisabled = q.AutoTuneSndBufDisabled.value,
            };
        }
        e.Cc = ModelLoader.Str(m.cc);
        e.CcSetBySockOpt = m.ccSetBySockOpt;
        lock (e.KeepaliveState.Mu)
        {
            e.KeepaliveState.Idle = new Duration(m.keepalive.idle);
            e.KeepaliveState.Interval = new Duration(m.keepalive.interval);
            e.KeepaliveState.Count = m.keepalive.count;
            e.KeepaliveState.Unacked = m.keepalive.unacked;
        }
        e.UserTimeout = new Duration(m.userTimeout);
        e.DeferAccept = new Duration(m.deferAccept);
        lock (e.AcceptMu)
        {
            foreach (MTcp.Endpoint? n in m.acceptQueue.endpoints.Span)
            {
                e.AcceptQueueValue.Endpoints.AddLast(Endpoint(l, n) ?? throw new StateException("a nil accepted TCP endpoint"));
            }
            if (m.acceptQueue.pendingEndpoints is { } pending)
            {
                e.AcceptQueueValue.PendingEndpoints = [.. pending.Keys.Select(n => Endpoint(l, n)!)];
            }
            e.AcceptQueueValue.Capacity = m.acceptQueue.capacity;
        }
        e.Rcv = Receiver(l, m.rcv);
        e.Snd = Sender(l, m.snd);
        e.ConnectingAddress = TcpipLoad.Addr(m.connectingAddress);
        e.Amss = m.amss;
        e.SendTOS = m.sendTOS;
        e.Gso = new GSO
        {
            Type = (GSOType)m.gso.Type,
            NeedsCsum = m.gso.NeedsCsum,
            CsumOffset = m.gso.CsumOffset,
            MSS = m.gso.MSS,
            L3HdrLen = m.gso.L3HdrLen,
            MaxSize = m.gso.MaxSize,
        };
        Stats(l, e.StatsValue, m.stats);
        e.TcpLingerTimeout = new Duration(m.tcpLingerTimeout);
        e.ClosedFlag = m.closed;
        e.TxHash = m.txHash;
        e.Owner = (IPacketOwner?)ModelLoad.Iface(l, m.owner);
        TcpipEndpointLoad.Options(l, e.Ops, m.ops);
        e.LastOutOfWindowAckTime = Mono(m.lastOutOfWindowAckTime);
        e.Pmtud = (PMTUDStrategy)m.pmtud;
        e.TerminateAtRestore = m.terminateAtRestore;
        e.AfterLoad((TcpState)m.state);
    });

    /// <summary>The live endpoints of a model slice of tcpip.Endpoint interfaces.</summary>
    internal static IEnumerable<T> Ifaces<T>(ModelLoader l, GoSlice<object?> m)
    {
        foreach (object? ep in m.Span.ToArray())
        {
            yield return (T)(ModelLoad.Iface(l, ep) ?? throw new StateException("a nil endpoint is not restored by the port"));
        }
    }
}
