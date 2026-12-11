// Port of pkg/tcpip/transport/tcp/connect.go, connect_unsafe.go, and
// icmp_error_xplat.go.
//
// Go takes option buffers from a sync.Pool; the port encodes options into
// stack scratch buffers.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using TCPView = Gvx.Tcpip.Header.TCP;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using Xsum = Gvx.Tcpip.Checksum;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The step of a handshake (handshakeState).</summary>
internal enum HandshakeState
{
    SynSent,
    SynRcvd,
    Completed,
}

/// <summary>The fields of an outgoing TCP segment (tcpFields).</summary>
internal ref struct TcpFields
{
    internal TransportEndpointID Id;
    internal byte Ttl;
    internal byte Tos;
    internal TCPFlags Flags;
    internal Value Seq;
    internal Value Ack;
    internal Size RcvWnd;
    internal ReadOnlySpan<byte> Opts;
    internal uint TxHash;
    internal bool Df;
    internal ushort ExpOptVal;
}

/// <summary>A timer whose timeout doubles on each reset (backoffTimer).</summary>
internal sealed class BackoffTimer
{
    private Duration _timeout;
    private readonly Duration _maxTimeout;
    private readonly ITimer _t;

    private BackoffTimer(Duration timeout, Duration maxTimeout, ITimer t)
    {
        _timeout = timeout;
        _maxTimeout = maxTimeout;
        _t = t;
    }

    internal static Error? New(IClock clock, Duration timeout, Duration maxTimeout, Action f, out BackoffTimer? bt)
    {
        bt = null;
        if (timeout > maxTimeout)
        {
            return ErrTimeout.Instance;
        }
        // Go builds the struct first, then starts the clock timer.
        bt = new BackoffTimer(timeout, maxTimeout, clock.AfterFunc(timeout, f));
        return null;
    }

    internal Error? Reset()
    {
        _timeout *= 2;
        if (_timeout > _maxTimeout)
        {
            return ErrTimeout.Instance;
        }
        _t.Reset(_timeout);
        return null;
    }

    internal void Reinit(Duration timeout)
    {
        _timeout = timeout;
        _t.Reset(_timeout);
    }

    internal void Stop() => _t.Stop();
}

/// <summary>The state of a three-way handshake (handshake).</summary>
internal sealed class Handshake
{
    internal Endpoint Ep = null!;
    internal Endpoint? ListenEP;
    internal HandshakeState State;
    internal bool Active;
    internal TCPFlags Flags;
    internal Value AckNum;
    internal Value Iss;
    internal Size RcvWnd;
    internal Size SndWnd;
    internal ushort Mss;
    internal long SndWndScale;
    internal long RcvWndScale;
    internal MonotonicTime StartTime;
    internal Duration DeferAccept;
    internal bool Acked;
    internal TCPSynOptions SendSYNOpts;
    internal bool SampleRTTWithTSOnly;
    internal BackoffTimer? RetransmitTimer;

    private bool DF => Ep.Pmtud is PMTUDStrategy.PMTUDiscoveryWant or PMTUDStrategy.PMTUDiscoveryDo or PMTUDStrategy.PMTUDiscoveryProbe;

    /// <summary>Resets to send a SYN with a new ISN (resetState).</summary>
    internal void ResetState()
    {
        State = HandshakeState.SynSent;
        Flags = H.TCPFlagSyn;
        AckNum = default;
        Mss = 0;
        Iss = Tcp.GenerateSecureISN(Ep.TEInfo.ID, Ep.Stack.Clock(), Ep.Protocol.SeqnumSecret);
    }

    internal byte EffectiveRcvWndScale() => SndWndScale < 0 ? (byte)0 : (byte)RcvWndScale;

    internal void ResetToSynRcvd(Value iss, Value irs, in TCPSynOptions opts, Duration deferAccept)
    {
        Active = false;
        State = HandshakeState.SynRcvd;
        Flags = H.TCPFlagSyn | H.TCPFlagAck;
        Iss = iss;
        AckNum = new Value(irs.Raw + 1);
        Mss = opts.MSS;
        SndWndScale = opts.WS;
        DeferAccept = deferAccept;
        Ep.SetEndpointState(TcpState.StateSynRecv);
    }

    private bool CheckAck(Segment s) => !(s.Flags.Contains(H.TCPFlagAck) && s.AckNumber.Raw != Iss.Raw + 1);

    private TcpFields SynFields(SRoute r, byte ttl) => new()
    {
        Id = Ep.TEInfo.ID,
        Ttl = ttl,
        Tos = Ep.SendTOS,
        Flags = Flags,
        Seq = Iss,
        Ack = AckNum,
        RcvWnd = RcvWnd,
        Df = DF,
        ExpOptVal = Ep.GetExperimentOptionValue(r),
    };

    private Error? SynSentState(Segment s)
    {
        if (s.Flags.Contains(H.TCPFlagRst))
        {
            if (s.Flags.Contains(H.TCPFlagAck) && s.AckNumber.Raw == Iss.Raw + 1)
            {
                return ErrConnectionRefused.Instance;
            }
            return null;
        }

        if (!CheckAck(s))
        {
            Ep.SendEmptyRaw(H.TCPFlagRst, s.AckNumber, default, default, default);
            RetransmitTimer!.Reinit(Tcp.TcpMinTimeout);
            return null;
        }

        if (!s.Flags.Contains(H.TCPFlagSyn))
        {
            return null;
        }

        TCPSynOptions rcvSynOpts = Tcp.ParseSynSegmentOptions(s);
        Ep.MaybeEnableTimestamp(rcvSynOpts);
        Ep.MaybeEnableSACKPermitted(rcvSynOpts);

        AckNum = new Value(s.SequenceNumber.Raw + 1);
        Flags |= H.TCPFlagAck;
        Mss = rcvSynOpts.MSS;
        SndWndScale = rcvSynOpts.WS;

        if (s.Flags.Contains(H.TCPFlagAck))
        {
            State = HandshakeState.Completed;
            TransitionToStateEstablishedLocked(s);
            Ep.SendEmptyRaw(H.TCPFlagAck, new Value(Iss.Raw + 1), AckNum, new Size(RcvWnd.Raw >> EffectiveRcvWndScale()), default);
            return null;
        }

        // A SYN without an ACK: a simultaneous open.
        State = HandshakeState.SynRcvd;
        byte ttl = Endpoint.CalculateTTL(Ep.Route!, Ep.Ipv4TTL, Ep.Ipv6HopLimit);
        ushort amss = Ep.Amss;
        Ep.SetEndpointState(TcpState.StateSynRecv);
        var synOpts = new TCPSynOptions
        {
            WS = EffectiveRcvWndScale(),
            TS = rcvSynOpts.TS,
            TSVal = Ep.TsValNow(),
            TSEcr = Ep.RecentTimestamp(),
            SACKPermitted = rcvSynOpts.SACKPermitted,
            MSS = amss,
        };
        if (ttl == 0)
        {
            ttl = Ep.Route!.DefaultTTL();
        }
        Ep.SendSynTCP(Ep.Route!, SynFields(Ep.Route!, ttl), synOpts);
        return null;
    }

    private Error? SynRcvdState(Segment s)
    {
        if (s.Flags.Contains(H.TCPFlagRst))
        {
            if (s.SequenceNumber.InWindow(AckNum, RcvWnd))
            {
                return ErrConnectionRefused.Instance;
            }
            return null;
        }

        // An ACK that does not acknowledge our SYN-ACK may carry a SYN cookie.
        if (!CheckAck(s) && ListenEP is not null)
        {
            var iss = new Value(s.AckNumber.Raw - 1);
            if (!ListenEP.ListenCtx!.IsCookieValid(s.Id, iss, new Value(s.SequenceNumber.Raw - 1), out uint data) || data >= Tcp.MssTable.Length)
            {
                Ep.SendEmptyRaw(H.TCPFlagRst, s.AckNumber, default, default, default);
                return null;
            }
            Mss = Tcp.MssTable[data];
            Iss = iss;
        }

        if (!s.SequenceNumber.InWindow(AckNum, RcvWnd))
        {
            if (Ep.AllowOutOfWindowAck())
            {
                Ep.SendEmptyRaw(H.TCPFlagAck, new Value(Iss.Raw + 1), AckNum, RcvWnd, default);
            }
            return null;
        }

        if (s.Flags.Contains(H.TCPFlagSyn) && s.SequenceNumber.Raw != AckNum.Raw - 1)
        {
            // A SYN with a different sequence number: reset it and restart.
            Value ack = s.SequenceNumber.Add(s.LogicalLen());
            Value seq = default;
            if (s.Flags.Contains(H.TCPFlagAck))
            {
                seq = s.AckNumber;
            }
            Ep.SendEmptyRaw(H.TCPFlagRst | H.TCPFlagAck, seq, ack, default, default);

            if (!Active)
            {
                return ErrInvalidEndpointState.Instance;
            }

            ResetState();
            var synOpts = new TCPSynOptions
            {
                WS = RcvWndScale,
                TS = Ep.Inner.SendTSOk,
                TSVal = Ep.TsValNow(),
                TSEcr = Ep.RecentTimestamp(),
                SACKPermitted = Ep.Inner.SACKPermitted,
                MSS = Ep.Amss,
            };
            Ep.SendSynTCP(Ep.Route!, SynFields(Ep.Route!, Endpoint.CalculateTTL(Ep.Route!, Ep.Ipv4TTL, Ep.Ipv6HopLimit)), synOpts);
            return null;
        }

        if (s.Flags.Contains(H.TCPFlagAck))
        {
            if (DeferAccept != Duration.Zero && s.PayloadSize() == 0 && Ep.Stack.Clock().NowMonotonic().Sub(StartTime) < DeferAccept)
            {
                Acked = true;
                Ep.Stack.StatsValue.DroppedPackets.Increment();
                return null;
            }

            // Drop an ACK without a timestamp once timestamps were negotiated.
            if (Ep.Inner.SendTSOk && !s.ParsedOptions.TS)
            {
                Ep.Stack.StatsValue.DroppedPackets.Increment();
                return null;
            }

            if (ListenEP is { } listenEP && listenEP.AcceptQueueIsFull())
            {
                listenEP.Stack.StatsValue.DroppedPackets.Increment();
                return null;
            }

            if (Ep.Inner.SendTSOk && s.ParsedOptions.TS)
            {
                Ep.UpdateRecentTimestamp(s.ParsedOptions.TSVal, AckNum, s.SequenceNumber);
            }

            State = HandshakeState.Completed;
            TransitionToStateEstablishedLocked(s);

            if ((s.Flags.Contains(H.TCPFlagFin) || s.PayloadSize() > 0) && Ep.EnqueueSegment(s))
            {
                Ep.Protocol.Dispatcher.SelectProcessor(Ep.ID).QueueEndpoint(Ep);
            }
            return null;
        }
        return null;
    }

    private Error? HandleSegment(Segment s)
    {
        SndWnd = s.Window;
        if (!s.Flags.Contains(H.TCPFlagSyn) && SndWndScale > 0)
        {
            SndWnd = new Size(SndWnd.Raw << (byte)SndWndScale);
        }
        return State switch
        {
            HandshakeState.SynRcvd => SynRcvdState(s),
            HandshakeState.SynSent => SynSentState(s),
            _ => null,
        };
    }

    /// <summary>Handles queued segments until the handshake completes (processSegments).</summary>
    internal Error? ProcessSegments()
    {
        for (int i = 0; i < Tcp.MaxSegmentsPerWake; i++)
        {
            Segment? s = Ep.SegmentQueue.Dequeue();
            if (s is null)
            {
                return null;
            }
            Error? err = HandleSegment(s);
            s.DecRef();
            if (err is not null)
            {
                return err;
            }
            if (State == HandshakeState.Completed)
            {
                break;
            }
        }
        return null;
    }

    /// <summary>Sends the first SYN or SYN-ACK (start).</summary>
    internal void Start()
    {
        StartTime = Ep.Stack.Clock().NowMonotonic();
        Ep.Amss = Endpoint.CalculateAdvertisedMSS(Ep.UserMSS, Ep.Route!);
        var synOpts = new TCPSynOptions
        {
            WS = RcvWndScale,
            TS = true,
            TSVal = Ep.TsValNow(),
            TSEcr = Ep.RecentTimestamp(),
            SACKPermitted = Ep.Protocol.SackPermitted(),
            MSS = Ep.Amss,
        };

        // In SYN-RCVD, echo only the options the peer sent.
        if (State == HandshakeState.SynRcvd)
        {
            synOpts.TS = Ep.Inner.SendTSOk;
            synOpts.SACKPermitted = synOpts.SACKPermitted && Ep.Inner.SACKPermitted;
            if (SndWndScale < 0)
            {
                synOpts.WS = -1;
            }
        }
        SendSYNOpts = synOpts;
        Ep.SendSynTCP(Ep.Route!, SynFields(Ep.Route!, Endpoint.CalculateTTL(Ep.Route!, Ep.Ipv4TTL, Ep.Ipv6HopLimit)), synOpts);
    }

    /// <summary>Retransmits the SYN or SYN-ACK with backoff (retransmitHandlerLocked).</summary>
    internal Error? RetransmitHandlerLocked()
    {
        Endpoint e = Ep;
        if (!e.EndpointState().Connecting())
        {
            return null;
        }
        Error? err = RetransmitTimer!.Reset();
        if (err is not null)
        {
            return err;
        }

        if (Active || !Acked || DeferAccept != Duration.Zero && e.Stack.Clock().NowMonotonic().Sub(StartTime) > DeferAccept)
        {
            Error? serr = e.SendSynTCP(e.Route!, SynFields(e.Route!, Endpoint.CalculateTTL(e.Route!, e.Ipv4TTL, e.Ipv6HopLimit)), SendSYNOpts);
            if (Active || serr is null)
            {
                e.CountRetransmits(1);
            }
            SampleRTTWithTSOnly = true;
        }
        return null;
    }

    /// <summary>Moves the endpoint to ESTABLISHED with a sender and receiver (transitionToStateEstablishedLocked).</summary>
    internal void TransitionToStateEstablishedLocked(Segment s)
    {
        RetransmitTimer?.Stop();
        Sender.InitSender(Ep, Iss, new Value(AckNum.Raw - 1), SndWnd, Mss, SndWndScale);

        MonotonicTime rcvd = s.RcvdTime;
        Duration rtt = default;
        if (Ep.Inner.SendTSOk && s.ParsedOptions.TSEcr != 0)
        {
            rtt = Ep.Elapsed(rcvd, s.ParsedOptions.TSEcr);
        }
        if (!SampleRTTWithTSOnly && rtt == Duration.Zero)
        {
            rtt = rcvd.Sub(StartTime);
        }
        if (rtt > Duration.Zero)
        {
            Ep.Snd!.UpdateRTO(rtt);
        }

        lock (Ep.RcvQueueMu)
        {
            Ep.Rcv = new Receiver(Ep, new Value(AckNum.Raw - 1), RcvWnd, EffectiveRcvWndScale());
            Ep.RcvBuf.RcvAutoParams.PrevCopiedBytes = RcvWnd.Raw;
        }
        Ep.SetEndpointState(TcpState.StateEstablished);
        Ep.Route!.ConfirmReachable();
        Ep.WaiterQueue.Notify(EventMask.WritableEvents);
    }
}

public static partial class Tcp
{
    // The smallest timeout of a retransmit timer (tcpMinTimeout).
    internal static readonly Duration TcpMinTimeout = 2 * Duration.Microsecond;

    /// <summary>The initial retransmission timeout (InitialRTO).</summary>
    public static readonly Duration InitialRTO = Duration.Second;

    // The most segments a processor handles per wake (maxSegmentsPerWake).
    internal const int MaxSegmentsPerWake = 100;

    // The most bytes of TCP options (maxOptionSize).
    internal const int MaxOptionSize = 40;

    /// <summary>The window scale that fits wnd in 16 bits (FindWndScale).</summary>
    public static int FindWndScale(Size wnd)
    {
        if (wnd.Raw < 0x10000)
        {
            return 0;
        }
        uint max = ushort.MaxValue;
        int s = 0;
        while (wnd.Raw > max && s < H.MaxWndScale)
        {
            s++;
            max <<= 1;
        }
        return s;
    }

    /// <summary>An ISN from SHA-256 of a secret and the 4-tuple plus a 64 ns clock (generateSecureISN).</summary>
    internal static Value GenerateSecureISN(TransportEndpointID id, IClock clock, ReadOnlySpan<byte> seed)
    {
        using var isnHasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        isnHasher.AppendData(seed);
        isnHasher.AppendData(id.LocalAddress.AsSlice());
        isnHasher.AppendData(id.RemoteAddress.AsSlice());
        Span<byte> portBuf = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(portBuf, id.LocalPort);
        isnHasher.AppendData(portBuf);
        BinaryPrimitives.WriteUInt16LittleEndian(portBuf, id.RemotePort);
        isnHasher.AppendData(portBuf);
        Span<byte> sum = stackalloc byte[32];
        isnHasher.GetHashAndReset(sum);
        uint hash = BinaryPrimitives.ReadUInt32LittleEndian(sum);
        uint isn = hash + (uint)(clock.NowMonotonic().Sub(default).Nanoseconds() >> 6);
        return new Value(isn);
    }

    /// <summary>Parses the options of a SYN and records its timestamps (parseSynSegmentOptions).</summary>
    internal static TCPSynOptions ParseSynSegmentOptions(Segment s)
    {
        TCPSynOptions synOpts = H.ParseSynOptions(s.Options, s.Flags.Contains(H.TCPFlagAck));
        if (synOpts.TS)
        {
            s.ParsedOptions.TSVal = synOpts.TSVal;
            s.ParsedOptions.TSEcr = synOpts.TSEcr;
        }
        return synOpts;
    }

    /// <summary>Encodes the options of a SYN into options and returns the length (makeSynOptions).</summary>
    internal static int MakeSynOptions(in TCPSynOptions opts, Span<byte> options)
    {
        int offset = H.EncodeMSSOption(opts.MSS, options);
        if (opts.TS && opts.SACKPermitted)
        {
            offset += H.EncodeSACKPermittedOption(options[offset..]);
            offset += H.EncodeTSOption(opts.TSVal, opts.TSEcr, options[offset..]);
        }
        else if (opts.TS)
        {
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeTSOption(opts.TSVal, opts.TSEcr, options[offset..]);
        }
        else if (opts.SACKPermitted)
        {
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeSACKPermittedOption(options[offset..]);
        }
        if (opts.WS >= 0)
        {
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeWSOption(opts.WS, options[offset..]);
        }
        if (H.AddTCPOptionPadding(options, offset) != 0)
        {
            throw new InvalidOperationException("unexpected option encoding");
        }
        return offset;
    }

    /// <summary>Writes the TCP header of pkt and its checksum (buildTCPHdr).</summary>
    internal static void BuildTCPHdr(SRoute r, scoped in TcpFields tf, PacketBuffer pkt, in GSO gso)
    {
        int optLen = tf.Opts.Length;
        TCPView tcp = pkt.TransportHeader().Push(H.TCPMinimumSize + optLen);
        pkt.TransportProtocolNumber = H.TCPProtocolNumber;
        tcp.Encode(new TCPFields
        {
            SrcPort = tf.Id.LocalPort,
            DstPort = tf.Id.RemotePort,
            SeqNum = tf.Seq.Raw,
            AckNum = tf.Ack.Raw,
            DataOffset = (byte)(H.TCPMinimumSize + optLen),
            Flags = tf.Flags,
            WindowSize = (ushort)tf.RcvWnd.Raw,
        });
        tf.Opts.CopyTo(tcp.AsSpan()[H.TCPMinimumSize..]);

        ushort xsum = r.PseudoHeaderChecksum(ProtocolNumber, (ushort)pkt.Size());
        if (gso.Type != GSOType.GSONone && gso.NeedsCsum)
        {
            // The link computes the checksum; store the pseudo-header part.
            tcp.SetChecksum(xsum);
        }
        else if (r.RequiresTXTransportChecksum())
        {
            xsum = Xsum.Combine(xsum, pkt.Data().Checksum());
            tcp.SetChecksum((ushort)~tcp.CalculateChecksum(xsum));
        }
    }

    private static Error? SendTCPBatch(SRoute r, scoped TcpFields tf, PacketBuffer pkt, in GSO gso, IPacketOwner? owner)
    {
        int optLen = tf.Opts.Length;
        if (tf.RcvWnd.Raw > ushort.MaxValue)
        {
            tf.RcvWnd = new Size(ushort.MaxValue);
        }

        int mss = gso.MSS;
        int n = (pkt.Data().Size() + mss - 1) / mss;
        int size = pkt.Data().Size();
        int hdrSize = H.TCPMinimumSize + r.MaxHeaderLength() + optLen;
        if (r.NetProto() == H.IPv6ProtocolNumber && tf.ExpOptVal != 0)
        {
            hdrSize += H.IPv6ExperimentHdrLength;
        }
        ref TCPStats tcpStats = ref r.Stack().StatsValue.TCP;
        for (int i = 0; i < n; i++)
        {
            int packetSize = mss;
            if (packetSize > size)
            {
                packetSize = size;
            }
            size -= packetSize;

            PacketBuffer p = pkt;
            bool shouldSplitPacket = i != n - 1;
            if (shouldSplitPacket)
            {
                PacketBuffer splitPkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = hdrSize, Mark = pkt.Mark });
                splitPkt.Data().ReadFromPacketData(pkt.Data(), packetSize);
                p = splitPkt;
            }
            p.Hash = tf.TxHash;
            p.Owner = owner;

            BuildTCPHdr(r, tf, p, gso);
            tf.Seq = tf.Seq.Add(new Size((uint)packetSize));
            p.GSOOptions = gso;
            Error? err = r.WritePacket(new NetworkHeaderParams { Protocol = ProtocolNumber, TTL = tf.Ttl, TOS = tf.Tos, DF = tf.Df, ExperimentOptionValue = tf.ExpOptVal }, p);
            if (err is not null)
            {
                tcpStats.SegmentSendErrors.Increment();
                if (shouldSplitPacket)
                {
                    p.DecRef();
                }
                return err;
            }
            tcpStats.SegmentsSent.Increment();
            if (shouldSplitPacket)
            {
                p.DecRef();
            }
        }
        return null;
    }

    /// <summary>Sends a TCP segment over a route (sendTCP).</summary>
    internal static Error? SendTCP(SRoute r, scoped TcpFields tf, PacketBuffer pkt, in GSO gso, IPacketOwner? owner)
    {
        // The receive window is a 16-bit field; scaling happens before here.
        if (tf.RcvWnd.Raw > ushort.MaxValue)
        {
            tf.RcvWnd = new Size(ushort.MaxValue);
        }

        if ((r.Loop() & PacketLooping.PacketLoop) == 0 && gso.Type == GSOType.GSOGvisor && gso.MSS < pkt.Data().Size())
        {
            return SendTCPBatch(r, tf, pkt, gso, owner);
        }

        pkt.GSOOptions = gso;
        pkt.Hash = tf.TxHash;
        pkt.Owner = owner;
        BuildTCPHdr(r, tf, pkt, gso);
        ref TCPStats tcpStats = ref r.Stack().StatsValue.TCP;
        Error? err = r.WritePacket(new NetworkHeaderParams { Protocol = ProtocolNumber, TTL = tf.Ttl, TOS = tf.Tos, DF = tf.Df, ExperimentOptionValue = tf.ExpOptVal }, pkt);
        if (err is not null)
        {
            tcpStats.SegmentSendErrors.Increment();
            return err;
        }
        tcpStats.SegmentsSent.Increment();
        if ((tf.Flags & H.TCPFlagRst).Value != 0)
        {
            tcpStats.ResetsSent.Increment();
        }
        return null;
    }
}

public sealed partial class Endpoint
{
    /// <summary>
    /// Wraps a timer callback: it runs f under the endpoint lock and moves the
    /// endpoint to the error state when f fails (timerHandler).
    /// </summary>
    internal Action TimerHandler(Func<Error?> f) => () =>
    {
        Mu.Lock();
        Error? err = f();
        if (err is not null)
        {
            lock (LastErrorMu)
            {
                if (_lastError is not null && err is ErrTimeout)
                {
                    HardError = _lastError;
                }
                else
                {
                    HardError = err;
                }
                _lastError = err;
            }
            CleanupLocked();
            SetEndpointState(TcpState.StateError);
            Mu.Unlock();
            WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            return;
        }
        Processor processor = Protocol.Dispatcher.SelectProcessor(ID);
        Mu.Unlock();
        if (!SegmentQueue.Empty())
        {
            processor.QueueEndpoint(this);
        }
    };

    /// <summary>Starts an active handshake (newHandshake).</summary>
    internal Handshake NewHandshake()
    {
        var h = new Handshake
        {
            Ep = this,
            Active = true,
            RcvWnd = new Size((uint)InitialReceiveWindow()),
            RcvWndScale = RcvWndScaleForHandshake(),
        };
        h.ResetState();
        Hsk = h;
        Inner.TSOffset = Protocol.TsOffset(TEInfo.ID.LocalAddress, TEInfo.ID.RemoteAddress);
        Error? err = BackoffTimer.New(Stack.Clock(), Tcp.InitialRTO, Tcp.MaxRTO, TimerHandler(h.RetransmitHandlerLocked), out BackoffTimer? timer);
        if (err is not null)
        {
            throw new InvalidOperationException($"newBackOffTimer(_, {Tcp.InitialRTO}, {Tcp.MaxRTO}, _) failed: {err}");
        }
        h.RetransmitTimer = timer;
        return h;
    }

    internal Handshake NewPassiveHandshake(Value isn, Value irs, in TCPSynOptions opts, Duration deferAccept)
    {
        Handshake h = NewHandshake();
        h.ResetToSynRcvd(isn, irs, opts, deferAccept);
        return h;
    }

    internal void CountRetransmits(ulong packets)
    {
        Stack.StatsValue.TCP.Retransmits.IncrementBy(packets);
        StatsValue.SendErrors.Retransmits.IncrementBy(packets);
    }

    /// <summary>Sends a SYN or SYN-ACK with opts (sendSynTCP).</summary>
    internal Error? SendSynTCP(SRoute r, scoped TcpFields tf, in TCPSynOptions opts)
    {
        Span<byte> options = stackalloc byte[Tcp.MaxOptionSize];
        tf.Opts = options[..Tcp.MakeSynOptions(opts, options)];
        int hdrSize = H.TCPMinimumSize + r.MaxHeaderLength() + tf.Opts.Length;
        if (r.NetProto() == H.IPv6ProtocolNumber && tf.ExpOptVal != 0)
        {
            hdrSize += H.IPv6ExperimentHdrLength;
        }
        PacketBuffer p = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { ReserveHeaderBytes = hdrSize, Mark = Ops.GetMark() });
        try
        {
            Error? err = SendTCP(r, tf, p, default);
            if (err is not null)
            {
                StatsValue.SendErrors.SynSendToNetworkFailed.Increment();
            }
            return err;
        }
        finally
        {
            p.DecRef();
        }
    }

    internal Error? SendTCP(SRoute r, scoped TcpFields tf, PacketBuffer pkt, in GSO gso)
    {
        tf.TxHash = TxHash;
        Error? err = Tcp.SendTCP(r, tf, pkt, gso, Owner);
        if (err is not null)
        {
            StatsValue.SendErrors.SegmentSendToNetworkFailed.Increment();
            return err;
        }
        StatsValue.SegmentsSent.Increment();
        return null;
    }

    /// <summary>Encodes the timestamp and SACK options of a non-SYN segment (makeOptions).</summary>
    internal int MakeOptions(ReadOnlySpan<SACKBlock> sackBlocks, Span<byte> options)
    {
        int offset = 0;
        if (Inner.SendTSOk)
        {
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeTSOption(TsValNow(), RecentTimestamp(), options[offset..]);
        }
        if (Inner.SACKPermitted && sackBlocks.Length > 0)
        {
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeNOP(options[offset..]);
            offset += H.EncodeSACKBlocks(sackBlocks, options[offset..]);
        }
        if (H.AddTCPOptionPadding(options, offset) != 0)
        {
            throw new InvalidOperationException("unexpected option encoding");
        }
        return offset;
    }

    /// <summary>Sends a segment without payload (sendEmptyRaw).</summary>
    internal Error? SendEmptyRaw(TCPFlags flags, Value seq, Value ack, Size rcvWnd, ReadOnlySpan<SACKBlock> sackBlocks)
    {
        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Mark = Ops.GetMark() });
        try
        {
            return SendRaw(pkt, flags, seq, ack, rcvWnd, sackBlocks);
        }
        finally
        {
            pkt.DecRef();
        }
    }

    /// <summary>The SACK blocks to send with flags: only in ESTABLISHED with a gap (currentSACKBlocks).</summary>
    internal ReadOnlySpan<SACKBlock> CurrentSACKBlocks(TCPFlags flags)
    {
        if (EndpointState() == TcpState.StateEstablished && Rcv!.PendingRcvdSegments.Len() > 0 && flags.Contains(H.TCPFlagAck))
        {
            return ((ReadOnlySpan<SACKBlock>)Sack.Blocks)[..(int)Sack.NumBlocks];
        }
        return default;
    }

    /// <summary>Sends pkt with a TCP header and the endpoint's options (sendRaw).</summary>
    internal Error? SendRaw(PacketBuffer pkt, TCPFlags flags, Value seq, Value ack, Size rcvWnd, ReadOnlySpan<SACKBlock> sackBlocks)
    {
        Span<byte> optBuf = stackalloc byte[Tcp.MaxOptionSize];
        int optLen = MakeOptions(sackBlocks, optBuf);
        int hdrSize = H.TCPMinimumSize + Route!.MaxHeaderLength() + optLen;
        ushort expOptVal = GetExperimentOptionValue(Route);
        if (Route.NetProto() == H.IPv6ProtocolNumber && expOptVal != 0)
        {
            hdrSize += H.IPv6ExperimentHdrLength;
        }
        pkt.ReserveHeaderBytes(hdrSize);
        return SendTCP(Route, new TcpFields
        {
            Id = TEInfo.ID,
            Ttl = CalculateTTL(Route, Ipv4TTL, Ipv6HopLimit),
            Tos = SendTOS,
            Flags = flags,
            Seq = seq,
            Ack = ack,
            RcvWnd = rcvWnd,
            Opts = optBuf[..optLen],
            Df = Pmtud is PMTUDStrategy.PMTUDiscoveryWant or PMTUDStrategy.PMTUDiscoveryDo or PMTUDStrategy.PMTUDiscoveryProbe,
            ExpOptVal = expOptVal,
        }, pkt, Gso);
    }

    /// <summary>Sends queued data starting at next when nothing is pending (sendData).</summary>
    internal void SendData(Segment? next)
    {
        if (Snd!.WriteNext is null)
        {
            if (next is null)
            {
                return;
            }
            Snd.UpdateWriteNext(next);
        }
        Snd.SendData();
    }

    /// <summary>Sends a RST unless err came from the peer, and moves to the error state (resetConnectionLocked).</summary>
    internal void ResetConnectionLocked(Error err)
    {
        HardError = err;
        switch (err)
        {
            case ErrConnectionReset:
            case ErrTimeout:
                break;
            default:
                Value resetSeqNum = default;
                Value ackNum = default;
                if (Snd is not null)
                {
                    Value sndWndEnd = Snd.St.SndUna.Add(Snd.St.SndWnd);
                    resetSeqNum = sndWndEnd;
                    if (!sndWndEnd.LessThan(Snd.St.SndNxt) || Snd.St.SndNxt.Size(sndWndEnd).Raw < (1u << Snd.St.SndWndScale))
                    {
                        resetSeqNum = Snd.St.SndNxt;
                    }
                }
                if (Rcv is not null)
                {
                    ackNum = Rcv.St.RcvNxt;
                }
                TCPFlags flags = H.TCPFlagAck | H.TCPFlagRst;
                SendEmptyRaw(flags, resetSeqNum, ackNum, default, CurrentSACKBlocks(flags));
                break;
        }
        PurgeWriteQueue();
        PurgePendingRcvQueue();
        CleanupLocked();
        SetEndpointState(TcpState.StateError);
    }

    internal void TransitionToStateCloseLocked()
    {
        EndpointState s = EndpointState();
        if (s == TcpState.StateClose)
        {
            return;
        }
        if (s.Connected())
        {
            Stack.StatsValue.TCP.EstablishedClosed.Increment();
        }
        CleanupLocked();
        SetEndpointState(TcpState.StateClose);
    }

    /// <summary>Hands a segment of a closed endpoint to the endpoint that now owns its tuple (tryDeliverSegmentFromClosedEndpoint).</summary>
    private void TryDeliverSegmentFromClosedEndpoint(Segment s)
    {
        ITransportEndpoint? ep = Stack.FindTransportEndpoint(TEInfo.NetProto, TEInfo.TransProto, TEInfo.ID, s.Pkt.NICID);
        if (ep is null && TEInfo.NetProto == H.IPv6ProtocolNumber && TEInfo.ID.LocalAddress.To4() != default)
        {
            ep = Stack.FindTransportEndpoint(H.IPv4ProtocolNumber, TEInfo.TransProto, TEInfo.ID, s.Pkt.NICID);
        }
        if (ep is null)
        {
            if (!s.Flags.Contains(H.TCPFlagRst))
            {
                Tcp.ReplyWithReset(Stack, s, StackT.DefaultTOS, (byte)Tcpip.UseDefaultIPv4TTL, Tcpip.UseDefaultIPv6HopLimit);
            }
            return;
        }
        if (ep == this)
        {
            throw new InvalidOperationException($"current endpoint not removed from demuxer, enqueuing segments to itself, endpoint in state {EndpointState().String()}");
        }
        var tcpEP = (Endpoint)ep;
        if (tcpEP.EnqueueSegment(s))
        {
            tcpEP.NotifyProcessor();
        }
    }

    internal void DrainClosingSegmentQueue()
    {
        while (SegmentQueue.Dequeue() is { } s)
        {
            TryDeliverSegmentFromClosedEndpoint(s);
            s.DecRef();
        }
    }

    private Error? HandleReset(Segment s, out bool ok)
    {
        // RFC 5961: accept a RST only at RCV.NXT; challenge others in the window.
        if (!Rcv!.Acceptable(s.SequenceNumber, default))
        {
            ok = true;
            return null;
        }
        if (s.SequenceNumber != Rcv.St.RcvNxt)
        {
            Snd!.MaybeSendOutOfWindowAck(s);
            ok = true;
            return null;
        }
        switch (EndpointState())
        {
            case TcpState.StateCloseWait:
                TransitionToStateCloseLocked();
                HardError = ErrAborted.Instance;
                ok = false;
                return null;
            default:
                ok = false;
                return ErrConnectionReset.Instance;
        }
    }

    /// <summary>Handles up to maxSegmentsPerWake queued segments and then ACKs (handleSegmentsLocked).</summary>
    internal Error? HandleSegmentsLocked()
    {
        Value sndUna = Snd!.St.SndUna;
        for (int i = 0; i < Tcp.MaxSegmentsPerWake; i++)
        {
            EndpointState state = EndpointState();
            if (state.Closed() || state == TcpState.StateTimeWait || state == TcpState.StateError)
            {
                return null;
            }
            Segment? s = SegmentQueue.Dequeue();
            if (s is null)
            {
                break;
            }
            Error? err = HandleSegmentLocked(s, out bool cont);
            s.DecRef();
            if (err is not null)
            {
                return err;
            }
            if (!cont)
            {
                return null;
            }
        }

        if (sndUna.LessThan(Snd.St.SndUna))
        {
            Route!.ConfirmReachable();
        }

        if (Rcv!.St.RcvNxt != Snd.St.MaxSentAck)
        {
            if (!Rcv.ShouldDelayAck())
            {
                Snd.SendAck();
            }
            else if (!Snd.AckTimer.Enabled())
            {
                Snd.AckTimer.Enable(Tcp.DelayedAckTimeout);
            }
        }

        ResetKeepaliveTimer(true);
        return null;
    }

    private void ProbeSegmentLocked()
    {
        if (Probe is { } fn)
        {
            var state = new TCPEndpointState();
            CompleteStateLocked(state);
            fn(state);
        }
    }

    private Error? HandleSegmentLocked(Segment s, out bool cont)
    {
        try
        {
            if (s.Flags.Contains(H.TCPFlagRst))
            {
                Error? err = HandleReset(s, out bool ok);
                if (!ok)
                {
                    cont = false;
                    return err;
                }
            }
            else if (s.Flags.Contains(H.TCPFlagSyn))
            {
                // RFC 5961: answer a SYN in a synchronized state with a challenge ACK.
                Snd!.MaybeSendOutOfWindowAck(s);
            }
            else if (s.Flags.Contains(H.TCPFlagAck))
            {
                s.Window = new Size(s.Window.Raw << Snd!.St.SndWndScale);
                Error? err = Rcv!.HandleRcvdSegment(s, out bool drop);
                if (err is not null)
                {
                    cont = false;
                    return err;
                }
                if (drop)
                {
                    cont = true;
                    return null;
                }
                EndpointState state = EndpointState();
                if (state == TcpState.StateClose || state == TcpState.StateError)
                {
                    cont = false;
                    return null;
                }
                Snd.HandleRcvdSegment(s);
            }
            cont = true;
            return null;
        }
        finally
        {
            ProbeSegmentLocked();
        }
    }

    private Error? KeepaliveTimerExpired()
    {
        Duration userTimeout = UserTimeout;
        if (Route is null)
        {
            return null;
        }

        KeepaliveState.Mu.Enter();
        if (!SocketOptions().GetKeepAlive() || KeepaliveState.Timer.IsUninitialized() || !KeepaliveState.Timer.CheckExpiration())
        {
            KeepaliveState.Mu.Exit();
            return null;
        }

        if (userTimeout != Duration.Zero && Stack.Clock().NowMonotonic().Sub(Rcv!.LastRcvdAckTime) >= userTimeout && KeepaliveState.Unacked > 0)
        {
            KeepaliveState.Mu.Exit();
            Stack.StatsValue.TCP.EstablishedTimedout.Increment();
            return ErrTimeout.Instance;
        }

        if (KeepaliveState.Unacked >= KeepaliveState.Count)
        {
            KeepaliveState.Mu.Exit();
            Stack.StatsValue.TCP.EstablishedTimedout.Increment();
            return ErrTimeout.Instance;
        }

        // RFC 1122: send a probe with a sequence number one below SND.NXT.
        KeepaliveState.Unacked++;
        KeepaliveState.Mu.Exit();
        Snd!.SendEmptyAck(new Value(Snd.St.SndNxt.Raw - 1), CurrentSACKBlocks(H.TCPFlagAck));
        ResetKeepaliveTimer(false);
        return null;
    }

    /// <summary>Arms the keepalive timer when keepalives are on and nothing is in flight (resetKeepaliveTimer).</summary>
    internal void ResetKeepaliveTimer(bool receivedData)
    {
        lock (KeepaliveState.Mu)
        {
            if (KeepaliveState.Timer.IsUninitialized())
            {
                EndpointState state = EndpointState();
                if (!state.Closed())
                {
                    throw new InvalidOperationException($"Unexpected state when the keepalive time is cleaned up, got {state.String()}, want {TcpState.StateClose.String()} or {TcpState.StateError.String()}");
                }
                return;
            }
            if (receivedData)
            {
                KeepaliveState.Unacked = 0;
            }
            if (!SocketOptions().GetKeepAlive() || Snd is null || Snd.St.SndUna != Snd.St.SndNxt)
            {
                KeepaliveState.Timer.Disable();
                return;
            }
            if (KeepaliveState.Unacked > 0)
            {
                KeepaliveState.Timer.Enable(KeepaliveState.Interval);
            }
            else
            {
                KeepaliveState.Timer.Enable(KeepaliveState.Idle);
            }
        }
    }

    internal void DisableKeepaliveTimer()
    {
        lock (KeepaliveState.Mu)
        {
            KeepaliveState.Timer.Disable();
        }
    }

    private void FinWait2TimerExpired()
    {
        Mu.Lock();
        TransitionToStateCloseLocked();
        Mu.Unlock();
        DrainClosingSegmentQueue();
        WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
    }

    internal void HandshakeFailed(Error err)
    {
        Hsk?.RetransmitTimer?.Stop();
        HardError = err;
        CleanupLocked();
        SetEndpointState(TcpState.StateError);
    }

    /// <summary>
    /// Handles segments in TIME-WAIT. A new SYN may go to a listener through
    /// reuseTW (handleTimeWaitSegments).
    /// </summary>
    internal bool HandleTimeWaitSegments(out Action? reuseTW)
    {
        reuseTW = null;
        bool extendTimeWait = false;
        for (int i = 0; i < Tcp.MaxSegmentsPerWake; i++)
        {
            Segment? s = SegmentQueue.Dequeue();
            if (s is null)
            {
                break;
            }
            (bool extTW, bool newSyn) = Rcv!.HandleTimeWaitSegment(s);
            if (newSyn)
            {
                TransportEndpointInfo info = TEInfo;
                TransportEndpointID newID = info.ID with { RemoteAddress = default, RemotePort = 0 };
                NetworkProtocolNumber[] netProtos = newID.LocalAddress.To4() != default
                    ? [H.IPv4ProtocolNumber, H.IPv6ProtocolNumber]
                    : [info.NetProto];
                foreach (NetworkProtocolNumber netProto in netProtos)
                {
                    if (Stack.FindTransportEndpoint(netProto, info.TransProto, newID, s.Pkt.NICID) is Endpoint tcpEP
                        && (EndpointState)tcpEP.State() == TcpState.StateListen)
                    {
                        Segment seg = s;
                        reuseTW = () =>
                        {
                            try
                            {
                                if (!tcpEP.EnqueueSegment(seg))
                                {
                                    return;
                                }
                                tcpEP.NotifyProcessor();
                            }
                            finally
                            {
                                seg.DecRef();
                            }
                        };
                        return false;
                    }
                }
            }
            if (extTW)
            {
                extendTimeWait = true;
            }
            s.DecRef();
        }
        return extendTimeWait;
    }

    internal Duration GetTimeWaitDuration()
    {
        Duration timeWaitDuration = Tcp.DefaultTCPTimeWaitTimeout;
        var tcpTW = new TCPTimeWaitTimeoutOption();
        if (Stack.TransportProtocolOption(Tcp.ProtocolNumber, tcpTW) is null)
        {
            timeWaitDuration = tcpTW.Value;
        }
        return timeWaitDuration;
    }

    internal void TimeWaitTimerExpired()
    {
        Mu.Lock();
        if (EndpointState() != TcpState.StateTimeWait)
        {
            Mu.Unlock();
            return;
        }
        TransitionToStateCloseLocked();
        Mu.Unlock();
        DrainClosingSegmentQueue();
        WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
    }

    /// <summary>
    /// Queues the endpoint on its processor unless someone holds its lock;
    /// the holder handles the queue on unlock (notifyProcessor).
    /// </summary>
    internal void NotifyProcessor()
    {
        if (!Mu.TryLock())
        {
            return;
        }
        Processor processor = Protocol.Dispatcher.SelectProcessor(ID);
        Mu.Unlock();
        processor.QueueEndpoint(this);
    }

    /// <summary>Fails a connecting endpoint on a thread of its own, as Go does on a goroutine (failConnecting).</summary>
    private void FailConnecting(Error err)
    {
        var t = new Thread(() =>
        {
            Mu.Lock();
            if (!EndpointState().Connecting())
            {
                Mu.Unlock();
                return;
            }
            if (Hsk is not null && Hsk.ListenEP is { } lEP)
            {
                lock (lEP.AcceptMu)
                {
                    lEP.AcceptQueueValue.PendingEndpoints?.Remove(this);
                }
                lEP.StatsValue.FailedConnectionAttempts.Increment();
            }
            Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
            CleanupLocked();
            HardError = err;
            SetEndpointState(TcpState.StateError);
            Mu.Unlock();
            DrainClosingSegmentQueue();
            WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
        })
        {
            IsBackground = true,
            Name = "tcp-fail-connecting",
        };
        t.Start();
    }
}
