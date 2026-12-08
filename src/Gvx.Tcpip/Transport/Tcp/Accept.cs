// Port of pkg/tcpip/transport/tcp/accept.go.

using System.Buffers.Binary;
using System.Security.Cryptography;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The state a listener needs to answer SYNs and SYN cookies (listenContext).</summary>
internal sealed class ListenContext
{
    // The bit of the TSVal that carries SACK-permitted in a cookie (cookieTimestampSACK).
    internal const uint CookieTimestampSACK = 1;
    private const int TsLen = 8;
    private const uint TsMask = (1u << TsLen) - 1;
    private const int TsOffsetBits = 24;
    private const uint HashMask = (1u << TsOffsetBits) - 1;
    private const uint MaxTSDiff = 2;

    internal readonly StackT Stack;
    internal readonly TcpProtocol Protocol;

    // The receive window of new endpoints.
    internal readonly Size RcvWnd;

    // Random nonces for the cookie hash.
    private readonly byte[][] _nonce = [new byte[64], new byte[64]];

    internal readonly Endpoint? ListenEP;
    private readonly Lock _hasherMu = new();
    private readonly IncrementalHash _hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
    private readonly bool _v6Only;
    private readonly NetworkProtocolNumber _netProto;

    internal ListenContext(StackT stk, TcpProtocol protocol, Endpoint? listenEP, Size rcvWnd, bool v6Only, NetworkProtocolNumber netProto)
    {
        Stack = stk;
        Protocol = protocol;
        RcvWnd = rcvWnd;
        _v6Only = v6Only;
        _netProto = netProto;
        ListenEP = listenEP;
        foreach (byte[] n in _nonce)
        {
            stk.SecureRNG().Reader.ReadExactly(n);
        }
    }

    /// <summary>The cookie timestamp: 64-second units, 8 bits (timeStamp).</summary>
    private static uint TimeStamp(IClock clock) =>
        ((uint)Tcp.GoFloatToInt64(clock.NowMonotonic().Sub(default).Seconds()) >> 6) & TsMask;

    private uint CookieHash(TransportEndpointID id, uint value, int nonceIndex)
    {
        Span<byte> payload = stackalloc byte[8];
        BinaryPrimitives.WriteUInt16BigEndian(payload, id.LocalPort);
        BinaryPrimitives.WriteUInt16BigEndian(payload[2..], id.RemotePort);
        BinaryPrimitives.WriteUInt32BigEndian(payload[4..], value);
        Span<byte> h = stackalloc byte[20];
        lock (_hasherMu)
        {
            _hasher.AppendData(payload);
            _hasher.AppendData(_nonce[nonceIndex]);
            _hasher.AppendData(id.LocalAddress.AsSlice());
            _hasher.AppendData(id.RemoteAddress.AsSlice());
            _hasher.GetHashAndReset(h);
        }
        return BinaryPrimitives.ReadUInt32BigEndian(h);
    }

    /// <summary>Creates a SYN cookie that encodes data (createCookie).</summary>
    internal Value CreateCookie(TransportEndpointID id, Value seq, uint data)
    {
        uint ts = TimeStamp(Stack.Clock());
        uint v = CookieHash(id, seq.Raw, 0) + (ts << TsOffsetBits);
        v += (CookieHash(id, ts, 1) + data) & HashMask;
        return new Value(v);
    }

    /// <summary>Checks a cookie and returns the data in it (isCookieValid).</summary>
    internal bool IsCookieValid(TransportEndpointID id, Value cookie, Value seq, out uint data)
    {
        uint ts = TimeStamp(Stack.Clock());
        uint v = cookie.Raw - CookieHash(id, seq.Raw, 0);
        uint cookieTS = v >> TsOffsetBits;
        if (((ts - cookieTS) & TsMask) > MaxTSDiff)
        {
            data = 0;
            return false;
        }
        data = (v - CookieHash(id, cookieTS, 1)) & HashMask;
        return true;
    }

    /// <summary>Creates an endpoint for a SYN, locked (createConnectingEndpoint).</summary>
    internal Error? CreateConnectingEndpoint(Segment s, in TCPSynOptions rcvdSynOpts, Queue queue, out Endpoint? n)
    {
        n = null;
        NetworkProtocolNumber netProto = _netProto;
        if (netProto == 0)
        {
            netProto = s.Pkt.NetworkProtocolNumber;
        }

        Error? err = Stack.FindRoute(s.Pkt.NICID, IPTablesNat.NetworkDestination(s.Pkt), IPTablesNat.NetworkSource(s.Pkt), s.Pkt.NetworkProtocolNumber, false, out SRoute? route);
        if (err is not null)
        {
            return err;
        }

        var ep = new Endpoint(Stack, Protocol, netProto, queue);
        ep.Mu.Lock();
        ep.Ops.SetV6Only(_v6Only);
        ep.TEInfo.ID = s.Id;
        ep.BoundNICID = s.Pkt.NICID;
        ep.Route = route;
        ep.EffectiveNetProtos = [s.Pkt.NetworkProtocolNumber];
        ep.Ops.SetReceiveBufferSize(RcvWnd.Raw, false);
        ep.Amss = Endpoint.CalculateAdvertisedMSS(ep.UserMSS, ep.Route!);
        ep.SetEndpointState(TcpState.StateConnecting);
        ep.MaybeEnableTimestamp(rcvdSynOpts);
        ep.MaybeEnableSACKPermitted(rcvdSynOpts);
        ep.InitGSO();

        // Start auto-tuning from the initial window.
        int initWnd = ep.InitialReceiveWindow();
        lock (ep.RcvQueueMu)
        {
            ep.RcvBuf.RcvAutoParams.PrevCopiedBytes = initWnd;
        }
        n = ep;
        return null;
    }

    /// <summary>Creates an endpoint for a SYN and sends the SYN-ACK (startHandshake).</summary>
    internal Error? StartHandshake(Segment s, in TCPSynOptions opts, Queue queue, IPacketOwner? owner, out Handshake? h)
    {
        h = null;
        Value irs = s.SequenceNumber;
        Value isn = Tcp.GenerateSecureISN(s.Id, Stack.Clock(), Protocol.SeqnumSecret);
        Error? err = CreateConnectingEndpoint(s, opts, queue, out Endpoint? ep);
        if (err is not null)
        {
            return err;
        }
        ep!.Owner = owner;

        Duration deferAccept = Duration.Zero;
        if (ListenEP is not null)
        {
            if (ListenEP.EndpointState() != TcpState.StateListen)
            {
                ep.Mu.Unlock();
                ep.Close();
                return ErrConnectionAborted.Instance;
            }

            ListenEP.PropagateInheritableOptionsLocked(ep);

            if (!ep.ReserveTupleLocked())
            {
                ep.Mu.Unlock();
                ep.Close();
                return ErrConnectionAborted.Instance;
            }

            deferAccept = ListenEP.DeferAccept;
        }

        err = ep.Stack.RegisterTransportEndpoint(ep.EffectiveNetProtos!, Tcp.ProtocolNumber, ep.TEInfo.ID, ep, ep.BoundPortFlags, ep.BoundBindToDevice);
        if (err is not null)
        {
            ep.Mu.Unlock();
            ep.Close();
            ep.DrainClosingSegmentQueue();
            return err;
        }

        ep.IsRegistered = true;

        h = ep.NewPassiveHandshake(isn, irs, opts, deferAccept);
        h.ListenEP = ListenEP;
        h.Start();
        h.Ep.Mu.Unlock();
        return null;
    }

    /// <summary>Completes a handshake and waits for it (performHandshake).</summary>
    internal Error? PerformHandshake(Segment s, in TCPSynOptions opts, Queue queue, IPacketOwner? owner, out Endpoint? ep) =>
        PerformHandshakeCancelable(s, opts, queue, owner, null, out ep);

    /// <summary>Completes a handshake; cancel aborts the wait (performHandshakeCancelable).</summary>
    internal Error? PerformHandshakeCancelable(Segment s, in TCPSynOptions opts, Queue queue, IPacketOwner? owner, CancellationToken? cancel, out Endpoint? result)
    {
        result = null;
        Entry waitEntry = Entry.NewChannelEntry(EventMask.WritableEvents, out Gvx.Sync.Notification notifyCh);
        queue.EventRegister(waitEntry);
        try
        {
            Error? err = StartHandshake(s, opts, queue, owner, out Handshake? h);
            if (err is not null)
            {
                return err;
            }

            if (cancel is not { } ct)
            {
                notifyCh.Receive();
            }
            else
            {
                while (!notifyCh.Receive(10))
                {
                    if (ct.IsCancellationRequested)
                    {
                        break;
                    }
                }
                if (ct.IsCancellationRequested)
                {
                    h!.Ep.Abort();
                    return ErrAborted.Instance;
                }
            }

            Endpoint ep = h!.Ep;
            ep.Mu.Lock();
            if (!ep.EndpointState().Connected())
            {
                ep.Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                ep.StatsValue.FailedConnectionAttempts.Increment();
                ep.Hsk = null;
                ep.Mu.Unlock();
                ep.Close();
                ep.NotifyAborted();
                ep.DrainClosingSegmentQueue();
                return ep.LastError() ?? ErrConnectionAborted.Instance;
            }

            // A forwarded connection was never returned by Accept.
            ep.IsConnectNotified = true;
            ep.Rcv!.St.RcvWndScale = ep.Hsk!.EffectiveRcvWndScale();
            ep.Hsk = null;
            ep.Mu.Unlock();
            result = ep;
            return null;
        }
        finally
        {
            queue.EventUnregister(waitEntry);
        }
    }
}

public sealed partial class Endpoint
{
    /// <summary>Copies the options a new connection inherits (propagateInheritableOptionsLocked).</summary>
    internal void PropagateInheritableOptionsLocked(Endpoint n)
    {
        if (CcSetBySockOpt)
        {
            n.Cc = Cc;
            n.CcSetBySockOpt = true;
        }
        n.UserTimeout = UserTimeout;
        n.PortFlags = PortFlags;
        n.BoundBindToDevice = BoundBindToDevice;
        n.BoundPortFlags = BoundPortFlags;
        n.UserMSS = UserMSS;
        n.Ops.SetMark(Ops.GetMark());
        n.Ops.SetDelayOptionNoNotify(Ops.GetDelayOption());
    }

    /// <summary>Reserves the endpoint's four-tuple (reserveTupleLocked).</summary>
    internal bool ReserveTupleLocked()
    {
        var dest = new FullAddress { Addr = TEInfo.ID.RemoteAddress, Port = TEInfo.ID.RemotePort };
        var portRes = new Reservation
        {
            Networks = EffectiveNetProtos,
            Transport = Tcp.ProtocolNumber,
            Addr = TEInfo.ID.LocalAddress,
            Port = TEInfo.ID.LocalPort,
            Flags = BoundPortFlags,
            BindToDevice = BoundBindToDevice,
            Dest = dest,
        };
        if (!Stack.PortManager.ReserveTuple(portRes))
        {
            Stack.StatsValue.TCP.FailedPortReservations.Increment();
            return false;
        }
        IsPortReserved = true;
        BoundDest = dest;
        BoundAddr = TEInfo.ID.LocalAddress;
        BoundNetProtos = EffectiveNetProtos;
        return true;
    }

    internal void NotifyAborted() =>
        WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);

    internal bool AcceptQueueIsFull()
    {
        lock (AcceptMu)
        {
            return AcceptQueueValue.IsFull();
        }
    }

    /// <summary>Handles a segment for a listener: SYNs, cookie ACKs, and resets (handleListenSegment).</summary>
    internal Error? HandleListenSegment(ListenContext ctx, Segment s)
    {
        NetworkProtocolNumber[] netProtos = s.Id.LocalAddress.To4() != default
            ? [H.IPv4ProtocolNumber, H.IPv6ProtocolNumber]
            : [s.Pkt.NetworkProtocolNumber];
        foreach (NetworkProtocolNumber netProto in netProtos)
        {
            // The segment may belong to a connection created since it was queued.
            if (Stack.FindTransportEndpoint(netProto, Tcp.ProtocolNumber, s.Id, s.Pkt.NICID) is { } newEP && newEP != this)
            {
                var tcpEP = (Endpoint)newEP;
                EndpointState state = tcpEP.EndpointState();
                if (!state.Connecting() && !state.Connected())
                {
                    continue;
                }
                if (!tcpEP.EnqueueSegment(s))
                {
                    return null;
                }
                tcpEP.NotifyProcessor();
                return null;
            }
        }

        bool rcvClosed;
        lock (RcvQueueMu)
        {
            rcvClosed = RcvBuf.RcvClosed;
        }
        if (rcvClosed || s.Flags.Contains(H.TCPFlagSyn | H.TCPFlagAck))
        {
            // RFC 9293 section 3.10.7.2: reset a SYN-ACK to a listener.
            return Tcp.ReplyWithReset(Stack, s, SendTOS, Ipv4TTL, Ipv6HopLimit);
        }

        if (s.Flags.Contains(H.TCPFlagRst))
        {
            Stack.StatsValue.DroppedPackets.Increment();
            return null;
        }

        if (s.Flags.Contains(H.TCPFlagSyn))
        {
            if (AcceptQueueIsFull())
            {
                Stack.StatsValue.TCP.ListenOverflowSynDrop.Increment();
                StatsValue.ReceiveErrors.ListenOverflowSynDrop.Increment();
                Stack.StatsValue.DroppedPackets.Increment();
                return null;
            }

            TCPSynOptions opts = Tcp.ParseSynSegmentOptions(s);

            bool useSynCookies;
            var alwaysUseSynCookies = new TCPAlwaysUseSynCookies();
            Error? oerr = Stack.TransportProtocolOption(H.TCPProtocolNumber, alwaysUseSynCookies);
            if (oerr is not null)
            {
                throw new InvalidOperationException($"TransportProtocolOption({(ulong)H.TCPProtocolNumber}, tcpip.TCPAlwaysUseSynCookies) = {oerr}");
            }
            if (alwaysUseSynCookies.Value)
            {
                useSynCookies = true;
            }
            else
            {
                lock (AcceptMu)
                {
                    // Use cookies once the pending connections nearly fill the backlog.
                    if ((AcceptQueueValue.PendingEndpoints?.Count ?? 0) >= AcceptQueueValue.Capacity - 1)
                    {
                        useSynCookies = true;
                    }
                    else
                    {
                        Error? err = ctx.StartHandshake(s, opts, new Queue(), Owner, out Handshake? h);
                        if (err is not null)
                        {
                            Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                            StatsValue.FailedConnectionAttempts.Increment();
                            return err;
                        }
                        // Go writes to the map even when it is nil, which panics.
                        if (AcceptQueueValue.PendingEndpoints is null)
                        {
                            throw new InvalidOperationException("assignment to entry in nil map");
                        }
                        AcceptQueueValue.PendingEndpoints.Add(h!.Ep);
                        useSynCookies = false;
                    }
                }
            }
            if (!useSynCookies)
            {
                return null;
            }

            Error? rerr = Stack.FindRoute(s.Pkt.NICID, IPTablesNat.NetworkDestination(s.Pkt), IPTablesNat.NetworkSource(s.Pkt), s.Pkt.NetworkProtocolNumber, false, out SRoute? route);
            if (rerr is not null)
            {
                return rerr;
            }
            try
            {
                var synOpts = new TCPSynOptions
                {
                    WS = -1,
                    TS = opts.TS,
                    TSEcr = opts.TSVal,
                    MSS = CalculateAdvertisedMSS(UserMSS, route!),
                };
                if (opts.TS)
                {
                    // Carry SACK-permitted in the low bit of the timestamp.
                    Gvx.Tcpip.Internal.Tcp.TSOffset offset = Protocol.TsOffset(IPTablesNat.NetworkDestination(s.Pkt), IPTablesNat.NetworkSource(s.Pkt));
                    MonotonicTime now = Stack.Clock().NowMonotonic();
                    synOpts.TSVal = offset.TSVal(now);
                    synOpts.SACKPermitted = opts.SACKPermitted && Protocol.SackPermitted();
                    if (((synOpts.TSVal & ListenContext.CookieTimestampSACK) != 0) != synOpts.SACKPermitted)
                    {
                        synOpts.TSVal--;
                    }
                }

                Value cookie = ctx.CreateCookie(s.Id, s.SequenceNumber, Tcp.EncodeMSS(opts.MSS));
                Stack.StatsValue.TCP.ListenOverflowSynCookieSent.Increment();
                return SendSynTCP(route!, new TcpFields
                {
                    Id = s.Id,
                    Ttl = CalculateTTL(route!, Ipv4TTL, Ipv6HopLimit),
                    Tos = SendTOS,
                    Flags = H.TCPFlagSyn | H.TCPFlagAck,
                    Seq = cookie,
                    Ack = new Value(s.SequenceNumber.Raw + 1),
                    RcvWnd = ctx.RcvWnd,
                    Df = Pmtud is PMTUDStrategy.PMTUDiscoveryWant or PMTUDStrategy.PMTUDiscoveryDo or PMTUDStrategy.PMTUDiscoveryProbe,
                    ExpOptVal = GetExperimentOptionValue(route!),
                }, synOpts);
            }
            finally
            {
                route!.Release();
            }
        }

        if (s.Flags.Contains(H.TCPFlagAck))
        {
            // An ACK for a SYN cookie.
            var iss = new Value(s.AckNumber.Raw - 1);
            var irs = new Value(s.SequenceNumber.Raw - 1);

            if (!ctx.IsCookieValid(s.Id, iss, irs, out uint data) || data >= Tcp.MssTable.Length)
            {
                Stack.StatsValue.TCP.ListenOverflowInvalidSynCookieRcvd.Increment();
                Stack.StatsValue.DroppedPackets.Increment();
                // RFC 9293 section 3.10.7.2: reset an unexpected ACK.
                return Tcp.ReplyWithReset(Stack, s, SendTOS, Ipv4TTL, Ipv6HopLimit);
            }

            AcceptMu.Enter();
            if (AcceptQueueValue.IsFull())
            {
                AcceptMu.Exit();
                Stack.StatsValue.TCP.ListenOverflowAckDrop.Increment();
                StatsValue.ReceiveErrors.ListenOverflowAckDrop.Increment();
                Stack.StatsValue.DroppedPackets.Increment();
                return null;
            }

            Stack.StatsValue.TCP.ListenOverflowSynCookieRcvd.Increment();
            // A cookie carries the MSS but not the window scale.
            var rcvdSynOptions = new TCPSynOptions { MSS = Tcp.MssTable[data], WS = -1 };
            if (s.ParsedOptions.TS)
            {
                rcvdSynOptions.TS = true;
                rcvdSynOptions.TSVal = s.ParsedOptions.TSVal;
                rcvdSynOptions.TSEcr = s.ParsedOptions.TSEcr;
                rcvdSynOptions.SACKPermitted = (s.ParsedOptions.TSEcr & ListenContext.CookieTimestampSACK) != 0;
            }

            Error? err = ctx.CreateConnectingEndpoint(s, rcvdSynOptions, new Queue(), out Endpoint? n);
            if (err is not null)
            {
                AcceptMu.Exit();
                return err;
            }

            PropagateInheritableOptionsLocked(n!);

            if (!n!.ReserveTupleLocked())
            {
                n.Mu.Unlock();
                AcceptMu.Exit();
                n.Close();
                Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                StatsValue.FailedConnectionAttempts.Increment();
                return null;
            }

            err = n.Stack.RegisterTransportEndpoint(n.EffectiveNetProtos!, Tcp.ProtocolNumber, n.TEInfo.ID, n, n.BoundPortFlags, n.BoundBindToDevice);
            if (err is not null)
            {
                n.Mu.Unlock();
                AcceptMu.Exit();
                n.Close();
                Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                StatsValue.FailedConnectionAttempts.Increment();
                return err;
            }

            n.IsRegistered = true;
            n.Inner.TSOffset = n.Protocol.TsOffset(IPTablesNat.NetworkDestination(s.Pkt), IPTablesNat.NetworkSource(s.Pkt));

            // Accept does not report this connection to Connect callers.
            n.IsConnectNotified = true;

            var h = new Handshake
            {
                Ep = n,
                Iss = iss,
                AckNum = new Value(irs.Raw + 1),
                RcvWnd = new Size((uint)n.InitialReceiveWindow()),
                SndWnd = s.Window,
                RcvWndScale = RcvWndScaleForHandshake(),
                SndWndScale = rcvdSynOptions.WS,
                Mss = rcvdSynOptions.MSS,
                SampleRTTWithTSOnly = true,
            };
            h.TransitionToStateEstablishedLocked(s);
            n.Mu.Unlock();

            // Queue the data or FIN of the ACK for the new endpoint.
            if ((s.Flags.Contains(H.TCPFlagFin) || s.PayloadSize() > 0) && n.EnqueueSegment(s))
            {
                n.NotifyProcessor();
            }

            Stack.StatsValue.TCP.PassiveConnectionOpenings.Increment();

            AcceptQueueValue.Endpoints.AddLast(n);
            AcceptMu.Exit();

            WaiterQueue.Notify(EventMask.ReadableEvents);
            return null;
        }

        Stack.StatsValue.DroppedPackets.Increment();
        return null;
    }
}

public static partial class Tcp
{
    // The MSS values a SYN cookie can encode (mssTable).
    internal static readonly ushort[] MssTable = [536, 1300, 1440, 1460];

    /// <summary>The index of the largest table MSS at most mss (encodeMSS).</summary>
    internal static uint EncodeMSS(ushort mss)
    {
        for (int i = MssTable.Length - 1; i > 0; i--)
        {
            if (mss >= MssTable[i])
            {
                return (uint)i;
            }
        }
        return 0;
    }
}
