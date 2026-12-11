// Port of pkg/tcpip/transport/tcp/endpoint.go, save_restore_xplat.go
// (FreezeSave, FinishRestore, purgeSegmentQueue), and the NATRelayOwner
// method of relay_owner_xplat.go. EndpointSaveRestore.cs ports
// endpoint_state.go and PrepareSave.


using Gvx.Errors;
using Gvx.Io;
using Gvx.Sync;
using Gvx.Tcpip.Header;
using Gvx.Tcpip.Ports;
using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using Gvx.Time;
using Gvx.Waiter;
using Buf = Gvx.Buffer;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;
using TcpStats = Gvx.Tcpip.Transport.Tcp.Stats;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>The keepalive state of an endpoint (keepalive).</summary>
internal sealed class Keepalive
{
    internal readonly Lock Mu = new();
    internal Duration Idle;
    internal Duration Interval;
    internal long Count;
    internal long Unacked;
    internal readonly TcpTimer Timer = new();
}

/// <summary>The completed and pending connections of a listener (acceptQueue).</summary>
internal sealed class AcceptQueue
{
    // Completed connections waiting for Accept, in order.
    internal readonly LinkedList<Endpoint> Endpoints = new();

    // Connections still in the handshake; null like Go's nil map.
    internal HashSet<Endpoint>? PendingEndpoints;

    internal long Capacity;

    internal bool IsFull() => Endpoints.Count >= Capacity;
}

/// <summary>A TCP endpoint (tcp.Endpoint). It is safe for concurrent use.</summary>
public sealed partial class Endpoint : DefaultSocketOptionsHandler, IEndpoint, ITransportEndpoint, INATRelayEndpoint
{
    /// <summary>The receive window is a 1/2^rcvAdvWndScale fraction of the free buffer space.</summary>
    private const int RcvAdvWndScale = 1;

    /// <summary>The factor by which a segment's memory exceeds its payload (SegOverheadFactor).</summary>
    public const int SegOverheadFactor = 2;

    // connDirectionState values.
    private const uint ConnDirectionStateOpen = 0;
    private const uint ConnDirectionStateRcvClosed = 1;
    private const uint ConnDirectionStateSndClosed = 2;

    internal TCPEndpointStateInner Inner;
    internal TransportEndpointInfo TEInfo;

    // endpointEntry, for the processor queue.
    internal Endpoint? EpNext;
    internal Endpoint? EpPrev;

    internal readonly Lock PendingProcessingMu = new();
    internal bool PendingProcessing;

    internal readonly StackT Stack;
    internal readonly TcpProtocol Protocol;
    internal readonly Queue WaiterQueue;

    // A fatal error; reads and writes return it (hardError).
    internal Error? HardError;

    internal readonly Lock LastErrorMu = new();
    internal Error? _lastError;

    // rcvQueueMu protects RcvBuf and the read queue.
    internal readonly Lock RcvQueueMu = new();
    internal TCPRcvBufState RcvBuf;
    internal long _rcvMemUsed;

    // mu protects the endpoint; the dispatcher and the user take it.
    internal CrossGoroutineMutex Mu;
    internal int _ownedByUser;

    internal SegmentList RcvQueue;
    internal uint _state;
    internal uint _connectionDirectionState;

    internal bool IsPortReserved;
    internal bool IsRegistered;
    internal NICID BoundNICID;
    internal SRoute? Route;
    internal byte Ipv4TTL;
    internal short Ipv6HopLimit;
    internal bool IsConnectNotified;
    internal Handshake? Hsk;
    internal Flags PortFlags;
    internal NICID BoundBindToDevice;
    internal Flags BoundPortFlags;
    internal FullAddress BoundDest;
    internal Address BoundAddr;
    internal NetworkProtocolNumber[]? BoundNetProtos;
    internal NetworkProtocolNumber[]? EffectiveNetProtos;
    internal MonotonicTime RecentTSTime;
    internal ShutdownFlags ShutdownFlagsValue;
    internal readonly TCPRecovery TcpRecovery = new();
    internal SACKInfo Sack;
    internal SACKScoreboard? Scoreboard;
    internal readonly SegmentQueue SegmentQueue = new();
    internal ushort UserMSS;
    internal byte MaxSynRetries;
    internal uint WindowClamp;

    // sndQueueInfo.
    internal readonly Lock SndQueueMu = new();
    internal TCPSndBufState SndQueue;

    internal string Cc = "";
    internal bool CcSetBySockOpt;
    internal readonly Keepalive KeepaliveState = new();
    internal Duration UserTimeout;
    internal Duration DeferAccept;
    internal readonly Lock AcceptMu = new();
    internal readonly AcceptQueue AcceptQueueValue = new();
    internal Receiver? Rcv;
    internal Sender? Snd;
    internal TCPProbeFunc? Probe;
    internal Address ConnectingAddress;
    internal ushort Amss;
    internal byte SendTOS;
    internal GSO Gso;
    internal readonly TcpStats StatsValue = new();
    internal Duration TcpLingerTimeout;
    internal bool ClosedFlag;
    internal uint TxHash;
    internal IPacketOwner? Owner;
    internal readonly SocketOptions Ops = new();
    internal MonotonicTime LastOutOfWindowAckTime;
    internal ITimer? FinWait2Timer;
    internal ITimer? TimeWaitTimer;
    internal ListenContext? ListenCtx;
    internal PMTUDStrategy Pmtud;

    /// <summary>Creates an endpoint in the initial state (newEndpoint).</summary>
    internal Endpoint(StackT s, TcpProtocol protocol, NetworkProtocolNumber netProto, Queue waiterQueue)
    {
        Stack = s;
        Protocol = protocol;
        TEInfo.NetProto = netProto;
        TEInfo.TransProto = H.TCPProtocolNumber;
        SndQueue.SndMTU = int.MaxValue;
        WaiterQueue = waiterQueue;
        _state = (uint)TcpState.StateInitial;
        KeepaliveState.Idle = Tcp.DefaultKeepaliveIdle;
        KeepaliveState.Interval = Tcp.DefaultKeepaliveInterval;
        KeepaliveState.Count = Tcp.DefaultKeepaliveCount;
        Ipv4TTL = (byte)Tcpip.UseDefaultIPv4TTL;
        Ipv6HopLimit = Tcpip.UseDefaultIPv6HopLimit;
        TxHash = s.InsecureRNG().Uint32();
        WindowClamp = Tcp.DefaultReceiveBufferSize;
        MaxSynRetries = Tcp.DefaultSynRetries;

        Ops.InitHandler(this, Stack, GetTCPSendBufferLimits, GetTCPReceiveBufferLimits);
        Ops.SetMulticastLoop(true);
        Ops.SetQuickAck(true);
        Ops.SetSendBufferSize(Tcp.DefaultSendBufferSize, false);
        Ops.SetReceiveBufferSize(Tcp.DefaultReceiveBufferSize, false);

        var ss = new TCPSendBufferSizeRangeOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, ss) is null)
        {
            Ops.SetSendBufferSize(ss.Default, false);
        }
        var rs = new TCPReceiveBufferSizeRangeOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, rs) is null)
        {
            Ops.SetReceiveBufferSize(rs.Default, false);
        }
        var cs = new CongestionControlOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, cs) is null)
        {
            Cc = cs.Value;
        }
        var mrb = new TCPModerateReceiveBufferOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, mrb) is null)
        {
            RcvBuf.RcvAutoParams.Disabled = !mrb.Value;
        }
        var de = new TCPDelayEnabled();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, de) is null && de.Value)
        {
            Ops.SetDelayOption(true);
        }
        var tcpLT = new TCPLingerTimeoutOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, tcpLT) is null)
        {
            TcpLingerTimeout = tcpLT.Value;
        }
        var synRetries = new TCPSynRetriesOption();
        if (s.TransportProtocolOption(Tcp.ProtocolNumber, synRetries) is null)
        {
            MaxSynRetries = synRetries.Value;
        }
        (KeepaliveState.Idle, KeepaliveState.Interval, KeepaliveState.Count) = protocol.KeepaliveParameters();
        Probe = protocol.ProbeFunc;
        SegmentQueue.Ep = this;
        KeepaliveState.Timer.Init(Stack.Clock(), TimerHandler(KeepaliveTimerExpired));
    }

    /// <summary>The endpoint's ID (embedded TransportEndpointInfo.ID).</summary>
    internal TransportEndpointID ID => TEInfo.ID;

    /// <summary>The advertised MSS for a route (calculateAdvertisedMSS).</summary>
    internal static ushort CalculateAdvertisedMSS(ushort userMSS, SRoute r)
    {
        var maxMSS = (ushort)(r.MTU() - H.TCPMinimumSize);
        if (userMSS != 0 && userMSS < maxMSS)
        {
            return userMSS;
        }
        return maxMSS;
    }

    internal bool IsOwnedByUser() => Volatile.Read(ref _ownedByUser) == 1;

    /// <summary>
    /// Locks the endpoint for a user call. Segments that arrive meanwhile wait
    /// in the segment queue (LockUser).
    /// </summary>
    public void LockUser()
    {
        const int iterations = 5;
        for (int i = 0; i < iterations; i++)
        {
            if (!TryLock())
            {
                if (Volatile.Read(ref _ownedByUser) == 1)
                {
                    Mu.Lock();
                    Volatile.Write(ref _ownedByUser, 1);
                    return;
                }
                continue;
            }
            Volatile.Write(ref _ownedByUser, 1);
            return;
        }
        for (int i = 0; i < iterations; i++)
        {
            if (!TryLock())
            {
                if (Volatile.Read(ref _ownedByUser) == 1)
                {
                    Mu.Lock();
                    Volatile.Write(ref _ownedByUser, 1);
                    return;
                }
                Thread.Yield();
                continue;
            }
            Volatile.Write(ref _ownedByUser, 1);
            return;
        }
        Mu.Lock();
        Volatile.Write(ref _ownedByUser, 1);
    }

    /// <summary>Unlocks the endpoint and hands queued segments to a processor (UnlockUser).</summary>
    public void UnlockUser()
    {
        SegmentQueue.Mu.Enter();
        if (SegmentQueue.EmptyLocked())
        {
            if (Interlocked.Exchange(ref _ownedByUser, 0) != 1)
            {
                throw new InvalidOperationException("e.UnlockUser() called without calling e.LockUser()");
            }
            Mu.Unlock();
            SegmentQueue.Mu.Exit();
            return;
        }
        SegmentQueue.Mu.Exit();
        if (Interlocked.Exchange(ref _ownedByUser, 0) != 1)
        {
            throw new InvalidOperationException("e.UnlockUser() called without calling e.LockUser()");
        }
        Processor processor = Protocol.Dispatcher.SelectProcessor(ID);
        Mu.Unlock();
        // The port processes the queue on this thread when it can, instead
        // of waking the processor thread (Dispatcher.ProcessOnRelease).
        if (!Protocol.Dispatcher.ProcessOnRelease(this, ID))
        {
            processor.QueueEndpoint(this);
        }
    }

    /// <summary>Stops all work on the endpoint (StopWork).</summary>
    public void StopWork() => Mu.Lock();

    /// <summary>Resumes work stopped by StopWork (ResumeWork).</summary>
    public void ResumeWork() => Mu.Unlock();

    internal bool TryLock() => Mu.TryLock();

    internal void SetEndpointState(EndpointState state)
    {
        var oldstate = (EndpointState)Interlocked.Exchange(ref _state, (uint)state);
        ref TCPStats tcp = ref Stack.StatsValue.TCP;
        switch (state)
        {
            case TcpState.StateEstablished:
                tcp.CurrentEstablished.Increment();
                tcp.CurrentConnected.Increment();
                break;
            case TcpState.StateError:
            case TcpState.StateClose:
                if (oldstate == TcpState.StateCloseWait || oldstate == TcpState.StateEstablished)
                {
                    tcp.EstablishedResets.Increment();
                }
                if (oldstate.Connected())
                {
                    tcp.CurrentConnected.Decrement();
                }
                if (oldstate == TcpState.StateEstablished)
                {
                    tcp.CurrentEstablished.Decrement();
                }
                break;
            default:
                if (oldstate == TcpState.StateEstablished)
                {
                    tcp.CurrentEstablished.Decrement();
                }
                break;
        }
    }

    /// <summary>The current state (EndpointState).</summary>
    public EndpointState EndpointState() => (EndpointState)Volatile.Read(ref _state);

    internal void SetRecentTimestamp(uint recentTS)
    {
        Inner.RecentTS = recentTS;
        RecentTSTime = Stack.Clock().NowMonotonic();
    }

    internal uint RecentTimestamp() => Inner.RecentTS;

    internal static byte CalculateTTL(SRoute route, byte ipv4TTL, short ipv6HopLimit)
    {
        switch (route.NetProto())
        {
            case H.IPv4ProtocolNumber:
                return ipv4TTL == Tcpip.UseDefaultIPv4TTL ? route.DefaultTTL() : ipv4TTL;
            case H.IPv6ProtocolNumber:
                return ipv6HopLimit == Tcpip.UseDefaultIPv6HopLimit ? route.DefaultTTL() : (byte)ipv6HopLimit;
            default:
                throw new InvalidOperationException($"invalid protocol number = {(ulong)route.NetProto()}");
        }
    }

    public EventMask Readiness(EventMask mask)
    {
        EventMask result = 0;
        switch (EndpointState())
        {
            case TcpState.StateInitial:
            case TcpState.StateBound:
                result |= EventMask.EventHUp;
                break;
            case TcpState.StateConnecting:
            case TcpState.StateSynSent:
            case TcpState.StateSynRecv:
                break;
            case TcpState.StateClose:
            case TcpState.StateError:
            case TcpState.StateTimeWait:
                result = mask;
                break;
            case TcpState.StateListen:
                if ((mask & EventMask.ReadableEvents) != 0)
                {
                    lock (AcceptMu)
                    {
                        if (AcceptQueueValue.Endpoints.Count != 0)
                        {
                            result |= EventMask.ReadableEvents;
                        }
                    }
                }
                break;
        }
        if (EndpointState().Connected())
        {
            if ((mask & EventMask.WritableEvents) != 0)
            {
                lock (SndQueueMu)
                {
                    long sndBufSize = GetSendBufferSize();
                    if (SndQueue.SndClosed || SndQueue.SndBufUsed < sndBufSize)
                    {
                        result |= EventMask.WritableEvents;
                    }
                    if (SndQueue.SndClosed)
                    {
                        UpdateConnDirectionState(ConnDirectionStateSndClosed);
                    }
                }
            }
            if ((mask & EventMask.ReadableEvents) != 0)
            {
                lock (RcvQueueMu)
                {
                    if (RcvBuf.RcvBufUsed > 0 || RcvBuf.RcvClosed)
                    {
                        result |= EventMask.ReadableEvents;
                    }
                    if (RcvBuf.RcvClosed)
                    {
                        UpdateConnDirectionState(ConnDirectionStateRcvClosed);
                    }
                }
            }
        }
        if (ConnDirectionState() == ConnDirectionStateRcvClosed)
        {
            result |= EventMask.EventRdHUp;
        }
        return result;
    }

    internal void PurgePendingRcvQueue()
    {
        if (Rcv is not null)
        {
            while (Rcv.PendingRcvdSegments.Len() > 0)
            {
                Rcv.PendingRcvdSegments.Pop().DecRef();
            }
        }
    }

    internal void PurgeReadQueue()
    {
        if (Rcv is not null)
        {
            lock (RcvQueueMu)
            {
                while (RcvQueue.Front() is { } s)
                {
                    RcvQueue.Remove(s);
                    s.DecRef();
                }
                RcvBuf.RcvBufUsed = 0;
            }
        }
    }

    internal void PurgeWriteQueue()
    {
        if (Snd is not null)
        {
            lock (SndQueueMu)
            {
                Snd.UpdateWriteNext(null);
                for (Segment? s = Snd.WriteList.Front(); s is not null; s = Snd.WriteList.Front())
                {
                    Snd.WriteList.Remove(s);
                    s.DecRef();
                }
                SndQueue.SndBufUsed = 0;
                SndQueue.SndClosed = true;
                Snd.St.SndNxt = Snd.St.SndUna;
            }
        }
    }

    public void Abort()
    {
        try
        {
            LockUser();
            try
            {
                try
                {
                    if (EndpointState().Connected())
                    {
                        ResetConnectionLocked(ErrAborted.Instance);
                        WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
                        return;
                    }
                    CloseLocked();
                }
                finally
                {
                    PurgeReadQueue();
                }
            }
            finally
            {
                UnlockUser();
            }
        }
        finally
        {
            DrainClosingSegmentQueue();
        }
    }

    public void Close()
    {
        LockUser();
        if (ClosedFlag)
        {
            UnlockUser();
            return;
        }
        CloseLocked();
        PurgeReadQueue();
        if (EndpointState() == TcpState.StateClose || EndpointState() == TcpState.StateError)
        {
            UnlockUser();
            DrainClosingSegmentQueue();
            WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            return;
        }
        UnlockUser();
    }

    private void CloseLocked()
    {
        LingerOption linger = SocketOptions().GetLinger();
        if (linger.Enabled && linger.Timeout == Duration.Zero)
        {
            EndpointState s = EndpointState();
            bool isResetState = s == TcpState.StateEstablished || s == TcpState.StateCloseWait || s == TcpState.StateFinWait1
                || s == TcpState.StateFinWait2 || s == TcpState.StateSynRecv;
            if (isResetState)
            {
                ResetConnectionLocked(ErrConnectionAborted.Instance);
                return;
            }
        }
        ShutdownLocked(ShutdownFlags.ShutdownWrite | ShutdownFlags.ShutdownRead);
        CloseNoShutdownLocked();
    }

    private Reservation BoundReservation() => new()
    {
        Networks = BoundNetProtos,
        Transport = Tcp.ProtocolNumber,
        Addr = BoundAddr,
        Port = TEInfo.ID.LocalPort,
        Flags = BoundPortFlags,
        BindToDevice = BoundBindToDevice,
        Dest = BoundDest,
    };

    private void CloseNoShutdownLocked()
    {
        if (EndpointState() == TcpState.StateListen && IsPortReserved)
        {
            if (IsRegistered)
            {
                Stack.StartTransportEndpointCleanup(EffectiveNetProtos!, Tcp.ProtocolNumber, TEInfo.ID, this, BoundPortFlags, BoundBindToDevice);
                IsRegistered = false;
            }
            Stack.PortManager.ReleasePort(BoundReservation());
            IsPortReserved = false;
            BoundBindToDevice = 0;
            BoundPortFlags = default;
            BoundDest = default;
            BoundAddr = default;
            BoundNetProtos = null;
        }

        ClosedFlag = true;
        Tcpip.AddDanglingEndpoint(this);

        EventMask eventMask = EventMask.ReadableEvents | EventMask.WritableEvents;
        switch (EndpointState())
        {
            case TcpState.StateInitial:
            case TcpState.StateBound:
            case TcpState.StateListen:
                SetEndpointState(TcpState.StateClose);
                eventMask |= EventMask.EventHUp;
                CleanupLocked();
                break;
            case TcpState.StateClose:
            case TcpState.StateError:
                eventMask |= EventMask.EventHUp;
                CleanupLocked();
                break;
            case TcpState.StateConnecting:
            case TcpState.StateSynSent:
            case TcpState.StateSynRecv:
                eventMask |= EventMask.EventHUp;
                HandshakeFailed(ErrAborted.Instance);
                break;
            case TcpState.StateFinWait2:
                MaybeStartFinWait2TimerLocked();
                break;
        }
        WaiterQueue.Notify(eventMask);
    }

    internal void MaybeStartFinWait2TimerLocked()
    {
        if (ClosedFlag && FinWait2Timer is null)
        {
            FinWait2Timer = Stack.Clock().AfterFunc(TcpLingerTimeout, FinWait2TimerExpired);
        }
    }

    /// <summary>Aborts every pending and completed connection of a listener.</summary>
    private void ClosePendingAcceptableConnectionsLocked()
    {
        HashSet<Endpoint>? pendingEndpoints;
        List<Endpoint> completedEndpoints;
        lock (AcceptMu)
        {
            pendingEndpoints = AcceptQueueValue.PendingEndpoints;
            AcceptQueueValue.PendingEndpoints = null;
            completedEndpoints = new List<Endpoint>(AcceptQueueValue.Endpoints);
            AcceptQueueValue.Endpoints.Clear();
            AcceptQueueValue.Capacity = 0;
        }
        if (pendingEndpoints is not null)
        {
            foreach (Endpoint n in pendingEndpoints)
            {
                n.Abort();
            }
        }
        foreach (Endpoint n in completedEndpoints)
        {
            n.Abort();
        }
    }

    internal void CleanupLocked()
    {
        if (Snd is not null)
        {
            Snd.ResendTimer.Cleanup();
            Snd.ProbeTimer.Cleanup();
            Snd.ReorderTimer.Cleanup();
            Snd.CorkTimer.Cleanup();
            Snd.AckTimer.Cleanup();
        }
        FinWait2Timer?.Stop();
        TimeWaitTimer?.Stop();

        if (Hsk is not null && Hsk.ListenEP is { } lEP)
        {
            lock (lEP.AcceptMu)
            {
                lEP.AcceptQueueValue.PendingEndpoints?.Remove(this);
            }
        }

        ClosePendingAcceptableConnectionsLocked();
        KeepaliveState.Timer.Cleanup();

        if (IsRegistered)
        {
            Stack.StartTransportEndpointCleanup(EffectiveNetProtos!, Tcp.ProtocolNumber, TEInfo.ID, this, BoundPortFlags, BoundBindToDevice);
            IsRegistered = false;
        }
        if (IsPortReserved)
        {
            Stack.PortManager.ReleasePort(BoundReservation());
            IsPortReserved = false;
        }
        BoundBindToDevice = 0;
        BoundPortFlags = default;
        BoundDest = default;
        BoundAddr = default;
        BoundNetProtos = null;

        if (Route is not null)
        {
            Route.Release();
            Route = null;
        }

        PurgeWriteQueue();
        if (ClosedFlag)
        {
            PurgeReadQueue();
        }
        Stack.CompleteTransportEndpointCleanup(this);
        Tcpip.DeleteDanglingEndpoint(this);
    }

    internal static int WndFromSpace(int space) => space >> RcvAdvWndScale;

    /// <summary>The receive window to advertise in a SYN (initialReceiveWindow).</summary>
    internal int InitialReceiveWindow()
    {
        int rcvWnd = WndFromSpace(ReceiveBufferAvailable());
        if (rcvWnd > ushort.MaxValue)
        {
            rcvWnd = ushort.MaxValue;
        }
        int routeWnd = Tcp.InitialCwnd * CalculateAdvertisedMSS(UserMSS, Route!) * 2;
        if (rcvWnd > routeWnd)
        {
            rcvWnd = routeWnd;
        }
        int rcvWndScale = RcvWndScaleForHandshake();
        rcvWnd = (rcvWnd >> (byte)rcvWndScale) << (byte)rcvWndScale;
        if (rcvWnd == 0)
        {
            rcvWnd = 1;
        }
        return rcvWnd;
    }

    /// <summary>Grows the receive buffer from the bytes the reader copied (ModerateRecvBuf).</summary>
    public void ModerateRecvBuf(long copied)
    {
        LockUser();
        try
        {
            bool sendNonZeroWindowUpdate = false;
            lock (RcvQueueMu)
            {
                if (RcvBuf.RcvAutoParams.Disabled)
                {
                    return;
                }
                MonotonicTime now = Stack.Clock().NowMonotonic();
                Duration rtt = RcvBuf.RcvAutoParams.RTT;
                if (rtt == Duration.Zero || now.Sub(RcvBuf.RcvAutoParams.MeasureTime) < rtt)
                {
                    RcvBuf.RcvAutoParams.CopiedBytes += copied;
                    return;
                }
                long prevRTTCopied = RcvBuf.RcvAutoParams.CopiedBytes + copied;
                long prevCopied = RcvBuf.RcvAutoParams.PrevCopiedBytes;
                long rcvWnd = 0;
                if (prevRTTCopied > prevCopied)
                {
                    rcvWnd = prevRTTCopied * 2 + 16 * (long)Amss;
                    long grow = rcvWnd * (prevRTTCopied - prevCopied) / prevCopied;
                    rcvWnd += grow * 2;
                    long minRcvWnd = (long)Amss * Tcp.InitialCwnd * 2;
                    if (rcvWnd < minRcvWnd)
                    {
                        rcvWnd = minRcvWnd;
                    }
                    long max = MaxReceiveBufferSize();
                    if (rcvWnd > max)
                    {
                        rcvWnd = max;
                    }
                    long rcvBufSize = Ops.GetReceiveBufferSize();
                    if (rcvWnd > rcvBufSize)
                    {
                        int availBefore = WndFromSpace(ReceiveBufferAvailableLocked((int)rcvBufSize));
                        Ops.SetReceiveBufferSize(rcvWnd, false);
                        int availAfter = WndFromSpace(ReceiveBufferAvailableLocked((int)rcvWnd));
                        (bool crossed, bool above) = WindowCrossedACKThresholdLocked(availAfter - availBefore, (int)rcvBufSize);
                        if (crossed && above)
                        {
                            sendNonZeroWindowUpdate = true;
                        }
                    }
                    RcvBuf.RcvAutoParams.PrevCopiedBytes = prevRTTCopied;
                }
                RcvBuf.RcvAutoParams.MeasureTime = now;
                RcvBuf.RcvAutoParams.CopiedBytes = 0;
            }
            if (EndpointState().Connected() && sendNonZeroWindowUpdate)
            {
                Rcv!.NonZeroWindow();
            }
        }
        finally
        {
            UnlockUser();
        }
    }

    public void SetOwner(IPacketOwner owner) => Owner = owner;

    /// <summary>
    /// The owner of a private NAT endpoint, or null (NATRelayOwner). The
    /// forwarder sets it before it registers the endpoint or sends the first SYN-ACK.
    /// </summary>
    public NATRelayOwner? NATRelayOwner() => Owner as NATRelayOwner;

    internal Error? HardErrorLocked()
    {
        Error? err = HardError;
        HardError = null;
        return err;
    }

    private Error? LastErrorLockedInner()
    {
        lock (LastErrorMu)
        {
            Error? err = _lastError;
            _lastError = null;
            return err;
        }
    }

    /// <inheritdoc/>
    public override Error? LastError()
    {
        LockUser();
        try
        {
            return HardErrorLocked() ?? LastErrorLockedInner();
        }
        finally
        {
            UnlockUser();
        }
    }

    /// <summary>The last error, for a caller that holds the endpoint lock (LastErrorLocked).</summary>
    public Error? LastErrorLocked() => LastErrorLockedInner();

    /// <inheritdoc/>
    public override void UpdateLastError(Error? err)
    {
        LockUser();
        lock (LastErrorMu)
        {
            _lastError = err;
        }
        UnlockUser();
    }

    internal void SetLastErrorLocked(Error? err) => _lastError = err;

    internal Error? PeekLastErrorLocked() => _lastError;

    public Error? Read(IWriter dst, ReadOptions opts, out ReadResult result)
    {
        result = default;
        LockUser();
        try
        {
            Error? cerr = CheckReadLocked();
            if (cerr is not null)
            {
                if (cerr is ErrClosedForReceive)
                {
                    StatsValue.ReadErrors.ReadClosed.Increment();
                }
                return cerr;
            }

            Errno err = Errno.NOERRNO;
            long done = 0;
            Segment? s = RcvQueue.Front();
            while (s is not null)
            {
                err = s.ReadTo(dst, opts.Peek, out int n);
                done += n;
                if (opts.Peek)
                {
                    s = s.Next();
                }
                else
                {
                    bool sendNonZeroWindowUpdate = false;
                    int memDelta = 0;
                    while (true)
                    {
                        Segment? seg = RcvQueue.Front();
                        if (seg is null || seg.PayloadSize() != 0)
                        {
                            break;
                        }
                        RcvQueue.Remove(seg);
                        memDelta += seg.SegMemSize();
                        seg.DecRef();
                    }
                    lock (RcvQueueMu)
                    {
                        RcvBuf.RcvBufUsed -= n;
                        s = RcvQueue.Front();
                        if (memDelta > 0)
                        {
                            (bool crossed, bool above) = WindowCrossedACKThresholdLocked(memDelta, (int)Ops.GetReceiveBufferSize());
                            if (crossed && above)
                            {
                                sendNonZeroWindowUpdate = true;
                            }
                        }
                    }
                    if (EndpointState().Connected() && sendNonZeroWindowUpdate)
                    {
                        Rcv!.NonZeroWindow();
                    }
                }
                if (err != Errno.NOERRNO)
                {
                    break;
                }
            }

            if (done > 0 && !opts.Peek && EndpointState().Connected())
            {
                Rcv!.AckAfterRead();
            }
            if (done == 0 && err != Errno.NOERRNO)
            {
                return ErrBadBuffer.Instance;
            }
            result.Count = done;
            result.Total = done;
            return null;
        }
        finally
        {
            UnlockUser();
        }
    }

    private Error? CheckReadLocked()
    {
        lock (RcvQueueMu)
        {
            if (EndpointState() == TcpState.StateSynSent)
            {
                return ErrWouldBlock.Instance;
            }
            long bufUsed = RcvBuf.RcvBufUsed;
            EndpointState s = EndpointState();
            if (!s.Connected() && s != TcpState.StateClose && bufUsed == 0)
            {
                if (s == TcpState.StateError)
                {
                    return HardErrorLocked() ?? ErrClosedForReceive.Instance;
                }
                StatsValue.ReadErrors.NotConnected.Increment();
                return ErrNotConnected.Instance;
            }
            if (RcvBuf.RcvBufUsed == 0)
            {
                if (RcvBuf.RcvClosed || !EndpointState().Connected())
                {
                    return ErrClosedForReceive.Instance;
                }
                return ErrWouldBlock.Instance;
            }
            return null;
        }
    }

    private Error? IsEndpointWritableLocked(out long avail)
    {
        avail = 0;
        EndpointState s = EndpointState();
        if (s == TcpState.StateError)
        {
            return HardErrorLocked() ?? ErrClosedForSend.Instance;
        }
        if (!s.Connecting() && !s.Connected())
        {
            return ErrClosedForSend.Instance;
        }
        if (s.Connecting())
        {
            return ErrWouldBlock.Instance;
        }
        if (SndQueue.SndClosed)
        {
            return ErrClosedForSend.Instance;
        }
        long sndBufSize = GetSendBufferSize();
        avail = sndBufSize - SndQueue.SndBufUsed;
        if (avail <= 0)
        {
            return ErrWouldBlock.Instance;
        }
        return null;
    }

    /// <summary>
    /// Reads up to avail bytes from p. Unless the write is atomic it drops the
    /// send queue lock and the endpoint lock while reading (readFromPayloader).
    /// </summary>
    private Error? ReadFromPayloader(IPayloader p, WriteOptions opts, long avail, out Buf payload)
    {
        payload = default;
        if (!opts.Atomic)
        {
            SndQueueMu.Exit();
            UnlockUser();
        }
        try
        {
            long l = p.Len();
            if (l < avail)
            {
                avail = l;
            }
            if (avail == 0)
            {
                return null;
            }
            if (!WriteFromPayloader(ref payload, p, avail))
            {
                payload.Release();
                payload = default;
                return ErrBadBuffer.Instance;
            }
            return null;
        }
        finally
        {
            if (!opts.Atomic)
            {
                LockUser();
                SndQueueMu.Enter();
            }
        }
    }

    // Buffer.WriteFromReaderAndLimitedReader over a payloader: views of at
    // most MaxChunkSize bytes, stopping at EOF. Returns false on a read error.
    private static bool WriteFromPayloader(ref Buf b, IPayloader p, long count)
    {
        long done = 0;
        while (done < count)
        {
            int vsize = (int)Math.Min(count - done, Buf.MaxChunkSize);
            View v = View.NewSize(vsize);
            Span<byte> dst = v.AsSlice();
            int n = 0;
            Errno err = Errno.NOERRNO;
            while (n < vsize)
            {
                err = p.Read(dst[n..], out int m);
                n += m;
                if (err != Errno.NOERRNO)
                {
                    break;
                }
                if (m == 0)
                {
                    err = GoErr.EOF;
                    break;
                }
            }
            v.CapLength(n);
            b.Append(v);
            done += n;
            if (err == GoErr.EOF)
            {
                break;
            }
            if (err != Errno.NOERRNO)
            {
                return false;
            }
        }
        return true;
    }

    private Error? QueueSegment(IPayloader p, WriteOptions opts, out Segment? seg, out long size)
    {
        seg = null;
        size = 0;
        lock (SndQueueMu)
        {
            Error? err = IsEndpointWritableLocked(out long avail);
            if (err is not null)
            {
                StatsValue.WriteErrors.WriteClosed.Increment();
                return err;
            }
            err = ReadFromPayloader(p, opts, avail, out Buf buf);
            if (err is not null)
            {
                return err;
            }
            if (buf.Size == 0)
            {
                return null;
            }
            if (!opts.Atomic)
            {
                err = IsEndpointWritableLocked(out avail);
                if (err is not null)
                {
                    StatsValue.WriteErrors.WriteClosed.Increment();
                    buf.Release();
                    return err;
                }
                if (avail < buf.Size)
                {
                    buf.Truncate(avail);
                }
            }
            size = buf.Size;
            Segment s = Segment.NewOutgoingSegment(TEInfo.ID, Stack.Clock(), buf, Ops.GetMark());
            SndQueue.SndBufUsed += size;
            Snd!.WriteList.PushBack(s);
            seg = s;
            return null;
        }
    }

    public Error? Write(IPayloader p, WriteOptions opts, out long n)
    {
        n = 0;
        LockUser();
        try
        {
            Error? err = QueueSegment(p, opts, out Segment? nextSeg, out long size);
            if (size == 0 || err is not null)
            {
                return err;
            }
            SendData(nextSeg);
            n = size;
            return null;
        }
        finally
        {
            UnlockUser();
        }
    }

    internal Size SelectWindowLocked(int rcvBufSize)
    {
        int wndFromAvailable = WndFromSpace(ReceiveBufferAvailableLocked(rcvBufSize));
        int maxWindow = WndFromSpace(rcvBufSize);
        long wndFromUsedBytes = maxWindow - RcvBuf.RcvBufUsed;
        long newWnd = wndFromAvailable;
        if (newWnd > wndFromUsedBytes)
        {
            newWnd = wndFromUsedBytes;
        }
        if (newWnd < 0)
        {
            newWnd = 0;
        }
        return new Size((uint)newWnd);
    }

    internal Size SelectWindow()
    {
        lock (RcvQueueMu)
        {
            return SelectWindowLocked((int)Ops.GetReceiveBufferSize());
        }
    }

    /// <summary>
    /// Reports whether the window crossed the ACK threshold in either
    /// direction, and whether it is now above it (windowCrossedACKThresholdLocked).
    /// </summary>
    internal (bool Crossed, bool Above) WindowCrossedACKThresholdLocked(int deltaBefore, int rcvBufSize)
    {
        int newAvail = (int)SelectWindowLocked(rcvBufSize).Raw;
        int oldAvail = newAvail - deltaBefore;
        if (oldAvail < 0)
        {
            oldAvail = 0;
        }
        int threshold = Amss;
        const int rcvBufFraction = 2;
        int wndThreshold = WndFromSpace(rcvBufSize / rcvBufFraction);
        if (threshold > wndThreshold)
        {
            threshold = wndThreshold;
        }
        if (oldAvail < threshold && newAvail >= threshold)
        {
            return (true, true);
        }
        if (oldAvail >= threshold && newAvail < threshold)
        {
            return (true, false);
        }
        return (false, false);
    }

    /// <inheritdoc/>
    public override void OnReuseAddressSet(bool v)
    {
        LockUser();
        PortFlags.TupleOnly = v;
        UnlockUser();
    }

    /// <inheritdoc/>
    public override void OnReusePortSet(bool v)
    {
        LockUser();
        PortFlags.LoadBalanced = v;
        UnlockUser();
    }

    /// <inheritdoc/>
    public override void OnKeepAliveSet(bool v)
    {
        LockUser();
        ResetKeepaliveTimer(true);
        UnlockUser();
    }

    /// <inheritdoc/>
    public override void OnDelayOptionSet(bool v)
    {
        if (!v)
        {
            LockUser();
            try
            {
                if (EndpointState().Connected())
                {
                    SendData(null);
                }
            }
            finally
            {
                UnlockUser();
            }
        }
    }

    /// <inheritdoc/>
    public override void OnCorkOptionSet(bool v)
    {
        if (!v)
        {
            LockUser();
            try
            {
                Snd?.CorkTimer.Disable();
                if (EndpointState().Connected())
                {
                    SendData(null);
                }
            }
            finally
            {
                UnlockUser();
            }
        }
    }

    /// <inheritdoc/>
    public override void OnQuickAckSet(bool v)
    {
        LockUser();
        try
        {
            if (!EndpointState().Connected())
            {
                return;
            }
            Rcv!.Pingpong = !v;
            if (v && Rcv.St.RcvNxt != Snd!.St.MaxSentAck)
            {
                Rcv.AckFlagsValue |= AckFlags.AckPushed;
                Rcv.AckAfterRead();
            }
        }
        finally
        {
            UnlockUser();
        }
    }

    internal long GetSendBufferSize() => Ops.GetSendBufferSize();

    /// <inheritdoc/>
    public override long OnSetReceiveBufferSize(long rcvBufSz, long oldSz, out Action? postSet)
    {
        LockUser();
        bool sendNonZeroWindowUpdate = false;
        lock (RcvQueueMu)
        {
            byte scale = 0;
            if (Rcv is not null)
            {
                scale = Rcv.St.RcvWndScale;
            }
            if (rcvBufSz >> scale == 0)
            {
                rcvBufSz = 1L << scale;
            }
            int availBefore = WndFromSpace(ReceiveBufferAvailableLocked((int)oldSz));
            int availAfter = WndFromSpace(ReceiveBufferAvailableLocked((int)rcvBufSz));
            RcvBuf.RcvAutoParams.Disabled = true;
            (bool crossed, bool above) = WindowCrossedACKThresholdLocked(availAfter - availBefore, (int)rcvBufSz);
            if (crossed && above)
            {
                sendNonZeroWindowUpdate = true;
            }
        }
        postSet = () =>
        {
            LockUser();
            try
            {
                if (EndpointState().Connected() && sendNonZeroWindowUpdate)
                {
                    Rcv!.NonZeroWindow();
                }
            }
            finally
            {
                UnlockUser();
            }
        };
        UnlockUser();
        return rcvBufSz;
    }

    /// <inheritdoc/>
    public override long OnSetSendBufferSize(long sz)
    {
        Volatile.Write(ref SndQueue.AutoTuneSndBufDisabled, 1);
        return sz;
    }

    /// <inheritdoc/>
    public override void WakeupWriters()
    {
        LockUser();
        try
        {
            long sendBufferSize = GetSendBufferSize();
            bool notify;
            lock (SndQueueMu)
            {
                notify = sendBufferSize - SndQueue.SndBufUsed >= SndQueue.SndBufUsed >> 1;
            }
            if (notify)
            {
                WaiterQueue.Notify(EventMask.WritableEvents);
            }
        }
        finally
        {
            UnlockUser();
        }
    }

    public Error? SetSockOptInt(SockOptInt opt, long v)
    {
        const byte inetECNMask = 3;
        switch (opt)
        {
            case SockOptInt.KeepaliveCountOption:
                LockUser();
                lock (KeepaliveState.Mu)
                {
                    KeepaliveState.Count = v;
                }
                ResetKeepaliveTimer(true);
                UnlockUser();
                break;
            case SockOptInt.IPv4TOSOption:
            case SockOptInt.IPv6TrafficClassOption:
                LockUser();
                SendTOS = (byte)((byte)v & ~inetECNMask);
                UnlockUser();
                break;
            case SockOptInt.MaxSegOption:
                if (v < H.TCPMinimumMSS || v > H.TCPMaximumMSS)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                LockUser();
                UserMSS = (ushort)v;
                UnlockUser();
                break;
            case SockOptInt.MTUDiscoverOption:
                switch ((PMTUDStrategy)v)
                {
                    case PMTUDStrategy.PMTUDiscoveryWant:
                    case PMTUDStrategy.PMTUDiscoveryDont:
                    case PMTUDStrategy.PMTUDiscoveryDo:
                    case PMTUDStrategy.PMTUDiscoveryProbe:
                        LockUser();
                        Pmtud = (PMTUDStrategy)v;
                        UnlockUser();
                        break;
                    default:
                        return ErrNotSupported.Instance;
                }
                break;
            case SockOptInt.IPv4TTLOption:
                LockUser();
                Ipv4TTL = (byte)v;
                UnlockUser();
                break;
            case SockOptInt.IPv6HopLimitOption:
                LockUser();
                Ipv6HopLimit = (short)v;
                UnlockUser();
                break;
            case SockOptInt.TCPSynCountOption:
                if (v < 1 || v > 255)
                {
                    return ErrInvalidOptionValue.Instance;
                }
                LockUser();
                MaxSynRetries = (byte)v;
                UnlockUser();
                break;
            case SockOptInt.TCPWindowClampOption:
                if (v == 0)
                {
                    LockUser();
                    switch (EndpointState())
                    {
                        case TcpState.StateClose:
                        case TcpState.StateInitial:
                            WindowClamp = 0;
                            UnlockUser();
                            return null;
                        default:
                            UnlockUser();
                            return ErrInvalidOptionValue.Instance;
                    }
                }
                var rs = new TCPReceiveBufferSizeRangeOption();
                if (Stack.TransportProtocolOption(Tcp.ProtocolNumber, rs) is null)
                {
                    if (v < rs.Min / 2)
                    {
                        v = rs.Min / 2;
                    }
                }
                LockUser();
                WindowClamp = (uint)v;
                UnlockUser();
                break;
        }
        return null;
    }

    /// <inheritdoc/>
    public override bool HasNIC(int id) => id == 0 || Stack.HasNIC((NICID)id);

    public Error? SetSockOpt(ISettableSocketOption opt)
    {
        switch (opt)
        {
            case KeepaliveIdleOption v:
                LockUser();
                lock (KeepaliveState.Mu)
                {
                    KeepaliveState.Idle = v.Value;
                }
                ResetKeepaliveTimer(true);
                UnlockUser();
                break;
            case KeepaliveIntervalOption v:
                LockUser();
                lock (KeepaliveState.Mu)
                {
                    KeepaliveState.Interval = v.Value;
                }
                ResetKeepaliveTimer(true);
                UnlockUser();
                break;
            case TCPUserTimeoutOption v:
                LockUser();
                UserTimeout = v.Value;
                UnlockUser();
                break;
            case CongestionControlOption v:
            {
                var avail = new TCPAvailableCongestionControlOption();
                Error? err = Stack.TransportProtocolOption(Tcp.ProtocolNumber, avail);
                if (err is not null)
                {
                    return err;
                }
                foreach (string cc in avail.Value.Split(' '))
                {
                    if (v.Value == cc)
                    {
                        LockUser();
                        EndpointState state = EndpointState();
                        Cc = v.Value;
                        CcSetBySockOpt = true;
                        if (state == TcpState.StateEstablished && EndpointState() == state)
                        {
                            Snd!.Cc = Snd.InitCongestionControl(Cc);
                        }
                        UnlockUser();
                        return null;
                    }
                }
                return ErrNoSuchFile.Instance;
            }
            case TCPLingerTimeoutOption v:
                LockUser();
                if (v.Value < Duration.Zero)
                {
                    v.Value = new Duration(-1);
                }
                else if (v.Value == Duration.Zero)
                {
                    var stackLingerTimeout = new TCPLingerTimeoutOption();
                    Error? err = Stack.TransportProtocolOption(Tcp.ProtocolNumber, stackLingerTimeout);
                    if (err is not null)
                    {
                        throw new InvalidOperationException($"e.stack.TransportProtocolOption({(ulong)Tcp.ProtocolNumber}, {stackLingerTimeout}) = {err}");
                    }
                    v.Value = stackLingerTimeout.Value;
                }
                else if (v.Value > Tcp.MaxTCPLingerTimeout)
                {
                    v.Value = Tcp.MaxTCPLingerTimeout;
                }
                TcpLingerTimeout = v.Value;
                UnlockUser();
                break;
            case TCPDeferAcceptOption v:
                LockUser();
                if (v.Value > Tcp.MaxRTO)
                {
                    v.Value = Tcp.MaxRTO;
                }
                DeferAccept = v.Value;
                UnlockUser();
                break;
            case SocketDetachFilterOption:
                return null;
            default:
                return null;
        }
        return null;
    }

    private Error? ReadyReceiveSize(out long v)
    {
        v = 0;
        LockUser();
        try
        {
            if (EndpointState() == TcpState.StateListen)
            {
                return ErrInvalidEndpointState.Instance;
            }
            lock (RcvQueueMu)
            {
                v = RcvBuf.RcvBufUsed;
                return null;
            }
        }
        finally
        {
            UnlockUser();
        }
    }

    public Error? GetSockOptInt(SockOptInt opt, out long v)
    {
        switch (opt)
        {
            case SockOptInt.KeepaliveCountOption:
                lock (KeepaliveState.Mu)
                {
                    v = KeepaliveState.Count;
                }
                return null;
            case SockOptInt.IPv4TOSOption:
            case SockOptInt.IPv6TrafficClassOption:
                LockUser();
                v = SendTOS;
                UnlockUser();
                return null;
            case SockOptInt.MaxSegOption:
            {
                v = H.TCPDefaultMSS;
                LockUser();
                EndpointState state = EndpointState();
                if (state.Connected())
                {
                    v = Snd!.St.MaxPayloadSize;
                }
                else if (UserMSS > 0 && (state.Internal() || state == TcpState.StateClose || state == TcpState.StateListen))
                {
                    v = UserMSS;
                }
                UnlockUser();
                return null;
            }
            case SockOptInt.MTUDiscoverOption:
                LockUser();
                v = (long)Pmtud;
                UnlockUser();
                return null;
            case SockOptInt.ReceiveQueueSizeOption:
                return ReadyReceiveSize(out v);
            case SockOptInt.IPv4TTLOption:
                LockUser();
                v = Ipv4TTL;
                UnlockUser();
                return null;
            case SockOptInt.IPv6HopLimitOption:
                LockUser();
                v = Ipv6HopLimit;
                UnlockUser();
                return null;
            case SockOptInt.TCPSynCountOption:
                LockUser();
                v = MaxSynRetries;
                UnlockUser();
                return null;
            case SockOptInt.TCPWindowClampOption:
                LockUser();
                v = WindowClamp;
                UnlockUser();
                return null;
            case SockOptInt.MulticastTTLOption:
                v = 1;
                return null;
            default:
                v = -1;
                return ErrUnknownProtocolOption.Instance;
        }
    }

    private void GetTCPInfo(TCPInfoOption info)
    {
        LockUser();
        info.Timestamps = Inner.SendTSOk;
        info.SACKPermitted = Inner.SACKPermitted;
        info.TotalRetrans = (uint)StatsValue.SendErrors.Retransmits.Value();
        info.RTT = default;
        info.RTTVar = default;
        info.RTO = default;
        info.CcState = default;
        info.SndSsthresh = 0;
        info.SndCwnd = 0;
        info.SndMss = 0;
        info.ReorderSeen = false;
        EndpointState state = EndpointState();
        info.State = state.Internal() ? (Gvx.Tcpip.EndpointState)TcpState.StateClose : (Gvx.Tcpip.EndpointState)state;
        Sender? snd = Snd;
        if (snd is not null)
        {
            lock (snd.Rtt.Mu)
            {
                info.RTT = snd.Rtt.State.SRTT;
                info.RTTVar = snd.Rtt.State.RTTVar;
            }
            info.RTO = snd.St.RTO;
            info.CcState = snd.State;
            info.SndSsthresh = (uint)snd.St.Ssthresh;
            info.SndCwnd = (uint)snd.St.SndCwnd;
            info.SndMss = (uint)snd.St.MaxPayloadSize;
            info.ReorderSeen = snd.Rc.St.Reord;
        }
        UnlockUser();
    }

    public Error? GetSockOpt(IGettableSocketOption opt)
    {
        switch (opt)
        {
            case TCPInfoOption o:
                GetTCPInfo(o);
                break;
            case KeepaliveIdleOption o:
                lock (KeepaliveState.Mu)
                {
                    o.Value = KeepaliveState.Idle;
                }
                break;
            case KeepaliveIntervalOption o:
                lock (KeepaliveState.Mu)
                {
                    o.Value = KeepaliveState.Interval;
                }
                break;
            case TCPUserTimeoutOption o:
                LockUser();
                o.Value = UserTimeout;
                UnlockUser();
                break;
            case CongestionControlOption o:
                LockUser();
                o.Value = Cc;
                UnlockUser();
                break;
            case TCPLingerTimeoutOption o:
                LockUser();
                o.Value = TcpLingerTimeout;
                UnlockUser();
                break;
            case TCPDeferAcceptOption o:
                LockUser();
                o.Value = DeferAccept;
                UnlockUser();
                break;
            case OriginalDestinationOption o:
            {
                LockUser();
                Error? err = Stack.IPTables().OriginalDst(TEInfo.ID, TEInfo.NetProto, Tcp.ProtocolNumber, out Address addr, out ushort port);
                UnlockUser();
                if (err is not null)
                {
                    return err;
                }
                o.NIC = 0;
                o.Addr = addr;
                o.Port = port;
                o.LinkAddr = default;
                break;
            }
            default:
                return ErrUnknownProtocolOption.Instance;
        }
        return null;
    }

    private Error? CheckV4MappedLocked(FullAddress addr, bool bind, out FullAddress unwrapped, out NetworkProtocolNumber netProto) =>
        TEInfo.AddrNetProtoLocked(addr, Ops.GetV6Only(), bind, out unwrapped, out netProto);

    /// <summary>Not supported for TCP (Disconnect).</summary>
    public Error? Disconnect() => ErrNotSupported.Instance;

    public Error? Connect(FullAddress addr)
    {
        LockUser();
        try
        {
            Error? err = ConnectInner(addr, true);
            if (err is not null && !err.IgnoreStats())
            {
                WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
                Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                StatsValue.FailedConnectionAttempts.Increment();
            }
            return err;
        }
        finally
        {
            UnlockUser();
        }
    }

    private Reservation TupleReservation(NetworkProtocolNumber[] netProtos, ushort port, NICID bindToDevice, FullAddress dest) => new()
    {
        Networks = netProtos,
        Transport = Tcp.ProtocolNumber,
        Addr = TEInfo.ID.LocalAddress,
        Port = port,
        Flags = PortFlags,
        BindToDevice = bindToDevice,
        Dest = dest,
    };

    /// <summary>Registers the endpoint, picking an ephemeral port if it has none (registerEndpoint).</summary>
    private Error? RegisterEndpoint(FullAddress addr, NetworkProtocolNumber netProto, NICID nicID)
    {
        NetworkProtocolNumber[] netProtos = [netProto];
        if (TEInfo.ID.LocalPort != 0)
        {
            return Stack.RegisterTransportEndpoint(netProtos, Tcp.ProtocolNumber, TEInfo.ID, this, BoundPortFlags, BoundBindToDevice);
        }

        bool sameAddr = TEInfo.ID.LocalAddress == TEInfo.ID.RemoteAddress;
        var twReuse = new TCPTimeWaitReuseOption();
        Error? terr = Stack.TransportProtocolOption(Tcp.ProtocolNumber, twReuse);
        if (terr is not null)
        {
            throw new InvalidOperationException($"e.stack.TransportProtocolOption({(ulong)Tcp.ProtocolNumber}, {twReuse}) = {terr}");
        }
        bool reuse = twReuse.Value == TCPTimeWaitReuseOption.TCPTimeWaitReuseGlobal;
        if (twReuse.Value == TCPTimeWaitReuseOption.TCPTimeWaitReuseLoopbackOnly)
        {
            switch (netProto)
            {
                case H.IPv4ProtocolNumber:
                    reuse = H.IsV4LoopbackAddress(TEInfo.ID.LocalAddress) && H.IsV4LoopbackAddress(TEInfo.ID.RemoteAddress);
                    break;
                case H.IPv6ProtocolNumber:
                    reuse = TEInfo.ID.LocalAddress == H.IPv6Loopback && TEInfo.ID.RemoteAddress == H.IPv6Loopback;
                    break;
            }
        }

        var bindToDevice = (NICID)Ops.GetBindToDevice();
        Error? perr = Stack.PortManager.PickEphemeralPort(Stack.SecureRNG(), (ushort p, out bool good) =>
        {
            good = false;
            if (sameAddr && p == TEInfo.ID.RemotePort)
            {
                return null;
            }
            Reservation portRes = TupleReservation(netProtos, p, bindToDevice, addr);
            Error? err = Stack.PortManager.ReservePort(Stack.SecureRNG(), portRes, null, out _);
            if (err is not null)
            {
                if (err is not ErrPortInUse || !reuse)
                {
                    return null;
                }
                TransportEndpointID transEPID = TEInfo.ID with { LocalPort = p };
                ITransportEndpoint? transEP = Stack.FindTransportEndpoint(netProto, Tcp.ProtocolNumber, transEPID, nicID);
                if (transEP is null)
                {
                    return null;
                }
                var tcpEP = (Endpoint)transEP;
                tcpEP.LockUser();
                if (tcpEP.EndpointState() != TcpState.StateTimeWait || Stack.Clock().NowMonotonic().Sub(tcpEP.RecentTSTime) < Duration.Second)
                {
                    tcpEP.UnlockUser();
                    return null;
                }
                tcpEP.TransitionToStateCloseLocked();
                tcpEP.DrainClosingSegmentQueue();
                tcpEP.WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
                tcpEP.UnlockUser();
                if (Stack.PortManager.ReservePort(Stack.SecureRNG(), portRes, null, out _) is not null)
                {
                    return null;
                }
            }

            TransportEndpointInfo oldInfo = TEInfo;
            TEInfo.ID = TEInfo.ID with { LocalPort = p };
            err = Stack.RegisterTransportEndpoint(netProtos, Tcp.ProtocolNumber, TEInfo.ID, this, PortFlags, bindToDevice);
            if (err is not null)
            {
                TEInfo.ID = oldInfo.ID;
                Stack.PortManager.ReleasePort(TupleReservation(netProtos, p, bindToDevice, addr));
                if (err is ErrPortInUse)
                {
                    return null;
                }
                return err;
            }

            IsPortReserved = true;
            BoundBindToDevice = bindToDevice;
            BoundPortFlags = PortFlags;
            BoundDest = addr;
            good = true;
            return null;
        }, out _);
        if (perr is not null)
        {
            Stack.StatsValue.TCP.FailedPortReservations.Increment();
            return perr;
        }
        BoundAddr = TEInfo.ID.LocalAddress;
        BoundNetProtos = netProtos;
        return null;
    }

    /// <summary>Connects to addr; handshake false skips the handshake (connect).</summary>
    private Error? ConnectInner(FullAddress addr, bool handshake)
    {
        Address connectingAddr = addr.Addr;
        Error? err = CheckV4MappedLocked(addr, false, out addr, out NetworkProtocolNumber netProto);
        if (err is not null)
        {
            return err;
        }

        if (EndpointState().Connected())
        {
            if (!IsConnectNotified)
            {
                IsConnectNotified = true;
                return null;
            }
            return ErrAlreadyConnected.Instance;
        }

        NICID nicID = addr.NIC;
        switch (EndpointState())
        {
            case TcpState.StateBound:
                if (BoundNICID == 0)
                {
                    break;
                }
                if (nicID != 0 && nicID != BoundNICID)
                {
                    return ErrHostUnreachable.Instance;
                }
                nicID = BoundNICID;
                break;
            case TcpState.StateInitial:
                break;
            case TcpState.StateConnecting:
            case TcpState.StateSynSent:
            case TcpState.StateSynRecv:
                return ErrAlreadyConnecting.Instance;
            case TcpState.StateError:
                return HardErrorLocked() ?? ErrConnectionAborted.Instance;
            default:
                return ErrInvalidEndpointState.Instance;
        }

        err = Stack.FindRouteFlow(new RouteFlow { Mark = Ops.GetMark() }, nicID, TEInfo.ID.LocalAddress, addr.Addr, netProto, false, out SRoute? r);
        if (err is not null)
        {
            return err;
        }
        try
        {
            TEInfo.ID = TEInfo.ID with { LocalAddress = r!.LocalAddress(), RemoteAddress = r.RemoteAddress(), RemotePort = addr.Port };

            EndpointState oldState = EndpointState();
            SetEndpointState(TcpState.StateConnecting);
            err = RegisterEndpoint(addr, netProto, r.NICID());
            if (err is not null)
            {
                SetEndpointState(oldState);
                if (err is ErrPortInUse)
                {
                    return ErrBadLocalAddress.Instance;
                }
                return err;
            }

            IsRegistered = true;
            r.Acquire();
            Route = r;
            BoundNICID = nicID;
            EffectiveNetProtos = [netProto];
            ConnectingAddress = connectingAddr;

            if (BoundNetProtos is { Length: 2 })
            {
                Stack.PortManager.ReleasePort(new Reservation
                {
                    Networks = BoundNetProtos[1..],
                    Transport = Tcp.ProtocolNumber,
                    Addr = BoundAddr,
                    Port = TEInfo.ID.LocalPort,
                    Flags = BoundPortFlags,
                    BindToDevice = BoundBindToDevice,
                    Dest = BoundDest,
                });
                BoundNetProtos = BoundNetProtos[..1];
            }

            InitGSO();

            if (!handshake)
            {
                lock (SegmentQueue.Mu)
                {
                    for (Segment? s = SegmentQueue.List.Front(); s is not null; s = s.Next())
                    {
                        s.Id = TEInfo.ID;
                    }
                    for (Segment? s = Snd!.WriteList.Front(); s is not null; s = s.Next())
                    {
                        s.Id = TEInfo.ID;
                    }
                }
                Snd.UpdateMaxPayloadSize((int)Route.MTU(), 0);
                SetEndpointState(TcpState.StateEstablished);
                Ops.SetSendBufferSize(ComputeTCPSendBufferSize(), false);
                return ErrConnectStarted.Instance;
            }

            Handshake h = NewHandshake();
            SetEndpointState(TcpState.StateSynSent);
            h.Start();
            Stack.StatsValue.TCP.ActiveConnectionOpenings.Increment();
            return ErrConnectStarted.Instance;
        }
        finally
        {
            r!.Release();
        }
    }

    /// <summary>Not supported (ConnectEndpoint).</summary>
    public Error? ConnectEndpoint(IEndpoint ep) => ErrInvalidEndpointState.Instance;

    public Error? Shutdown(ShutdownFlags flags)
    {
        LockUser();
        try
        {
            if (EndpointState().Connecting())
            {
                HandshakeFailed(ErrConnectionReset.Instance);
                WaiterQueue.Notify(EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr);
                return null;
            }
            return ShutdownLocked(flags);
        }
        finally
        {
            UnlockUser();
        }
    }

    private Error? ShutdownLocked(ShutdownFlags flags)
    {
        ShutdownFlagsValue |= flags;
        if (EndpointState().Connected())
        {
            if ((ShutdownFlagsValue & ShutdownFlags.ShutdownRead) != 0)
            {
                long rcvBufUsed;
                lock (RcvQueueMu)
                {
                    RcvBuf.RcvClosed = true;
                    rcvBufUsed = RcvBuf.RcvBufUsed;
                }
                if ((ShutdownFlagsValue & ShutdownFlags.ShutdownWrite) != 0 && rcvBufUsed > 0)
                {
                    ResetConnectionLocked(ErrConnectionAborted.Instance);
                    return null;
                }
                EventMask events = EventMask.ReadableEvents;
                if ((ShutdownFlagsValue & ShutdownFlags.ShutdownWrite) == 0)
                {
                    events |= EventMask.EventRdHUp;
                }
                WaiterQueue.Notify(events);
            }

            if ((ShutdownFlagsValue & ShutdownFlags.ShutdownWrite) != 0)
            {
                Segment s;
                lock (SndQueueMu)
                {
                    if (SndQueue.SndClosed)
                    {
                        if (EndpointState() == TcpState.StateTimeWait)
                        {
                            return ErrNotConnected.Instance;
                        }
                        return null;
                    }
                    s = Segment.NewOutgoingSegment(TEInfo.ID, Stack.Clock(), default, Ops.GetMark());
                    Snd!.WriteList.PushBack(s);
                    UpdateConnDirectionState(ConnDirectionStateSndClosed);
                    switch (EndpointState())
                    {
                        case TcpState.StateCloseWait:
                            SetEndpointState(TcpState.StateLastAck);
                            break;
                        default:
                            SetEndpointState(TcpState.StateFinWait1);
                            break;
                    }
                    SndQueue.SndClosed = true;
                }
                SendData(s);
                Snd.St.Closed = true;
                WaiterQueue.Notify(EventMask.WritableEvents);
            }
            return null;
        }
        if (EndpointState() == TcpState.StateListen)
        {
            if ((ShutdownFlagsValue & ShutdownFlags.ShutdownRead) != 0)
            {
                lock (RcvQueueMu)
                {
                    RcvBuf.RcvClosed = true;
                }
                ClosePendingAcceptableConnectionsLocked();
                WaiterQueue.Notify(EventMask.ReadableEvents | EventMask.WritableEvents | EventMask.EventHUp | EventMask.EventErr);
            }
            return null;
        }
        return ErrNotConnected.Instance;
    }

    public Error? Listen(long backlog)
    {
        Error? err = ListenInner(backlog);
        if (err is not null)
        {
            if (!err.IgnoreStats())
            {
                Stack.StatsValue.TCP.FailedConnectionAttempts.Increment();
                StatsValue.FailedConnectionAttempts.Increment();
            }
            return err;
        }
        return null;
    }

    private Error? ListenInner(long backlog)
    {
        LockUser();
        try
        {
            if (EndpointState() == TcpState.StateListen && !ClosedFlag)
            {
                lock (AcceptMu)
                {
                    if (AcceptQueueValue.Endpoints.Count > backlog)
                    {
                        return ErrInvalidEndpointState.Instance;
                    }
                    AcceptQueueValue.Capacity = backlog;
                    AcceptQueueValue.PendingEndpoints ??= [];
                    ShutdownFlagsValue = 0;
                    UpdateConnDirectionState(ConnDirectionStateOpen);
                    lock (RcvQueueMu)
                    {
                        RcvBuf.RcvClosed = false;
                    }
                    return null;
                }
            }

            if (EndpointState() == TcpState.StateInitial)
            {
                Error? err = BindLocked(default);
                if (err is not null)
                {
                    return err;
                }
            }

            if (EndpointState() != TcpState.StateBound)
            {
                StatsValue.ReadErrors.InvalidEndpointState.Increment();
                return ErrInvalidEndpointState.Instance;
            }

            SetEndpointState(TcpState.StateListen);
            Error? rerr = Stack.RegisterTransportEndpoint(EffectiveNetProtos!, Tcp.ProtocolNumber, TEInfo.ID, this, BoundPortFlags, BoundBindToDevice);
            if (rerr is not null)
            {
                TransitionToStateCloseLocked();
                return rerr;
            }
            IsRegistered = true;

            lock (AcceptMu)
            {
                AcceptQueueValue.PendingEndpoints ??= [];
                if (AcceptQueueValue.Capacity == 0)
                {
                    AcceptQueueValue.Capacity = backlog;
                }
            }

            var rcvWnd = new Size((uint)ReceiveBufferAvailable());
            ListenCtx = new ListenContext(Stack, Protocol, this, rcvWnd, Ops.GetV6Only(), TEInfo.NetProto);
            return null;
        }
        finally
        {
            UnlockUser();
        }
    }

    public Error? Accept(out FullAddress peerAddr, out IEndpoint? endpoint, out Queue? queue)
    {
        peerAddr = default;
        endpoint = null;
        queue = null;
        LockUser();
        try
        {
            bool rcvClosed;
            lock (RcvQueueMu)
            {
                rcvClosed = RcvBuf.RcvClosed;
            }
            if (rcvClosed || EndpointState() != TcpState.StateListen)
            {
                return ErrInvalidEndpointState.Instance;
            }

            Endpoint? n = null;
            lock (AcceptMu)
            {
                if (AcceptQueueValue.Endpoints.First is { } element)
                {
                    n = element.Value;
                    AcceptQueueValue.Endpoints.RemoveFirst();
                }
            }
            if (n is null)
            {
                return ErrWouldBlock.Instance;
            }
            peerAddr = n.GetRemoteAddressInner();
            endpoint = n;
            queue = n.WaiterQueue;
            return null;
        }
        finally
        {
            UnlockUser();
        }
    }

    public Error? Bind(FullAddress addr)
    {
        LockUser();
        try
        {
            return BindLocked(addr);
        }
        finally
        {
            UnlockUser();
        }
    }

    private Error? BindLocked(FullAddress addr)
    {
        if (EndpointState() != TcpState.StateInitial)
        {
            return ErrAlreadyBound.Instance;
        }

        TEInfo.BindAddr = addr.Addr;
        Error? err = CheckV4MappedLocked(addr, true, out addr, out NetworkProtocolNumber netProto);
        if (err is not null)
        {
            return err;
        }

        NetworkProtocolNumber[] netProtos = [netProto];
        if (netProto == H.IPv6ProtocolNumber)
        {
            bool stackHasV4 = Stack.CheckNetworkProtocol(H.IPv4ProtocolNumber);
            bool alsoBindToV4 = !Ops.GetV6Only() && addr.Addr == default && stackHasV4;
            if (alsoBindToV4)
            {
                netProtos = [netProto, H.IPv4ProtocolNumber];
            }
        }

        NICID nic = 0;
        if (addr.Addr.Len() != 0)
        {
            nic = Stack.CheckLocalAddress(addr.NIC, netProto, addr.Addr);
            if (nic == 0)
            {
                return ErrBadLocalAddress.Instance;
            }
            TEInfo.ID = TEInfo.ID with { LocalAddress = addr.Addr };
        }

        var bindToDevice = (NICID)Ops.GetBindToDevice();
        var portRes = new Reservation
        {
            Networks = netProtos,
            Transport = Tcp.ProtocolNumber,
            Addr = addr.Addr,
            Port = addr.Port,
            Flags = PortFlags,
            BindToDevice = bindToDevice,
            Dest = default,
        };
        err = Stack.PortManager.ReservePort(Stack.SecureRNG(), portRes, (ushort p, out bool good) =>
        {
            TransportEndpointID id = TEInfo.ID with { LocalPort = p };
            good = Stack.CheckRegisterTransportEndpoint(netProtos, Tcp.ProtocolNumber, id, PortFlags, bindToDevice) is null;
            return null;
        }, out ushort port);
        if (err is not null)
        {
            Stack.StatsValue.TCP.FailedPortReservations.Increment();
            return err;
        }

        BoundBindToDevice = bindToDevice;
        BoundPortFlags = PortFlags;
        BoundAddr = addr.Addr;
        BoundNetProtos = netProtos;
        BoundNICID = nic;
        IsPortReserved = true;
        EffectiveNetProtos = netProtos;
        TEInfo.ID = TEInfo.ID with { LocalPort = port };
        SetEndpointState(TcpState.StateBound);
        return null;
    }

    public Error? GetLocalAddress(out FullAddress address)
    {
        LockUser();
        address = new FullAddress { Addr = TEInfo.ID.LocalAddress, Port = TEInfo.ID.LocalPort, NIC = BoundNICID };
        UnlockUser();
        return null;
    }

    public Error? GetRemoteAddress(out FullAddress address)
    {
        LockUser();
        try
        {
            if (!EndpointState().Connected())
            {
                address = default;
                return ErrNotConnected.Instance;
            }
            address = GetRemoteAddressInner();
            return null;
        }
        finally
        {
            UnlockUser();
        }
    }

    internal FullAddress GetRemoteAddressInner() =>
        new() { Addr = TEInfo.ID.RemoteAddress, Port = TEInfo.ID.RemotePort, NIC = BoundNICID };

    /// <summary>Unused: the protocol queues packets through QueuePacket (HandlePacket).</summary>
    public void HandlePacket(TransportEndpointID id, PacketBuffer pkt)
    {
    }

    internal bool EnqueueSegment(Segment s)
    {
        if (!SegmentQueue.Enqueue(s))
        {
            Stack.StatsValue.DroppedPackets.Increment();
            StatsValue.ReceiveErrors.SegmentQueueDropped.Increment();
            return false;
        }
        return true;
    }

    private void OnICMPError(Error err, ITransportError transErr, PacketBuffer pkt)
    {
        lock (LastErrorMu)
        {
            _lastError = err;
        }
        bool recvErr = pkt.NetworkProtocolNumber switch
        {
            H.IPv4ProtocolNumber => SocketOptions().GetIPv4RecvError(),
            H.IPv6ProtocolNumber => SocketOptions().GetIPv6RecvError(),
            _ => throw new InvalidOperationException($"unhandled network protocol number = {(ulong)pkt.NetworkProtocolNumber}"),
        };
        if (recvErr)
        {
            SocketOptions().QueueErr(new SockError
            {
                Err = err,
                Cause = transErr,
                Payload = pkt.Data().AsRange().ToView(),
                Dst = new FullAddress { NIC = pkt.NICID, Addr = TEInfo.ID.RemoteAddress, Port = TEInfo.ID.RemotePort },
                Offender = new FullAddress { NIC = pkt.NICID, Addr = TEInfo.ID.LocalAddress, Port = TEInfo.ID.LocalPort },
                NetProto = pkt.NetworkProtocolNumber,
            });
        }
        if (EndpointState().Connecting())
        {
            FailConnecting(err);
        }
    }

    public void HandleError(ITransportError transErr, PacketBuffer pkt)
    {
        switch (transErr.Kind())
        {
            case TransportErrorKind.PacketTooBigTransportError:
            {
                uint mtu = transErr.Info();
                bool update = false;
                long newMTU;
                lock (SndQueueMu)
                {
                    if ((long)(int)mtu < SndQueue.SndMTU)
                    {
                        SndQueue.SndMTU = (int)mtu;
                        update = true;
                    }
                    newMTU = SndQueue.SndMTU;
                }
                if (update)
                {
                    Mu.Lock();
                    try
                    {
                        Snd?.UpdateMaxPayloadSize((int)newMTU, 1);
                    }
                    finally
                    {
                        Mu.Unlock();
                    }
                }
                break;
            }
            case TransportErrorKind.DestinationHostUnreachableTransportError:
                OnICMPError(ErrHostUnreachable.Instance, transErr, pkt);
                break;
            case TransportErrorKind.DestinationNetworkUnreachableTransportError:
                OnICMPError(ErrNetworkUnreachable.Instance, transErr, pkt);
                break;
            case TransportErrorKind.DestinationPortUnreachableTransportError:
                OnICMPError(ErrConnectionRefused.Instance, transErr, pkt);
                break;
            case TransportErrorKind.DestinationProtoUnreachableTransportError:
                OnICMPError(ErrUnknownProtocolOption.Instance, transErr, pkt);
                break;
            case TransportErrorKind.SourceRouteFailedTransportError:
                OnICMPError(ErrNotSupported.Instance, transErr, pkt);
                break;
            case TransportErrorKind.SourceHostIsolatedTransportError:
                OnICMPError(ErrNoNet.Instance, transErr, pkt);
                break;
            case TransportErrorKind.DestinationHostDownTransportError:
                OnICMPError(ErrHostDown.Instance, transErr, pkt);
                break;
        }
    }

    /// <summary>Releases v bytes of send buffer and wakes writers past half (updateSndBufferUsage).</summary>
    internal void UpdateSndBufferUsage(long v)
    {
        long sendBufferSize = GetSendBufferSize();
        bool notify;
        long newSndBufSz;
        lock (SndQueueMu)
        {
            notify = SndQueue.SndBufUsed >= sendBufferSize >> 1;
            SndQueue.SndBufUsed -= v;
            newSndBufSz = ComputeTCPSendBufferSize();
            notify = notify && SndQueue.SndBufUsed < (int)newSndBufSz >> 1;
        }
        if (notify)
        {
            Ops.SetSendBufferSize(newSndBufSz, false);
            WaiterQueue.Notify(EventMask.WritableEvents);
        }
    }

    /// <summary>Queues s for reading; null marks the receive side closed (readyToRead).</summary>
    internal void ReadyToRead(Segment? s)
    {
        lock (RcvQueueMu)
        {
            if (s is not null)
            {
                RcvBuf.RcvBufUsed += s.PayloadSize();
                s.IncRef();
                RcvQueue.PushBack(s);
            }
            else
            {
                RcvBuf.RcvClosed = true;
            }
        }
        WaiterQueue.Notify(EventMask.ReadableEvents);
    }

    internal int ReceiveBufferAvailableLocked(int rcvBufSize)
    {
        long memUsed = ReceiveMemUsed();
        if (memUsed >= rcvBufSize)
        {
            return 0;
        }
        return rcvBufSize - (int)memUsed;
    }

    internal int ReceiveBufferAvailable()
    {
        lock (RcvQueueMu)
        {
            return ReceiveBufferAvailableLocked((int)Ops.GetReceiveBufferSize());
        }
    }

    internal long ReceiveBufferUsed()
    {
        lock (RcvQueueMu)
        {
            return RcvBuf.RcvBufUsed;
        }
    }

    internal long ReceiveMemUsed() => Interlocked.Read(ref _rcvMemUsed);

    internal void UpdateReceiveMemUsed(int delta) => Interlocked.Add(ref _rcvMemUsed, delta);

    internal long MaxReceiveBufferSize()
    {
        var rs = new TCPReceiveBufferSizeRangeOption();
        if (Stack.TransportProtocolOption(Tcp.ProtocolNumber, rs) is not null)
        {
            return Tcp.MaxBufferSize;
        }
        return rs.Max;
    }

    private uint ConnDirectionState() => Volatile.Read(ref _connectionDirectionState);

    private void UpdateConnDirectionState(uint state) => Interlocked.Or(ref _connectionDirectionState, state);

    internal void UpdateConnDirectionStateRcvClosed() => UpdateConnDirectionState(ConnDirectionStateRcvClosed);

    internal int RcvWndScaleForHandshake()
    {
        long bufSizeForScale = Ops.GetReceiveBufferSize();
        bool autoTuningDisabled;
        lock (RcvQueueMu)
        {
            autoTuningDisabled = RcvBuf.RcvAutoParams.Disabled;
        }
        if (autoTuningDisabled)
        {
            return Tcp.FindWndScale(new Size((uint)bufSizeForScale));
        }
        return Tcp.FindWndScale(new Size((uint)MaxReceiveBufferSize()));
    }

    internal void UpdateRecentTimestamp(uint tsVal, Value maxSentAck, Value segSeq)
    {
        if (Inner.SendTSOk && new Value(RecentTimestamp()).LessThan(new Value(tsVal)) && segSeq.LessThanEq(maxSentAck))
        {
            SetRecentTimestamp(tsVal);
        }
    }

    internal void MaybeEnableTimestamp(in TCPSynOptions synOpts)
    {
        if (synOpts.TS)
        {
            Inner.SendTSOk = true;
            SetRecentTimestamp(synOpts.TSVal);
        }
    }

    internal uint TsVal(MonotonicTime now) => Inner.TSOffset.TSVal(now);

    internal uint TsValNow() => TsVal(Stack.Clock().NowMonotonic());

    internal Duration Elapsed(MonotonicTime now, uint tsEcr) => Inner.TSOffset.Elapsed(now, tsEcr);

    internal void MaybeEnableSACKPermitted(in TCPSynOptions synOpts)
    {
        if (synOpts.SACKPermitted && Protocol.SackPermitted())
        {
            Inner.SACKPermitted = true;
            Stack.TransportProtocolOption(Tcp.ProtocolNumber, TcpRecovery);
        }
    }

    /// <summary>The size of the options of a non-SYN segment with the most SACK blocks (maxOptionSize).</summary>
    internal int MaxOptionSize()
    {
        Span<SACKBlock> maxSackBlocks = stackalloc SACKBlock[H.TCPMaxSACKBlocks];
        Span<byte> options = stackalloc byte[Tcp.MaxOptionSize];
        return MakeOptions(maxSackBlocks, options);
    }

    /// <summary>Fills s with a snapshot of the endpoint (completeStateLocked).</summary>
    internal void CompleteStateLocked(TCPEndpointState s)
    {
        s.Inner = Inner;
        s.ID = new TCPEndpointID
        {
            LocalPort = TEInfo.ID.LocalPort,
            LocalAddress = TEInfo.ID.LocalAddress,
            RemotePort = TEInfo.ID.RemotePort,
            RemoteAddress = TEInfo.ID.RemoteAddress,
        };
        s.SegTime = Stack.Clock().NowMonotonic();
        s.Receiver = Rcv!.St;
        s.Sender = Snd!.St;

        long sndBufSize = GetSendBufferSize();
        lock (SndQueueMu)
        {
            s.SndBufState = SndQueue;
            s.SndBufState.AutoTuneSndBufDisabled = Volatile.Read(ref SndQueue.AutoTuneSndBufDisabled);
            s.SndBufState.SndBufSize = sndBufSize;
        }

        lock (RcvQueueMu)
        {
            s.RcvBufState = RcvBuf;
        }

        var blocks = new SACKBlock[Sack.NumBlocks];
        for (int i = 0; i < blocks.Length; i++)
        {
            blocks[i] = Sack.Blocks[i];
        }
        s.SACK.Blocks = blocks;
        (s.SACK.ReceivedBlocks, s.SACK.MaxSACKED) = Scoreboard!.Copy();

        lock (Snd.Rtt.Mu)
        {
            s.Sender.RTTState = Snd.Rtt.State;
        }

        if (Snd.Cc is CubicState cubic)
        {
            s.Sender.Cubic = cubic.St;
            s.Sender.Cubic.TimeSinceLastCongestion = Stack.Clock().NowMonotonic().Sub(s.Sender.Cubic.T);
        }

        s.Sender.RACKState = Snd.Rc.St;
        s.Sender.RetransmitTS = Snd.RetransmitTS;
        s.Sender.SpuriousRecovery = Snd.SpuriousRecovery;
    }

    private void InitHostGSO()
    {
        switch (Route!.NetProto())
        {
            case H.IPv4ProtocolNumber:
                Gso.Type = GSOType.GSOTCPv4;
                Gso.L3HdrLen = H.IPv4MinimumSize;
                break;
            case H.IPv6ProtocolNumber:
                Gso.Type = GSOType.GSOTCPv6;
                Gso.L3HdrLen = H.IPv6MinimumSize;
                break;
            default:
                throw new InvalidOperationException($"Unknown netProto: {(ulong)TEInfo.NetProto}");
        }
        Gso.NeedsCsum = true;
        Gso.CsumOffset = H.TCPChecksumOffset;
        Gso.MaxSize = Route.GSOMaxSize();
    }

    internal void InitGSO()
    {
        if (Route!.HasHostGSOCapability())
        {
            InitHostGSO();
        }
        else if (Route.HasGVisorGSOCapability())
        {
            Gso = new GSO { MaxSize = Route.GSOMaxSize(), Type = GSOType.GSOGvisor, NeedsCsum = false };
        }
    }

    public uint State() => (uint)EndpointState();

    public IEndpointInfo Info()
    {
        LockUser();
        TransportEndpointInfo ret = TEInfo;
        UnlockUser();
        return ret;
    }

    public IEndpointStats Stats() => StatsValue;

    /// <summary>Waits for the endpoint to close (Wait).</summary>
    public void Wait()
    {
        Entry waitEntry = Entry.NewChannelEntry(EventMask.EventHUp, out Notification notifyCh);
        WaiterQueue.EventRegister(waitEntry);
        try
        {
            switch (EndpointState())
            {
                case TcpState.StateClose:
                case TcpState.StateError:
                    return;
            }
            notifyCh.Receive();
        }
        finally
        {
            WaiterQueue.EventUnregister(waitEntry);
        }
    }

    public SocketOptions SocketOptions() => Ops;

    /// <summary>The stack's TCP send buffer limits (GetTCPSendBufferLimits).</summary>
    public static SendBufferSizeOption GetTCPSendBufferLimits(IStackHandler sh)
    {
        (long min, long def, long max) = ((StackT)sh).TCPSendBufferLimits();
        return new SendBufferSizeOption { Min = min, Default = def, Max = max };
    }

    /// <summary>Rate limits ACKs to out-of-window segments (allowOutOfWindowAck).</summary>
    internal bool AllowOutOfWindowAck()
    {
        MonotonicTime now = Stack.Clock().NowMonotonic();
        if (LastOutOfWindowAckTime != default)
        {
            Duration limit = Stack.TCPInvalidRateLimit();
            if (now.Sub(LastOutOfWindowAckTime) < limit)
            {
                return false;
            }
        }
        LastOutOfWindowAckTime = now;
        return true;
    }

    /// <summary>The stack's TCP receive buffer limits (GetTCPReceiveBufferLimits).</summary>
    public static ReceiveBufferSizeOption GetTCPReceiveBufferLimits(IStackHandler s)
    {
        var ss = new TCPReceiveBufferSizeRangeOption();
        Error? err = s.TransportProtocolOption(H.TCPProtocolNumber, ss);
        if (err is not null)
        {
            throw new InvalidOperationException($"s.TransportProtocolOption({(ulong)H.TCPProtocolNumber}, {ss}) = {err}");
        }
        return new ReceiveBufferSizeOption { Min = ss.Min, Default = ss.Default, Max = ss.Max };
    }

    /// <summary>The send buffer size auto-tuning picks (computeTCPSendBufferSize).</summary>
    internal long ComputeTCPSendBufferSize()
    {
        long curSndBufSz = GetSendBufferSize();
        if (Volatile.Read(ref SndQueue.AutoTuneSndBufDisabled) == 1)
        {
            return curSndBufSz;
        }
        const long packetOverheadFactor = 2;
        long curMSS = Snd!.St.MaxPayloadSize;
        long numSeg = Tcp.InitialCwnd;
        if (numSeg < Snd.St.SndCwnd)
        {
            numSeg = Snd.St.SndCwnd;
        }
        long newSndBufSz = numSeg * curMSS * packetOverheadFactor;
        if (newSndBufSz < curSndBufSz)
        {
            return curSndBufSz;
        }
        (_, _, long max) = Stack.TCPSendBufferLimits();
        if (max < newSndBufSz)
        {
            newSndBufSz = max;
        }
        return newSndBufSz;
    }

    /// <inheritdoc/>
    public override bool GetAcceptConn() => (EndpointState)State() == TcpState.StateListen;

    internal ushort GetExperimentOptionValue(SRoute route)
    {
        if (Stack.GetNICByID(route.OutgoingNIC(), out Nic? nic) is null && nic!.GetExperimentIPOptionEnabled())
        {
            return Ops.GetExperimentOptionValue();
        }
        return 0;
    }

    /// <summary>Stops queueing segments, before a save (FreezeSave).</summary>
    public void FreezeSave() => SegmentQueue.Freeze();

    /// <summary>Drops queued segments of a closed endpoint after a restore (FinishRestore).</summary>
    public void FinishRestore()
    {
        Mu.Lock();
        bool closed = EndpointState().Closed();
        Mu.Unlock();
        if (closed)
        {
            PurgeSegmentQueue();
        }
    }

    private void PurgeSegmentQueue()
    {
        while (SegmentQueue.Dequeue() is { } s)
        {
            s.DecRef();
        }
    }
}
