// Port of pkg/tcpip/transport/tcp/endpoint_state.go (beforeSave, afterLoad,
// closeEndpointAtRestore, Restore, Resume, and requeueOnRestore) and
// PrepareSave of save_restore_xplat.go. Gvx.Sentry converts endpoints to the
// checkpoint state model (Socket/Netstack/TcpipTcpState*.cs).
//
// Go restores listening, connecting, and bound endpoints on goroutines that
// wait for the endpoints of earlier kinds (connectedLoading, listenLoading,
// connectingLoading). The port queues them on the stack, which runs them in
// that order once every endpoint's Restore has returned.

using Gvx.Tcpip.Seqnum;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using SRoute = Gvx.Tcpip.Stack.Route;
using StackT = Gvx.Tcpip.Stack.Stack;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;

namespace Gvx.Tcpip.Transport.Tcp;

public sealed partial class Endpoint : IRestoredEndpoint, IResumableEndpoint, IPreSaveTransportEndpoint
{
    private static int s_loggedDisconnect;

    // Go: logDisconnect, which logs once per process.
    private static void LogDisconnect()
    {
        if (Interlocked.Exchange(ref s_loggedDisconnect, 1) == 0)
        {
            Log.Infof($"One or more TCP connections terminated during save restore");
        }
    }

    // The state the endpoint was saved in (origEndpointState).
    internal uint OrigEndpointState;

    // Whether Restore closes a connection whose route cannot be saved
    // (terminateAtRestore).
    internal bool TerminateAtRestore;

    /// <summary>
    /// Creates an endpoint for a checkpoint load: the caller sets its saved
    /// fields, then calls AfterLoad. Unlike newEndpoint it draws nothing from
    /// the stack's random source.
    /// </summary>
    internal Endpoint(StackT s, TcpProtocol protocol, Waiter.Queue waiterQueue, bool restoring)
    {
        _ = restoring;
        Stack = s;
        Protocol = protocol;
        WaiterQueue = waiterQueue;
        SegmentQueue.Ep = this;
    }

    /// <summary>
    /// Checks the endpoint before a save (beforeSave): a connection whose
    /// route cannot be saved is reset now, or marked to close at restore.
    /// </summary>
    internal void BeforeSave()
    {
        SegmentQueue.Freeze();
        Mu.Lock();
        try
        {
            TcpState epState = EndpointState();
            if (epState == TcpState.StateInitial || epState == TcpState.StateBound)
            {
            }
            else if (epState.Connected() || epState.Handshake())
            {
                if (!Stack.AllowConnectedOnSave && Route?.HasSaveRestoreCapability() != true)
                {
                    if (Stack.GetRemoveConf())
                    {
                        TerminateAtRestore = false;
                        if (!Stack.AllowLiveTCPMigration())
                        {
                            LogDisconnect();
                            ResetConnectionLocked(ErrConnectionAborted.Instance);
                            Mu.Unlock();
                            Close();
                            Mu.Lock();
                        }
                    }
                    else
                    {
                        TerminateAtRestore = true;
                    }
                }
            }
            else if (epState != TcpState.StateListen && !epState.Closed())
            {
                throw new InvalidOperationException($"endpoint in unknown state {epState}");
            }
        }
        finally
        {
            Mu.Unlock();
        }
        Stack.RegisterResumableEndpoint(this);
    }

    /// <summary>
    /// Finishes the load of an endpoint saved in state (loadState and
    /// afterLoad): it starts in the initial state, and Restore moves it back.
    /// </summary>
    internal void AfterLoad(TcpState state)
    {
        OrigEndpointState = (uint)state;
        Volatile.Write(ref _state, (uint)TcpState.StateInitial);
        Stack.RegisterRestoredEndpoint(this);
    }

    /// <summary>Terminates connected endpoints that cannot be saved, before the stack saves (PrepareSave).</summary>
    public void PrepareSave()
    {
        SegmentQueue.Freeze();
        Mu.Lock();
        TcpState epState = EndpointState();
        if ((epState.Connected() || epState.Handshake()) && !Stack.AllowConnectedOnSave && Route?.HasSaveRestoreCapability() != true
            && Stack.GetRemoveConf() && !Stack.AllowLiveTCPMigration())
        {
            TerminateAtRestore = false;
            LogDisconnect();
            ResetConnectionLocked(ErrConnectionAborted.Instance);
            Mu.Unlock();
            PurgeSegmentQueue();
            Close();
            return;
        }
        bool closed = epState.Closed();
        Mu.Unlock();
        if (closed)
        {
            PurgeSegmentQueue();
        }
    }

    // Go: closeEndpointAtRestore.
    private void CloseEndpointAtRestore()
    {
        Mu.Lock();
        try
        {
            var epState = (TcpState)OrigEndpointState;
            if (!epState.Connected() && !epState.Connecting())
            {
                return;
            }
            PurgeReadQueue();
            if (epState.Connected())
            {
                PurgeWriteQueue();
                PurgePendingRcvQueue();
                CleanupLocked();
            }
            Volatile.Write(ref _state, (uint)TcpState.StateError);
            CloseNoShutdownLocked();
            Tcpip.DeleteDanglingEndpoint(this);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // Go: Restore's bind.
    private void BindAtRestore()
    {
        Mu.Lock();
        IsPortReserved = true;
        SetEndpointState(TcpState.StateBound);
        Mu.Unlock();
    }

    /// <summary>Restarts the endpoint on a restored stack (Restore).</summary>
    public void Restore(StackT s)
    {
        if (!EndpointState().Closed())
        {
            KeepaliveState.Timer.Init(s.Clock(), TimerHandler(KeepaliveTimerExpired));
        }
        if (Snd is { } snd)
        {
            IClock clock = s.Clock();
            snd.ResendTimer.Init(clock, TimerHandler(snd.RetransmitTimerExpired));
            snd.ReorderTimer.Init(clock, TimerHandler(snd.Rc.ReorderTimerExpired));
            snd.ProbeTimer.Init(clock, TimerHandler(snd.ProbeTimerExpired));
            snd.CorkTimer.Init(clock, TimerHandler(snd.CorkTimerExpired));
            snd.AckTimer.Init(clock, TimerHandler(snd.AckTimerExpired));
        }
        Ops.InitHandler(this, Stack, GetTCPSendBufferLimits, GetTCPReceiveBufferLimits);
        SegmentQueue.Thaw();

        Mu.Lock();
        bool terminateAtRestore = TerminateAtRestore;
        Mu.Unlock();

        if (terminateAtRestore && !Stack.AllowLiveTCPMigration())
        {
            CloseEndpointAtRestore();
            return;
        }

        var epState = (TcpState)OrigEndpointState;
        if (epState.Connected())
        {
            RestoreConnected(epState);
        }
        else if (epState == TcpState.StateListen)
        {
            Stack.AddAsyncRestore(1, () =>
            {
                LockUser();
                SetEndpointState(TcpState.StateListen);
                var rcvWnd = new Size((uint)ReceiveBufferAvailable());
                ListenCtx = new ListenContext(Stack, Protocol, this, rcvWnd, Ops.GetV6Only(), TEInfo.NetProto);
                UnlockUser();
                RequeueOnRestore();
            });
        }
        else if (epState == TcpState.StateConnecting)
        {
            Stack.AddAsyncRestore(2, () =>
            {
                BindAtRestore();
                Error? err = Connect(new FullAddress { NIC = BoundNICID, Addr = ConnectingAddress, Port = TEInfo.ID.RemotePort });
                if (err is not ErrConnectStarted)
                {
                    Close();
                }
            });
        }
        else if (epState == TcpState.StateSynSent || epState == TcpState.StateSynRecv)
        {
            Stack.AddAsyncRestore(2, () =>
            {
                BindAtRestore();
                Mu.Lock();
                SetEndpointState(epState);
                Error? err = Stack.FindRoute(BoundNICID, TEInfo.ID.LocalAddress, TEInfo.ID.RemoteAddress, EffectiveNetProtos![0], false, out SRoute? r);
                if (err is not null)
                {
                    Mu.Unlock();
                    Close();
                    return;
                }
                Route = r;
                err = BackoffTimer.New(Stack.Clock(), Tcp.InitialRTO, Tcp.MaxRTO, TimerHandler(Hsk!.RetransmitHandlerLocked), out BackoffTimer? timer);
                if (err is not null)
                {
                    throw new InvalidOperationException($"newBackOffTimer(_, {Tcp.InitialRTO}, {Tcp.MaxRTO}, _) failed: {err}");
                }
                Hsk.RetransmitTimer = timer;
                Mu.Unlock();
                RequeueOnRestore();
            });
        }
        else if (epState == TcpState.StateBound)
        {
            Stack.AddAsyncRestore(3, BindAtRestore);
        }
        else if (epState == TcpState.StateClose)
        {
            IsPortReserved = false;
            Volatile.Write(ref _state, (uint)TcpState.StateClose);
            Stack.CompleteTransportEndpointCleanup(this);
            Tcpip.DeleteDanglingEndpoint(this);
        }
        else if (epState == TcpState.StateError)
        {
            Volatile.Write(ref _state, (uint)TcpState.StateError);
            Stack.CompleteTransportEndpointCleanup(this);
            Tcpip.DeleteDanglingEndpoint(this);
        }
    }

    // Go: the connected case of Restore.
    private void RestoreConnected(TcpState epState)
    {
        if (Stack.AllowLiveTCPMigration())
        {
            NetworkProtocolNumber netProto = TEInfo.NetProto;
            switch (TEInfo.ID.LocalAddress.BitLen())
            {
                case H.IPv4AddressSizeBits:
                    netProto = H.IPv4ProtocolNumber;
                    break;
                case H.IPv6AddressSizeBits:
                    netProto = H.IPv6ProtocolNumber;
                    break;
            }
            if (Stack.FindRoute(0, TEInfo.ID.LocalAddress, TEInfo.ID.RemoteAddress, netProto, false, out SRoute? r) is not null)
            {
                CloseEndpointAtRestore();
                return;
            }
            BoundNICID = r!.NICID();
            r.Release();
        }
        BindAtRestore();
        if (ConnectingAddress.BitLen() == 0)
        {
            ConnectingAddress = TEInfo.ID.RemoteAddress;
            // An accepted IPv6 endpoint with an IPv4 peer connects through
            // the v4-mapped address, so dual-stack mode works.
            if (TEInfo.NetProto == H.IPv6ProtocolNumber && TEInfo.ID.RemoteAddress.BitLen() != H.IPv6AddressSizeBits)
            {
                Span<byte> mapped = stackalloc byte[16];
                mapped[10] = 0xff;
                mapped[11] = 0xff;
                TEInfo.ID.RemoteAddress.AsSlice().CopyTo(mapped[12..]);
                ConnectingAddress = Address.AddrFrom16Slice(mapped);
            }
        }
        // The SACK scoreboard is not saved; start it afresh.
        Scoreboard!.Reset();
        Stack.UnregisterTransportEndpoint(EffectiveNetProtos!, Tcp.ProtocolNumber, TEInfo.ID, this, BoundPortFlags, BoundBindToDevice);
        Mu.Lock();
        Error? err = ConnectInner(new FullAddress { NIC = BoundNICID, Addr = ConnectingAddress, Port = TEInfo.ID.RemotePort }, false);
        if (err is not ErrConnectStarted)
        {
            Mu.Unlock();
            Close();
            return;
        }
        Volatile.Write(ref _state, OrigEndpointState);
        // FIN-WAIT-2 and TIME-WAIT need their timers to close the socket.
        switch (epState)
        {
            case TcpState.StateFinWait2:
                MaybeStartFinWait2TimerLocked();
                break;
            case TcpState.StateTimeWait:
                TimeWaitTimer = Stack.Clock().AfterFunc(GetTimeWaitDuration(), TimeWaitTimerExpired);
                break;
        }
        if (Ops.GetCorkOption())
        {
            // Drain the corked segments after the restore.
            Snd!.CorkTimer.Enable(Tcp.MinRTO);
        }
        Rcv!._delayedACK = Protocol.DelayedACKEnabled();
        if (Rcv.St.RcvNxt != Snd!.St.MaxSentAck)
        {
            // Re-arm the timer of an ACK that was delayed at the save.
            Snd.AckTimer.Enable(Tcp.DelayedAckTimeout);
        }
        Mu.Unlock();
        RequeueOnRestore();
    }

    /// <summary>Thaws the endpoint after a save (Resume).</summary>
    public void Resume() => SegmentQueue.Thaw();

    // Go: requeueOnRestore. The processors' run queues are not saved.
    private void RequeueOnRestore()
    {
        if (SegmentQueue.Empty() || IsOwnedByUser())
        {
            return;
        }
        Protocol.Dispatcher.SelectProcessor(TEInfo.ID).QueueEndpoint(this);
    }
}
