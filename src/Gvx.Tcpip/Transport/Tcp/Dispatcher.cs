// Port of pkg/tcpip/transport/tcp/dispatcher.go and tcp_endpoint_list.go.
//
// Go runs each processor on a goroutine; the port runs each on a dedicated
// background thread. Go rate limits a warning about failed listen segments;
// the port logs nothing.

using System.Buffers.Binary;
using Gvx.Sleep;
using Gvx.Tcpip.Hash.Jenkins;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using GoRand = Gvx.MathRand.GoRand;
using H = Gvx.Tcpip.Header.Header;
using TcpState = Gvx.Tcpip.Transport.Tcp.EndpointState;

namespace Gvx.Tcpip.Transport.Tcp;

/// <summary>A queue of endpoints with pending segments (epQueue).</summary>
internal sealed class EpQueue
{
    internal readonly Lock _mu = new();
    internal Endpoint? _head;
    internal Endpoint? _tail;

    /// <summary>Adds e unless it is already queued (enqueue).</summary>
    internal bool Enqueue(Endpoint e)
    {
        lock (_mu)
        {
            lock (e.PendingProcessingMu)
            {
                if (e.PendingProcessing)
                {
                    return false;
                }
                e.EpNext = null;
                e.EpPrev = _tail;
                if (_tail is not null)
                {
                    _tail.EpNext = e;
                }
                else
                {
                    _head = e;
                }
                _tail = e;
                e.PendingProcessing = true;
                return true;
            }
        }
    }

    internal Endpoint? Dequeue()
    {
        lock (_mu)
        {
            Endpoint? e = _head;
            if (e is null)
            {
                return null;
            }
            _head = e.EpNext;
            if (_head is not null)
            {
                _head.EpPrev = null;
            }
            else
            {
                _tail = null;
            }
            e.EpNext = null;
            e.EpPrev = null;
            lock (e.PendingProcessingMu)
            {
                e.PendingProcessing = false;
            }
            return e;
        }
    }

    internal bool Empty()
    {
        lock (_mu)
        {
            return _head is null;
        }
    }
}

/// <summary>A worker that handles the segments of the endpoints hashed to it (processor).</summary>
internal sealed class Processor
{
    internal readonly EpQueue EpQ = new();
    internal readonly Sleeper _sleeper = new();
    internal readonly Waker _newEndpointWaker = new();
    internal readonly Waker _closeWaker = new();
    internal readonly Waker _pauseWaker = new();
    internal readonly SemaphoreSlim _pauseChan = new(0);
    internal readonly SemaphoreSlim _resumeChan = new(0);

    // _idle is set while the processor waits for work; _quickPaused marks a
    // pause that did not need to wake it.
    internal readonly object _stateMu = new();
    internal bool _idle;
    internal bool _quickPaused;

    internal Processor()
    {
        _sleeper.AddWaker(_newEndpointWaker);
        _sleeper.AddWaker(_closeWaker);
        _sleeper.AddWaker(_pauseWaker);
    }

    internal void Close() => _closeWaker.Assert();

    internal void QueueEndpoint(Endpoint ep)
    {
        // Endpoints already queued need no new wakeup.
        EpQ.Enqueue(ep);
        _newEndpointWaker.Assert();
    }

    internal void Start(CountdownEvent wg)
    {
        try
        {
            while (true)
            {
                Waker? w = FetchSpinning();
                if (w == _closeWaker)
                {
                    return;
                }
                lock (_stateMu)
                {
                    // A pause taken while idle holds the processor here.
                    _idle = false;
                    while (_quickPaused)
                    {
                        Monitor.Wait(_stateMu);
                    }
                }
                if (w == _pauseWaker)
                {
                    if (!EpQ.Empty())
                    {
                        _newEndpointWaker.Assert();
                        _pauseWaker.Assert();
                        continue;
                    }
                    _pauseChan.Release();
                    _resumeChan.Wait();
                }
                else if (w == _newEndpointWaker)
                {
                    while (DrainQueue())
                    {
                        Thread.Yield();
                    }
                }
            }
        }
        finally
        {
            _sleeper.Done();
            wg.Signal();
        }
    }

    // Go parks a goroutine in a few hundred nanoseconds; waking a thread
    // costs tens of microseconds. Spin briefly before blocking so that a
    // segment that arrives soon after the last one is handled at once.
    private const int SpinIterations = 64;

    private Waker? FetchSpinning()
    {
        lock (_stateMu)
        {
            _idle = true;
        }
        Waker? w = _sleeper.Fetch(false);
        var sw = default(SpinWait);
        for (int i = 0; w is null && i < SpinIterations; i++)
        {
            sw.SpinOnce(-1);
            w = _sleeper.Fetch(false);
        }
        return w ?? _sleeper.Fetch(true);
    }

    /// <summary>Processes queued endpoints; true means it should yield and retry (drainQueue).</summary>
    private bool DrainQueue()
    {
        Endpoint? blocked = null;
        for (Endpoint? ep = EpQ.Dequeue(); ep is not null; ep = EpQ.Dequeue())
        {
            bool retrying = ep == blocked;
            if (retrying)
            {
                blocked = null;
            }
            if (ep.SegmentQueue.Empty())
            {
                continue;
            }
            bool acquired = Dispatcher.ProcessEndpoint(ep);
            if (ep.SegmentQueue.Empty() || ep.IsOwnedByUser())
            {
                continue;
            }
            bool queued = EpQ.Enqueue(ep);
            if (!acquired)
            {
                if (retrying)
                {
                    return true;
                }
                if (blocked is null && queued)
                {
                    blocked = ep;
                }
            }
        }
        return false;
    }

    /// <summary>Asks the processor to stop once its queue is empty (pause).</summary>
    /// <summary>
    /// Pauses the processor and waits until it stops (pause). An idle
    /// processor with an empty queue is paused without waking its thread,
    /// which Go gets for free from cheap goroutine switches.
    /// </summary>
    internal void PauseAndWait()
    {
        // Wait for the processor to go idle rather than waking it: a busy
        // processor goes idle as soon as its queue drains.
        var sw = default(SpinWait);
        for (int i = 0; i < 4096; i++)
        {
            lock (_stateMu)
            {
                if (_idle && EpQ.Empty())
                {
                    _quickPaused = true;
                    return;
                }
            }
            sw.SpinOnce(-1);
        }
        _pauseWaker.Assert();
        _pauseChan.Wait();
    }

    internal void Resume()
    {
        lock (_stateMu)
        {
            if (_quickPaused)
            {
                _quickPaused = false;
                Monitor.PulseAll(_stateMu);
                return;
            }
        }
        _resumeChan.Release();
    }
}

/// <summary>Hashes endpoints to processors (dispatcher).</summary>
internal sealed class Dispatcher
{
    internal Processor[] _processors = [];
    internal CountdownEvent _wg = new(0);
    internal uint _hasherSeed;
    internal readonly Lock _mu = new();
    internal bool _paused;
    internal bool _closed;

    internal void Init(GoRand rng, int nProcessors)
    {
        Close();
        Wait();

        lock (_mu)
        {
            _closed = false;
            _processors = new Processor[nProcessors];
            for (int i = 0; i < nProcessors; i++)
            {
                _processors[i] = new Processor();
            }
            _hasherSeed = rng.Uint32();
            StartLocked();
        }
    }

    private void StartLocked()
    {
        if (_closed)
        {
            return;
        }
        _wg = new CountdownEvent(_processors.Length);
        foreach (Processor p in _processors)
        {
            var t = new Thread(() => p.Start(_wg)) { IsBackground = true, Name = "tcp-processor" };
            t.Start();
        }
    }

    /// <summary>
    /// Replaces the running processors with nProcessors stopped ones and the
    /// saved hasher seed and flags, as a loaded dispatcher holds them before
    /// the stack's Restore starts it (Go: dispatcher's stateify load).
    /// </summary>
    internal void LoadState(int nProcessors, uint seed, bool paused, bool closed)
    {
        Close();
        Wait();
        lock (_mu)
        {
            _processors = new Processor[nProcessors];
            for (int i = 0; i < nProcessors; i++)
            {
                _processors[i] = new Processor();
            }
            _hasherSeed = seed;
            _paused = paused;
            _closed = closed;
            _wg = new CountdownEvent(0);
        }
    }

    internal void Start()
    {
        lock (_mu)
        {
            StartLocked();
        }
    }

    internal void Close()
    {
        lock (_mu)
        {
            _closed = true;
        }
        foreach (Processor p in _processors)
        {
            p.Close();
        }
    }

    internal void Wait() => _wg.Wait();

    /// <summary>Parses pkt and queues it on its endpoint's processor (queuePacket).</summary>
    internal void QueuePacket(ITransportEndpoint stackEP, TransportEndpointID id, IClock clock, PacketBuffer pkt)
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
        }

        var ep = (Endpoint)stackEP;
        Segment? s = Segment.NewIncomingSegment(id, clock, pkt);
        if (s is null)
        {
            ep.Stack.StatsValue.TCP.InvalidSegmentsReceived.Increment();
            ep.StatsValue.ReceiveErrors.Base.MalformedPacketsReceived.Increment();
            return;
        }
        try
        {
            if (!s.CsumValid)
            {
                ep.Stack.StatsValue.TCP.ChecksumErrors.Increment();
                ep.StatsValue.ReceiveErrors.ChecksumErrors.Increment();
                return;
            }

            ep.Stack.StatsValue.TCP.ValidSegmentsReceived.Increment();
            ep.StatsValue.SegmentsReceived.Increment();
            if ((s.Flags & H.TCPFlagRst).Value != 0)
            {
                ep.Stack.StatsValue.TCP.ResetsReceived.Increment();
            }

            if (!ep.EnqueueSegment(s))
            {
                return;
            }

            // A user holding the endpoint handles the queue when it unlocks.
            if (!ep.IsOwnedByUser())
            {
                if (!DeferToDelivery(ep, id))
                {
                    SelectProcessor(id).QueueEndpoint(ep);
                }
            }
        }
        finally
        {
            s.DecRef();
        }
    }

    internal Processor SelectProcessor(TransportEndpointID id) => _processors[Hash(id) % (uint)_processors.Length];

    // Endpoints with segments that a loopback delivery on this thread
    // queued, processed when the delivery ends (InlineDelivery). The port
    // does this instead of waking a processor thread; the segments go
    // through the same ProcessEndpoint, in the same order.
    [ThreadStatic]
    private static List<(Endpoint Ep, TransportEndpointID Id)>? t_deferred;

    // The most endpoints one delivery processes itself; later ones go to
    // their processors, so two endpoints cannot keep a thread busy.
    private const int MaxInlinePerDelivery = 64;

    [ThreadStatic]
    private static int t_inlineCount;

    private InlineWork? _inlineWork;

    private bool DeferToDelivery(Endpoint ep, TransportEndpointID id)
    {
        if (!InlineDelivery.Active || t_inlineCount >= MaxInlinePerDelivery)
        {
            return false;
        }
        lock (_mu)
        {
            if (_paused || _closed)
            {
                return false;
            }
        }
        if (!InlineDelivery.Defer(_inlineWork ??= new InlineWork(this)))
        {
            return false;
        }
        (t_deferred ??= new List<(Endpoint, TransportEndpointID)>(4)).Add((ep, id));
        return true;
    }

    [ThreadStatic]
    private static bool t_releasing;

    /// <summary>
    /// Processes the segments that queued while a user held ep, on the
    /// releasing thread; UnlockUser calls it after it unlocks ep. Inside a
    /// loopback delivery the endpoint joins the delivery's deferred work.
    /// Returns false when the caller must hand ep to its processor: the
    /// dispatcher is paused or closed, the endpoint is closing, or the
    /// thread is already processing a released endpoint.
    /// </summary>
    /// <remarks>
    /// Go wakes the processor goroutine, which costs a few hundred
    /// nanoseconds; a processor here is a thread, and its wakeup costs a
    /// host context switch. The segments go through the same
    /// ProcessEndpoint, in queue order; the endpoint reaches its processor
    /// when a TryLock fails or segments remain.
    /// </remarks>
    internal bool ProcessOnRelease(Endpoint ep, TransportEndpointID id)
    {
        if (InlineDelivery.Active)
        {
            return DeferToDelivery(ep, id);
        }
        // A closing endpoint's segments go to a new endpoint or draw a
        // reset; that stays on the processor.
        TcpState state = ep.EndpointState();
        if (t_releasing || state == TcpState.StateError || state == TcpState.StateClose)
        {
            return false;
        }
        lock (_mu)
        {
            if (_paused || _closed)
            {
                return false;
            }
        }
        t_releasing = true;
        // Processing may send on loopback; the peer's segments then run at
        // the end of that delivery, as with any other loopback send.
        try
        {
            bool acquired = ProcessEndpoint(ep);
            if ((!acquired || !ep.SegmentQueue.Empty()) && !ep.IsOwnedByUser())
            {
                SelectProcessor(id).QueueEndpoint(ep);
            }
        }
        finally
        {
            t_releasing = false;
        }
        return true;
    }

    private sealed class InlineWork(Dispatcher d) : IInlineWork
    {
        public void RunDeferred()
        {
            List<(Endpoint Ep, TransportEndpointID Id)>? list = t_deferred;
            if (list is null)
            {
                return;
            }
            try
            {
                // Processing may defer more endpoints; they join the list.
                for (int i = 0; i < list.Count; i++)
                {
                    (Endpoint ep, TransportEndpointID id) = list[i];
                    t_inlineCount++;
                    if (ep.SegmentQueue.Empty())
                    {
                        continue;
                    }
                    bool paused;
                    lock (d._mu)
                    {
                        paused = d._paused;
                    }
                    // A paused dispatcher's processors pick the endpoint up
                    // when it resumes.
                    bool acquired = !paused && ProcessEndpoint(ep);
                    if ((!acquired || !ep.SegmentQueue.Empty()) && !ep.IsOwnedByUser())
                    {
                        d.SelectProcessor(id).QueueEndpoint(ep);
                    }
                }
            }
            finally
            {
                list.Clear();
                t_inlineCount = 0;
            }
        }
    }

    /// <summary>Stops every processor once its queue drains (pause).</summary>
    internal void Pause()
    {
        lock (_mu)
        {
            _paused = true;
        }
        foreach (Processor p in _processors)
        {
            p.PauseAndWait();
        }
    }

    internal void Resume()
    {
        lock (_mu)
        {
            if (!_paused)
            {
                return;
            }
            _paused = false;
        }
        foreach (Processor p in _processors)
        {
            p.Resume();
        }
    }

    /// <summary>
    /// Pauses until every processor is idle with an empty queue, then resumes.
    /// A processor that paused early may get work from a later one, so this
    /// repeats until a pass finds all queues empty. Tests use it as a barrier.
    /// </summary>
    internal void Quiesce()
    {
        while (true)
        {
            Pause();
            bool empty = true;
            foreach (Processor p in _processors)
            {
                empty &= p.EpQ.Empty();
            }
            Resume();
            if (empty)
            {
                return;
            }
        }
    }

    // jenkinsHasher.hash.
    private uint Hash(TransportEndpointID id)
    {
        Span<byte> payload = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16LittleEndian(payload, id.LocalPort);
        BinaryPrimitives.WriteUInt16LittleEndian(payload[2..], id.RemotePort);
        var h = new Sum32(_hasherSeed);
        h.Write(payload);
        h.Write(id.LocalAddress.AsSlice());
        h.Write(id.RemoteAddress.AsSlice());
        return h.Hash();
    }

    /// <summary>Hands an accepted endpoint to its listener's accept queue (deliverAccepted).</summary>
    private static bool DeliverAccepted(Endpoint ep)
    {
        Endpoint lEP = ep.Hsk!.ListenEP!;
        lEP.AcceptMu.Enter();

        // The listener may have closed; it then drops the endpoint.
        lEP.AcceptQueueValue.PendingEndpoints?.Remove(ep);
        if (lEP.AcceptQueueValue.Capacity == 0)
        {
            lEP.AcceptMu.Exit();
            return false;
        }

        lEP.AcceptQueueValue.Endpoints.AddLast(ep);
        lEP.AcceptMu.Exit();
        lEP.WaiterQueue.Notify(EventMask.ReadableEvents);
        return true;
    }

    private static void HandleConnecting(Endpoint ep)
    {
        if (!ep.EndpointState().Connecting())
        {
            ep.Mu.Unlock();
            return;
        }
        Error? err = ep.Hsk!.ProcessSegments();
        if (err is not null)
        {
            // The endpoint failed the handshake.
            if (ep.Hsk.ListenEP is { } lEP)
            {
                lock (lEP.AcceptMu)
                {
                    lEP.AcceptQueueValue.PendingEndpoints?.Remove(ep);
                }
            }
            ep.HandshakeFailed(err);
            Cleanup(ep);
            return;
        }

        if (ep.EndpointState() == TcpState.StateEstablished && ep.Hsk.ListenEP is not null)
        {
            ep.IsConnectNotified = true;
            ep.Stack.StatsValue.TCP.PassiveConnectionOpenings.Increment();
            if (!DeliverAccepted(ep))
            {
                ep.ResetConnectionLocked(ErrConnectionAborted.Instance);
                Cleanup(ep);
                return;
            }
        }
        ep.Mu.Unlock();

        static void Cleanup(Endpoint ep)
        {
            ep.Mu.Unlock();
            ep.DrainClosingSegmentQueue();
            ep.WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
        }
    }

    private static void HandleConnected(Endpoint ep)
    {
        if (!ep.EndpointState().Connected())
        {
            ep.Mu.Unlock();
            return;
        }

        Error? err = ep.HandleSegmentsLocked();
        if (err is not null)
        {
            ep.ResetConnectionLocked(err);
        }
        if (err is not null || ep.EndpointState() == TcpState.StateClose)
        {
            ep.Mu.Unlock();
            ep.DrainClosingSegmentQueue();
            ep.WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            return;
        }
        if (ep.EndpointState() == TcpState.StateTimeWait)
        {
            StartTimeWait(ep);
        }
        ep.Mu.Unlock();
    }

    private static void StartTimeWait(Endpoint ep)
    {
        // The FIN-WAIT-2 timer is no longer needed.
        ep.FinWait2Timer?.Stop();

        // Wake readers and writers, as Linux does on entering TIME-WAIT.
        ep.WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);

        Time.Duration timeWaitDuration = ep.GetTimeWaitDuration();
        ep.TimeWaitTimer = ep.Stack.Clock().AfterFunc(timeWaitDuration, ep.TimeWaitTimerExpired);
    }

    private static void HandleTimeWait(Endpoint ep)
    {
        if (ep.EndpointState() != TcpState.StateTimeWait)
        {
            ep.Mu.Unlock();
            return;
        }

        bool extendTimeWait = ep.HandleTimeWaitSegments(out Action? reuseTW);
        if (reuseTW is not null)
        {
            ep.TransitionToStateCloseLocked();
            ep.Mu.Unlock();
            ep.DrainClosingSegmentQueue();
            ep.WaiterQueue.Notify(EventMask.EventHUp | EventMask.EventErr | EventMask.ReadableEvents | EventMask.WritableEvents);
            reuseTW();
            return;
        }
        if (extendTimeWait)
        {
            ep.TimeWaitTimer!.Reset(ep.GetTimeWaitDuration());
        }
        ep.Mu.Unlock();
    }

    private static void HandleListen(Endpoint ep)
    {
        try
        {
            if (ep.EndpointState() != TcpState.StateListen)
            {
                return;
            }
            for (int i = 0; i < Tcp.MaxSegmentsPerWake; i++)
            {
                Segment? s = ep.SegmentQueue.Dequeue();
                if (s is null)
                {
                    break;
                }
                ep.HandleListenSegment(ep.ListenCtx!, s);
                s.DecRef();
            }
        }
        finally
        {
            ep.Mu.Unlock();
        }
    }

    /// <summary>Handles the queued segments of ep; false means its lock was busy (processEndpoint).</summary>
    internal static bool ProcessEndpoint(Endpoint ep)
    {
        TcpState state = ep.EndpointState();
        if (state == TcpState.StateError || state == TcpState.StateClose)
        {
            // Hand the segments to a new endpoint for the tuple, or reset them.
            ep.Mu.Lock();
            TcpState st = ep.EndpointState();
            if (st == TcpState.StateError || st == TcpState.StateClose)
            {
                ep.DrainClosingSegmentQueue();
            }
            ep.Mu.Unlock();
            return true;
        }

        if (!ep.TryLock())
        {
            return false;
        }

        if (state.Connecting())
        {
            HandleConnecting(ep);
        }
        else if (state.Connected() && state != TcpState.StateTimeWait)
        {
            HandleConnected(ep);
        }
        else if (state == TcpState.StateTimeWait)
        {
            HandleTimeWait(ep);
        }
        else if (state == TcpState.StateListen)
        {
            HandleListen(ep);
        }
        else
        {
            throw new InvalidOperationException($"unexpected tcp state in processor: {state.String()}");
        }
        return true;
    }
}
