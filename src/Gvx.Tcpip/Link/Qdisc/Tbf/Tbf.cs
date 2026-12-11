// Port of pkg/tcpip/link/qdisc/tbf/tbf.go.
//
// The dispatcher runs on a dedicated background thread, as Go runs a
// goroutine, and Close joins it as Go waits on its WaitGroup. Tests create
// the discipline without the thread and run the dispatcher steps themselves
// between operations (Drain).

using System.Threading;
using Gvx.Sleep;
using Gvx.Tcpip.Stack;
using Gvx.Time;

namespace Gvx.Tcpip.Link.Qdisc.Tbf;

/// <summary>A single-rate token bucket filter (tbf.discipline).</summary>
internal sealed class Discipline : IQueueingDiscipline
{
    private const int QDiscClosed = 1;

    // Immutable configuration.
    private readonly ILinkWriter _lower;
    private readonly IClock _clock;
    private readonly ulong _rate;
    private readonly uint _burst;
    private readonly long _buffer;

    private readonly Thread? _thread;
    private int _closed;
    private bool _stopped;

    private readonly Waker _newPacketWaker = new();
    private readonly Waker _tokenWaker = new();
    private readonly Waker _closeWaker = new();
    private readonly Action _assertToken;
    private readonly Sleeper _sleeper = new();

    private readonly Lock _mu = new();
    private PacketBufferCircularList _queue;

    // Dispatcher state, used only by the dispatcher.
    private long _tokens;
    private MonotonicTime _timeCheckpoint;
    private ITimer? _watchdog;
    private PacketBufferList _batch;

    internal Discipline(ILinkWriter lower, IClock clock, ulong rate, uint burst, long buffer, uint queueLen, bool startThread)
    {
        _lower = lower;
        _clock = clock;
        _rate = rate;
        _burst = burst;
        _buffer = buffer;
        _tokens = buffer;
        _timeCheckpoint = clock.NowMonotonic();
        _assertToken = _tokenWaker.Assert;
        _queue.Init(queueLen);
        _sleeper.AddWaker(_newPacketWaker);
        _sleeper.AddWaker(_tokenWaker);
        _sleeper.AddWaker(_closeWaker);
        if (startThread)
        {
            _thread = new Thread(DispatchLoop) { IsBackground = true, Name = "tbf-qdisc" };
            _thread.Start();
        }
    }

    private void DispatchLoop()
    {
        try
        {
            while (Step(_sleeper.Fetch(true)))
            {
            }
        }
        finally
        {
            _sleeper.Done();
        }
    }

    /// <summary>
    /// Runs the dispatcher for every pending wakeup without blocking, as the
    /// dispatch thread would before it sleeps again. Only for discipline
    /// instances created without a thread.
    /// </summary>
    internal void Drain()
    {
        while (!_stopped && _sleeper.Fetch(false) is { } w)
        {
            _stopped = !Step(w);
        }
    }

    /// <summary>Handles one wakeup; returns false after close (one dispatchLoop iteration).</summary>
    private bool Step(Waker? w)
    {
        if (w == _closeWaker)
        {
            _watchdog?.Stop();
            lock (_mu)
            {
                for (PacketBuffer? p = _queue.RemoveFront(); p is not null; p = _queue.RemoveFront())
                {
                    p.DecRef();
                }
                _queue.DecRef();
            }
            return false;
        }
        if (w != _newPacketWaker && w != _tokenWaker)
        {
            throw new InvalidOperationException("unknown waker");
        }

        _mu.Enter();
        for (PacketBuffer? pkt = _queue.PeekFront(); pkt is not null; pkt = _queue.PeekFront())
        {
            int pktLen = pkt.Size();
            MonotonicTime now = _clock.NowMonotonic();
            long toks = Math.Min(now.Sub(_timeCheckpoint).Nanoseconds(), _buffer);
            toks += _tokens;
            if (toks > _buffer)
            {
                toks = _buffer;
            }
            toks -= (long)Tbf.Len2TimeNS(_rate, (uint)pktLen);
            if (toks < 0)
            {
                // -toks is the deficit: how long until enough tokens accumulate.
                _watchdog?.Stop();
                _watchdog = _clock.AfterFunc(new Duration(-toks), _assertToken);
                break;
            }
            _queue.RemoveFront();
            _timeCheckpoint = now;
            _tokens = toks;
            _batch.PushBack(pkt);

            if (_batch.Len() < Tbf.BatchSize && !_queue.IsEmpty())
            {
                continue;
            }
            _mu.Exit();
            WriteBatch();
            _mu.Enter();
        }
        if (_batch.Len() > 0)
        {
            _mu.Exit();
            WriteBatch();
            _mu.Enter();
        }
        _mu.Exit();
        return true;
    }

    private void WriteBatch()
    {
        _ = _lower.WritePackets(_batch, out _);
        _batch.Reset();
    }

    /// <summary>Queues a packet, or reports why it cannot (WritePacket).</summary>
    public Error? WritePacket(PacketBuffer pkt)
    {
        if (Volatile.Read(ref _closed) == QDiscClosed)
        {
            return ErrClosedForSend.Instance;
        }
        if ((uint)pkt.Size() > _burst)
        {
            // New's GSO check makes oversize packets impossible when burst
            // is at least the expected packet size.
            return ErrMessageTooLong.Instance;
        }
        bool haveSpace;
        lock (_mu)
        {
            if (Volatile.Read(ref _closed) == QDiscClosed)
            {
                return ErrClosedForSend.Instance;
            }
            haveSpace = _queue.HasSpace();
            if (haveSpace)
            {
                _queue.PushBack(pkt.IncRef());
            }
        }
        if (!haveSpace)
        {
            return ErrNoBufferSpace.Instance;
        }
        _newPacketWaker.Assert();
        return null;
    }

    /// <summary>Stops the dispatcher after it drops the queued packets (Close).</summary>
    public void Close()
    {
        Volatile.Write(ref _closed, QDiscClosed);
        _closeWaker.Assert();
        _thread?.Join();
    }
}

/// <summary>Functions and constants of package tbf.</summary>
public static class Tbf
{
    /// <summary>
    /// The largest batch written to the lower endpoint at once (BatchSize): a
    /// 65 KB TCP segment splits into 46 segments of 1420 bytes and one of 216.
    /// </summary>
    public const int BatchSize = 47;

    /// <summary>
    /// Returns the nanoseconds needed to send len bytes at rate bytes per
    /// second (len2TimeNS).
    /// </summary>
    internal static ulong Len2TimeNS(ulong rate, uint len) => (ulong)len * 1_000_000_000UL / rate;

    /// <summary>
    /// Creates a token bucket filter that limits lower to rate bytes per
    /// second with bursts of up to burst bytes, queueing up to queueLen
    /// packets (New). Errors throw ArgumentException with Go's text.
    /// </summary>
    public static IQueueingDiscipline New(ILinkEndpoint lower, IClock clock, ulong rate, uint burst, uint queueLen) =>
        Create(lower, clock, rate, burst, queueLen, startThread: true);

    /// <summary>New, optionally without the dispatch thread (tests call Discipline.Drain).</summary>
    internal static Discipline Create(ILinkEndpoint lower, IClock clock, ulong rate, uint burst, uint queueLen, bool startThread)
    {
        if (rate == 0)
        {
            throw new ArgumentException("qdisc=tbf requires setting qdisc-tbf-rate");
        }
        if (burst == 0)
        {
            throw new ArgumentException("qdisc=tbf requires setting qdisc-tbf-burst");
        }
        if (lower is IGSOEndpoint gsoEP)
        {
            // A HostGSOSupported endpoint takes GSO super-packets of up to
            // GSOMaxSize+MaxHeaderLength bytes, so the bucket must hold one.
            uint maxGSOPktLen = gsoEP.GSOMaxSize() + lower.MaxHeaderLength();
            if (gsoEP.SupportedGSO() == SupportedGSO.HostGSOSupported && burst < maxGSOPktLen)
            {
                throw new ArgumentException(
                    $"burst ({burst} bytes) is smaller than link's max GSO packet size ({maxGSOPktLen} bytes); either increase burst or disable host GSO via --gso=false");
            }
        }
        uint maxPktLen = lower.MTU() + lower.MaxHeaderLength();
        if (burst < maxPktLen)
        {
            throw new ArgumentException($"burst ({burst} bytes) is smaller than max packet length ({maxPktLen} bytes)");
        }
        long buffer = (long)Len2TimeNS(rate, burst);
        if (buffer == 0)
        {
            throw new ArgumentException(
                $"rate ({rate} bytes/sec) is too high relative to burst ({burst} bytes); reduce qdisc-tbf-rate or increase qdisc-tbf-burst");
        }
        return new Discipline(lower, clock, rate, burst, buffer, queueLen, startThread);
    }
}
