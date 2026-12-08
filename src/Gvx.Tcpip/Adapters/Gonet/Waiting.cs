// Blocking primitives for the port of pkg/tcpip/adapters/gonet/gonet.go:
// the deadline timer, a closable cancel channel, and a waker that stands in
// for waiter.NewChannelEntry plus a two-way select.

using System.Runtime.CompilerServices;
using Gvx.Time;
using Gvx.Waiter;

namespace Gvx.Tcpip.Adapters.Gonet;

/// <summary>
/// A channel that is only ever closed (Go: chan struct{} closed to
/// broadcast). Closing wakes every registered waker. Close is idempotent.
/// </summary>
internal sealed class CancelChannel
{
    private readonly Lock _mu = new();
    private volatile bool _closed;
    private Waker? _waker;
    private List<Waker>? _more;

    public bool IsClosed => _closed;

    public void Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            _waker?.Wake();
            if (_more is not null)
            {
                foreach (Waker w in _more)
                {
                    w.Wake();
                }
            }
        }
    }

    public void Register(Waker w)
    {
        lock (_mu)
        {
            if (_waker is null)
            {
                _waker = w;
            }
            else
            {
                (_more ??= []).Add(w);
            }
        }
    }

    public void Unregister(Waker w)
    {
        lock (_mu)
        {
            if (ReferenceEquals(_waker, w))
            {
                _waker = null;
            }
            else
            {
                _more?.Remove(w);
            }
        }
    }
}

/// <summary>
/// A waiter entry plus a wake event: the waiter.NewChannelEntry of Go's
/// gonet, waited on together with a cancel channel.
/// </summary>
internal sealed class Waker : IEventListener
{
    private const int WokeByNotify = 1;
    private const int WokeByCancel = 2;

    private readonly ManualResetEventSlim _ev = new(false);
    private int _notified;

    // The source that woke a parked Select first. Go's select hands a
    // parked goroutine to the first channel that becomes ready.
    private int _first;
    private volatile bool _parked;

    public Waker() => Entry = new Entry(this, 0);

    /// <summary>The waiter queue entry that notifies this waker.</summary>
    public Entry Entry { get; }

    public void NotifyEvent(EventMask mask)
    {
        Volatile.Write(ref _notified, 1);
        Interlocked.CompareExchange(ref _first, WokeByNotify, 0);
        _ev.Set();
    }

    public void Wake()
    {
        Interlocked.CompareExchange(ref _first, WokeByCancel, 0);
        _ev.Set();
    }

    /// <summary>Reports whether the owner thread sleeps with no pending wakeup (for tests).</summary>
    public bool IsParked => _parked && !_ev.IsSet;

    /// <summary>Drops a stale notification before the entry is reused.</summary>
    public void Clear()
    {
        Volatile.Write(ref _notified, 0);
        _ev.Reset();
    }

    /// <summary>
    /// Waits until cancel is closed or a notification arrives (Go: select on
    /// both). Returns true for a notification, which it consumes, and false
    /// for cancellation. If both are ready on entry, cancellation wins (Go
    /// picks at random); once parked, the first to arrive wins, as in Go.
    /// </summary>
    public bool Select(CancelChannel cancel)
    {
        if (cancel.IsClosed)
        {
            return false;
        }
        cancel.Register(this);
        try
        {
            while (true)
            {
                _ev.Reset();
                Volatile.Write(ref _first, 0);
                if (cancel.IsClosed)
                {
                    return false;
                }
                if (Interlocked.Exchange(ref _notified, 0) != 0)
                {
                    return true;
                }
                _parked = true;
                _ev.Wait();
                _parked = false;
                switch (Volatile.Read(ref _first))
                {
                    case WokeByNotify:
                        Volatile.Write(ref _notified, 0);
                        return true;
                    case WokeByCancel:
                        return false;
                }
            }
        }
        finally
        {
            _parked = false;
            cancel.Unregister(this);
        }
    }

    /// <summary>Waits for a notification or ct (Go: select on the entry channel and ctx.Done).</summary>
    public bool Select(CancellationToken ct)
    {
        using CancellationTokenRegistration reg = ct.CanBeCanceled ? ct.UnsafeRegister(static s => ((Waker)s!).Wake(), this) : default;
        while (true)
        {
            _ev.Reset();
            Volatile.Write(ref _first, 0);
            if (ct.IsCancellationRequested)
            {
                return false;
            }
            if (Interlocked.Exchange(ref _notified, 0) != 0)
            {
                return true;
            }
            _parked = true;
            _ev.Wait();
            _parked = false;
            switch (Volatile.Read(ref _first))
            {
                case WokeByNotify:
                    Volatile.Write(ref _notified, 0);
                    return true;
                case WokeByCancel:
                    return false;
            }
        }
    }
}

/// <summary>
/// Read and write deadlines (Go: deadlineTimer). Timers run on the stack's
/// clock, which is the wall clock for a standard stack.
/// </summary>
internal sealed class DeadlineTimer(IClock clock)
{
    private readonly Lock _mu = new();
    private ITimer? _readTimer;
    private CancelChannel _readCancelCh = new();
    private ITimer? _writeTimer;
    private CancelChannel _writeCancelCh = new();

    public CancelChannel ReadCancel()
    {
        lock (_mu)
        {
            return _readCancelCh;
        }
    }

    public CancelChannel WriteCancel()
    {
        lock (_mu)
        {
            return _writeCancelCh;
        }
    }

    // The shared logic for setting a deadline. Preconditions: _mu is held.
    private void SetDeadlineLocked(ref CancelChannel cancelCh, ref ITimer? timer, DateTime t)
    {
        if (timer is not null && !timer.Stop())
        {
            cancelCh = new CancelChannel();
        }

        // A channel closed by an already expired deadline is replaced. This
        // cannot race with the timer, which was handled above.
        if (cancelCh.IsClosed)
        {
            cancelCh = new CancelChannel();
        }

        // "A zero value for t means I/O operations will not time out."
        if (t == default)
        {
            timer = null;
            return;
        }

        Duration timeout = Until(t);
        if (timeout.Nanoseconds() <= 0)
        {
            cancelCh.Close();
            return;
        }

        // Stop reports whether the callback started, not whether it ended.
        // The callback closes the channel it captured, not a later one.
        CancelChannel ch = cancelCh;
        timer = clock.AfterFunc(timeout, ch.Close);
    }

    // time.Until(t) on the stack clock, saturating like Go's Duration.
    private Duration Until(DateTime t)
    {
        if (t.Kind == DateTimeKind.Local)
        {
            t = t.ToUniversalTime();
        }
        long ticks = t.Ticks - clock.Now().Ticks;
        if (ticks > long.MaxValue / 100)
        {
            return new Duration(long.MaxValue);
        }
        if (ticks < long.MinValue / 100)
        {
            return new Duration(long.MinValue);
        }
        return new Duration(ticks * 100);
    }

    public void SetReadDeadline(DateTime t)
    {
        lock (_mu)
        {
            SetDeadlineLocked(ref _readCancelCh, ref _readTimer, t);
        }
    }

    public void SetWriteDeadline(DateTime t)
    {
        lock (_mu)
        {
            SetDeadlineLocked(ref _writeCancelCh, ref _writeTimer, t);
        }
    }

    public void SetDeadline(DateTime t)
    {
        lock (_mu)
        {
            SetDeadlineLocked(ref _readCancelCh, ref _readTimer, t);
            SetDeadlineLocked(ref _writeCancelCh, ref _writeTimer, t);
        }
    }
}

/// <summary>A reusable writer over a Memory (Go: tcpip.SliceWriter, which Go allocates per read).</summary>
internal sealed class MemoryWriter : Gvx.Io.IWriter
{
    private Memory<byte> _rest;

    public void Reset(Memory<byte> m) => _rest = m;

    public Gvx.Errors.Errno Write(ReadOnlySpan<byte> b, out int n)
    {
        n = Math.Min(_rest.Length, b.Length);
        b[..n].CopyTo(_rest.Span);
        _rest = _rest[n..];
        return n != b.Length ? Gvx.Errors.GoErr.ShortWrite : Gvx.Errors.Errno.NOERRNO;
    }
}

/// <summary>A reusable payloader with bytes.Reader semantics (Go allocates a bytes.Reader per write).</summary>
internal sealed class MemoryPayloader : IPayloader
{
    private ReadOnlyMemory<byte> _rest;

    public void Reset(ReadOnlyMemory<byte> m) => _rest = m;

    public long Len() => _rest.Length;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Gvx.Errors.Errno Read(Span<byte> p, out int n)
    {
        if (_rest.IsEmpty)
        {
            n = 0;
            return Gvx.Errors.GoErr.EOF;
        }
        n = Math.Min(p.Length, _rest.Length);
        _rest.Span[..n].CopyTo(p);
        _rest = _rest[n..];
        return Gvx.Errors.Errno.NOERRNO;
    }
}
