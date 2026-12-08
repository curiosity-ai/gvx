// Ports internal/gvxshim control.go (the attach, stop, and reply barrier
// state), the response frame observer of replybarrier.go, and the bounded
// log writer of log_common.go.

using System.Buffers.Binary;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>The shim's lifecycle state (Go: controlState).</summary>
public sealed class ControlState
{
    private readonly object _mu = new();
    private readonly Func<DateTime> _now;
    private readonly DateTime _handoffDeadline;
    private readonly TimeSpan _drainTimeout;
    private DateTime _drainDeadline;
    private bool _attached;
    private bool _stopping;
    private bool _sealed;
    private ulong _replies;
    private readonly ManualResetEventSlim _attachCh = new();
    private readonly CancellationTokenSource _stopCh = new();

    /// <summary>newControlState. The clock defaults to DateTime.UtcNow.</summary>
    public ControlState(DateTime handoffDeadline, TimeSpan drainTimeout, Func<DateTime>? now = null)
    {
        if (drainTimeout <= TimeSpan.Zero)
        {
            throw new InvalidOperationException("nonpositive shim drain timeout");
        }
        _handoffDeadline = handoffDeadline;
        _drainTimeout = drainTimeout;
        _now = now ?? (static () => DateTime.UtcNow);
    }

    private void StopLocked()
    {
        if (_stopping)
        {
            return;
        }
        _stopping = true;
        _drainDeadline = _now() + _drainTimeout;
        _stopCh.Cancel();
        Monitor.PulseAll(_mu);
    }

    private RunscException? AttachLocked()
    {
        if (_stopping)
        {
            return ShimErrors.Wrap(ShimErrors.Stopping);
        }
        if (_attached)
        {
            return null;
        }
        if (!(_now() < _handoffDeadline))
        {
            StopLocked();
            return ShimErrors.Wrap(ShimErrors.HandoffExpired);
        }
        _attached = true;
        _attachCh.Set();
        return null;
    }

    /// <summary>Attach marks the handoff complete. Throws once stopping or after the deadline.</summary>
    public void Attach()
    {
        lock (_mu)
        {
            if (AttachLocked() is { } e)
            {
                throw e;
            }
        }
    }

    /// <summary>Set once attached.</summary>
    public WaitHandle Attached => _attachCh.WaitHandle;

    public bool IsAttached => _attachCh.IsSet;

    /// <summary>Canceled once a stop is requested.</summary>
    public CancellationToken StopRequested => _stopCh.Token;

    public bool Stopping
    {
        get
        {
            lock (_mu)
            {
                return _stopping;
            }
        }
    }

    /// <summary>The drain deadline and whether stopping started.</summary>
    public (DateTime Deadline, bool Stopping) DrainDeadline()
    {
        lock (_mu)
        {
            return (_drainDeadline, _stopping);
        }
    }

    public void RequestStop()
    {
        lock (_mu)
        {
            StopLocked();
        }
    }

    /// <summary>BeginRPCStop registers one reply obligation and starts stopping.</summary>
    public void BeginRPCStop()
    {
        lock (_mu)
        {
            if (_sealed)
            {
                throw ShimErrors.Wrap(ShimErrors.Stopping);
            }
            if (!_stopping && AttachLocked() is { } e)
            {
                throw e;
            }
            _replies++;
            StopLocked();
            Monitor.PulseAll(_mu);
        }
    }

    /// <summary>ReplyWritten discharges one reply obligation.</summary>
    public RunscException? ReplyWritten()
    {
        lock (_mu)
        {
            if (_replies == 0)
            {
                return ShimErrors.Wrap(ShimErrors.ReplyUnregistered);
            }
            _replies--;
            Monitor.PulseAll(_mu);
            return null;
        }
    }

    /// <summary>WaitAndSeal waits for every reply, then refuses new ones. False when ct ends first.</summary>
    public bool WaitAndSeal(CancellationToken ct)
    {
        lock (_mu)
        {
            while (_replies != 0)
            {
                if (ct.IsCancellationRequested)
                {
                    return false;
                }
                CancellationTokenRegistration reg = ct.UnsafeRegister(static o =>
                {
                    lock (o!)
                    {
                        Monitor.PulseAll(o);
                    }
                }, _mu);
                try
                {
                    Monitor.Wait(_mu);
                }
                finally
                {
                    reg.Unregister();
                }
            }
            _sealed = true;
            return true;
        }
    }

    /// <summary>expireHandoff stops an unattached shim after the deadline.</summary>
    public void ExpireHandoff()
    {
        lock (_mu)
        {
            if (!_attached && !(_now() < _handoffDeadline))
            {
                StopLocked();
            }
        }
    }

    public bool Sealed
    {
        get
        {
            lock (_mu)
            {
                return _sealed;
            }
        }
    }
}

/// <summary>
/// Parses the ttRPC frames a task connection writes and reports each
/// successful empty-bodied response to the reply barrier
/// (Go: taskConnection.observe).
/// </summary>
public sealed class TaskFrameObserver(ControlState state)
{
    private readonly byte[] _header = new byte[10];
    private int _headerBytes;
    private uint _bodyBytes;
    private RunscException? _frameErr;

    /// <summary>Observes written bytes; returns the sticky frame error, or null.</summary>
    public RunscException? Observe(ReadOnlySpan<byte> p)
    {
        if (_frameErr is not null)
        {
            return _frameErr;
        }
        while (p.Length > 0)
        {
            if (_bodyBytes > 0)
            {
                uint n = Math.Min((uint)p.Length, _bodyBytes);
                p = p[(int)n..];
                _bodyBytes -= n;
                continue;
            }
            int c = Math.Min(p.Length, _header.Length - _headerBytes);
            p[..c].CopyTo(_header.AsSpan(_headerBytes));
            _headerBytes += c;
            p = p[c..];
            if (_headerBytes < _header.Length)
            {
                continue;
            }
            uint length = BinaryPrimitives.ReadUInt32BigEndian(_header);
            if (length > 4 << 20 || _header[8] != 0x02 || _header[9] != 0)
            {
                _frameErr = ShimErrors.Wrap(ShimErrors.InvalidTaskFrame);
                return _frameErr;
            }
            _headerBytes = 0;
            _bodyBytes = length;
            if (length != 0)
            {
                continue;
            }
            // Error responses may echo invalid stream IDs, but successful calls cannot.
            if ((BinaryPrimitives.ReadUInt32BigEndian(_header.AsSpan(4)) & 1) == 0)
            {
                _frameErr = ShimErrors.Wrap(ShimErrors.InvalidTaskFrame);
                return _frameErr;
            }
            if (state.ReplyWritten() is { } e)
            {
                _frameErr = e;
                return e;
            }
        }
        return null;
    }
}

/// <summary>A log sink (Go: logSink).</summary>
public interface ILogSink
{
    int Write(ReadOnlySpan<byte> data);

    void Close();
}

/// <summary>
/// A writer that queues at most 64 records of at most 4096 bytes for one
/// worker thread (Go: boundedLog).
/// </summary>
public sealed class BoundedLog
{
    private readonly object _mu = new();
    private readonly Queue<byte[]> _queue = new();
    private readonly ILogSink _sink;
    private readonly CancellationTokenSource _cts;
    private readonly Thread _worker;
    private bool _closed;
    private Exception? _err;
    private int _sinkClosed;

    /// <summary>startBoundedLog: the worker stops when ct ends or Close runs.</summary>
    public BoundedLog(CancellationToken ct, ILogSink sink)
    {
        _sink = sink;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _cts.Token.UnsafeRegister(static o =>
        {
            var l = (BoundedLog)o!;
            lock (l._mu)
            {
                l._closed = true;
                Monitor.PulseAll(l._mu);
            }
            l.CloseSink();
        }, this);
        _worker = new Thread(Run) { IsBackground = true, Name = "gvxshim-log" };
        _worker.Start();
    }

    private void CloseSink()
    {
        if (Interlocked.Exchange(ref _sinkClosed, 1) == 0)
        {
            _sink.Close();
        }
    }

    private void Run()
    {
        try
        {
            while (true)
            {
                byte[] record;
                lock (_mu)
                {
                    while (_queue.Count == 0 && !_cts.IsCancellationRequested)
                    {
                        Monitor.Wait(_mu);
                    }
                    if (_cts.IsCancellationRequested)
                    {
                        return;
                    }
                    record = _queue.Dequeue();
                }
                try
                {
                    _sink.Write(record);
                }
                catch (Exception e) when (e is IOException or RunscException or ObjectDisposedException)
                {
                    if (!_cts.IsCancellationRequested)
                    {
                        lock (_mu)
                        {
                            _err = ShimErrors.Join(_err, e);
                        }
                    }
                }
            }
        }
        finally
        {
            CloseSink();
        }
    }

    /// <summary>Write queues a copy of data. Throws for oversize records, a full queue, or a closed log.</summary>
    public int Write(ReadOnlySpan<byte> data)
    {
        if (data.Length > 4096)
        {
            throw ShimErrors.Wrap(ShimErrors.LogRecordTooLarge);
        }
        lock (_mu)
        {
            if (_closed)
            {
                throw ShimErrors.Wrap(ShimErrors.Closed);
            }
            if (_err is not null)
            {
                throw new RunscException(_err.Message, _err);
            }
            if (_queue.Count == 64)
            {
                throw ShimErrors.Wrap(ShimErrors.LogQueueFull);
            }
            _queue.Enqueue(data.ToArray());
            Monitor.PulseAll(_mu);
            return data.Length;
        }
    }

    /// <summary>close: stops the worker and returns the joined sink, write, and context errors.</summary>
    public Exception? Close(CancellationToken ct)
    {
        lock (_mu)
        {
            _closed = true;
        }
        _cts.Cancel();
        lock (_mu)
        {
            Monitor.PulseAll(_mu);
        }
        Exception? closeErr = null;
        try
        {
            CloseSink();
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            closeErr = e;
        }
        _worker.Join();
        lock (_mu)
        {
            return ShimErrors.Join(closeErr, _err, ct.IsCancellationRequested ? new RunscException("context canceled") : null);
        }
    }
}
