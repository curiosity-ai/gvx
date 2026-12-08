// Ports the stop server of internal/gvxshim/stop.go: a local endpoint that
// stops the instance when a peer presents the 32-byte generation token.

using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>
/// A socket with a deadline that another thread may move, as Go's
/// SetDeadline does: blocking calls wait in slices and recheck it.
/// </summary>
public sealed class DeadlineSocket(Socket socket)
{
    private long _deadline = long.MaxValue;

    /// <summary>The socket.</summary>
    public Socket Socket { get; } = socket;

    /// <summary>Sets the deadline as a Stopwatch timestamp (Go: SetDeadline).</summary>
    public void SetDeadline(long timestamp) => Volatile.Write(ref _deadline, timestamp);

    /// <summary>The deadline as a Stopwatch timestamp.</summary>
    public long Deadline => Volatile.Read(ref _deadline);

    /// <summary>A Stopwatch timestamp for a wall-clock deadline.</summary>
    public static long Timestamp(DateTime deadline) =>
        Stopwatch.GetTimestamp() + (long)((deadline - DateTime.UtcNow).TotalSeconds * Stopwatch.Frequency);

    private void Wait(SelectMode mode, string op)
    {
        while (true)
        {
            long dl = Deadline;
            TimeSpan left = dl == long.MaxValue ? TimeSpan.FromMilliseconds(50) : Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), dl);
            if (left <= TimeSpan.Zero)
            {
                throw new RunscException($"{op} unix: i/o timeout");
            }
            int us = (int)Math.Min(left.TotalMicroseconds, 50_000);
            if (Socket.Poll(Math.Max(us, 1), mode))
            {
                return;
            }
        }
    }

    /// <summary>Reads into p; 0 at end of file.</summary>
    public int Read(Span<byte> p)
    {
        Wait(SelectMode.SelectRead, "read");
        return Socket.Receive(p);
    }

    /// <summary>io.ReadFull.</summary>
    public void ReadFull(Span<byte> p)
    {
        int got = 0;
        while (got < p.Length)
        {
            int n = Read(p[got..]);
            if (n <= 0)
            {
                throw new RunscException(got == 0 ? "EOF" : "unexpected EOF");
            }
            got += n;
        }
    }

    /// <summary>Writes all of p.</summary>
    public void Write(ReadOnlySpan<byte> p)
    {
        while (!p.IsEmpty)
        {
            Wait(SelectMode.SelectWrite, "write");
            p = p[Socket.Send(p)..];
        }
    }

    /// <summary>Closes the socket.</summary>
    public void Close() => ShimSockets.CloseSocket(Socket);
}

/// <summary>The stop endpoint server (Go: stopServer).</summary>
public sealed class StopServer
{
    private readonly OwnerListener _listener;
    private readonly ControlState _state;
    private readonly TimeSpan _timeout;
    private readonly byte[] _token;
    private readonly object _mu = new();
    private readonly Dictionary<DeadlineSocket, long> _connections = [];
    private readonly ManualResetEventSlim _accepted = new();
    private readonly ManualResetEventSlim _draining = new();
    private int _workers;

    /// <summary>The time the accept loop gets to return after the drain deadline.</summary>
    internal TimeSpan ExitGrace = ShimLifecycle.ListenerExitGrace;

    /// <summary>Go: newStopServer. Starts the accept and drain threads.</summary>
    public StopServer(OwnerListener listener, ControlState state, byte[] token, TimeSpan timeout)
    {
        _listener = listener;
        _state = state;
        _token = token;
        _timeout = timeout;
        new Thread(AcceptLoop) { IsBackground = true, Name = "gvxshim-stop-accept" }.Start();
        new Thread(() =>
        {
            try
            {
                _state.StopRequested.WaitHandle.WaitOne();
                _listener.Close();
                long deadline = DeadlineSocket.Timestamp(_state.DrainDeadline().Deadline);
                lock (_mu)
                {
                    foreach ((DeadlineSocket conn, long acceptedDeadline) in _connections)
                    {
                        if (deadline < acceptedDeadline)
                        {
                            conn.SetDeadline(deadline);
                        }
                    }
                }
            }
            finally
            {
                _draining.Set();
            }
        }) { IsBackground = true, Name = "gvxshim-stop-drain" }.Start();
    }

    private void AcceptLoop()
    {
        try
        {
            while (true)
            {
                Socket raw;
                try
                {
                    raw = _listener.AcceptSocket();
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException or RunscException)
                {
                    if (!_state.Stopping)
                    {
                        _state.RequestStop();
                    }
                    return;
                }
                var conn = new DeadlineSocket(raw);
                long deadline = Stopwatch.GetTimestamp() + (long)(_timeout.TotalSeconds * Stopwatch.Frequency);
                (DateTime drain, bool stopping) = _state.DrainDeadline();
                if (stopping && DeadlineSocket.Timestamp(drain) < deadline)
                {
                    deadline = DeadlineSocket.Timestamp(drain);
                }
                conn.SetDeadline(deadline);
                lock (_mu)
                {
                    if (_connections.Count >= 8)
                    {
                        conn.Close();
                        continue;
                    }
                    (drain, stopping) = _state.DrainDeadline();
                    if (stopping && DeadlineSocket.Timestamp(drain) < deadline)
                    {
                        deadline = DeadlineSocket.Timestamp(drain);
                        conn.SetDeadline(deadline);
                    }
                    _connections[conn] = deadline;
                    _workers++;
                }
                new Thread(() => Respond(conn)) { IsBackground = true, Name = "gvxshim-stop-conn" }.Start();
            }
        }
        finally
        {
            _accepted.Set();
        }
    }

    private void Respond(DeadlineSocket conn)
    {
        try
        {
            Span<byte> token = stackalloc byte[32];
            try
            {
                conn.ReadFull(token);
            }
            catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
            {
                return;
            }
            byte accepted = 0;
            if (CryptographicOperations.FixedTimeEquals(token, _token))
            {
                _state.RequestStop();
                accepted = 1;
            }
            try
            {
                conn.Write([accepted]);
            }
            catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
            {
            }
        }
        finally
        {
            conn.Close();
            lock (_mu)
            {
                _connections.Remove(conn);
                _workers--;
                Monitor.PulseAll(_mu);
            }
        }
    }

    /// <summary>Go: stopServer.close. Returns the joined errors, or null.</summary>
    public Exception? Close(ShimContext ctx)
    {
        _listener.Close();
        Exception? err = null;
        if (WaitHandle.WaitAny([_accepted.WaitHandle, ctx.Token.WaitHandle]) != 0 && !_accepted.IsSet)
        {
            // A listener that cannot close leaves the accept thread in Accept.
            if (!_accepted.Wait(ExitGrace))
            {
                err = ShimErrors.Wrap(ShimErrors.ListenerStuck);
            }
        }
        _draining.Wait();
        long deadline = ctx.DeadlineTimestamp;
        lock (_mu)
        {
            foreach ((DeadlineSocket conn, long acceptedDeadline) in _connections)
            {
                if (deadline < acceptedDeadline)
                {
                    conn.SetDeadline(deadline);
                }
            }
            while (_workers > 0)
            {
                if (ctx.Err() is not null)
                {
                    foreach (DeadlineSocket conn in _connections.Keys)
                    {
                        conn.Close();
                    }
                    while (_workers > 0)
                    {
                        Monitor.Wait(_mu);
                    }
                    return Defer.Combine(err, ctx.Err());
                }
                Monitor.Wait(_mu, 10);
            }
        }
        return err;
    }
}
