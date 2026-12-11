// Ports the task transport of internal/gvxshim/replybarrier.go: a listener
// whose connections report each successful shutdown response to the reply
// barrier and wait for the peer to close before they close.

using System.Diagnostics;
using System.Net.Sockets;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;

namespace Gvx.Internal.Gvxshim;

/// <summary>The task endpoint listener (Go: taskTransport).</summary>
public sealed class TaskTransport : IListener
{
    /// <summary>maxTaskConnections.</summary>
    public const int MaxTaskConnections = 32;

    /// <summary>peerCloseGrace: how long a connection that wrote waits for the peer to close.</summary>
    public static readonly TimeSpan PeerCloseGrace = TimeSpan.FromSeconds(1);

    /// <summary>The text of net.ErrClosed.</summary>
    public const string ErrClosedText = "use of closed network connection";

    private readonly IShimListener _listener;
    private readonly object _mu = new();
    private readonly HashSet<TaskConnection> _connections = [];
    private bool _listenerClosed;
    private bool _connectionsClosed;

    /// <summary>Go: newTaskTransport.</summary>
    public TaskTransport(IShimListener listener, ControlState state)
    {
        _listener = listener;
        State = state;
    }

    internal ControlState State { get; }

    /// <summary>The number of open connections.</summary>
    public int Open
    {
        get
        {
            lock (_mu)
            {
                return _connections.Count;
            }
        }
    }

    public IConnection Accept()
    {
        while (true)
        {
            ShimConn raw = _listener.AcceptConn();
            lock (_mu)
            {
                bool closed = _listenerClosed || _connectionsClosed;
                if (closed || _connections.Count >= MaxTaskConnections)
                {
                    raw.Close();
                    if (closed)
                    {
                        throw new ObjectDisposedException(null, ErrClosedText);
                    }
                    continue;
                }
                var conn = new TaskConnection(raw, this);
                _connections.Add(conn);
                return conn;
            }
        }
    }

    /// <summary>Go: taskTransport.Close.</summary>
    public void Close()
    {
        lock (_mu)
        {
            if (!_listenerClosed)
            {
                _listenerClosed = true;
                _listener.Close();
            }
        }
    }

    /// <summary>Go: CloseConnections. Aborts every open connection.</summary>
    public void CloseConnections()
    {
        TaskConnection[] connections;
        lock (_mu)
        {
            _connectionsClosed = true;
            connections = [.. _connections];
        }
        foreach (TaskConnection conn in connections)
        {
            conn.Abort();
        }
    }

    /// <summary>Go: AwaitConnections. Returns when every connection has closed or ctx ends.</summary>
    public void AwaitConnections(ShimContext ctx)
    {
        lock (_mu)
        {
            while (_connections.Count != 0 && ctx.Err() is null)
            {
                Monitor.Wait(_mu, 10);
            }
        }
    }

    internal void Remove(TaskConnection conn)
    {
        lock (_mu)
        {
            _connections.Remove(conn);
            Monitor.PulseAll(_mu);
        }
    }
}

/// <summary>A task connection (Go: taskConnection).</summary>
public sealed class TaskConnection : IConnection
{
    private readonly ShimConn _conn;
    private readonly TaskTransport _owner;
    private readonly TaskFrameObserver _observer;
    private readonly Lock _mu = new();
    private int _closed;
    private int _wrote;

    internal TaskConnection(ShimConn conn, TaskTransport owner)
    {
        _conn = conn;
        _owner = owner;
        _observer = new TaskFrameObserver(owner.State);
    }

    public int Read(Span<byte> p) => _conn.Receive(p);

    /// <summary>
    /// ttRPC owns one writer per connection. Parses only the bytes the
    /// transport accepted, and stops the instance on an invalid frame.
    /// </summary>
    public void Write(ReadOnlySpan<byte> p)
    {
        int n = 0;
        Exception? err = null;
        try
        {
            while (n < p.Length)
            {
                n += _conn.Send(p[n..]);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
        {
            err = e;
        }
        if (n > 0)
        {
            Volatile.Write(ref _wrote, 1);
        }
        RunscException? frameErr;
        lock (_mu)
        {
            frameErr = _observer.Observe(p[..n]);
        }
        if (frameErr is not null)
        {
            _owner.State.RequestStop();
            throw Defer.Combine(err, frameErr)!;
        }
        if (err is not null)
        {
            throw err;
        }
    }

    /// <summary>
    /// The ttRPC close path. A connection that wrote bytes stays open until
    /// the peer closes it or peerCloseGrace passes, so the peer reads the
    /// last response before it reads end of file.
    /// </summary>
    public void Close()
    {
        if (Volatile.Read(ref _wrote) != 0)
        {
            AwaitPeerClose();
        }
        Abort();
    }

    private void AwaitPeerClose()
    {
        long deadline = Stopwatch.GetTimestamp() + (long)(TaskTransport.PeerCloseGrace.TotalSeconds * Stopwatch.Frequency);
        byte[] discard = new byte[512];
        try
        {
            while (true)
            {
                TimeSpan left = Stopwatch.GetElapsedTime(Stopwatch.GetTimestamp(), deadline);
                if (left <= TimeSpan.Zero)
                {
                    return;
                }
                if (!_conn.Poll((int)Math.Max(1, left.TotalMicroseconds), SelectMode.SelectRead))
                {
                    return;
                }
                if (_conn.Receive(discard) <= 0)
                {
                    return;
                }
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
        {
        }
    }

    /// <summary>Closes the connection at once and interrupts a blocked Read or Write.</summary>
    public void Abort()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return;
        }
        // The raw close must interrupt writes without the parser lock.
        _conn.Close();
        _owner.Remove(this);
    }
}
