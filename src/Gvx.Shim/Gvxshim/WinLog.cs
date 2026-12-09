// Ports internal/gvxshim/log_windows.go: the Windows log sink. containerd
// connects to the shim's protected log pipe; while one reader holds a
// connection, records go to it with a write deadline, and otherwise, or
// when a write to it fails, to diagnostics.log. The sink takes any
// IShimListener, so Linux tests drive it over a Unix socket as the oracle's
// shadow build does.

using System.Runtime.Versioning;
using Gvx.Runsc;

namespace Gvx.Internal.Gvxshim;

/// <summary>The Windows log sink (Go: windowsLogSink).</summary>
public sealed class WinLogSink : ILogSink
{
    private readonly Lock _mu = new();
    private readonly IShimListener _listener;
    private readonly FileStream _diagnostics;
    private readonly TimeSpan _timeout;
    private readonly ManualResetEventSlim _done = new();
    private readonly CountdownEvent _readers = new(1);
    private ShimConn? _connection;
    private bool _closed;
    private int _closeOnce;
    private Exception? _closeErr;

    /// <summary>Starts the accept thread over listener (Go: the sink of openLog).</summary>
    public WinLogSink(IShimListener listener, FileStream diagnostics, TimeSpan timeout)
    {
        _listener = listener;
        _diagnostics = diagnostics;
        _timeout = timeout;
        new Thread(AcceptLoop) { IsBackground = true, Name = "gvxshim-log-accept" }.Start();
    }

    /// <summary>Whether a reader holds the connection.</summary>
    internal bool Connected
    {
        get
        {
            lock (_mu)
            {
                return _connection is not null;
            }
        }
    }

    /// <summary>The name of the log pipe of an instance.</summary>
    public static string PipeAddress(InstanceIdentity id) => @"\\.\pipe\containerd-shim-" + id.Namespace + "-" + id.ID + "-log";

    /// <summary>Go: openLog (log_windows.go).</summary>
    [SupportedOSPlatform("windows")]
    public static LogOutput OpenLog(CancellationToken ct, HostPaths paths, OwnedEntry diagnostics, TimeSpan writeTimeout)
    {
        if (writeTimeout <= TimeSpan.Zero)
        {
            throw ShimErrors.Wrap(ShimErrors.UnsafeEntry);
        }
        GoFile file = UnixLogSink.OpenDiagnostics(paths, diagnostics);
        WinPipeListener listener;
        try
        {
            listener = WinShimPlatform.ListenProtectedPipe(PipeAddress(paths.Identity));
        }
        catch (Exception e) when (Defer.IsGoError(e))
        {
            throw ShimErrors.Join(e, Platform.CloseFile(file))!;
        }
        return new LogOutput(new BoundedLog(ct, new WinLogSink(listener, file, writeTimeout)));
    }

    private void AcceptLoop()
    {
        try
        {
            while (true)
            {
                ShimConn conn;
                try
                {
                    conn = _listener.AcceptConn();
                }
                catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
                {
                    return;
                }
                lock (_mu)
                {
                    if (_closed)
                    {
                        conn.Close();
                        return;
                    }
                    if (_connection is not null)
                    {
                        conn.Close();
                        continue;
                    }
                    _connection = conn;
                    _readers.AddCount();
                }
                new Thread(() => Reader(conn)) { IsBackground = true, Name = "gvxshim-log-reader" }.Start();
            }
        }
        finally
        {
            _done.Set();
        }
    }

    // Waits for the reader to send a byte or leave, then drops the connection.
    private void Reader(ShimConn conn)
    {
        try
        {
            Span<byte> unexpected = stackalloc byte[1];
            try
            {
                conn.Receive(unexpected);
            }
            catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
            {
            }
            lock (_mu)
            {
                if (_connection == conn)
                {
                    _connection = null;
                }
            }
            conn.Close();
        }
        finally
        {
            _readers.Signal();
        }
    }

    public int Write(ReadOnlySpan<byte> data)
    {
        ShimConn? conn;
        lock (_mu)
        {
            if (_closed)
            {
                throw ShimErrors.Wrap(ShimErrors.Closed);
            }
            conn = _connection;
        }
        if (conn is null)
        {
            _diagnostics.Write(data);
            return data.Length;
        }
        Exception err;
        try
        {
            conn.WriteWithin(data, _timeout);
            return data.Length;
        }
        catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
        {
            err = e;
        }
        lock (_mu)
        {
            if (_connection == conn)
            {
                _connection = null;
            }
        }
        conn.Close();
        // Preserve diagnostics when the containerd reader disconnects or stops reading.
        try
        {
            _diagnostics.Write(data);
            return data.Length;
        }
        catch (Exception e) when (Defer.IsGoError(e) || e is ObjectDisposedException)
        {
            throw ShimErrors.Join(err, e)!;
        }
    }

    /// <summary>Go: windowsLogSink.Close. Throws the joined close errors; every call reports the same ones.</summary>
    public void Close()
    {
        if (Interlocked.Exchange(ref _closeOnce, 1) == 0)
        {
            ShimConn? conn;
            lock (_mu)
            {
                _closed = true;
                conn = _connection;
                _connection = null;
            }
            // WinPipeListener.Close always returns, so the accept thread
            // always ends; Go also stops waiting when go-winio's Close times out.
            Exception? listenerErr = Platform.Try(_listener.Close);
            conn?.Close();
            Exception? diagErr = null;
            try
            {
                _diagnostics.Dispose();
            }
            catch (IOException e)
            {
                diagErr = e;
            }
            _closeErr = ShimErrors.Join(listenerErr, diagErr);
            _readers.Signal();
        }
        _done.Wait();
        _readers.Wait();
        if (_closeErr is not null)
        {
            throw _closeErr;
        }
    }
}
