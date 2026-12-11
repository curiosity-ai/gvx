// Port of runsc/boot/portforward/portforward.go: a proxy that copies data in
// both directions between two connections.
//
// Go's context.Context carries cancellation; the port takes a
// CancellationToken next to the sentry context. A canceled token gives
// ECANCELED where Go returns ctx.Err().

using Gvx.Errors;
using Gvx.Sync;

namespace Gvx.Runsc.Boot.Portforward;

/// <summary>
/// One side of a forwarded port: a host port, a netstack endpoint, or a
/// sentry file (Go: proxyConn).
/// </summary>
public interface IProxyConn
{
    /// <summary>A name for error messages.</summary>
    string Name();

    /// <summary>
    /// Writes buf[offset, offset+count), blocking until some bytes are written. A signal on cancel
    /// ends the wait with EOF.
    /// </summary>
    Errno Write(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n);

    /// <summary>
    /// Reads into buf[offset, offset+count), blocking until data arrives. A signal on cancel ends
    /// the wait with EOF.
    /// </summary>
    Errno Read(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n);

    /// <summary>Closes the connection. Later calls do nothing.</summary>
    void Close(IContext ctx);
}

/// <summary>
/// A channel that Proxy.Close signals and then closes (Go: chan struct{}
/// with one slot). Once closed, every receive succeeds.
/// </summary>
public sealed class CancelSignal
{
    private readonly Notification _n = new();
    private volatile bool _closed;

    /// <summary>The notification that a wait selects on.</summary>
    public Notification Notification => _n;

    /// <summary>Sends and closes: every waiter, present and future, wakes.</summary>
    public void Close()
    {
        _closed = true;
        _n.Notify();
    }

    /// <summary>Reports whether the channel is closed.</summary>
    public bool Closed => _closed;

    /// <summary>
    /// Waits for ready or a cancel signal; returns false when canceled. A
    /// canceled token or a closed channel ends the wait.
    /// </summary>
    public bool Wait(Notification ready, CancellationToken token)
    {
        while (true)
        {
            if (_closed)
            {
                return false;
            }
            int which = Notification.ReceiveAny(ready, _n, token.CanBeCanceled ? 10_000_000 : -1);
            if (which == 0)
            {
                return true;
            }
            if (which == 1)
            {
                // A closed channel stays readable.
                _n.Notify();
                return false;
            }
            if (token.IsCancellationRequested)
            {
                return true;
            }
        }
    }
}

/// <summary>The two connections of a proxy (Go: ProxyPair).</summary>
public struct ProxyPair
{
    public IProxyConn To;
    public IProxyConn From;
}

/// <summary>
/// Copies data in both directions between two connections, one thread per
/// direction (Go: Proxy). Either side failing or closing stops both.
/// </summary>
public sealed class Proxy
{
    /// <summary>The buffer size of each direction (16 KiB).</summary>
    internal const int BufferSize = 16384;

    private readonly string _cid;
    private readonly IProxyConn _to;
    private readonly IProxyConn _from;
    private readonly CancelSignal _cancelFrom = new();
    private readonly CancelSignal _cancelTo = new();
    private readonly CountdownEvent _wg = new(1);
    private readonly Cleanup _cu = new();
    private readonly Lock _closeMu = new();
    private bool _closed;

    /// <summary>Returns a proxy for pair in container cid (Go: NewProxy).</summary>
    public Proxy(ProxyPair pair, string cid)
    {
        _to = pair.To;
        _from = pair.From;
        _cid = cid;
    }

    private Errno ReadFrom(IContext ctx, CancellationToken token, out string? err)
    {
        byte[] buf = new byte[BufferSize];
        while (!token.IsCancellationRequested)
        {
            if (DoCopy(ctx, _to, _from, buf, _cancelFrom, token, out err) is var e && e != Errno.NOERRNO)
            {
                err = $"readFrom failed on container {GoText.Quote(_cid)}: {err}";
                return e;
            }
        }
        err = "context canceled";
        return Errno.ECANCELED;
    }

    private Errno ReadTo(IContext ctx, CancellationToken token, out string? err)
    {
        byte[] buf = new byte[BufferSize];
        while (!token.IsCancellationRequested)
        {
            if (DoCopy(ctx, _from, _to, buf, _cancelTo, token, out err) is var e && e != Errno.NOERRNO)
            {
                err = $"readTo failed on container {GoText.Quote(_cid)}: {err}";
                return e;
            }
        }
        err = "context canceled";
        return Errno.ECANCELED;
    }

    /// <summary>
    /// Reads once from src and writes everything read to dst (Go: doCopy).
    /// On failure err holds Go's error text.
    /// </summary>
    internal static Errno DoCopy(IContext ctx, IProxyConn dst, IProxyConn src, byte[] buf, CancelSignal cancel, CancellationToken token, out string? err)
    {
        Errno e = src.Read(ctx, buf, 0, buf.Length, cancel, token, out int n);
        if (e != Errno.NOERRNO)
        {
            err = $"failed to read from {GoText.Quote(src.Name())}: err {Message(e)}";
            return e;
        }
        for (int written = 0; written < n;)
        {
            e = dst.Write(ctx, buf, written, n - written, cancel, token, out int m);
            if (e != Errno.NOERRNO)
            {
                err = $"failed to write to {GoText.Quote(dst.Name())}: err {Message(e)}";
                return e;
            }
            if (m == 0)
            {
                err = $"failed to write to {GoText.Quote(dst.Name())}: err short write";
                return GoErr.ShortWrite;
            }
            written += m;
        }
        err = null;
        return Errno.NOERRNO;
    }

    /// <summary>Go's error text for an Errno.</summary>
    internal static string Message(Errno e) => e == Errno.ECANCELED ? "context canceled" : e.Message();

    /// <summary>Starts the copy threads (Go: Start).</summary>
    public void Start(IContext ctx, CancellationToken token = default)
    {
        _cu.Add(() =>
        {
            _to.Close(ctx);
            _from.Close(ctx);
        });
        // Count both threads first: the first to finish calls Close, which
        // releases the base count.
        _wg.AddCount(2);
        new Thread(() =>
        {
            if (ReadFrom(ctx, token, out string? err) != Errno.NOERRNO)
            {
                Log.Warningf($"Shutting down copy from {GoText.Quote(_from.Name())} to {GoText.Quote(_to.Name())} on container {_cid}: {err}");
            }
            _wg.Signal();
            Close();
        })
        { IsBackground = true, Name = "portforward-from" }.Start();
        new Thread(() =>
        {
            if (ReadTo(ctx, token, out string? err) != Errno.NOERRNO)
            {
                Log.Warningf($"Shutting down copy from {GoText.Quote(_to.Name())} to {GoText.Quote(_from.Name())} on container {_cid}: {err}");
            }
            _wg.Signal();
            Close();
        })
        { IsBackground = true, Name = "portforward-to" }.Start();
    }

    /// <summary>Adds a cleanup function to run on Close (Go: AddCleanup).</summary>
    public void AddCleanup(Action cu) => _cu.Add(cu);

    /// <summary>
    /// Stops both copy threads, waits for them, and runs the cleanups. Later
    /// calls wait for the first to finish and do nothing (Go: Close).
    /// </summary>
    public void Close()
    {
        // Holding the lock while waiting gives sync.Once semantics: a second
        // caller blocks until the first returns. Copy threads release their
        // count before calling Close, so the wait cannot deadlock.
        lock (_closeMu)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            _cancelFrom.Close();
            _cancelTo.Close();
            // The count starts at 1 so it can grow; the copy threads hold the rest.
            _wg.Signal();
            _wg.Wait();
            _cu.Clean();
        }
    }
}
