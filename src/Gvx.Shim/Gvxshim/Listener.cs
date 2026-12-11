// The Unix listeners of internal/gvxshim: net.FileListener over a bound
// socket, and ownerListener of platform_unix.go, which drops connections
// from other users.
//
// A .NET Socket does not reliably wake a thread blocked in accept(2) when
// another thread disposes it, and Dispose then waits for that thread. Go's
// poller does wake it, so this listener waits in poll(2) on the socket and
// an event that Close signals.

using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Shim.Ttrpc;

namespace Gvx.Internal.Gvxshim;

/// <summary>A listening Unix socket whose Accept Close interrupts.</summary>
public sealed class PollListener : IShimListener
{
    private readonly Lock _mu = new();
    private readonly int _fd;
    private readonly int _eventRead;
    private readonly int _eventWrite;
    private int _busy;
    private bool _closed;
    private bool _released;

    /// <summary>Takes ownership of the listening descriptor fd.</summary>
    public PollListener(int fd)
    {
        int e = UnixSocket.CreateEvent(out _eventRead, out _eventWrite);
        if (e != 0)
        {
            Posix.Close(fd);
            throw new GoSyscallError((Errno)e);
        }
        // FD_CLOEXEC: the event must not leak into child processes.
        Posix.Fcntl(_eventRead, 2 /* F_SETFD */, 1);
        Posix.Fcntl(_eventWrite, 2, 1);
        _fd = fd;
    }

    /// <summary>Waits for a connection; throws ObjectDisposedException once closed.</summary>
    public Socket AcceptRaw()
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw new ObjectDisposedException(null, TaskTransport.ErrClosedText);
            }
            _busy++;
        }
        try
        {
            while (true)
            {
                int e = UnixSocket.Poll(_fd, _eventRead, false, out bool closing);
                if (closing || Volatile.Read(ref _closed))
                {
                    throw new ObjectDisposedException(null, TaskTransport.ErrClosedText);
                }
                if (e != 0 && e != 4 /* EINTR */)
                {
                    throw new GoSyscallError((Errno)e);
                }
                if (e != 0)
                {
                    continue;
                }
                int fd = Posix.Accept4(_fd, 0x80000 /* SOCK_CLOEXEC */ | 0x800 /* SOCK_NONBLOCK */);
                if (fd < 0)
                {
                    Gvx.Errors.Errno err = HostErrno.FromResult(fd);
                    if (err is Gvx.Errors.Errno.EAGAIN or Gvx.Errors.Errno.EINTR or Gvx.Errors.Errno.ECONNABORTED)
                    {
                        continue;
                    }
                    throw new GoSyscallError(err);
                }
                // Connections block, as Go's net.Conn appears to its user.
                int flags = Posix.Fcntl(fd, 3 /* F_GETFL */, 0);
                Posix.Fcntl(fd, 4 /* F_SETFL */, flags & ~0x800);
                return new Socket(new SafeSocketHandle(fd, ownsHandle: true));
            }
        }
        finally
        {
            lock (_mu)
            {
                _busy--;
                ReleaseLocked();
            }
        }
    }

    public IConnection Accept() => new SocketConnection(AcceptRaw());

    public ShimConn AcceptConn() => new SocketShimConn(AcceptRaw());

    /// <summary>Closes the listener and interrupts Accept. Safe to call twice.</summary>
    public void Close()
    {
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            Volatile.Write(ref _closed, true);
            UnixSocket.NotifyEvent(_eventWrite);
            ReleaseLocked();
        }
    }

    // Closes the descriptors once no Accept uses them.
    private void ReleaseLocked()
    {
        if (!_closed || _busy != 0 || _released)
        {
            return;
        }
        _released = true;
        Posix.Close(_fd);
        UnixSocket.CloseEvent(_eventRead, _eventWrite);
    }
}

/// <summary>Socket helpers.</summary>
public static class ShimSockets
{
    /// <summary>
    /// Closes a connected socket. shutdown(2) first wakes a thread blocked in
    /// a receive on it, as closing a Go net.Conn does.
    /// </summary>
    public static void CloseSocket(Socket s)
    {
        try
        {
            s.Shutdown(SocketShutdown.Both);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
        }
        s.Dispose();
    }
}

/// <summary>A listener that drops connections from other users (Go: ownerListener).</summary>
public sealed class OwnerListener(PollListener listener) : IShimListener
{
    public IConnection Accept() => new SocketConnection(AcceptSocket());

    public ShimConn AcceptConn() => new SocketShimConn(AcceptSocket());

    /// <summary>Accepts the next connection from the owner.</summary>
    public Socket AcceptSocket()
    {
        while (true)
        {
            Socket conn = listener.AcceptRaw();
            try
            {
                Platform.AuthorizePeer(conn);
            }
            catch (Exception e) when (Defer.IsGoError(e))
            {
                conn.Dispose();
                continue;
            }
            return conn;
        }
    }

    public void Close() => listener.Close();
}
