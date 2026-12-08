// Port of pkg/unet/unet.go and pkg/unet/unet_unsafe.go.
//
// Host calls go through Gvx.Interop.UnixSocket on Linux and macOS. On
// Windows the Go package returns ENOSYS everywhere; the port instead uses
// .NET's AF_UNIX stream sockets and refuses fd passing and packet sockets
// (see docs/port/divergences.md).

using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sync;
using NetSocket = System.Net.Sockets.Socket;

namespace Gvx.Unet;

/// <summary>Package-level values of pkg/unet.</summary>
public static class Unet
{
    /// <summary>The listen(2) backlog.</summary>
    internal const int Backlog = 16;

    /// <summary>errMessageTruncated: data was lost because the buffer was too small.</summary>
    public const Errno ErrMessageTruncated = (Errno)(GoErr.Base + 0x101);

    /// <summary>errClosing: the Socket is closing (internal to wait).</summary>
    internal const Errno ErrClosing = (Errno)(GoErr.Base + 0x102);

    /// <summary>The Go Error() text of an error unet returns.</summary>
    public static string Message(Errno e) => e switch
    {
        ErrMessageTruncated => "message truncated",
        ErrClosing => "Socket is closing",
        _ => e.Message(),
    };

    internal static Errno FromHost(int errno) => (Errno)(uint)errno;

    internal static Errno FromSocketError(SocketException e) => e.SocketErrorCode switch
    {
        SocketError.ConnectionRefused => Errno.ECONNREFUSED,
        SocketError.ConnectionReset or SocketError.ConnectionAborted => Errno.ECONNRESET,
        SocketError.AddressAlreadyInUse => Errno.EADDRINUSE,
        SocketError.AddressNotAvailable => Errno.EADDRNOTAVAIL,
        SocketError.WouldBlock => Errno.EAGAIN,
        SocketError.Shutdown => Errno.EPIPE,
        SocketError.NotConnected => Errno.ENOTCONN,
        SocketError.InvalidArgument => Errno.EINVAL,
        SocketError.AccessDenied => Errno.EACCES,
        SocketError.OperationNotSupported or SocketError.ProtocolNotSupported or SocketError.SocketNotSupported => Errno.EOPNOTSUPP,
        _ => Errno.EIO,
    };

    /// <summary>Reports whether the host can create unet sockets.</summary>
    public static bool IsSupported => UnixSocket.IsSupported || (OperatingSystem.IsWindows() && NetSocket.OSSupportsUnixDomainSockets);

    /// <summary>Reports whether the host can pass fds and use SOCK_SEQPACKET.</summary>
    public static bool SupportsFDs => UnixSocket.IsSupported;
}

/// <summary>A connected Unix domain socket (Go: unet.Socket).</summary>
public sealed class Socket
{
    // gate protects use of fd.
    private Gate _gate;

    // fd is the bound socket; -1 once closed or released.
    private int _fd;

    // The eventfd (or pipe) signaled when the socket is closing.
    private readonly int _efdRead;
    private readonly int _efdWrite;

    // Windows only: the .NET socket that stands in for fd.
    private NetSocket? _net;

    private Socket(int fd, int efdRead, int efdWrite)
    {
        _fd = fd;
        _efdRead = efdRead;
        _efdWrite = efdWrite;
    }

    private Socket(NetSocket net)
    {
        _net = net;
        _fd = 0;
        _efdRead = _efdWrite = -1;
    }

    private bool IsNet => _efdRead < 0;

    /// <summary>
    /// Wraps an existing fd and takes ownership of it (Go: NewSocket). The fd
    /// becomes non-blocking. On failure the caller still owns fd.
    /// </summary>
    public static Errno NewSocket(int fd, out Socket? socket)
    {
        socket = null;
        if (!UnixSocket.IsSupported)
        {
            return Errno.ENOSYS;
        }
        int e = UnixSocket.SetNonblock(fd);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        e = UnixSocket.CreateEvent(out int r, out int w);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        socket = new Socket(fd, r, w);
        return Errno.NOERRNO;
    }

    // finish evicts waiters, closes the gate, and closes the event.
    private Errno Finish()
    {
        if (IsNet)
        {
            _gate.Close();
            return Errno.NOERRNO;
        }
        int e = UnixSocket.NotifyEvent(_efdWrite);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        _gate.Close();
        return Unet.FromHost(UnixSocket.CloseEvent(_efdRead, _efdWrite));
    }

    /// <summary>Closes the socket. A second call returns EBADF.</summary>
    public Errno Close()
    {
        int fd = Interlocked.Exchange(ref _fd, -1);
        if (fd < 0)
        {
            return Errno.EBADF;
        }
        if (IsNet)
        {
            NetSocket? n = Interlocked.Exchange(ref _net, null);
            try
            {
                n?.Shutdown(SocketShutdown.Both);
            }
            catch (SocketException)
            {
            }
            n?.Dispose();
            return Finish();
        }
        // Shutdown the socket to cancel any pending accepts.
        UnixSocket.Shutdown(fd, UnixSocket.ShutRdwr);
        Errno err = Finish();
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Unet.FromHost(UnixSocket.Close(fd));
    }

    /// <summary>
    /// Releases ownership of the non-blocking fd (Go: Release). Later calls
    /// to any method return EBADF. Windows sockets cannot be released (ENOSYS).
    /// </summary>
    public Errno Release(out int fd)
    {
        if (IsNet)
        {
            fd = -1;
            return Errno.ENOSYS;
        }
        fd = Interlocked.Exchange(ref _fd, -1);
        if (fd < 0)
        {
            fd = -1;
            return Errno.EBADF;
        }
        Errno err = Finish();
        if (err != Errno.NOERRNO)
        {
            fd = -1;
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// The non-blocking fd, or -1 once closed. On Windows, the socket handle
    /// truncated to 32 bits.
    /// </summary>
    public int FD()
    {
        int fd = Volatile.Read(ref _fd);
        if (IsNet && fd >= 0)
        {
            return (int)(_net?.Handle ?? -1);
        }
        return fd;
    }

    // enterFD enters the gate and returns the fd. Callers must Leave.
    internal bool EnterFD(out int fd)
    {
        fd = -1;
        if (!_gate.Enter())
        {
            return false;
        }
        fd = Volatile.Read(ref _fd);
        if (fd < 0)
        {
            _gate.Leave();
            return false;
        }
        return true;
    }

    internal void LeaveFD() => _gate.Leave();

    internal NetSocket? Net => _net;

    /// <summary>Creates a connected pair (Go: SocketPair).</summary>
    public static Errno SocketPair(bool packet, out Socket? a, out Socket? b)
    {
        a = b = null;
        if (!UnixSocket.IsSupported)
        {
            return NetPair(packet, out a, out b);
        }
        int e = UnixSocket.SocketPair(packet, out int fd0, out int fd1);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        Errno err = NewSocket(fd0, out a);
        if (err != Errno.NOERRNO)
        {
            UnixSocket.Close(fd0);
            UnixSocket.Close(fd1);
            return err;
        }
        err = NewSocket(fd1, out b);
        if (err != Errno.NOERRNO)
        {
            a!.Close();
            a = null;
            UnixSocket.Close(fd1);
            return err;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Connects to a server socket at addr (Go: Connect).</summary>
    public static Errno Connect(string addr, bool packet, out Socket? socket)
    {
        socket = null;
        if (!UnixSocket.IsSupported)
        {
            if (packet || !Unet.IsSupported)
            {
                return Errno.ENOSYS;
            }
            var n = new NetSocket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                n.Connect(new UnixDomainSocketEndPoint(addr));
            }
            catch (SocketException ex)
            {
                n.Dispose();
                return Unet.FromSocketError(ex);
            }
            socket = new Socket(n);
            return Errno.NOERRNO;
        }
        int e = UnixSocket.Socket(packet, out int fd);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        e = UnixSocket.Connect(fd, addr);
        if (e != 0)
        {
            UnixSocket.Close(fd);
            return Unet.FromHost(e);
        }
        Errno err = NewSocket(fd, out socket);
        if (err != Errno.NOERRNO)
        {
            UnixSocket.Close(fd);
        }
        return err;
    }

    // Windows has no socketpair: connect through a temporary listener.
    private static Errno NetPair(bool packet, out Socket? a, out Socket? b)
    {
        a = b = null;
        if (packet || !Unet.IsSupported)
        {
            return Errno.ENOSYS;
        }
        string path = Path.Combine(Path.GetTempPath(), "unet-" + Guid.NewGuid().ToString("N")[..12] + ".sock");
        using var l = new NetSocket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            l.Bind(new UnixDomainSocketEndPoint(path));
            l.Listen(1);
            var c = new NetSocket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            c.Connect(new UnixDomainSocketEndPoint(path));
            NetSocket s = l.Accept();
            a = new Socket(c);
            b = new Socket(s);
            return Errno.NOERRNO;
        }
        catch (SocketException ex)
        {
            return Unet.FromSocketError(ex);
        }
        finally
        {
            File.Delete(path);
        }
    }

    internal static Socket FromNet(NetSocket n) => new(n);

    /// <summary>A writer for this socket (Go: Writer).</summary>
    public SocketWriter Writer(bool blocking) => new(this, blocking);

    /// <summary>A reader for this socket (Go: Reader).</summary>
    public SocketReader Reader(bool blocking) => new(this, blocking);

    /// <summary>One blocking send of p (Go: Write).</summary>
    public Errno Write(ReadOnlySpan<byte> p, out long n)
    {
        var w = Writer(true);
        return w.Write(p, out n);
    }

    /// <summary>One blocking receive into p (Go: Read).</summary>
    public Errno Read(Span<byte> p, out long n)
    {
        var r = Reader(true);
        return r.Read(p, out n);
    }

    /// <summary>getsockopt(2); len is the returned option length.</summary>
    public Errno GetSockOpt(int level, int name, Span<byte> b, out uint len)
    {
        len = 0;
        if (!EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            return IsNet ? Errno.ENOSYS : Unet.FromHost(UnixSocket.GetSockOpt(fd, level, name, b, out len));
        }
        finally
        {
            LeaveFD();
        }
    }

    /// <summary>setsockopt(2).</summary>
    public Errno SetSockOpt(int level, int name, ReadOnlySpan<byte> b)
    {
        if (!EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            return IsNet ? Errno.ENOSYS : Unet.FromHost(UnixSocket.SetSockOpt(fd, level, name, b));
        }
        finally
        {
            LeaveFD();
        }
    }

    /// <summary>The socket name (Go: GetSockName).</summary>
    public Errno GetSockName(out byte[] name) => Name(peer: false, out name);

    /// <summary>The peer name (Go: GetPeerName).</summary>
    public Errno GetPeerName(out byte[] name) => Name(peer: true, out name);

    private Errno Name(bool peer, out byte[] name)
    {
        name = [];
        if (!EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            if (IsNet)
            {
                return Errno.ENOSYS;
            }
            uint l = (uint)UnixSocket.SizeofSockaddrAny;
            while (true)
            {
                // If the buffer is not large enough, allocate a new one with the hint.
                byte[] buf = new byte[l];
                int e = peer ? UnixSocket.GetPeerName(fd, buf, out l) : UnixSocket.GetSockName(fd, buf, out l);
                if (e != 0)
                {
                    return Unet.FromHost(e);
                }
                if (l <= (uint)buf.Length)
                {
                    name = buf[..(int)l];
                    return Errno.NOERRNO;
                }
            }
        }
        finally
        {
            LeaveFD();
        }
    }

    /// <summary>Shuts the socket down for reading and writing.</summary>
    public Errno Shutdown()
    {
        if (!EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            if (IsNet)
            {
                try
                {
                    _net?.Shutdown(SocketShutdown.Both);
                    return Errno.NOERRNO;
                }
                catch (SocketException ex)
                {
                    return Unet.FromSocketError(ex);
                }
            }
            return Unet.FromHost(UnixSocket.Shutdown(fd, UnixSocket.ShutRdwr));
        }
        finally
        {
            LeaveFD();
        }
    }

    /// <summary>
    /// Blocks until the fd is readable (or writable) or the socket closes,
    /// which returns <see cref="Unet.ErrClosing"/> (Go: wait).
    /// </summary>
    internal Errno Wait(bool write)
    {
        while (true)
        {
            int fd = Volatile.Read(ref _fd);
            if (fd < 0)
            {
                return Unet.ErrClosing;
            }
            int e = UnixSocket.Poll(fd, _efdRead, write, out bool closing);
            if (e == (int)Errno.EINTR)
            {
                continue;
            }
            if (e != 0)
            {
                return Unet.FromHost(e);
            }
            return closing ? Unet.ErrClosing : Errno.NOERRNO;
        }
    }
}

/// <summary>
/// A control message buffer (Go: ControlMessage, a []byte). Holds received
/// SCM_RIGHTS space or fds packed for sending.
/// </summary>
public struct ControlMessage
{
    /// <summary>The bytes; null when empty.</summary>
    public byte[]? Buffer;

    /// <summary>The valid length of <see cref="Buffer"/>.</summary>
    public int Length;

    /// <summary>The valid bytes.</summary>
    public readonly ReadOnlySpan<byte> Span => Buffer.AsSpan(0, Length);

    /// <summary>
    /// Makes room for at least count fds (Go: EnableFDs). The kernel may
    /// deliver more, since space rounds up to the alignment.
    /// </summary>
    public void EnableFDs(int count)
    {
        Buffer = new byte[UnixSocket.IsSupported ? UnixSocket.CmsgSpace(count * 4L) : 0];
        Length = Buffer.Length;
    }

    /// <summary>
    /// Returns the received fds, skipping negative ones (Go: ExtractFDs).
    /// On EINVAL the fds are not returned.
    /// </summary>
    public readonly Errno ExtractFDs(out int[] fds)
    {
        fds = [];
        if (Length == 0)
        {
            return Errno.NOERRNO;
        }
        var all = new List<int>();
        int e = UnixSocket.ParseUnixRights(Span, all);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        all.RemoveAll(fd => fd < 0);
        fds = [.. all];
        return Errno.NOERRNO;
    }

    /// <summary>Closes the received fds (Go: CloseFDs).</summary>
    public readonly void CloseFDs()
    {
        _ = ExtractFDs(out int[] fds);
        foreach (int fd in fds)
        {
            UnixSocket.Close(fd);
        }
    }

    /// <summary>Packs fds into an SCM_RIGHTS message (Go: PackFDs). No fds still makes a header-only message.</summary>
    public void PackFDs(params ReadOnlySpan<int> fds)
    {
        Buffer = UnixSocket.IsSupported ? UnixSocket.UnixRights(fds) : (fds.IsEmpty ? null : [0]);
        Length = Buffer?.Length ?? 0;
    }

    /// <summary>Clears the control message (Go: UnpackFDs).</summary>
    public void UnpackFDs()
    {
        Buffer = null;
        Length = 0;
    }
}

/// <summary>One receive operation (Go: SocketReader). One of ExtractFDs or CloseFDs must follow EnableFDs.</summary>
public struct SocketReader
{
    private readonly Socket _socket;
    private readonly bool _blocking;

    /// <summary>The control message (Go: embedded ControlMessage).</summary>
    public ControlMessage ControlMessage;

    internal SocketReader(Socket socket, bool blocking)
    {
        _socket = socket;
        _blocking = blocking;
        ControlMessage = default;
    }

    /// <summary>See <see cref="ControlMessage.EnableFDs"/>.</summary>
    public void EnableFDs(int count) => ControlMessage.EnableFDs(count);

    /// <summary>See <see cref="ControlMessage.ExtractFDs"/>.</summary>
    public readonly Errno ExtractFDs(out int[] fds) => ControlMessage.ExtractFDs(out fds);

    /// <summary>See <see cref="ControlMessage.CloseFDs"/>.</summary>
    public readonly void CloseFDs() => ControlMessage.CloseFDs();

    /// <summary>Single-buffer <see cref="ReadVec"/>.</summary>
    public Errno Read(Span<byte> buf, out long n) => Recv(buf, default, single: true, out n);

    /// <summary>
    /// Reads into bufs with one recvmsg call and returns the bytes read
    /// (Go: ReadVec). A zero-length read is io.EOF. A packet longer than the
    /// buffers returns their total length and ErrMessageTruncated.
    /// </summary>
    public Errno ReadVec(ReadOnlySpan<Memory<byte>> bufs, out long n) => Recv(default, bufs, single: false, out n);

    private Errno Recv(Span<byte> buf, ReadOnlySpan<Memory<byte>> bufs, bool single, out long n)
    {
        n = 0;
        long length = 0;
        if (single)
        {
            length = buf.Length;
        }
        else
        {
            foreach (var b in bufs)
            {
                length += b.Length;
            }
        }
        if (!_socket.EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        long got;
        if (_socket.Net is { } net)
        {
            Errno ne = NetRecv(net, buf, bufs, single, out got);
            _socket.LeaveFD();
            if (ne != Errno.NOERRNO)
            {
                return ne;
            }
            ControlMessage.Length = 0;
        }
        else
        {
            Span<byte> control = ControlMessage.Buffer.AsSpan(0, ControlMessage.Length);
            int clen;
            while (true)
            {
                // Try a non-blocking recv first.
                int e = single
                    ? UnixSocket.RecvMsg(fd, buf, control, out got, out clen)
                    : UnixSocket.RecvMsgVec(fd, bufs, control, out got, out clen);
                if (e == 0)
                {
                    break;
                }
                if (e == (int)Errno.EINTR)
                {
                    continue;
                }
                if (!_blocking || e != (int)Errno.EAGAIN)
                {
                    _socket.LeaveFD();
                    return Unet.FromHost(e);
                }
                // Wait for the socket to become readable.
                Errno err = _socket.Wait(false);
                if (err == Unet.ErrClosing)
                {
                    err = Errno.EBADF;
                }
                if (err != Errno.NOERRNO)
                {
                    _socket.LeaveFD();
                    return err;
                }
            }
            _socket.LeaveFD();
            if (clen < ControlMessage.Length)
            {
                ControlMessage.Length = clen;
            }
        }
        // SOCK_STREAM and SOCK_SEQPACKET report a closed peer as a 0-length read.
        if (got == 0)
        {
            return GoErr.EOF;
        }
        if (got > length)
        {
            n = length;
            return Unet.ErrMessageTruncated;
        }
        n = got;
        return Errno.NOERRNO;
    }

    private readonly Errno NetRecv(System.Net.Sockets.Socket net, Span<byte> buf, ReadOnlySpan<Memory<byte>> bufs, bool single, out long got)
    {
        got = 0;
        try
        {
            if (!_blocking && net.Available == 0 && !net.Poll(0, SelectMode.SelectRead))
            {
                return Errno.EAGAIN;
            }
            if (single)
            {
                got = buf.IsEmpty ? 0 : net.Receive(buf);
                return Errno.NOERRNO;
            }
            foreach (var b in bufs)
            {
                if (!b.IsEmpty)
                {
                    got = net.Receive(b.Span);
                    return Errno.NOERRNO;
                }
            }
            return Errno.NOERRNO;
        }
        catch (SocketException ex)
        {
            return Unet.FromSocketError(ex);
        }
        catch (ObjectDisposedException)
        {
            return Errno.EBADF;
        }
    }
}

/// <summary>One send operation (Go: SocketWriter).</summary>
public struct SocketWriter
{
    private readonly Socket _socket;
    private readonly bool _blocking;

    /// <summary>The control message (Go: embedded ControlMessage).</summary>
    public ControlMessage ControlMessage;

    internal SocketWriter(Socket socket, bool blocking)
    {
        _socket = socket;
        _blocking = blocking;
        ControlMessage = default;
    }

    /// <summary>See <see cref="ControlMessage.PackFDs"/>.</summary>
    public void PackFDs(params ReadOnlySpan<int> fds) => ControlMessage.PackFDs(fds);

    /// <summary>See <see cref="ControlMessage.UnpackFDs"/>.</summary>
    public void UnpackFDs() => ControlMessage.UnpackFDs();

    /// <summary>Single-buffer <see cref="WriteVec"/>.</summary>
    public Errno Write(ReadOnlySpan<byte> buf, out long n) => Send(buf, default, single: true, out n);

    /// <summary>
    /// Writes bufs with one sendmsg call and returns the bytes written (Go:
    /// WriteVec). It may write less than everything.
    /// </summary>
    public Errno WriteVec(ReadOnlySpan<ReadOnlyMemory<byte>> bufs, out long n) => Send(default, bufs, single: false, out n);

    private Errno Send(ReadOnlySpan<byte> buf, ReadOnlySpan<ReadOnlyMemory<byte>> bufs, bool single, out long n)
    {
        n = 0;
        if (!_socket.EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        if (_socket.Net is { } net)
        {
            Errno ne = ControlMessage.Length != 0 ? Errno.EOPNOTSUPP : NetSend(net, buf, bufs, single, out n);
            _socket.LeaveFD();
            return ne;
        }
        ReadOnlySpan<byte> control = ControlMessage.Span;
        while (true)
        {
            // Try a non-blocking send first.
            int e = single
                ? UnixSocket.SendMsg(fd, buf, control, out long sent)
                : UnixSocket.SendMsgVec(fd, bufs, control, out sent);
            if (e == 0)
            {
                _socket.LeaveFD();
                n = sent;
                return Errno.NOERRNO;
            }
            if (e == (int)Errno.EINTR)
            {
                continue;
            }
            if (!_blocking || e != (int)Errno.EAGAIN)
            {
                _socket.LeaveFD();
                return Unet.FromHost(e);
            }
            // Wait for the socket to become writable.
            Errno err = _socket.Wait(true);
            if (err == Unet.ErrClosing)
            {
                err = Errno.EBADF;
            }
            if (err != Errno.NOERRNO)
            {
                _socket.LeaveFD();
                return err;
            }
        }
    }

    private readonly Errno NetSend(System.Net.Sockets.Socket net, ReadOnlySpan<byte> buf, ReadOnlySpan<ReadOnlyMemory<byte>> bufs, bool single, out long n)
    {
        n = 0;
        try
        {
            if (!_blocking && !net.Poll(0, SelectMode.SelectWrite))
            {
                return Errno.EAGAIN;
            }
            if (single)
            {
                n = buf.IsEmpty ? 0 : net.Send(buf);
                return Errno.NOERRNO;
            }
            foreach (var b in bufs)
            {
                if (!b.IsEmpty)
                {
                    n = net.Send(b.Span);
                    return Errno.NOERRNO;
                }
            }
            return Errno.NOERRNO;
        }
        catch (SocketException ex)
        {
            return Unet.FromSocketError(ex);
        }
        catch (ObjectDisposedException)
        {
            return Errno.EBADF;
        }
    }
}

/// <summary>A bound Unix domain socket (Go: ServerSocket).</summary>
public sealed class ServerSocket
{
    private readonly Socket _socket;

    private ServerSocket(Socket socket) => _socket = socket;

    /// <summary>Wraps an existing fd (Go: NewServerSocket).</summary>
    public static Errno NewServerSocket(int fd, out ServerSocket? s)
    {
        s = null;
        Errno err = Socket.NewSocket(fd, out Socket? sock);
        if (err == Errno.NOERRNO)
        {
            s = new ServerSocket(sock!);
        }
        return err;
    }

    /// <summary>Creates and binds a socket (Go: Bind).</summary>
    public static Errno Bind(string addr, bool packet, out ServerSocket? s)
    {
        s = null;
        if (!UnixSocket.IsSupported)
        {
            if (packet || !Unet.IsSupported)
            {
                return Errno.ENOSYS;
            }
            var n = new System.Net.Sockets.Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            try
            {
                n.Bind(new UnixDomainSocketEndPoint(addr));
            }
            catch (SocketException ex)
            {
                n.Dispose();
                return Unet.FromSocketError(ex);
            }
            s = new ServerSocket(Socket.FromNet(n));
            return Errno.NOERRNO;
        }
        int e = UnixSocket.Socket(packet, out int fd);
        if (e != 0)
        {
            return Unet.FromHost(e);
        }
        e = UnixSocket.Bind(fd, addr);
        if (e != 0)
        {
            UnixSocket.Close(fd);
            return Unet.FromHost(e);
        }
        Errno err = NewServerSocket(fd, out s);
        if (err != Errno.NOERRNO)
        {
            UnixSocket.Close(fd);
        }
        return err;
    }

    /// <summary>Creates, binds, and listens (Go: BindAndListen).</summary>
    public static Errno BindAndListen(string addr, bool packet, out ServerSocket? s)
    {
        Errno err = Bind(addr, packet, out s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = s!.Listen();
        if (err != Errno.NOERRNO)
        {
            s.Close();
            s = null;
        }
        return err;
    }

    /// <summary>Starts listening (Go: Listen).</summary>
    public Errno Listen()
    {
        if (!_socket.EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            if (_socket.Net is { } net)
            {
                try
                {
                    net.Listen(Unet.Backlog);
                    return Errno.NOERRNO;
                }
                catch (SocketException ex)
                {
                    return Unet.FromSocketError(ex);
                }
            }
            return Unet.FromHost(UnixSocket.Listen(fd, Unet.Backlog));
        }
        finally
        {
            _socket.LeaveFD();
        }
    }

    /// <summary>Accepts a connection, blocking until one arrives or the socket closes (EBADF).</summary>
    public Errno Accept(out Socket? s)
    {
        s = null;
        if (!_socket.EnterFD(out int fd))
        {
            return Errno.EBADF;
        }
        try
        {
            if (_socket.Net is { } net)
            {
                try
                {
                    s = Socket.FromNet(net.Accept());
                    return Errno.NOERRNO;
                }
                catch (SocketException ex)
                {
                    return Unet.FromSocketError(ex);
                }
                catch (ObjectDisposedException)
                {
                    return Errno.EBADF;
                }
            }
            while (true)
            {
                int e = UnixSocket.Accept(fd, out int nfd);
                if (e == 0)
                {
                    Errno err = Socket.NewSocket(nfd, out s);
                    if (err != Errno.NOERRNO)
                    {
                        UnixSocket.Close(nfd);
                    }
                    return err;
                }
                if (e != (int)Errno.EAGAIN)
                {
                    return Unet.FromHost(e);
                }
                Errno werr = _socket.Wait(false);
                if (werr == Unet.ErrClosing)
                {
                    werr = Errno.EBADF;
                }
                if (werr != Errno.NOERRNO)
                {
                    return werr;
                }
            }
        }
        finally
        {
            _socket.LeaveFD();
        }
    }

    /// <summary>Closes the server socket.</summary>
    public Errno Close() => _socket.Close();

    /// <summary>The socket's fd. See <see cref="Socket.FD"/>.</summary>
    public int FD() => _socket.FD();

    /// <summary>Releases the fd. See <see cref="Socket.Release"/>.</summary>
    public Errno Release(out int fd) => _socket.Release(out fd);
}
