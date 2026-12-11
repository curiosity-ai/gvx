// Host listeners and UDP sockets for pkg/netbackend's port forwarder: Go's
// net.Listener, *net.UDPConn, and the listen functions that create them
// (net.Listen, net.ListenPacket, and listenUnixSocket of port_forwarder.go).
//
// Blocking accepts and reads use the async socket API with a cancellation
// token that Close cancels, because closing a socket does not wake a
// blocked accept on Linux.

using System.Net;
using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Interop;
using AddrPort = Gvx.GoNetip.AddrPort;

namespace Gvx.Netbackend;

/// <summary>A Go net.Listener.</summary>
public interface INetListener
{
    /// <summary>Waits for the next connection; NetConns.ErrClosed after Close.</summary>
    GoError? Accept(out INetConn? conn);

    /// <summary>Closes the listener and wakes a blocked Accept.</summary>
    GoError? Close();

    /// <summary>The bound address: an IPEndPoint, a UnixDomainSocketEndPoint, or null.</summary>
    EndPoint? Addr { get; }
}

/// <summary>A Go *net.UDPConn as the port forwarder uses it.</summary>
public interface IUdpPacketConn
{
    /// <summary>Reads one datagram and its sender (ReadFromUDPAddrPort).</summary>
    GoError? ReadFrom(Span<byte> b, out int n, out AddrPort from);

    /// <summary>Sends one datagram to addr (WriteToUDPAddrPort).</summary>
    GoError? WriteTo(ReadOnlySpan<byte> b, AddrPort addr, out int n);

    /// <summary>Closes the socket and wakes a blocked read.</summary>
    GoError? Close();

    /// <summary>The bound port.</summary>
    ushort LocalPort { get; }
}

/// <summary>Binds a stream listener (Go: func(network, address string) (net.Listener, error)).</summary>
public delegate GoError? ListenFunc(string network, string address, out INetListener? ln);

/// <summary>Binds a UDP socket (Go: func(network, address string) (net.PacketConn, error)).</summary>
public delegate GoError? ListenPacketFunc(string network, string address, out IUdpPacketConn? pc);

/// <summary>Accepts one connection from a listener (Go: func(net.Listener) (net.Conn, error)).</summary>
public delegate GoError? AcceptFunc(INetListener ln, out INetConn? conn);

/// <summary>Dials a Unix stream socket inside the guest VFS.</summary>
public delegate GoError? GuestUnixDialFunc(GoContext ctx, string guestPath, out INetConn? conn);

/// <summary>A listening host socket.</summary>
public sealed class SocketListener : INetListener
{
    private readonly Socket _s;
    private readonly CancellationTokenSource _cts = new();
    private int _closed;

    /// <summary>Wraps a listening socket; the listener owns it.</summary>
    public SocketListener(Socket s) => _s = s;

    public EndPoint? Addr
    {
        get
        {
            try
            {
                return _s.LocalEndPoint;
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return null;
            }
        }
    }

    public GoError? Accept(out INetConn? conn)
    {
        conn = null;
        if (Volatile.Read(ref _closed) != 0)
        {
            return NetConns.ErrClosed;
        }
        try
        {
            Socket c = _s.AcceptAsync(_cts.Token).AsTask().GetAwaiter().GetResult();
            if (c.AddressFamily != AddressFamily.Unix)
            {
                c.NoDelay = true;
            }
            conn = new SocketNetConn(c);
            return null;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
        {
            if (Volatile.Read(ref _closed) != 0 || e is OperationCanceledException)
            {
                return NetConns.ErrClosed;
            }
            return new NetError("accept: " + HostSockets.ErrText(e), false, e);
        }
    }

    public GoError? Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return NetConns.ErrClosed;
        }
        _cts.Cancel();
        _s.Dispose();
        return null;
    }
}

/// <summary>A bound host UDP socket.</summary>
public sealed class SocketUdpConn : IUdpPacketConn
{
    private readonly Socket _s;
    private readonly CancellationTokenSource _cts = new();
    private int _closed;

    /// <summary>Wraps a bound UDP socket; the connection owns it.</summary>
    public SocketUdpConn(Socket s) => _s = s;

    /// <summary>The wrapped socket.</summary>
    public Socket Socket => _s;

    public ushort LocalPort => _s.LocalEndPoint is IPEndPoint ep ? (ushort)ep.Port : (ushort)0;

    public GoError? ReadFrom(Span<byte> b, out int n, out AddrPort from)
    {
        n = 0;
        from = default;
        if (Volatile.Read(ref _closed) != 0)
        {
            return NetConns.ErrClosed;
        }
        byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(Math.Max(b.Length, 1));
        try
        {
            EndPoint any = _s.AddressFamily == AddressFamily.InterNetworkV6 ? new IPEndPoint(IPAddress.IPv6Any, 0) : new IPEndPoint(IPAddress.Any, 0);
            SocketReceiveFromResult r = _s.ReceiveFromAsync(buf.AsMemory(0, b.Length), SocketFlags.None, any, _cts.Token).AsTask().GetAwaiter().GetResult();
            n = r.ReceivedBytes;
            buf.AsSpan(0, n).CopyTo(b);
            from = HostSockets.ToAddrPort((IPEndPoint)r.RemoteEndPoint);
            return null;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException or OperationCanceledException)
        {
            if (Volatile.Read(ref _closed) != 0 || e is OperationCanceledException)
            {
                return NetConns.ErrClosed;
            }
            return new NetError("read udp: " + HostSockets.ErrText(e), false, e);
        }
        finally
        {
            System.Buffers.ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public GoError? WriteTo(ReadOnlySpan<byte> b, AddrPort addr, out int n)
    {
        n = 0;
        if (Volatile.Read(ref _closed) != 0)
        {
            return NetConns.ErrClosed;
        }
        try
        {
            n = _s.SendTo(b, HostSockets.ToEndPoint(addr, _s.AddressFamily));
            return null;
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            if (Volatile.Read(ref _closed) != 0)
            {
                return NetConns.ErrClosed;
            }
            return new NetError("write udp: " + HostSockets.ErrText(e), false, e);
        }
    }

    public GoError? Close()
    {
        if (Interlocked.Exchange(ref _closed, 1) != 0)
        {
            return NetConns.ErrClosed;
        }
        _cts.Cancel();
        _s.Dispose();
        return null;
    }
}

/// <summary>Host socket creation with Go's address syntax and error text.</summary>
public static class HostSockets
{
    /// <summary>The Go text of a socket error ("address already in use").</summary>
    public static string ErrText(Exception e)
    {
        if (e is SocketException se)
        {
            int errno = se.SocketErrorCode switch
            {
                SocketError.AddressAlreadyInUse => 98,
                SocketError.AddressNotAvailable => 99,
                SocketError.AccessDenied => 13,
                SocketError.ConnectionRefused => 111,
                SocketError.ConnectionReset => 104,
                SocketError.HostUnreachable => 113,
                SocketError.NetworkUnreachable => 101,
                SocketError.TimedOut => 110,
                SocketError.AddressFamilyNotSupported => 97,
                SocketError.InvalidArgument => 22,
                SocketError.TooManyOpenSockets => 24,
                _ => -1,
            };
            if (errno > 0)
            {
                return ((Errno)errno).HostMessage();
            }
        }
        return e.Message;
    }

    internal static AddrPort ToAddrPort(IPEndPoint ep)
    {
        byte[] b = ep.Address.GetAddressBytes();
        GoNetip.Addr a = b.Length == 4 ? GoNetip.Addr.From4(b) : GoNetip.Addr.From16(b);
        return new AddrPort(a, (ushort)ep.Port);
    }

    internal static IPEndPoint ToEndPoint(AddrPort ap, AddressFamily family)
    {
        var ip = new IPAddress(ap.Addr.AsSlice());
        if (family == AddressFamily.InterNetworkV6 && ip.AddressFamily == AddressFamily.InterNetwork)
        {
            ip = ip.MapToIPv6();
        }
        return new IPEndPoint(ip, ap.Port);
    }

    // Parses a numeric "host:port" with Go's rules for an empty host.
    private static GoError? ParseBind(string network, string address, out IPEndPoint ep)
    {
        ep = null!;
        if (!GoNet.SplitHostPort(address, out string host, out string port, out string? err))
        {
            return new NetError($"listen {network} {address}: {err}");
        }
        if (!ushort.TryParse(port, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out ushort p))
        {
            return new NetError($"listen {network} {address}: unknown port");
        }
        IPAddress ip;
        if (host.Length == 0)
        {
            ip = network.EndsWith('6') ? IPAddress.IPv6Any : network.EndsWith('4') ? IPAddress.Any : IPAddress.IPv6Any;
        }
        else if (host == "localhost")
        {
            ip = IPAddress.Loopback;
        }
        else if (!IPAddress.TryParse(host, out ip!))
        {
            return new NetError($"listen {network} {address}: no such host");
        }
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }
        ep = new IPEndPoint(ip, p);
        return null;
    }

    /// <summary>net.Listen for "tcp", "tcp4", and "tcp6".</summary>
    public static GoError? ListenTCP(string network, string address, out INetListener? ln)
    {
        ln = null;
        GoError? err = ParseBind(network, address, out IPEndPoint ep);
        if (err is not null)
        {
            return err;
        }
        if ((network == "tcp4" && ep.AddressFamily != AddressFamily.InterNetwork) || (network == "tcp6" && ep.AddressFamily != AddressFamily.InterNetworkV6))
        {
            return new NetError($"listen {network} {address}: address {ep.Address}: non-IPv{(network == "tcp4" ? 4 : 6)} address");
        }
        var s = new Socket(ep.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            }
            if (ep.AddressFamily == AddressFamily.InterNetworkV6 && ep.Address.Equals(IPAddress.IPv6Any) && network == "tcp")
            {
                s.DualMode = true;
            }
            s.Bind(ep);
            s.Listen(4096);
        }
        catch (SocketException e)
        {
            s.Dispose();
            return new NetError($"listen {network} {address}: bind: {ErrText(e)}", false, e);
        }
        ln = new SocketListener(s);
        return null;
    }

    /// <summary>net.ListenPacket for "udp", "udp4", and "udp6".</summary>
    public static GoError? ListenUDP(string network, string address, out IUdpPacketConn? pc)
    {
        pc = null;
        GoError? err = ParseBind(network, address, out IPEndPoint ep);
        if (err is not null)
        {
            return err;
        }
        if ((network == "udp4" && ep.AddressFamily != AddressFamily.InterNetwork) || (network == "udp6" && ep.AddressFamily != AddressFamily.InterNetworkV6))
        {
            return new NetError($"listen {network} {address}: address {ep.Address}: non-IPv{(network == "udp4" ? 4 : 6)} address");
        }
        Socket s;
        try
        {
            s = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressFamilyNotSupported && network == "udp" && ep.Address.Equals(IPAddress.IPv6Any))
        {
            // Go's wildcard listen falls back to IPv4 on a host without IPv6.
            ep = new IPEndPoint(IPAddress.Any, ep.Port);
            s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        }
        try
        {
            if (ep.AddressFamily == AddressFamily.InterNetworkV6 && ep.Address.Equals(IPAddress.IPv6Any) && network == "udp")
            {
                s.DualMode = true;
            }
            s.Bind(ep);
        }
        catch (SocketException e)
        {
            s.Dispose();
            return new NetError($"listen {network} {address}: bind: {ErrText(e)}", false, e);
        }
        pc = new SocketUdpConn(s);
        return null;
    }

    /// <summary>
    /// listenUnixSocket: binds a Unix socket at path, replacing a socket file
    /// an earlier run left behind and refusing any other file. The socket is
    /// created outside System.Net.Sockets, which would delete the file on close.
    /// </summary>
    public static GoError? ListenUnixSocket(string path, out INetListener? ln)
    {
        ln = null;
        // Go: os.Lstat, then refuse anything but a socket.
        if (LstatKind(path, out bool isSocket))
        {
            if (!isSocket)
            {
                return new GoError($"netbackend: {path} exists and is not a socket");
            }
            try
            {
                File.Delete(path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                return new GoError($"netbackend: remove the old socket {path}: remove {path}: {e.Message}");
            }
        }
        Socket s;
        if (OperatingSystem.IsWindows())
        {
            int we = Win32UnixSocket.Listen(path, 4096, out nint h);
            if (we != 0)
            {
                return new GoError($"netbackend: bind unix {path}: listen unix {path}: bind: {Win32.ErrorText((uint)we)}");
            }
            s = new Socket(new SafeSocketHandle(h, true));
        }
        else
        {
            int e = UnixSocket.Socket(false, out int fd);
            if (e != 0)
            {
                return new GoError($"netbackend: bind unix {path}: listen unix {path}: socket: {((Errno)e).HostMessage()}");
            }
            e = UnixSocket.Bind(fd, path);
            string what = "bind";
            if (e == 0)
            {
                e = UnixSocket.Listen(fd, 4096);
                what = "listen";
            }
            if (e != 0)
            {
                UnixSocket.Close(fd);
                return new GoError($"netbackend: bind unix {path}: listen unix {path}: {what}: {((Errno)e).HostMessage()}");
            }
            s = new Socket(new SafeSocketHandle(fd, true));
        }
        if (!OperatingSystem.IsWindows())
        {
            try
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                s.Dispose();
                try
                {
                    File.Delete(path);
                }
                catch (IOException)
                {
                }
                return new GoError($"netbackend: restrict the socket {path} to its owner: chmod {path}: {e.Message}");
            }
        }
        ln = new SocketListener(s);
        return null;
    }

    // Reports whether path exists (lstat) and whether it is a socket.
    private static bool LstatKind(string path, out bool isSocket)
    {
        isSocket = false;
        if (OperatingSystem.IsWindows())
        {
            // AF_UNIX socket files are reparse points on Windows.
            if (!File.Exists(path) && !Directory.Exists(path))
            {
                return false;
            }
            isSocket = File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
            return true;
        }
        byte[] p = System.Text.Encoding.UTF8.GetBytes(path + "\0");
        if (Posix.StatMode(p, true, out uint mode) != 0)
        {
            return false;
        }
        isSocket = (mode & 0xF000) == 0xC000;
        return true;
    }
}
