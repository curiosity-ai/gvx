// Port of pkg/hostlockdown/dial.go and dial_other.go. Go's net.Conn,
// net.Listener, and net.PacketConn become System.Net.Sockets.Socket. On
// Windows after Apply, netbroker_windows.go routes the calls through the
// socket broker threads (see NetBroker.Windows.cs).

using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Gvx.Hostlockdown;

public static partial class Hostlockdown
{
    /// <summary>
    /// Dials an outbound host network connection. On Windows after Apply
    /// with AllowOutboundNet, TCP and UDP dials run on the socket broker so
    /// sandbox threads keep their NULL_SID restriction.
    /// </summary>
    public static Socket DialContext(string network, string address, CancellationToken ct = default)
    {
        if (OperatingSystem.IsWindows() && TryBrokerDial(network, address, ct, out Socket? conn))
        {
            return conn!;
        }
        return DialHost(network, address, ct);
    }

    /// <summary>Accepts one inbound connection from a pre-bound listener.</summary>
    public static Socket AcceptListener(Socket ln)
    {
        if (OperatingSystem.IsWindows() && TryBrokerAccept(ln, out Socket? conn))
        {
            return conn!;
        }
        return ln.Accept();
    }

    /// <summary>
    /// Binds a TCP listener on a host loopback address (127.0.0.1 or ::1).
    /// After Apply it requires AllowOutboundNet and AllowLoopbackBind.
    /// </summary>
    public static Socket ListenLoopback(string network, string address)
    {
        if (network is not ("tcp" or "tcp4" or "tcp6"))
        {
            throw new LockdownException($"hostlockdown: ListenLoopback rejects network {GoText.Quote(network)}");
        }
        ValidateLoopbackBind(address);
        if (IsLockedDown() && !s_loopbackBindAllowed)
        {
            throw new LockdownException("hostlockdown: loopback bind is disabled");
        }
        return ListenHostLoopback(network, address, stream: true);
    }

    /// <summary>
    /// Binds a UDP packet socket on a host loopback address. After Apply it
    /// requires AllowOutboundNet and AllowLoopbackBind.
    /// </summary>
    public static Socket ListenPacketLoopback(string network, string address)
    {
        if (network is not ("udp" or "udp4" or "udp6"))
        {
            throw new LockdownException($"hostlockdown: ListenPacketLoopback rejects network {GoText.Quote(network)}");
        }
        ValidateLoopbackBind(address);
        if (IsLockedDown() && !s_loopbackBindAllowed)
        {
            throw new LockdownException("hostlockdown: loopback bind is disabled");
        }
        return ListenHostLoopback(network, address, stream: false);
    }

    /// <summary>
    /// Binds a TCP listener on a host IP address authorized by
    /// AllowLoopbackBind or AllowedBindAddrs. Generic "tcp" narrows to
    /// "tcp4" or "tcp6" from the IP literal.
    /// </summary>
    public static Socket ListenAllowed(string network, string address)
    {
        if (!TryParseAndNarrowBind("tcp", network, address, out string narrowNet, out string canonAddr, out NetipAddr addr, out string? err))
        {
            throw new LockdownException($"hostlockdown: ListenAllowed: {err}");
        }
        if (!IsBindAddrAllowed(addr))
        {
            throw new LockdownException($"hostlockdown: bind address {GoText.Quote(addr.ToString())} is not allowed under host lockdown");
        }
        return ListenHostAllowed(narrowNet, canonAddr, stream: true);
    }

    /// <summary>
    /// Binds a UDP packet socket on a host IP address authorized by
    /// AllowLoopbackBind or AllowedBindAddrs. Generic "udp" narrows to
    /// "udp4" or "udp6" from the IP literal.
    /// </summary>
    public static Socket ListenPacketAllowed(string network, string address)
    {
        if (!TryParseAndNarrowBind("udp", network, address, out string narrowNet, out string canonAddr, out NetipAddr addr, out string? err))
        {
            throw new LockdownException($"hostlockdown: ListenPacketAllowed: {err}");
        }
        if (!IsBindAddrAllowed(addr))
        {
            throw new LockdownException($"hostlockdown: bind address {GoText.Quote(addr.ToString())} is not allowed under host lockdown");
        }
        return ListenHostAllowed(narrowNet, canonAddr, stream: false);
    }

    internal static bool TryParseAndNarrowBind(string baseNet, string network, string address, out string narrowNet, out string canonAddr, out NetipAddr addr, out string? err)
    {
        narrowNet = canonAddr = "";
        addr = default;
        string v4Net = baseNet + "4", v6Net = baseNet + "6";
        if (network != baseNet && network != v4Net && network != v6Net)
        {
            err = $"rejects network {GoText.Quote(network)}";
            return false;
        }
        if (!GoNet.SplitHostPort(address, out string host, out string port, out string? splitErr))
        {
            err = $"invalid bind address {GoText.Quote(address)}: {splitErr}";
            return false;
        }
        if (!NetipAddr.TryParse(host, out NetipAddr parsed) || parsed.Zone.Length != 0)
        {
            err = $"bind address {GoText.Quote(address)} must use a bare IP literal";
            return false;
        }
        addr = parsed.Unmap();
        string wantNet = addr.Is6 ? v6Net : v4Net;
        if (network != baseNet && network != wantNet)
        {
            err = $"network {GoText.Quote(network)} does not match address family of {GoText.Quote(addr.ToString())}";
            addr = default;
            return false;
        }
        err = null;
        narrowNet = wantNet;
        canonAddr = GoNet.JoinHostPort(addr.ToString(), port);
        return true;
    }

    internal static NetipAddr ParseBindHostAddr(string address)
    {
        if (!GoNet.SplitHostPort(address, out string host, out _, out string? err))
        {
            throw new LockdownException($"hostlockdown: invalid bind address {GoText.Quote(address)}: {err}");
        }
        if (!NetipAddr.TryParse(host, out NetipAddr addr) || addr.Zone.Length != 0)
        {
            throw new LockdownException($"hostlockdown: bind address {GoText.Quote(address)} must use a bare IP literal");
        }
        return addr.Unmap();
    }

    internal static void ValidateLoopbackBind(string address)
    {
        NetipAddr addr = ParseBindHostAddr(address);
        if (!addr.IsLoopback)
        {
            throw new LockdownException($"hostlockdown: bind address {GoText.Quote(address)} is not a loopback IP");
        }
    }

    private static Socket ListenHostLoopback(string network, string address, bool stream)
    {
        if (OperatingSystem.IsWindows() && TryBrokerListen(network, address, stream, loopback: true, out Socket? s))
        {
            return s!;
        }
        return ListenHost(network, address, stream);
    }

    private static Socket ListenHostAllowed(string network, string address, bool stream)
    {
        if (OperatingSystem.IsWindows() && TryBrokerListen(network, address, stream, loopback: false, out Socket? s))
        {
            return s!;
        }
        return ListenHost(network, address, stream);
    }

    /// <summary>
    /// net.Listen or net.ListenPacket on an IP literal address. The address
    /// family follows the network suffix, or the literal for "tcp" and
    /// "udp". A generic network on the IPv6 wildcard opens a dual-stack
    /// socket, as Go does.
    /// </summary>
    internal static Socket ListenHost(string network, string address, bool stream)
    {
        IPEndPoint ep = ParseEndPoint(network, address, out bool dualStack);
        var s = new Socket(ep.AddressFamily, stream ? SocketType.Stream : SocketType.Dgram, stream ? ProtocolType.Tcp : ProtocolType.Udp);
        try
        {
            if (dualStack)
            {
                s.DualMode = true;
            }
            if (stream && !OperatingSystem.IsWindows())
            {
                s.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            }
            s.Bind(ep);
            if (stream)
            {
                s.Listen(4096);
            }
            return s;
        }
        catch
        {
            s.Dispose();
            throw;
        }
    }

    private static IPEndPoint ParseEndPoint(string network, string address, out bool dualStack)
    {
        dualStack = false;
        if (!GoNet.SplitHostPort(address, out string host, out string port, out string? err))
        {
            throw new SocketException((int)SocketError.InvalidArgument, err);
        }
        if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p > 65535)
        {
            throw new SocketException((int)SocketError.InvalidArgument, $"unknown port {port}");
        }
        IPAddress ip;
        if (host.Length == 0)
        {
            ip = network.EndsWith('4') ? IPAddress.Any : IPAddress.IPv6Any;
            dualStack = !network.EndsWith('4') && !network.EndsWith('6');
        }
        else if (!IPAddress.TryParse(host, out ip!))
        {
            throw new SocketException((int)SocketError.HostNotFound, $"no such host {host}");
        }
        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }
        if (network.EndsWith('4') && ip.AddressFamily != AddressFamily.InterNetwork ||
            network.EndsWith('6') && ip.AddressFamily != AddressFamily.InterNetworkV6)
        {
            throw new SocketException((int)SocketError.AddressFamilyNotSupported, $"address {host}: no suitable address");
        }
        if (!network.EndsWith('4') && !network.EndsWith('6') && ip.Equals(IPAddress.IPv6Any))
        {
            dualStack = true;
        }
        return new IPEndPoint(ip, p);
    }

    /// <summary>Go's net.Dialer.DialContext for the tcp and udp networks.</summary>
    internal static Socket DialHost(string network, string address, CancellationToken ct)
    {
        bool stream = network is "tcp" or "tcp4" or "tcp6";
        if (!stream && network is not ("udp" or "udp4" or "udp6"))
        {
            throw new SocketException((int)SocketError.ProtocolNotSupported, $"dial {network}: unknown network {network}");
        }
        if (!GoNet.SplitHostPort(address, out string host, out string port, out string? err))
        {
            throw new SocketException((int)SocketError.InvalidArgument, $"dial {network} {address}: {err}");
        }
        if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out int p) || p > 65535)
        {
            throw new SocketException((int)SocketError.InvalidArgument, $"dial {network} {address}: unknown port");
        }
        IPAddress[] candidates = IPAddress.TryParse(host, out IPAddress? literal)
            ? [literal]
            : Dns.GetHostAddresses(host.Length == 0 ? "localhost" : host, network.EndsWith('4') ? AddressFamily.InterNetwork : network.EndsWith('6') ? AddressFamily.InterNetworkV6 : AddressFamily.Unspecified);
        SocketException? last = null;
        foreach (IPAddress ip in candidates)
        {
            IPAddress target = ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
            var s = new Socket(target.AddressFamily, stream ? SocketType.Stream : SocketType.Dgram, stream ? ProtocolType.Tcp : ProtocolType.Udp);
            try
            {
                s.ConnectAsync(new IPEndPoint(target, p), ct).AsTask().GetAwaiter().GetResult();
                return s;
            }
            catch (SocketException e)
            {
                s.Dispose();
                last = e;
            }
            catch
            {
                s.Dispose();
                throw;
            }
        }
        throw last ?? new SocketException((int)SocketError.HostNotFound, $"dial {network} {address}: no suitable address");
    }
}
