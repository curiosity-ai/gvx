// Port of pkg/netbackend/packet_link.go, packet_link_sock_unix.go, and
// packet_link_sock_windows.go: guest eth0 over an embedder's byte stream of
// 4-byte big-endian length-prefixed L3 IP packets (network mode "link").
//
// Go takes a net.Conn; the port takes a Stream. A NetworkStream is checked
// for SOCK_STREAM through its Socket, which covers both host files. Go's
// goroutines become dedicated threads. Frames come from ArrayPool instead
// of one allocation per packet.

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;
using Gvx.Errors;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Tcpip.Link.Wgtun;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Tuning;
using static Gvx.Tcpip.Header.Header;
using ChannelEP = Gvx.Tcpip.Link.Channel.Endpoint;
using IpAddr = Gvx.GoNetip.Addr;
using NestedEP = Gvx.Tcpip.Link.Nested.Endpoint;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TcpipRoute = Gvx.Tcpip.Route;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Netbackend;

/// <summary>Configures a PacketLink (Go: PacketLinkConfig).</summary>
public sealed class PacketLinkConfig
{
    /// <summary>The pre-connected stream of framed L3 IP packets. The link owns it.</summary>
    public Stream? Conn;

    /// <summary>The initial L3 MTU of eth0 (68 to 65535); zero selects 1500.</summary>
    public uint MTU;

    /// <summary>The IPv4 address and prefix of eth0; invalid selects 10.0.2.15/24.</summary>
    public GoNetip.Prefix GuestIPv4;

    /// <summary>The IPv4 gateway of the default route; invalid installs an on-link default route.</summary>
    public IpAddr GatewayIPv4;

    /// <summary>The nameservers of the guest resolv.conf; empty selects 10.0.2.3.</summary>
    public IpAddr[] DNSServers = [];

    /// <summary>Optional guest stack features.</summary>
    public StackOptions Stack = new();

    /// <summary>Queue sizes; the default selects the registry defaults.</summary>
    public TuningValues Tuning;
}

/// <summary>Bridges guest eth0 to a peer over a length-prefixed L3 packet stream (Go: PacketLink).</summary>
public sealed partial class PacketLink
{
    /// <summary>The network mode name ("link").</summary>
    public const string ModeLink = "link";

    /// <summary>The default initial L3 MTU of eth0.</summary>
    public const uint DefaultPacketLinkMTU = 1500;

    /// <summary>The lower bound of the eth0 MTU and wire frames.</summary>
    public const uint PacketLinkMinMTU = 68;

    /// <summary>The upper bound of the eth0 MTU and wire frames.</summary>
    public const uint PacketLinkMaxMTU = 65535;

    private const int HeaderSize = 4;

    /// <summary>ErrInvalidPacketLinkConfig marks invalid PacketLinkConfig fields.</summary>
    public static readonly GoError ErrInvalidPacketLinkConfig = new("netbackend: invalid packet link configuration");

    private static readonly int[] s_sockBufTargets = [4 << 20, 2 << 20, 1 << 20, 512 << 10, 256 << 10];

    private readonly Stream _conn;
    private readonly uint _mtu;
    private readonly GoNetip.Prefix _guestIPv4;
    private readonly IpAddr _gatewayIPv4;
    private readonly IpAddr[] _dnsServers;
    private readonly StackOptions _stackOpts;
    private readonly int _queueLen;

    private readonly Lock _mu = new();
    private NetStack? _stack;
    private ChannelEP? _channelEP;
    private bool _started;
    private bool _transportClosed;
    private bool _inSaveQuiesce;
    private bool _pendingChEPClose;
    private bool _chEPClosed;
    private bool _closed;

    private int _quiesced;
    private RWMutex _injectMu;

    private readonly CancellationTokenSource _loop = new();
    // The eth0 drain: a channel notification moves queued packets to _tx on
    // the sender's thread, and the writer pulls more after each write. Go
    // runs a drain goroutine; a thread here would add a wakeup per packet.
    private readonly Lock _drainMu = new();
    private bool _draining;
    private ChannelEP? _drainEP;
    private Gvx.Tcpip.Link.Channel.NotificationHandle? _drainHandle;
    private byte[]? _scratch;

    private readonly BlockingCollection<byte[]> _tx;
    private readonly List<Thread> _loops = [];

    private PacketLink(Stream conn, uint mtu, GoNetip.Prefix guest, IpAddr gateway, IpAddr[] dns, StackOptions stackOpts, int queueLen)
    {
        _conn = conn;
        _mtu = mtu;
        _guestIPv4 = guest;
        _gatewayIPv4 = gateway;
        _dnsServers = dns;
        _stackOpts = stackOpts;
        _queueLen = queueLen;
        _tx = new BlockingCollection<byte[]>(new ConcurrentQueue<byte[]>(), Math.Max(1, queueLen));
    }

    internal bool Quiesced => Volatile.Read(ref _quiesced) != 0;

    /// <summary>
    /// Validates that conn is set and is not a datagram socket. Streams
    /// without a socket (pipes, in-memory streams) are accepted (ValidatePacketLinkConn).
    /// </summary>
    public static GoError? ValidatePacketLinkConn(Stream? conn)
    {
        if (conn is null)
        {
            return new GoError($"{ErrInvalidPacketLinkConfig.Message}: Conn must not be nil", ErrInvalidPacketLinkConfig);
        }
        if (conn is NetworkStream ns)
        {
            SocketType t;
            try
            {
                t = ns.Socket.SocketType;
            }
            catch (Exception e) when (e is ObjectDisposedException or SocketException)
            {
                return null;
            }
            if (t != SocketType.Stream)
            {
                return new GoError($"{ErrInvalidPacketLinkConfig.Message}: packet link connection socket type {(int)t} is not SOCK_STREAM", ErrInvalidPacketLinkConfig);
            }
        }
        return null;
    }

    private static GoError Invalid(string what) => new($"{ErrInvalidPacketLinkConfig.Message}: {what}", ErrInvalidPacketLinkConfig);

    private static string PrefixText(GoNetip.Prefix p) => p.ToString();

    private static GoError? Normalize(PacketLinkConfig cfg, out PacketLink? link)
    {
        link = null;
        GoError? err = ValidatePacketLinkConn(cfg.Conn);
        if (err is not null)
        {
            return err;
        }
        uint mtu = cfg.MTU == 0 ? DefaultPacketLinkMTU : cfg.MTU;
        if (mtu < PacketLinkMinMTU || mtu > PacketLinkMaxMTU)
        {
            return Invalid($"MTU {mtu} out of range [{PacketLinkMinMTU}, {PacketLinkMaxMTU}]");
        }
        GoNetip.Prefix guest = cfg.GuestIPv4;
        if (!guest.IsValid)
        {
            guest = GoNetip.PrefixFrom(GoNetip.ParseAddr(Netbackend.DefaultGuestIPv4), 24);
        }
        else
        {
            IpAddr addr = guest.Addr;
            if (!addr.Is4 || addr.Is4In6 || addr.IsUnspecified || guest.Bits < 1 || guest.Bits > 32)
            {
                return Invalid($"invalid GuestIPv4 {GoText.Quote(PrefixText(cfg.GuestIPv4))}");
            }
        }
        IpAddr gw = cfg.GatewayIPv4;
        if (gw.IsValid && (!gw.Is4 || gw.Is4In6 || gw.IsUnspecified || gw == guest.Addr))
        {
            return Invalid($"invalid GatewayIPv4 {GoText.Quote(gw.ToString())}");
        }
        IpAddr[] dns;
        if (cfg.DNSServers.Length == 0)
        {
            dns = [GoNetip.ParseAddr(Netbackend.HostDNSIPv4)];
        }
        else
        {
            dns = new IpAddr[cfg.DNSServers.Length];
            for (int i = 0; i < dns.Length; i++)
            {
                IpAddr a = cfg.DNSServers[i];
                if (!a.IsValid || a.Zone.Length != 0)
                {
                    return Invalid($"invalid DNS server {GoText.Quote(a.IsValid ? a.ToString() : "invalid IP")}");
                }
                dns[i] = a.Unmap();
            }
        }
        link = new PacketLink(cfg.Conn!, mtu, guest, gw, dns, cfg.Stack, (int)cfg.Tuning.Int(Tuning.Tuning.LinkQueueLength));
        return null;
    }

    // tunePacketLinkConn: Nagle off and larger socket buffers, errors ignored.
    private static void TuneConn(Stream conn)
    {
        if (conn is not NetworkStream ns)
        {
            return;
        }
        Socket s = ns.Socket;
        try
        {
            if (s.ProtocolType == ProtocolType.Tcp)
            {
                s.NoDelay = true;
            }
        }
        catch (SocketException)
        {
        }
        foreach (SocketOptionName opt in (ReadOnlySpan<SocketOptionName>)[SocketOptionName.ReceiveBuffer, SocketOptionName.SendBuffer])
        {
            foreach (int size in s_sockBufTargets)
            {
                try
                {
                    s.SetSocketOption(SocketOptionLevel.Socket, opt, size);
                    break;
                }
                catch (SocketException)
                {
                }
            }
        }
    }

    // packetLinkEndpoint: the channel endpoint, dropping outbound packets while quiesced.
    private sealed class LinkEndpoint : NestedEP
    {
        private readonly PacketLink _link;

        public LinkEndpoint(ChannelEP child, PacketLink link)
        {
            _link = link;
            Init(child, this);
        }

        public override Error? WritePackets(PacketBufferList pkts, out long n)
        {
            if (_link.Quiesced)
            {
                n = pkts.Len();
                return null;
            }
            return base.WritePackets(pkts, out n);
        }
    }

    private GoError? ConfigureNIC(NetStack s, ChannelEP chEP)
    {
        GoError? err = StackSetup.CreateNamedNICWithMTURange(s, (NICID)Netbackend.Eth0NICID, Netbackend.Eth0NICName, new LinkEndpoint(chEP, this), PacketLinkMinMTU, PacketLinkMaxMTU);
        if (err is not null)
        {
            return err;
        }
        var v4 = new ProtocolAddress
        {
            Protocol = Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(_guestIPv4.Addr.As4()), _guestIPv4.Bits),
        };
        Error? terr = s.AddProtocolAddress((NICID)Netbackend.Eth0NICID, v4, default);
        if (terr is not null)
        {
            return new GoError($"netbackend: add packet link guest IPv4 address: {terr}");
        }
        var defaultRoute = new TcpipRoute { Destination = IPv4EmptySubnet, NIC = (NICID)Netbackend.Eth0NICID };
        if (_gatewayIPv4.IsValid)
        {
            defaultRoute.Gateway = Address.AddrFrom4(_gatewayIPv4.As4());
        }
        s.SetRouteTable([new TcpipRoute { Destination = IPv4LoopbackSubnet, NIC = (NICID)Netbackend.LoopbackNICID }, defaultRoute]);
        return null;
    }

    /// <summary>
    /// Validates cfg, tunes the socket before lockdown, builds the guest
    /// stack with lo and eth0, and starts the frame loops
    /// (NewPacketLinkStack). On error it closes cfg.Conn.
    /// </summary>
    public static GoError? NewPacketLinkStack(PacketLinkConfig cfg, out NetStack? stack, out PacketLink? link)
    {
        stack = null;
        link = null;
        GoError? err = NewLink(cfg, out PacketLink? pl);
        if (err is not null)
        {
            return err;
        }
        err = Netbackend.NewLoopbackStack(pl!._stackOpts, out NetStack? s);
        if (err is not null)
        {
            pl!.Close();
            return err;
        }
        ChannelEP chEP = Gvx.Tcpip.Link.Channel.Channel.New(pl!._queueLen, pl._mtu, default);
        err = pl.ConfigureNIC(s!, chEP);
        if (err is not null)
        {
            chEP.Close();
            s!.Close();
            pl.Close();
            return err;
        }
        lock (pl._mu)
        {
            pl._stack = s;
            pl._channelEP = chEP;
            pl._started = true;
            pl.StartLoopsLocked(chEP);
        }
        stack = s;
        link = pl;
        return null;
    }

    private static GoError? NewLink(PacketLinkConfig cfg, out PacketLink? link)
    {
        GoError? err = Normalize(cfg, out link);
        if (err is not null)
        {
            cfg.Conn?.Dispose();
            return err;
        }
        TuneConn(link!._conn);
        return null;
    }

    private void StartLoopsLocked(ChannelEP chEP)
    {
        foreach ((string name, ThreadStart fn) in new (string, ThreadStart)[] { ("netbe-link-read", () => ReadLoop(chEP)), ("netbe-link-write", WriteLoop) })
        {
            var t = new Thread(fn) { IsBackground = true, Name = name };
            _loops.Add(t);
            t.Start();
        }
        StartDrainLocked(chEP);
    }

    private sealed class DrainNotify(PacketLink link) : Gvx.Tcpip.Link.Channel.INotification
    {
        public void WriteNotify() => link.DrainAvailable();
    }

    // startDrainLocked: starts moving eth0's outbound packets to the writer.
    private void StartDrainLocked(ChannelEP chEP)
    {
        lock (_drainMu)
        {
            _draining = true;
            _drainEP = chEP;
            _drainHandle = chEP.AddNotify(new DrainNotify(this));
        }
        DrainAvailable();
    }

    // Stops the drain. No drain runs once it returns. Reports whether it was running.
    private bool StopDrain()
    {
        lock (_drainMu)
        {
            if (!_draining)
            {
                return false;
            }
            _draining = false;
            if (_drainHandle is not null)
            {
                _drainEP!.RemoveNotify(_drainHandle);
                _drainHandle = null;
            }
            return true;
        }
    }

    private bool Draining
    {
        get
        {
            lock (_drainMu)
            {
                return _draining;
            }
        }
    }

    // drainLoop: moves outbound packets of eth0 to the write queue as frames,
    // while the queue has room. The writer calls it again after each write.
    private void DrainAvailable()
    {
        lock (_drainMu)
        {
            if (!_draining || _loop.IsCancellationRequested)
            {
                return;
            }
            ChannelEP chEP = _drainEP!;
            byte[] scratch = _scratch ??= new byte[PacketLinkMaxMTU];
            while (_tx.Count < _tx.BoundedCapacity)
            {
                PacketBuffer? pkt = chEP.Read();
                if (pkt is null)
                {
                    return;
                }
                bool ok = Wgtun.CopyPacket(pkt, scratch, out int n);
                pkt.DecRef();
                if (!ok || n == 0 || n > PacketLinkMaxMTU)
                {
                    continue;
                }
                byte[] frame = ArrayPool<byte>.Shared.Rent(HeaderSize + n);
                BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)n);
                scratch.AsSpan(0, n).CopyTo(frame.AsSpan(HeaderSize));
                if (!_tx.TryAdd(frame))
                {
                    ArrayPool<byte>.Shared.Return(frame);
                    return;
                }
            }
        }
    }

    // writeLoop: writes queued frames to the stream.
    private void WriteLoop()
    {
        CancellationToken ct = _loop.Token;
        while (true)
        {
            byte[] frame;
            try
            {
                frame = _tx.Take(ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            int n = HeaderSize + (int)BinaryPrimitives.ReadUInt32BigEndian(frame);
            try
            {
                _conn.Write(frame, 0, n);
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or NotSupportedException)
            {
                CloseTransport();
                return;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(frame);
            }
            DrainAvailable();
        }
    }

    // readLoop: reads frames from the stream and injects them into eth0.
    private void ReadLoop(ChannelEP chEP)
    {
        byte[] hdr = new byte[HeaderSize];
        byte[] buf = new byte[PacketLinkMaxMTU];
        while (true)
        {
            try
            {
                _conn.ReadExactly(hdr);
                uint n = BinaryPrimitives.ReadUInt32BigEndian(hdr);
                if (n == 0 || n > PacketLinkMaxMTU)
                {
                    CloseTransport();
                    return;
                }
                _conn.ReadExactly(buf, 0, (int)n);
                if (Wgtun.IPPacketProtocol(buf.AsSpan(0, (int)n), out NetworkProtocolNumber proto) is not null)
                {
                    continue;
                }
                _injectMu.RLock();
                try
                {
                    if (!Quiesced && !_loop.IsCancellationRequested)
                    {
                        PacketBuffer pkt = PacketBuffer.NewPacketBuffer(new PacketBufferOptions { Payload = Gvx.Buffer.MakeWithData(buf.AsSpan(0, (int)n)) });
                        chEP.InjectInbound(proto, pkt);
                        pkt.DecRef();
                    }
                }
                finally
                {
                    _injectMu.RUnlock();
                }
            }
            catch (Exception e) when (e is IOException or EndOfStreamException or ObjectDisposedException or NotSupportedException)
            {
                CloseTransport();
                return;
            }
        }
    }

    /// <summary>
    /// Stops inbound injection and the eth0 reader, and drains queued
    /// outbound packets while the kernel saves state (QuiesceForSave).
    /// </summary>
    public void QuiesceForSave()
    {
        lock (_mu)
        {
            Volatile.Write(ref _quiesced, 1);
            _inSaveQuiesce = true;
            _injectMu.Lock();
            _injectMu.Unlock();
            StopDrain();
        }
        lock (_mu)
        {
            if (_channelEP is not null && !_chEPClosed)
            {
                _channelEP.Drain();
            }
        }
    }

    /// <summary>Completes deferred closes and resumes the link after a save (ResumeAfterSave).</summary>
    public GoError? ResumeAfterSave()
    {
        lock (_mu)
        {
            _inSaveQuiesce = false;
            if (_pendingChEPClose && _channelEP is not null && !_chEPClosed)
            {
                _pendingChEPClose = false;
                _chEPClosed = true;
                _channelEP.Close();
            }
            if (_closed || _transportClosed || !_started)
            {
                return null;
            }
            Volatile.Write(ref _quiesced, 0);
            if (!Draining && _channelEP is not null)
            {
                StartDrainLocked(_channelEP);
            }
            return null;
        }
    }

    /// <summary>The guest resolv.conf for the configured DNS servers (GuestResolvConf).</summary>
    public string GuestResolvConf()
    {
        var b = new StringBuilder();
        foreach (IpAddr a in _dnsServers)
        {
            b.Append("nameserver ").Append(a.ToString()).Append('\n');
        }
        return b.ToString();
    }

    /// <summary>The eth0 channel endpoint, or null before attachment.</summary>
    public ChannelEP? ChannelEndpoint()
    {
        lock (_mu)
        {
            return _channelEP;
        }
    }

    /// <summary>The guest stack, or null before attachment.</summary>
    public NetStack? Stack()
    {
        lock (_mu)
        {
            return _stack;
        }
    }

    // closeTransport: closes the stream and eth0 queue, keeping the stack's loopback alive.
    private void CloseTransport()
    {
        lock (_mu)
        {
            if (_transportClosed)
            {
                return;
            }
            _transportClosed = true;
            Volatile.Write(ref _quiesced, 1);
            StopDrain();
            _loop.Cancel();
            if (_channelEP is not null && !_chEPClosed)
            {
                if (_inSaveQuiesce)
                {
                    _pendingChEPClose = true;
                }
                else
                {
                    _chEPClosed = true;
                    _channelEP.Close();
                }
            }
        }
        try
        {
            _conn.Dispose();
        }
        catch (IOException)
        {
        }
    }

    /// <summary>Closes the stream, stops the loops, and closes the guest stack. Idempotent.</summary>
    public void Close()
    {
        NetStack? st;
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            _closed = true;
            _inSaveQuiesce = false;
            if (_pendingChEPClose && _channelEP is not null && !_chEPClosed)
            {
                _pendingChEPClose = false;
                _chEPClosed = true;
                _channelEP.Close();
            }
            st = _stack;
            _stack = null;
        }
        CloseTransport();
        foreach (Thread t in _loops)
        {
            if (t != Thread.CurrentThread)
            {
                t.Join();
            }
        }
        st?.Close();
        while (_tx.TryTake(out byte[]? frame))
        {
            ArrayPool<byte>.Shared.Return(frame);
        }
    }
}

public static partial class Netbackend
{
    /// <summary>NewLoopbackStack: a guest stack with lo and its route.</summary>
    public static GoError? NewLoopbackStack(StackOptions? opts, out NetStack? s)
    {
        GoError? err = StackSetup.NewStack(opts, out s);
        if (err is not null)
        {
            return err;
        }
        err = ConfigureLoopbackNIC(s!, (NICID)LoopbackNICID);
        if (err is not null)
        {
            s!.Close();
            s = null;
            return err;
        }
        s!.SetRouteTable([new TcpipRoute { Destination = IPv4LoopbackSubnet, NIC = (NICID)LoopbackNICID }]);
        return null;
    }

    /// <summary>configureLoopbackNIC: lo with 127.0.0.1/8.</summary>
    internal static GoError? ConfigureLoopbackNIC(NetStack s, NICID nicID)
    {
        GoError? err = StackSetup.CreateNamedNIC(s, nicID, LoopbackNICName, Gvx.Tcpip.Link.Loopback.Loopback.New());
        if (err is not null)
        {
            return err;
        }
        var lo = new ProtocolAddress
        {
            Protocol = Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4(127, 0, 0, 1), 8),
        };
        Error? terr = s.AddProtocolAddress(nicID, lo, default);
        if (terr is not null)
        {
            return new GoError($"netbackend: add 127.0.0.1/8 to lo: {terr}");
        }
        return null;
    }
}
