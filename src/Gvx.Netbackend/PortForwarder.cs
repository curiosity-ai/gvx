// Port of the forwarding half of pkg/netbackend/port_forwarder.go: host TCP,
// Unix, and UDP sockets bound before host lockdown that forward inbound
// clients into the guest stack through gonet. The publish specification
// parsers live in PortForwardSpec.cs.
//
// Go's goroutines become background threads; timers become waits on the
// forwarder's context. The restore rebinding (AttachRestoredStack,
// RebindRestore, RebindStack) is ported: it only swaps the target stack.

using System.Net;
using Gvx.Errors;
using Gvx.Sync;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using static Gvx.Tcpip.Header.Header;
using AddrPort = Gvx.GoNetip.AddrPort;
using IpAddr = Gvx.GoNetip.Addr;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TuningKeys = Gvx.Tuning.Tuning;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Netbackend;

/// <summary>A bound host stream listener and its rule (boundTCPForward).</summary>
internal sealed class BoundTCPForward(PortForwardRule rule, INetListener listener)
{
    // PortForwarder._mu guards Rule.
    public PortForwardRule Rule = rule;
    public readonly INetListener Listener = listener;
}

/// <summary>A bound host UDP socket, its rule, and its client sessions (boundUDPForward).</summary>
internal sealed class BoundUDPForward(PortForwardRule rule, IUdpPacketConn packetConn)
{
    // PortForwarder._mu guards Rule, Closed, and Sessions.
    public PortForwardRule Rule = rule;
    public readonly IUdpPacketConn PacketConn = packetConn;
    public bool Closed;
    public readonly Dictionary<AddrPort, UdpForwardSession> Sessions = [];

    // detachSessions: invalidates queued sends before the caller closes the sessions.
    public List<UdpForwardSession> DetachSessions(List<UdpForwardSession>? dst)
    {
        dst ??= [];
        dst.AddRange(Sessions.Values);
        Sessions.Clear();
        return dst;
    }
}

/// <summary>The datagrams of one host client, through one guest endpoint (udpForwardSession).</summary>
internal sealed class UdpForwardSession(AddrPort client, GonetUdpNetConn guest, IEndpoint? ep, GoContext ctx, ActivityClock clock)
{
    public readonly AddrPort Client = client;
    public readonly GonetUdpNetConn Guest = guest;
    public readonly IEndpoint? Ep = ep;
    public readonly GoContext Ctx = ctx;
    public readonly ActivityClock Clock = clock;
    public readonly BandwidthFlow Rx = new();

    public void Close()
    {
        Clock.Stop();
        Guest.Close();
    }
}

/// <summary>
/// Gates the writes of a relay into the guest on the forwarder's pause,
/// keeping half-close (quiescedStreamConn).
/// </summary>
internal sealed class QuiescedStreamConn(INetConn conn, GoContext ctx, Action<GoContext> wait) : INetConn
{
    public EndPoint? RemoteEndPoint => conn.RemoteEndPoint;

    public GoError? Read(Span<byte> b, out int n) => conn.Read(b, out n);

    public GoError? Write(ReadOnlySpan<byte> b, out int n)
    {
        wait(ctx);
        GoError? err = ctx.Err();
        if (err is not null)
        {
            n = 0;
            return err;
        }
        return conn.Write(b, out n);
    }

    public GoError? Close() => conn.Close();

    public GoError? CloseWrite() => conn.CloseWrite();

    public GoError? SetReadDeadline(DateTime t) => conn.SetReadDeadline(t);

    public GoError? SetWriteDeadline(DateTime t) => conn.SetWriteDeadline(t);
}

/// <summary>
/// Binds host listeners and UDP sockets before host lockdown and forwards
/// inbound traffic into the guest stack (Go: PortForwarder).
/// </summary>
public sealed partial class PortForwarder
{
    // acceptBackoffMin and acceptBackoffMax bound the pause after a failed Accept.
    private const long AcceptBackoffMin = 5_000_000;
    private const long AcceptBackoffMax = 1_000_000_000;

    /// <summary>errPublishedTCPDenied.</summary>
    internal static readonly GoError ErrPublishedTCPDenied = new("netbackend: NAT policy denied every target for published TCP connection");

    /// <summary>ErrStaticRuleRequiresForce.</summary>
    public static readonly GoError ErrStaticRuleRequiresForce = new("netbackend: removing a static port rule requires force");

    /// <summary>ErrPortRuleExists.</summary>
    public static readonly GoError ErrPortRuleExists = new("netbackend: port forward rule already exists");

    /// <summary>ErrPortRuleNotFound.</summary>
    public static readonly GoError ErrPortRuleNotFound = new("netbackend: port forward rule not found");

    /// <summary>ErrDynamicPortLimit.</summary>
    public static readonly GoError ErrDynamicPortLimit = new("netbackend: dynamic port limit reached");

    /// <summary>ErrGuestUnixUnavailable: the guest Unix socket dialer is closed or unavailable.</summary>
    public static readonly GoError ErrGuestUnixUnavailable = new("netbackend: guest Unix socket dialer unavailable");

    private static readonly Address s_guestLoopbackIPv4 = Address.AddrFrom4(127, 0, 0, 1);

    private readonly Lock _mu = new();
    private NetStack? _stack;
    private readonly List<BoundTCPForward> _tcpList = [];
    private readonly List<BoundUDPForward> _udpList = [];
    private bool _started;
    private bool _closed;
    private readonly GoContext _ctx;
    private readonly Action _cancel;
    private readonly WaitGroup _wg = new();
    private BandwidthShaper? _bandwidth;
    private NATPolicy? _natPolicy;

    // UDP sends share this gate. Save, rebind, and close drain active guest
    // writes. Acquire it before _mu when an operation needs both.
    private RWMutex _udpHandoff;

    private long _udpIdle;
    private readonly long _udpMaxSessions;
    private long _guestDialWindow;
    private readonly long _guestDialInterval;
    private AcceptFunc? _accept;
    private GuestUnixDialFunc? _guestUnixDial;
    private NetLogger? _log;

    // Non-null between QuiesceForSave and ResumeAfterSave; set when the pause ends. _mu guards it.
    private ManualResetEventSlim? _resumed;

    /// <summary>
    /// An empty forwarder ready for PreBind (NewPortForwarder). The tunables
    /// net.udp.idle_timeout, net.forward.udp_sessions,
    /// net.forward.guest_dial_window, and net.forward.guest_dial_interval set its limits.
    /// </summary>
    public PortForwarder(TuningValues t)
    {
        _ctx = GoContext.WithCancel(GoContext.Background, out _cancel);
        _udpIdle = t.Duration(TuningKeys.UDPIdleTimeout);
        _udpMaxSessions = t.Int(TuningKeys.ForwardUDPSessions);
        _guestDialWindow = t.Duration(TuningKeys.ForwardGuestDialWindow);
        _guestDialInterval = t.Duration(TuningKeys.ForwardGuestDialInterval);
        _maxDynamicPorts = t.Int(TuningKeys.ForwardMaxDynamicPorts);
    }

    /// <summary>Sets the diagnostics sink; null discards them.</summary>
    public void SetLogger(NetLogger? log)
    {
        lock (_mu)
        {
            _log = log;
        }
    }

    private void Debug(string msg, params object?[] attrs) => _log?.Invoke("DEBUG", msg, attrs);

    private void Warn(string msg, params object?[] attrs) => _log?.Invoke("WARN", msg, attrs);

    /// <summary>
    /// Opens every host TCP listener and UDP socket for rules before host
    /// lockdown restricts new binds (PreBind).
    /// </summary>
    public GoError? PreBind(IReadOnlyList<PortForwardRule> rules)
    {
        lock (_mu)
        {
            if (_closed)
            {
                return new GoError("netbackend: PortForwarder is closed");
            }
            foreach (PortForwardRule r in rules)
            {
                string proto = r.Proto.ToLowerInvariant();
                if (proto.Length == 0)
                {
                    proto = r.GuestSocket.Length != 0 ? "unix" : "tcp";
                }
                string hostIP = r.HostIP.Length == 0 ? "127.0.0.1" : r.HostIP;
                string guestIP = r.GuestIP.Length == 0 ? Netbackend.DefaultGuestIPv4 : r.GuestIP;
                string bindAddr = DnsConfig.JoinHostPort(hostIP, r.HostPort.ToString(System.Globalization.CultureInfo.InvariantCulture));

                if (r.GuestSocket.Length != 0)
                {
                    if (proto != "unix")
                    {
                        return new GoError($"netbackend: guest Unix socket {r.GuestSocket} requires protocol unix, not {proto}");
                    }
                    if (r.GuestPort != 0)
                    {
                        return new GoError($"netbackend: guest Unix socket {r.GuestSocket} cannot also specify guest port {r.GuestPort}");
                    }
                    GoError? verr = Netbackend.ValidateGuestUnixSocketPath(r.GuestSocket);
                    if (verr is not null)
                    {
                        return new GoError($"netbackend: invalid guest Unix socket {GoText.Quote(r.GuestSocket)}: {verr.Message}", verr);
                    }
                    if (r.HostSocket.Length != 0)
                    {
                        GoError? uerr = HostSockets.ListenUnixSocket(r.HostSocket, out INetListener? uln);
                        if (uerr is not null)
                        {
                            return uerr;
                        }
                        _tcpList.Add(new BoundTCPForward(new PortForwardRule(Proto: "unix", HostSocket: r.HostSocket, GuestSocket: r.GuestSocket), uln!));
                        continue;
                    }
                    GoError? lerr = HostSockets.ListenTCP("tcp", bindAddr, out INetListener? ln);
                    if (lerr is not null)
                    {
                        return new GoError($"netbackend: bind tcp {bindAddr}: {lerr.Message}", lerr);
                    }
                    _tcpList.Add(new BoundTCPForward(new PortForwardRule(Proto: "unix", HostIP: hostIP, HostPort: ListenerPort(ln!, r.HostPort), GuestSocket: r.GuestSocket), ln!));
                    continue;
                }

                if (r.HostSocket.Length != 0)
                {
                    if (proto != "tcp")
                    {
                        return new GoError($"netbackend: the Unix socket {r.HostSocket} forwards tcp only, not {proto}");
                    }
                    GoError? uerr = HostSockets.ListenUnixSocket(r.HostSocket, out INetListener? uln);
                    if (uerr is not null)
                    {
                        return uerr;
                    }
                    _tcpList.Add(new BoundTCPForward(new PortForwardRule(Proto: "tcp", GuestIP: guestIP, GuestPort: r.GuestPort, HostSocket: r.HostSocket), uln!));
                    continue;
                }

                switch (proto)
                {
                    case "tcp":
                    {
                        GoError? lerr = HostSockets.ListenTCP("tcp", bindAddr, out INetListener? ln);
                        if (lerr is not null)
                        {
                            return new GoError($"netbackend: bind tcp {bindAddr}: {lerr.Message}", lerr);
                        }
                        _tcpList.Add(new BoundTCPForward(new PortForwardRule(Proto: "tcp", HostIP: hostIP, HostPort: ListenerPort(ln!, r.HostPort), GuestIP: guestIP, GuestPort: r.GuestPort), ln!));
                        break;
                    }
                    case "udp":
                    {
                        GoError? perr = HostSockets.ListenUDP("udp", bindAddr, out IUdpPacketConn? pc);
                        if (perr is not null)
                        {
                            return new GoError($"netbackend: bind udp {bindAddr}: {perr.Message}", perr);
                        }
                        UdpRelay.WidenUDPSend(pc is SocketUdpConn su ? su.Socket : pc!);
                        _udpList.Add(new BoundUDPForward(new PortForwardRule(Proto: "udp", HostIP: hostIP, HostPort: pc!.LocalPort, GuestIP: guestIP, GuestPort: r.GuestPort), pc));
                        break;
                    }
                    default:
                        return new GoError($"netbackend: unsupported protocol {GoText.Quote(proto)}");
                }
            }
            return null;
        }
    }

    private static ushort ListenerPort(INetListener ln, ushort fallback) => ln.Addr is IPEndPoint ep ? (ushort)ep.Port : fallback;

    /// <summary>The active rules with resolved host ports (BoundRules).</summary>
    public PortForwardRule[] BoundRules() => [.. BoundRulesWithSource().Select(b => b.Rule)];

    /// <summary>
    /// The active rules with their origin: static first in PreBind order, then
    /// dynamic control rules, then auto-published rules sorted by protocol and port (BoundRulesWithSource).
    /// </summary>
    public BoundPortRule[] BoundRulesWithSource()
    {
        lock (_mu)
        {
            var output = new List<BoundPortRule>();
            foreach (BoundTCPForward b in _tcpList)
            {
                output.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceStatic));
            }
            foreach (BoundUDPForward b in _udpList)
            {
                output.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceStatic));
            }
            foreach (BoundTCPForward b in _manualTCP)
            {
                output.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
            }
            foreach (BoundUDPForward b in _manualUDP)
            {
                output.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
            }
            if (_dynTCP.Count + _dynUDP.Count > 0)
            {
                var keys = new List<DynPortKey>(_dynTCP.Keys);
                keys.AddRange(_dynUDP.Keys);
                keys.Sort(CompareDynPortKey);
                foreach (DynPortKey k in keys)
                {
                    if (k.Proto == "tcp")
                    {
                        if (_dynTCP.TryGetValue(k, out BoundTCPForward? b))
                        {
                            output.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceAuto));
                        }
                    }
                    else if (_dynUDP.TryGetValue(k, out BoundUDPForward? u))
                    {
                        output.Add(new BoundPortRule(u.Rule, Netbackend.PortSourceAuto));
                    }
                }
            }
            return [.. output];
        }
    }

    /// <summary>Updates the guest dial window for future TCP forwards (SetGuestDialWindow).</summary>
    public void SetGuestDialWindow(long d)
    {
        if (d <= 0)
        {
            return;
        }
        lock (_mu)
        {
            _guestDialWindow = d;
        }
    }

    /// <summary>Updates the idle timeout for future UDP sessions (SetUDPIdleTimeout).</summary>
    public void SetUDPIdleTimeout(long d)
    {
        if (d <= 0)
        {
            return;
        }
        lock (_mu)
        {
            _udpIdle = d;
        }
    }

    /// <summary>Sets the accept function for pre-bound listeners; null calls Accept directly (SetAccept).</summary>
    public void SetAccept(AcceptFunc? fn)
    {
        lock (_mu)
        {
            _accept = fn;
        }
    }

    /// <summary>Sets the dialer of Unix stream sockets inside the guest VFS (SetGuestUnixDialer).</summary>
    public void SetGuestUnixDialer(GuestUnixDialFunc? fn)
    {
        lock (_mu)
        {
            _guestUnixDial = fn;
        }
    }

    /// <summary>Shares the sandbox's bandwidth budget; no effect after Start or Close (SetBandwidthShaper).</summary>
    public void SetBandwidthShaper(BandwidthShaper? shaper)
    {
        lock (_mu)
        {
            if (!_started && !_closed)
            {
                _bandwidth = shaper;
            }
        }
    }

    /// <summary>Shares the sandbox's ingress policy; no effect after Start or Close (SetNATPolicy).</summary>
    public void SetNATPolicy(NATPolicy? policy)
    {
        lock (_mu)
        {
            if (!_started && !_closed)
            {
                _natPolicy = policy;
            }
        }
    }

    // Starts every worker. The caller holds _mu.
    private void StartLocked(NetStack s)
    {
        _stack = s;
        _started = true;
        foreach (BoundTCPForward b in _tcpList)
        {
            StartServeTCPLocked(b);
        }
        foreach (BoundTCPForward b in _manualTCP)
        {
            StartServeTCPLocked(b);
        }
        foreach (BoundUDPForward b in _udpList)
        {
            StartServeUDPLocked(b);
        }
        foreach (BoundUDPForward b in _manualUDP)
        {
            StartServeUDPLocked(b);
        }
        if (_dynEnabled)
        {
            _wg.Add(1);
            Go.Run(RunDynamicLoop, "netbe-pf-dyn");
        }
    }

    private void StartServeTCPLocked(BoundTCPForward b)
    {
        _wg.Add(1);
        Go.Run(() => ServeTCP(b), "netbe-pf-tcp");
    }

    private void StartServeUDPLocked(BoundUDPForward b)
    {
        _wg.Add(1);
        Go.Run(() => ServeUDP(b), "netbe-pf-udp");
    }

    /// <summary>
    /// Starts the relay workers of every pre-bound port for the guest stack
    /// s (Start). Does nothing after Close or a first call.
    /// </summary>
    public void Start(NetStack s)
    {
        lock (_mu)
        {
            if (_closed || _started)
            {
                return;
            }
            StartLocked(s);
        }
    }

    /// <summary>
    /// Rebinds every forward to the restored guest stack s without opening
    /// host sockets, starting the workers if Start has not run (AttachRestoredStack).
    /// </summary>
    public GoError? AttachRestoredStack(NetStack? s)
    {
        if (s is null)
        {
            return new GoError("netbackend: restored stack is nil");
        }
        List<UdpForwardSession>? stale = null;
        _udpHandoff.Lock();
        try
        {
            lock (_mu)
            {
                if (_closed)
                {
                    return new GoError("netbackend: PortForwarder is closed");
                }
                if (!_started)
                {
                    StartLocked(s);
                    return null;
                }
                _stack = s;
                _dynFailed.Clear();
                foreach (BoundUDPForward b in _udpList)
                {
                    stale = b.DetachSessions(stale);
                }
                foreach (BoundUDPForward b in _manualUDP)
                {
                    stale = b.DetachSessions(stale);
                }
                foreach (BoundUDPForward b in _dynUDP.Values)
                {
                    stale = b.DetachSessions(stale);
                }
            }
        }
        finally
        {
            _udpHandoff.Unlock();
        }
        if (stale is not null)
        {
            foreach (UdpForwardSession sess in stale)
            {
                sess.Close();
            }
        }
        return null;
    }

    /// <summary>Rebinds every forward to s (RebindRestore).</summary>
    public GoError? RebindRestore(NetStack? s) => AttachRestoredStack(s);

    /// <summary>Updates the target stack of every forward (RebindStack).</summary>
    public void RebindStack(NetStack? s) => AttachRestoredStack(s);

    private NetStack? TargetStack()
    {
        lock (_mu)
        {
            return _stack;
        }
    }

    /// <summary>
    /// Holds back new host clients and the writes of running relays into the
    /// guest until ResumeAfterSave (QuiesceForSave).
    /// </summary>
    public void QuiesceForSave()
    {
        _udpHandoff.Lock();
        try
        {
            lock (_mu)
            {
                _resumed ??= new ManualResetEventSlim();
            }
        }
        finally
        {
            _udpHandoff.Unlock();
        }
    }

    /// <summary>Ends the pause that QuiesceForSave started (ResumeAfterSave).</summary>
    public GoError? ResumeAfterSave()
    {
        lock (_mu)
        {
            if (_resumed is not null)
            {
                _resumed.Set();
                _resumed = null;
            }
            return null;
        }
    }

    // waitResumed: blocks while the forwarder is quiesced or until ctx ends.
    private void WaitResumed(GoContext ctx)
    {
        ManualResetEventSlim? ch;
        lock (_mu)
        {
            ch = _resumed;
        }
        if (ch is null)
        {
            return;
        }
        try
        {
            ch.Wait(ctx.Done);
        }
        catch (OperationCanceledException)
        {
        }
    }

    // spawn: runs fn on a tracked thread; false after Close.
    private bool Spawn(Action fn, string name) => Go.SpawnTracked(_mu, () => _closed, _wg, fn, name);

    // Waits d nanoseconds or until ctx ends. Reports whether ctx ended.
    private static bool Sleep(GoContext ctx, long d)
    {
        int ms = (int)Math.Clamp((d + 999_999) / 1_000_000, 1, int.MaxValue);
        return ctx.Done.WaitHandle.WaitOne(ms);
    }

    private void ServeTCP(BoundTCPForward b)
    {
        try
        {
            AcceptFunc? acceptFn;
            ushort hostPort;
            lock (_mu)
            {
                acceptFn = _accept;
                hostPort = b.Rule.HostPort;
            }
            acceptFn ??= static (INetListener l, out INetConn? c) => l.Accept(out c);
            long backoff = 0;
            while (true)
            {
                GoError? err = acceptFn(b.Listener, out INetConn? hostConn);
                if (err is not null)
                {
                    if (_ctx.Err() is not null || err.Is(NetConns.ErrClosed))
                    {
                        return;
                    }
                    // A transient error such as EMFILE must not end the listener.
                    backoff = Math.Min(Math.Max(2 * backoff, AcceptBackoffMin), AcceptBackoffMax);
                    Warn("netbackend: accept on forwarded port failed", "port", hostPort, "retry_in", backoff, "error", err);
                    if (Sleep(_ctx, backoff))
                    {
                        return;
                    }
                    continue;
                }
                backoff = 0;
                WaitResumed(_ctx);
                PortForwardRule r;
                lock (_mu)
                {
                    r = b.Rule;
                }
                INetConn hc = hostConn!;
                if (r.GuestSocket.Length != 0)
                {
                    string guestSocket = r.GuestSocket;
                    if (!Spawn(() => RelayGuestUnixClient(guestSocket, hc), "netbe-pf-unix"))
                    {
                        hc.Close();
                        return;
                    }
                    continue;
                }
                FullAddress guestAddr = ParseGuestFullAddr(r.GuestIP, r.GuestPort);
                bool fallback = AllowsLoopbackFallback(r.GuestIP);
                IpAddr client = default;
                if (_natPolicy is not null && r.HostSocket.Length == 0 && hc.RemoteEndPoint is IPEndPoint rep)
                {
                    client = HostSockets.ToAddrPort(rep).Addr.Unmap();
                }
                // Unix publications have no IP identity. Track them as unknown so that activating policy revokes them.
                if (!Spawn(() => RelayTCPClient(guestAddr, fallback, client, hc), "netbe-pf-relay"))
                {
                    hc.Close();
                    return;
                }
            }
        }
        finally
        {
            _wg.Done();
        }
    }

    // relayGuestUnixClient: connects hostConn to a Unix socket in the guest VFS,
    // retrying during the dial window while the guest daemon starts.
    private void RelayGuestUnixClient(string guestSocket, INetConn hostConn)
    {
        try
        {
            GuestUnixDialFunc? dialFn;
            long dialWindow, dialInterval;
            lock (_mu)
            {
                dialFn = _guestUnixDial;
                dialWindow = _guestDialWindow;
                dialInterval = _guestDialInterval;
            }
            if (dialFn is null)
            {
                Debug("netbackend: guest unix dialer not configured", "guest_socket", guestSocket);
                return;
            }
            GoContext ctx = GoContext.WithTimeout(_ctx, dialWindow, out Action cancel);
            try
            {
                while (ctx.Err() is null)
                {
                    GoError? dialErr = dialFn(ctx, guestSocket, out INetConn? guestConn);
                    if (dialErr is null)
                    {
                        cancel();
                        try
                        {
                            if (_ctx.Err() is null)
                            {
                                NatForwarder.RelayBidirectional(_ctx, new QuiescedStreamConn(guestConn!, _ctx, WaitResumed), hostConn, null);
                            }
                        }
                        finally
                        {
                            guestConn!.Close();
                        }
                        return;
                    }
                    if (dialErr.Is(ErrGuestUnixUnavailable) || ctx.Err() is not null)
                    {
                        return;
                    }
                    if (Sleep(ctx, dialInterval))
                    {
                        Debug("netbackend: dial guest unix socket for forwarded connection", "guest_socket", guestSocket, "error", dialErr);
                        return;
                    }
                }
            }
            finally
            {
                cancel();
            }
        }
        finally
        {
            hostConn.Close();
        }
    }

    // relayTCPClient: connects hostConn to the guest endpoint, retrying during
    // the guest dial window, and relays both streams.
    private void RelayTCPClient(FullAddress guestAddr, bool fallback, IpAddr client, INetConn hostConn)
    {
        try
        {
            long dialWindow, dialInterval;
            lock (_mu)
            {
                dialWindow = _guestDialWindow;
                dialInterval = _guestDialInterval;
            }
            GoContext ctx = GoContext.WithTimeout(_ctx, dialWindow, out Action cancel);
            try
            {
                while (ctx.Err() is null)
                {
                    GoError err;
                    NetStack? s = TargetStack();
                    if (s is not null)
                    {
                        GoError? dialErr = DialGuestTCP(ctx, s, guestAddr, fallback, client, out INetConn? guestConn, out GoContext? flowCtx, out Action? untrack);
                        if (dialErr is null)
                        {
                            cancel();
                            try
                            {
                                if (flowCtx!.Err() is null)
                                {
                                    NatForwarder.RelayBidirectional(flowCtx, new QuiescedStreamConn(guestConn!, flowCtx, WaitResumed), hostConn, _bandwidth);
                                }
                            }
                            finally
                            {
                                guestConn!.Close();
                                untrack!();
                            }
                            return;
                        }
                        if (ReferenceEquals(dialErr, ErrPublishedTCPDenied))
                        {
                            return;
                        }
                        err = dialErr;
                    }
                    else
                    {
                        err = new GoError("target stack is nil");
                    }
                    if (ctx.Err() is not null)
                    {
                        return;
                    }
                    if (Sleep(ctx, dialInterval))
                    {
                        Debug("netbackend: dial guest for forwarded connection", "guest", guestAddr.Addr, "port", guestAddr.Port, "error", err);
                        return;
                    }
                }
            }
            finally
            {
                cancel();
            }
        }
        finally
        {
            hostConn.Close();
        }
    }

    private GoError? DialGuestTCP(GoContext ctx, NetStack s, FullAddress guestAddr, bool fallback, IpAddr client, out INetConn? conn, out GoContext? flowCtx, out Action? untrack)
    {
        conn = null;
        flowCtx = null;
        untrack = null;
        Span<FullAddress> targets = [guestAddr, default];
        int count = 1;
        if (fallback)
        {
            targets[1] = GuestLoopbackAddr(guestAddr.Port);
            count++;
            if (PrefersGuestLoopback(s, TCPProtocolNumber, guestAddr))
            {
                (targets[0], targets[1]) = (targets[1], targets[0]);
            }
        }
        GoError lastErr = ErrPublishedTCPDenied;
        foreach (FullAddress target in targets[..count])
        {
            GoError? cerr = ctx.Err();
            if (cerr is not null)
            {
                return cerr;
            }
            if (!TrackPublishedFlow(TCPProtocolNumber, client, target, out GoContext fctx, out Action? untrackOne))
            {
                continue;
            }
            GoContext dialCtx = ctx;
            Action? cancel = null;
            if (_natPolicy is not null)
            {
                // The dial window must not end an established relay.
                ctx.Deadline(out DateTime deadline);
                dialCtx = deadline == default ? GoContext.WithCancel(fctx, out cancel) : GoContext.WithDeadline(fctx, deadline, out cancel);
            }
            try
            {
                TcpConn c = Gonet.DialContextTCP(s, target, Ipv4.ProtocolNumber, dialCtx.Done);
                conn = new GonetTcpNetConn(c);
                flowCtx = fctx;
                untrack = untrackOne;
                return null;
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
                lastErr = e is OperationCanceledException ? (dialCtx.Err() ?? GoContext.Canceled) : NetConns.FromException(e);
                untrackOne!();
            }
            finally
            {
                cancel?.Invoke();
            }
        }
        return lastErr;
    }

    private bool TrackPublishedFlow(TransportProtocolNumber proto, IpAddr client, FullAddress target, out GoContext ctx, out Action? untrack)
    {
        Address guest = target.Addr;
        if (guest.Unspecified())
        {
            // Netstack connects an unbound endpoint with an unspecified destination to loopback.
            guest = s_guestLoopbackIPv4;
        }
        var flow = new NATPolicyFlow(NATPolicyDirection.Ingress, (byte)proto, GoNetip.Addr.From4(guest.AsSlice().ToArray()), client, default, target.Port, true);
        return _natPolicy.Track(_ctx, new[] { flow }, out ctx, out untrack);
    }

    private void ServeUDP(BoundUDPForward b)
    {
        byte[] buf = new byte[UdpRelay.MaxUDPDatagram];
        try
        {
            ushort hostPort;
            lock (_mu)
            {
                hostPort = b.Rule.HostPort;
            }
            long backoff = 0;
            while (true)
            {
                GoError? err = b.PacketConn.ReadFrom(buf, out int n, out AddrPort client);
                if (err is not null)
                {
                    if (_ctx.Err() is not null || err.Is(NetConns.ErrClosed))
                    {
                        return;
                    }
                    backoff = Math.Min(Math.Max(2 * backoff, AcceptBackoffMin), AcceptBackoffMax);
                    Warn("netbackend: read on forwarded UDP port failed", "port", hostPort, "retry_in", backoff, "error", err);
                    if (Sleep(_ctx, backoff))
                    {
                        return;
                    }
                    continue;
                }
                backoff = 0;
                WaitResumed(_ctx);
                UdpForwardSession? sess = UdpSessionFor(b, client);
                if (sess is null)
                {
                    continue;
                }
                ForwardUDPToGuest(b, sess, buf, n);
            }
        }
        finally
        {
            _wg.Done();
        }
    }

    private void ForwardUDPToGuest(BoundUDPForward b, UdpForwardSession sess, byte[] buf, int len)
    {
        if (sess.Ctx.Err() is not null || !sess.Clock.BeginSend())
        {
            return;
        }
        BandwidthShaper? shaper = _bandwidth;
        if (shaper.Enabled(BandwidthDirection.RX) || sess.Rx.Pending())
        {
            if (!sess.Clock.SendContext(sess.Ctx, out GoContext? ctx))
            {
                sess.Clock.FinishSend(false);
                return;
            }
            byte[] pkt = buf.AsSpan(0, len).ToArray();
            bool attempted = false;
            shaper.EnqueueOrdered(ctx!, BandwidthDirection.RX, sess.Rx, pkt.Length, () =>
            {
                (int n, GoError? err) = SendPublishedDatagram(b, sess, pkt);
                attempted = err is null || !err.Is(NetConns.ErrClosed);
                return (n, err);
            }, () => sess.Clock.FinishSend(attempted));
            return;
        }
        GoError? werr;
        if (sess.Ctx.Err() is not null)
        {
            werr = NetConns.ErrClosed;
        }
        else if (shaper is null)
        {
            werr = sess.Guest.Write(buf.AsMemory(0, len), out _);
        }
        else
        {
            werr = SendPublishedDatagram(b, sess, buf.AsSpan(0, len).ToArray()).Err;
        }
        sess.Clock.FinishSend(werr is null || !werr.Is(NetConns.ErrClosed));
        if (werr is not null && !werr.Is(NetConns.ErrClosed))
        {
            Debug("netbackend: write forwarded datagram to guest", "client", sess.Client, "error", werr);
        }
    }

    private (int N, GoError? Err) SendPublishedDatagram(BoundUDPForward b, UdpForwardSession sess, byte[] p)
    {
        _udpHandoff.RLock();
        try
        {
            bool active;
            lock (_mu)
            {
                active = !_closed && _resumed is null && b.Sessions.TryGetValue(sess.Client, out UdpForwardSession? cur) && ReferenceEquals(cur, sess);
            }
            if (!active || sess.Ctx.Err() is not null)
            {
                return (0, NetConns.ErrClosed);
            }
            // The scheduler must not wait on gonet's writable event when the endpoint cannot send.
            Error? err = sess.Ep!.Write(new BytesPayloader(p), new WriteOptions { Atomic = true }, out long n);
            return err is not null ? ((int)n, new GoError(err.ToString())) : ((int)n, null);
        }
        finally
        {
            _udpHandoff.RUnlock();
        }
    }

    // udpSession: the session of client, created with its reply thread on the
    // first datagram. Null when closed, at the session limit, or when the
    // guest endpoint fails.
    private UdpForwardSession? UdpSessionFor(BoundUDPForward b, AddrPort client)
    {
        NetStack s;
        PortForwardRule r;
        lock (_mu)
        {
            if (_closed || b.Closed || _stack is null)
            {
                return null;
            }
            if (b.Sessions.TryGetValue(client, out UdpForwardSession? existing))
            {
                if (existing.Ctx.Err() is null)
                {
                    return existing;
                }
                b.Sessions.Remove(client);
            }
            if (b.Sessions.Count >= _udpMaxSessions)
            {
                ushort hostPort = b.Rule.HostPort;
                Warn("netbackend: UDP forward session limit reached", "port", hostPort, "client", client);
                return null;
            }
            s = _stack;
            r = b.Rule;
        }

        FullAddress guestAddr = ParseGuestFullAddr(r.GuestIP, r.GuestPort);
        bool fallback = AllowsLoopbackFallback(r.GuestIP);
        FullAddress target = guestAddr;
        if (fallback && PrefersGuestLoopback(s, UDPProtocolNumber, guestAddr))
        {
            target = GuestLoopbackAddr(guestAddr.Port);
        }
        if (!TrackPublishedFlow(UDPProtocolNumber, client.Addr.Unmap(), target, out GoContext flowCtx, out Action? untrack))
        {
            return null;
        }
        IEndpoint? ep = null;
        GonetUdpNetConn guest;
        if (_bandwidth is null)
        {
            try
            {
                guest = new GonetUdpNetConn(Gonet.DialUDP(s, null, target, Ipv4.ProtocolNumber));
            }
            catch (IOException e)
            {
                untrack!();
                Debug("netbackend: open guest UDP endpoint", "client", client, "error", e.Message);
                return null;
            }
        }
        else
        {
            var wq = new Queue();
            Error? err = s.NewEndpoint(UDPProtocolNumber, Ipv4.ProtocolNumber, wq, out ep);
            if (err is not null)
            {
                untrack!();
                Debug("netbackend: open guest UDP endpoint", "client", client, "error", err.ToString());
                return null;
            }
            err = ep!.Connect(target);
            if (err is not null)
            {
                ep.Close();
                untrack!();
                Debug("netbackend: connect guest UDP endpoint", "client", client, "error", err.ToString());
                return null;
            }
            guest = new GonetUdpNetConn(new UdpConn(s.Clock(), wq, ep));
        }
        var sess = new UdpForwardSession(client, guest, ep, flowCtx, new ActivityClock());

        // Only this rule's ServeUDP thread inserts sessions, so the earlier
        // lookup cannot race with another insert for the same key.
        lock (_mu)
        {
            if (_closed || b.Closed || _stack != s || b.Rule != r || flowCtx.Err() is not null)
            {
                untrack!();
                guest.Close();
                return null;
            }
            b.Sessions[client] = sess;
            _wg.Add(1);
        }
        Go.Run(() => RunUDPSession(b, sess, untrack!), "netbe-pf-udpsess");
        return sess;
    }

    // runUDPSession: forwards every guest reply to the host client until the
    // session idles in both directions or its guest endpoint closes.
    private void RunUDPSession(BoundUDPForward b, UdpForwardSession sess, Action untrack)
    {
        Func<bool>? stop = null;
        try
        {
            if (_natPolicy is not null)
            {
                stop = sess.Ctx.AfterFunc(() => sess.Guest.Close());
            }
            long udpIdle;
            lock (_mu)
            {
                udpIdle = _udpIdle;
            }
            BandwidthShaper? shaper = _bandwidth;
            UdpRelay.PumpDatagrams(sess.Guest, (p, n) =>
            {
                // An unshaped reply takes no closure per datagram.
                GoError? err = !shaper.Enabled(BandwidthDirection.TX) ? ReplyToClient(b, sess, p, n).Err : ShapedReply(b, sess, shaper, p, n);
                if (err is not null && !err.Is(NetConns.ErrClosed) && !err.Is(Bandwidth.ErrQueueFull))
                {
                    Debug("netbackend: write guest reply to host client", "client", sess.Client, "error", err);
                }
                return err;
            }, sess.Clock, udpIdle);
        }
        finally
        {
            lock (_mu)
            {
                if (b.Sessions.TryGetValue(sess.Client, out UdpForwardSession? cur) && ReferenceEquals(cur, sess))
                {
                    b.Sessions.Remove(sess.Client);
                }
            }
            sess.Close();
            stop?.Invoke();
            untrack();
            _wg.Done();
        }
    }

    private static (int N, GoError? Err) ReplyToClient(BoundUDPForward b, UdpForwardSession sess, byte[] p, int n)
    {
        if (sess.Ctx.Err() is not null)
        {
            return (0, NetConns.ErrClosed);
        }
        GoError? e = b.PacketConn.WriteTo(p.AsSpan(0, n), sess.Client, out int w);
        return (w, e);
    }

    private static GoError? ShapedReply(BoundUDPForward b, UdpForwardSession sess, BandwidthShaper? shaper, byte[] p, int n) =>
        UdpRelay.SendRelayDatagram(sess.Ctx, sess.Clock, shaper, BandwidthDirection.TX, n, () => ReplyToClient(b, sess, p, n));

    private static FullAddress GuestLoopbackAddr(ushort port) => new() { NIC = (NICID)Netbackend.LoopbackNICID, Addr = s_guestLoopbackIPv4, Port = port };

    private static bool AllowsLoopbackFallback(string guestIP) => guestIP.Length == 0 || guestIP == Netbackend.DefaultGuestIPv4;

    private static bool PrefersGuestLoopback(NetStack s, TransportProtocolNumber transProto, FullAddress guestAddr)
    {
        if (s.HasBoundEndpoint(IPv4ProtocolNumber, transProto, guestAddr.Addr, guestAddr.Port))
        {
            return false;
        }
        if (s.HasBoundEndpoint(IPv4ProtocolNumber, transProto, default, guestAddr.Port))
        {
            return false;
        }
        return s.HasBoundEndpoint(IPv4ProtocolNumber, transProto, s_guestLoopbackIPv4, guestAddr.Port);
    }

    private static FullAddress ParseGuestFullAddr(string ipStr, ushort port)
    {
        IpAddr addr;
        try
        {
            addr = GoNetip.ParseAddr(ipStr);
        }
        catch (GoNetipException)
        {
            addr = default;
        }
        if (!addr.Is4)
        {
            return new FullAddress { NIC = (NICID)Netbackend.Eth0NICID, Addr = NetAddrs.Guest, Port = port };
        }
        NICID nic = addr.IsLoopback ? (NICID)Netbackend.LoopbackNICID : (NICID)Netbackend.Eth0NICID;
        return new FullAddress { NIC = nic, Addr = Address.AddrFrom4(addr.As4()), Port = port };
    }

    /// <summary>
    /// Stops every host listener, closes every UDP session, and waits for the
    /// relays (Close). Session endpoints close before the wait, so a silent
    /// guest cannot block it.
    /// </summary>
    public GoError? Close()
    {
        var errs = new List<string>();
        List<UdpForwardSession> sessions = [];
        _udpHandoff.Lock();
        try
        {
            lock (_mu)
            {
                if (_closed)
                {
                    return null;
                }
                _closed = true;
                _cancel();
                void CloseL(INetListener l)
                {
                    GoError? e = l.Close();
                    if (e is not null)
                    {
                        errs.Add(e.Message);
                    }
                }
                void CloseU(BoundUDPForward b)
                {
                    b.Closed = true;
                    GoError? e = b.PacketConn.Close();
                    if (e is not null)
                    {
                        errs.Add(e.Message);
                    }
                    sessions = b.DetachSessions(sessions);
                }
                foreach (BoundTCPForward b in _tcpList)
                {
                    CloseL(b.Listener);
                }
                foreach (BoundTCPForward b in _manualTCP)
                {
                    CloseL(b.Listener);
                }
                _manualTCP.Clear();
                foreach (BoundTCPForward b in _dynTCP.Values)
                {
                    CloseL(b.Listener);
                }
                _dynTCP.Clear();
                foreach (BoundUDPForward b in _udpList)
                {
                    CloseU(b);
                }
                foreach (BoundUDPForward b in _manualUDP)
                {
                    CloseU(b);
                }
                _manualUDP.Clear();
                foreach (BoundUDPForward b in _dynUDP.Values)
                {
                    CloseU(b);
                }
                _dynUDP.Clear();
                _dynFailed.Clear();
            }
        }
        finally
        {
            _udpHandoff.Unlock();
        }
        foreach (UdpForwardSession sess in sessions)
        {
            sess.Close();
        }
        _wg.Wait();
        return errs.Count == 0 ? null : new GoError(string.Join("\n", errs));
    }
}
