// Port of runsc/gofer/net/netgofer.go: the "netgofer" command, a network
// proxy for sandboxes. In proxy mode it runs a user-space netstack on the
// sandbox's SOCK_SEQPACKET link, intercepts outbound TCP and UDP flows with
// forwarders, and relays each over a host socket. Passt mode is in Passt.cs.

using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Runsc.Gofer.Net.EgressFilter;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using EgressFilterT = Gvx.Runsc.Gofer.Net.EgressFilter.Filter;
using EgressOptions = Gvx.Runsc.Gofer.Net.EgressFilter.Options;
using FdbasedOptions = Gvx.Tcpip.Link.Fdbased.Options;
using FdbasedPkg = Gvx.Tcpip.Link.Fdbased.Fdbased;
using H = Gvx.Tcpip.Header.Header;
using Ipv4Pkg = Gvx.Tcpip.Network.Ipv4.Ipv4;
using Ipv6Pkg = Gvx.Tcpip.Network.Ipv6.Ipv6;
using NetFilter = Gvx.Runsc.Gofer.Net.Filter.Filter;
using NetFilterMode = Gvx.Runsc.Gofer.Net.Filter.Config.Mode;
using NetFilterOptions = Gvx.Runsc.Gofer.Net.Filter.Config.Options;
using PacketDispatchMode = Gvx.Tcpip.Link.Fdbased.PacketDispatchMode;
using ProfileFDArgs = Gvx.Runsc.Profile.FDArgs;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using TcpForwarder = Gvx.Tcpip.Transport.Tcp.Forwarder;
using TcpForwarderRequest = Gvx.Tcpip.Transport.Tcp.ForwarderRequest;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;
using TcpPkg = Gvx.Tcpip.Transport.Tcp.Tcp;
using UdpForwarder = Gvx.Tcpip.Transport.Udp.Forwarder;
using UdpForwarderRequest = Gvx.Tcpip.Transport.Udp.ForwarderRequest;
using UdpPkg = Gvx.Tcpip.Transport.Udp.Udp;

namespace Gvx.Runsc.Gofer.Net;

/// <summary>
/// Implements the "netgofer" command (Go: net.Netgofer). It proxies the
/// network traffic of a sandbox over a Unix domain socket and should not be
/// called directly. Only outbound TCP and UDP are supported, and the egress
/// filter blocks link-local and the host's own addresses.
/// </summary>
public sealed partial class Netgofer : InternalSubCommand
{
    /// <summary>The MTU assumed for a network link when none is known (Go: DefaultMTU).</summary>
    public const int DefaultMTU = 1500;

    // The TCP keepalive interval applied to proxied host connections.
    internal const long KeepAlivePeriodNs = 30 * Gvx.Time.Duration.SecondNs;
    internal const long DefaultDialTimeoutNs = 30 * Gvx.Time.Duration.SecondNs;
    private const long DefaultUDPIdleTimeoutNs = 30 * Gvx.Time.Duration.SecondNs;
    private const int MaxUDPDatagramSize = 65535;
    private const long DefaultMaxActiveConns = 4096;
    private static readonly NICID s_defaultNICID = (NICID)1;
    private const long MaxInFlightConns = 10000;

    private readonly IntValue _udsFD = new();
    private readonly IntValue _passtFD = new();
    private readonly IntValue _mtu = new();
    private readonly BoolValue _applyCaps = new();
    private readonly BoolValue _allowLoopback = new();
    private readonly IntValue _maxActiveConns = new();
    private readonly ProfileFDArgs _profileFDs = new();
    private readonly IntValue _httpProxyFD = new();
    private NetgoferHttpProxy? _httpProxy;
    private bool _profileEnabled;

    // Go: activeConns, a channel used as a counting semaphore.
    private long _activeConns;
    private long _activeCap;

    /// <summary>Test hooks (Go: the unexported fields tests set).</summary>
    internal bool DisableSeccomp { get; set; }

    internal long UDPIdleTimeoutNs { get; set; }

    internal EgressFilterT? EgressFilterOverride { get; set; }

    internal ManualResetEventSlim? Ready { get; set; }

    /// <summary>Dials a host connection: network, address, cancellation (Go: dialContext).</summary>
    internal Func<string, string, CancellationToken, (INetConn? Conn, GoError? Err)>? DialContext { get; set; }

    // Go: netgoferCaps, an empty set.
    private static LinuxCapabilities NetgoferCaps => new();

    public override string Name() => "netgofer";

    public override string Synopsis() => "launch a netgofer process that proxies network traffic for all containers in the sandbox";

    public override string Usage() => "netgofer [flags] <sandbox ID>\n";

    public override void SetFlags(FlagSet f)
    {
        f.IntVar(_udsFD, "uds-fd", -1, "FD of the host side UDS");
        f.IntVar(_passtFD, "passt-fd", -1, "FD of a connected SOCK_STREAM socket to passt. If set, netgofer runs in passt mode");
        f.IntVar(_mtu, "mtu", DefaultMTU, "MTU for the network interface");
        f.BoolVar(_applyCaps, "apply-caps", true, "if true, apply capabilities to restrict what the netgofer process can do");
        f.IntVar(_maxActiveConns, "max-active-conns", DefaultMaxActiveConns, "maximum number of concurrent active connections");
        _profileFDs.SetFromFlags(f);
        f.BoolVar(_allowLoopback, "allow-loopback", false, "if true, allow forwarding traffic destined to loopback addresses in the netgofer network namespace");
        f.IntVar(_httpProxyFD, "http-proxy-fd", -1, "FD of the C#-only HTTP egress proxy configuration (docs/port/http-proxy.md)");
        f.Lookup("http-proxy-fd")!.Hidden = true;
    }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (_udsFD.Value < 0 || f.NArg() != 1)
        {
            CloseFDs();
            f.Usage?.Invoke();
            return ExitStatus.ExitUsageError;
        }
        string sandboxID = (string)f.Arg(0);
        if (args.Length == 0)
        {
            CloseFDs();
            return RunscUtil.Errorf("missing config");
        }
        if (args[0] is not Config conf)
        {
            CloseFDs();
            return RunscUtil.Errorf($"first argument must be *config.Config, got {GoTypeName(args[0])}");
        }
        Log.Infof($"Starting netgofer for sandbox {GoText.Quote(sandboxID)}");

        if (_applyCaps.Value)
        {
            // Go drops capabilities in place unless cgo threads exist. .NET
            // runs threads that capset(2) cannot reach, so the port
            // re-executes as Go does with cgo, like the gofer.
            Log.Warningf($"PERF: Need to re-exec in order to drop capabilities, due to cgo build. This slows down gVisor startup. Use a pure-Go gVisor build for faster startup.");
            // Clear FD_CLOEXEC so udsFD and passtFD survive re-exec.
            if (Gvx.Interop.Posix.Fcntl((int)_udsFD.Value, 2 /* F_SETFD */, 0) is var r1 && r1 < 0)
            {
                CloseFDs();
                return RunscUtil.Errorf($"error clearing CLOEXEC on udsFD: {Gvx.Host.HostErrno.FromResult(r1).HostMessage()}");
            }
            if (_passtFD.Value >= 0 && Gvx.Interop.Posix.Fcntl((int)_passtFD.Value, 2 /* F_SETFD */, 0) is var r2 && r2 < 0)
            {
                CloseFDs();
                return RunscUtil.Errorf($"error clearing CLOEXEC on passtFD: {Gvx.Host.HostErrno.FromResult(r2).HostMessage()}");
            }
            List<string> reexecArgs = Cmd.Sandboxsetup.Sandboxsetup.PrepareArgs(Name(), f, new Dictionary<string, string> { ["apply-caps"] = "false" });
            LinuxCapabilities caps = NetgoferCaps;
            try
            {
                Cmd.Sandboxsetup.Sandboxsetup.SetCapsAndCallSelf(reexecArgs, caps);
                RunscUtil.Fatalf($"setCapsAndCallSelf([{string.Join(' ', reexecArgs)}], {GoSyntax.VPtr(caps)}): <nil>");
            }
            catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
            {
                RunscUtil.Fatalf($"setCapsAndCallSelf([{string.Join(' ', reexecArgs)}], {GoSyntax.VPtr(caps)}): {e.Message}");
            }
            throw new InvalidOperationException("unreachable");
        }

        Gvx.Runsc.Profile.Opts profileOpts = Gvx.Runsc.Profile.Profile.MakeOpts(_profileFDs, conf.ProfileGCInterval);
        _profileEnabled = profileOpts.Enabled();
        Action stopProfiling = Gvx.Runsc.Profile.Profile.Start(profileOpts);
        try
        {
            return _passtFD.Value >= 0 ? RunPasstMode(conf) : RunProxyMode(conf);
        }
        finally
        {
            stopProfiling();
        }
    }

    private static string GoTypeName(object? o) => o is null ? "<nil>" : o.GetType().Name;

    // Go: closeFDs. Closes the descriptors runsc passed on error paths.
    private void CloseFDs()
    {
        if (_udsFD.Value >= 0)
        {
            Gvx.Interop.Posix.Close((int)_udsFD.Value);
        }
        if (_passtFD.Value >= 0)
        {
            Gvx.Interop.Posix.Close((int)_passtFD.Value);
        }
    }

    /// <summary>Sets the flag values directly, for tests that skip flag parsing.</summary>
    internal void SetForTest(int udsFD, int passtFD = -1, int mtu = DefaultMTU, bool allowLoopback = false, long maxActiveConns = DefaultMaxActiveConns)
    {
        _udsFD.Value = udsFD;
        _passtFD.Value = passtFD;
        _mtu.Value = mtu;
        _allowLoopback.Value = allowLoopback;
        _maxActiveConns.Value = maxActiveConns;
    }

    // The shutdown state of proxy mode: the wait group of flow handlers and
    // the stopping flag (Go: wg, wgMu, stopping).
    private sealed class FlowGroup
    {
        private readonly object _mu = new();
        private long _count;
        private bool _stopping;

        public bool TryAdd()
        {
            lock (_mu)
            {
                if (_stopping)
                {
                    return false;
                }
                _count++;
                return true;
            }
        }

        public object Mu => _mu;

        public bool StoppingLocked => _stopping;

        public void AddLocked() => _count++;

        public void Done()
        {
            lock (_mu)
            {
                if (--_count == 0)
                {
                    Monitor.PulseAll(_mu);
                }
            }
        }

        public void Stop()
        {
            lock (_mu)
            {
                _stopping = true;
            }
        }

        public void Wait()
        {
            lock (_mu)
            {
                while (_count > 0)
                {
                    Monitor.Wait(_mu);
                }
            }
        }
    }

    private ExitStatus RunProxyMode(Config conf)
    {
        if (conf.Netgofer.AllowLoopback())
        {
            _allowLoopback.Value = true;
        }
        Log.Infof($"Running in proxy mode (allowLoopback={(_allowLoopback.Value ? "true" : "false")})");

        using var cts = new CancellationTokenSource();
        var wg = new FlowGroup();
        ILinkEndpoint? linkEP = null;
        bool linkEPDone = false;
        bool allowLoopback = _allowLoopback.Value;
        TcpipStack st = TcpipStack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols =
            [
                Ipv4Pkg.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv4.Options { AllowExternalLoopbackTraffic = allowLoopback }),
                Ipv6Pkg.NewProtocolWithOptions(new Gvx.Tcpip.Network.Ipv6.Options { AllowExternalLoopbackTraffic = allowLoopback }),
            ],
            TransportProtocols = [TcpPkg.NewProtocol, UdpPkg.NewProtocol],
        });
        try
        {
            return RunProxyModeIn(conf, st, cts, wg, ref linkEP, ref linkEPDone);
        }
        finally
        {
            if (linkEP is not null && !linkEPDone)
            {
                linkEP.Close();
                linkEP.Wait();
            }
            wg.Stop();
            cts.Cancel();
            st.Close();
            wg.Wait();
            st.Wait();
            Gvx.Interop.Posix.Close((int)_udsFD.Value);
        }
    }

    private ExitStatus RunProxyModeIn(Config conf, TcpipStack st, CancellationTokenSource cts, FlowGroup wg, ref ILinkEndpoint? linkEP, ref bool linkEPDone)
    {
        if (_mtu.Value <= 0)
        {
            _mtu.Value = DefaultMTU;
        }
        uint mtu = (uint)_mtu.Value;
        bool gvisorGSO = conf.GVisorGSO;
        uint gsoMaxSize = gvisorGSO ? (uint)Gvx.Tcpip.Tcpip.GVisorGSOMaxSize : 0;
        bool txChecksumOffload = conf.TXChecksumOffload;
        bool rxChecksumOffload = conf.RXChecksumOffload || txChecksumOffload;

        // Query local interface addresses before installing seccomp filters,
        // which disallow netlink sockets.
        if (EgressFilterOverride is null)
        {
            try
            {
                EgressFilterOverride = EgressFilterT.New(new EgressOptions { AllowLoopback = _allowLoopback.Value });
            }
            catch (InvalidOperationException e)
            {
                Log.Warningf($"Failed to initialize egress filter: {e.Message}");
                return ExitStatus.ExitFailure;
            }
        }

        // Add default routes and register the forwarders before attaching
        // the NIC, so packets that arrive at once reach the forwarders.
        st.SetRouteTable(
        [
            new TcpipRoute { Destination = H.IPv4EmptySubnet, NIC = s_defaultNICID },
            new TcpipRoute { Destination = H.IPv6EmptySubnet, NIC = s_defaultNICID },
        ]);
        long maxActive = _maxActiveConns.Value;
        if (maxActive <= 0)
        {
            maxActive = DefaultMaxActiveConns;
        }
        _activeCap = maxActive;
        CancellationToken ct = cts.Token;
        TcpForwarder tcpForwarder = TcpForwarder.NewForwarder(st, 0, MaxInFlightConns, r =>
        {
            if (!wg.TryAdd())
            {
                r.Complete(true);
                return;
            }
            try
            {
                ProxyOutboundRequest(st, ct, r);
            }
            finally
            {
                wg.Done();
            }
        });
        st.SetTransportProtocolHandler(TcpPkg.ProtocolNumber, tcpForwarder.HandlePacket);
        ILogger udpRejectLog = Log.BasicRateLimitedLogger(Gvx.Time.Duration.MinuteNs);
        UdpForwarder udpForwarder = UdpForwarder.NewForwarder(st, r => HandleOutboundUDPRequest(st, ct, wg, udpRejectLog, r));
        st.SetTransportProtocolHandler(UdpPkg.ProtocolNumber, udpForwarder.HandlePacket);

        var closeErrMu = new System.Threading.Lock();
        Error? closeErr = null;
        // fdbased.New must run before the filter install because it calls
        // fstat on the UDS FD, which the seccomp filter disallows.
        try
        {
            linkEP = FdbasedPkg.New(new FdbasedOptions
            {
                FDs = [(int)_udsFD.Value],
                MTU = mtu,
                EthernetHeader = false, // IP-only packets over UDS
                PacketDispatchMode = PacketDispatchMode.RecvMMsg,
                GSOMaxSize = gsoMaxSize,
                GVisorGSOEnabled = gvisorGSO,
                TXChecksumOffload = txChecksumOffload,
                RXChecksumOffload = rxChecksumOffload,
                GRO = conf.GVisorGRO,
                ClosedFunc = err =>
                {
                    lock (closeErrMu)
                    {
                        closeErr = err;
                    }
                },
            });
        }
        catch (Exception e) when (e is InvalidOperationException or IOException)
        {
            Log.Warningf($"Failed to create fdbased LinkEndpoint: {e.Message}");
            return ExitStatus.ExitFailure;
        }

        if (_httpProxyFD.Value >= 0 && _httpProxy is null)
        {
            // C#-only: build the HTTP proxy before seccomp (docs/port/http-proxy.md).
            try
            {
                using var cfgFile = new FileStream(new Microsoft.Win32.SafeHandles.SafeFileHandle((nint)_httpProxyFD.Value, true), FileAccess.Read, 1);
                _httpProxy = NetgoferHttpProxy.Load(cfgFile, EgressFilterOverride, DialContext);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                Log.Warningf($"Failed to start the HTTP egress proxy: {e.Message}");
                return ExitStatus.ExitFailure;
            }
        }
        if (!DisableSeccomp)
        {
            try
            {
                NetFilter.Install(new NetFilterOptions
                {
                    ProfileEnabled = conf.ProfileEnable || _profileEnabled,
                    CgoEnabled = false,
                    Mode = NetFilterMode.Proxy,
                    ExtraRules = _httpProxy is null ? null : [Gvx.Sdk.GvxSdk.HttpProxySeccompRules()],
                });
            }
            catch (Exception e) when (e is Gvx.Seccomp.SeccompException or InvalidOperationException)
            {
                Log.Warningf($"Failed to install seccomp filters: {e.Message}");
                return ExitStatus.ExitFailure;
            }
        }
        if (st.CreateNIC(s_defaultNICID, linkEP) is { } nicErr)
        {
            Log.Warningf($"Failed to CreateNIC: {nicErr}");
            return ExitStatus.ExitFailure;
        }
        // Address spoofing lets the NIC reply from the original destination.
        if (st.SetSpoofing(s_defaultNICID, true) is { } spoofErr)
        {
            Log.Warningf($"Failed to SetSpoofing: {spoofErr}");
            return ExitStatus.ExitFailure;
        }
        // Promiscuous mode makes the stack accept packets for external IPs,
        // so the forwarders intercept them.
        if (st.SetPromiscuousMode(s_defaultNICID, true) is { } promErr)
        {
            Log.Warningf($"Failed to SetPromiscuousMode: {promErr}");
            return ExitStatus.ExitFailure;
        }
        Log.Infof($"TCP and UDP forwarders registered");
        Ready?.Set();

        linkEP.Wait();
        linkEPDone = true;
        Error? linkErr;
        lock (closeErrMu)
        {
            linkErr = closeErr;
        }
        if (linkErr is not null and not ErrConnectionReset and not ErrClosedForReceive)
        {
            Log.Warningf($"UDS link endpoint closed with error: {linkErr}");
            return ExitStatus.ExitFailure;
        }
        // ErrConnectionReset and ErrClosedForReceive are the normal peer
        // disconnect when the sandbox closes its end of the UDS.
        Log.Infof($"UDS socket peer closed (Sandbox exited). Proxy exiting...");
        return ExitStatus.ExitSuccess;
    }

    private bool TryAcquireConn()
    {
        while (true)
        {
            long n = Volatile.Read(ref _activeConns);
            if (n >= _activeCap)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _activeConns, n + 1, n) == n)
            {
                return true;
            }
        }
    }

    private void ReleaseConn() => Interlocked.Decrement(ref _activeConns);

    private static string JoinHostPort(Address addr, ushort port)
    {
        string host = addr.ToString();
        return host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
    }

    /// <summary>
    /// Forwards one intercepted TCP connection from the sandbox to the host
    /// network. The host kernel picks the source address (Go:
    /// proxyOutboundRequest).
    /// </summary>
    private void ProxyOutboundRequest(TcpipStack st, CancellationToken ct, TcpForwarderRequest r)
    {
        TransportEndpointID id = r.ID();
        string originalDst = JoinHostPort(id.LocalAddress, id.LocalPort);
        Log.Debugf($"Connection target: {GoText.Quote(originalDst)}");
        if (!EgressFilterOverride.Allows(id.LocalAddress, id.LocalPort))
        {
            Log.Warningf($"Rejecting connection to disallowed destination {GoText.Quote(originalDst)}");
            r.Complete(true);
            return;
        }
        if (!TryAcquireConn())
        {
            Log.Warningf($"Rejecting connection to {GoText.Quote(originalDst)}: max active connections ({_activeCap}) reached");
            r.Complete(true);
            return;
        }
        if (_httpProxy is { } px)
        {
            // C#-only HTTP egress proxy (docs/port/http-proxy.md).
            EgressTcpVerdict verdict = px.Engine.ClassifyTcp(GoNetip.ParseAddr(id.LocalAddress.ToString()), id.LocalPort, false);
            if (verdict != EgressTcpVerdict.Relay)
            {
                try
                {
                    if (verdict == EgressTcpVerdict.Deny)
                    {
                        Log.Warningf($"Rejecting connection to {GoText.Quote(originalDst)}: HTTP egress proxy policy");
                        r.Complete(true);
                        return;
                    }
                    px.Serve(st, ct, r);
                    return;
                }
                finally
                {
                    ReleaseConn();
                }
            }
        }
        try
        {
            var dial = DialContext ?? ((network, address, token) => HostSocketConn.Dial(network, address, id.LocalAddress, id.LocalPort, DefaultDialTimeoutNs, KeepAlivePeriodNs, token));
            (INetConn? hostConn, GoError? err) = dial("tcp", originalDst, ct);
            if (err is not null || hostConn is null)
            {
                Log.Warningf($"Failed to dial dynamic target {GoText.Quote(originalDst)}: {err?.Message}");
                r.Complete(true);
                return;
            }
            try
            {
                var wq = new Queue();
                Error? eperr = r.CreateEndpoint(wq, out IEndpoint? ep);
                if (eperr is not null)
                {
                    Log.Warningf($"Failed to create endpoint for target {GoText.Quote(originalDst)}: {eperr}");
                    r.Complete(true);
                    return;
                }
                r.Complete(false);
                var c = new GonetTcpNetConn(new TcpConn(st.Clock(), wq, ep!));
                try
                {
                    // Close both sides at once if proxy mode shuts down while
                    // the splice waits on an idle host connection.
                    using CancellationTokenRegistration reg = ct.Register(() =>
                    {
                        c.Close();
                        hostConn.Close();
                    });
                    Log.Debugf($"Dynamically forwarding TCP stream to: {GoText.Quote(originalDst)}");
                    Splice(c, hostConn);
                    Log.Debugf($"Dynamic forwarding stream completed");
                }
                finally
                {
                    c.Close();
                }
            }
            finally
            {
                hostConn.Close();
            }
        }
        finally
        {
            ReleaseConn();
        }
    }

    // Go: handleOutboundUDPRequest.
    private bool HandleOutboundUDPRequest(TcpipStack st, CancellationToken ct, FlowGroup wg, ILogger rejectLog, UdpForwarderRequest r)
    {
        TransportEndpointID id = r.ID();
        string originalDst = JoinHostPort(id.LocalAddress, id.LocalPort);
        if (Log.IsLogging(LogLevel.Debug))
        {
            Log.Debugf($"UDP target: {GoText.Quote(originalDst)}");
        }
        if (!EgressFilterOverride.Allows(id.LocalAddress, id.LocalPort))
        {
            rejectLog.Warningf($"Rejecting UDP datagram to disallowed destination {GoText.Quote(originalDst)}");
            return false;
        }
        GonetUdpNetConn c;
        lock (wg.Mu)
        {
            if (wg.StoppingLocked)
            {
                return false;
            }
            if (!TryAcquireConn())
            {
                rejectLog.Warningf($"Rejecting UDP flow to {GoText.Quote(originalDst)}: max active connections ({_activeCap}) reached");
                return false;
            }
            var wq = new Queue();
            Error? eperr = r.CreateEndpoint(wq, out IEndpoint? ep);
            if (eperr is not null)
            {
                ReleaseConn();
                rejectLog.Warningf($"Failed to create UDP endpoint for target {GoText.Quote(originalDst)}: {eperr}");
                return false;
            }
            wg.AddLocked();
            c = new GonetUdpNetConn(new UdpConn(st.Clock(), wq, ep!));
        }
        var t = new Thread(() =>
        {
            try
            {
                ProxyOutboundUDP(ct, c, originalDst, id.LocalAddress, id.LocalPort);
            }
            finally
            {
                c.Close();
                ReleaseConn();
                wg.Done();
            }
        })
        {
            IsBackground = true,
            Name = "netgofer-udp",
        };
        t.Start();
        return true;
    }

    // Go: proxyOutboundUDP.
    private void ProxyOutboundUDP(CancellationToken ct, GonetUdpNetConn c, string originalDst, Address addr, ushort port)
    {
        var dial = DialContext ?? ((network, address, token) => HostSocketConn.Dial(network, address, addr, port, DefaultDialTimeoutNs, 0, token));
        (INetConn? hostConn, GoError? err) = dial("udp", originalDst, ct);
        if (err is not null || hostConn is null)
        {
            Log.Warningf($"Failed to dial UDP target {GoText.Quote(originalDst)}: {err?.Message}");
            return;
        }
        try
        {
            using CancellationTokenRegistration reg = ct.Register(() =>
            {
                c.Close();
                hostConn.Close();
            });
            long idleTimeout = UDPIdleTimeoutNs;
            if (idleTimeout <= 0)
            {
                idleTimeout = DefaultUDPIdleTimeoutNs;
            }
            Log.Debugf($"Dynamically forwarding UDP datagrams to: {GoText.Quote(originalDst)}");
            SpliceUDP(c, hostConn, idleTimeout);
            Log.Debugf($"Dynamic UDP forwarding completed for: {GoText.Quote(originalDst)}");
        }
        finally
        {
            hostConn.Close();
        }
    }

    /// <summary>
    /// Copies datagrams both ways until either side fails or stays idle for
    /// idleTimeoutNs, then closes both (Go: spliceUDP).
    /// </summary>
    internal static void SpliceUDP(INetConn c1, INetConn c2, long idleTimeoutNs)
    {
        var mu = new System.Threading.Lock();
        DateTime lastDeadline = default;
        void RefreshDeadlines(bool force)
        {
            DateTime now = DateTime.UtcNow;
            DateTime deadline;
            lock (mu)
            {
                if (!force && (lastDeadline - now).Ticks * 100 >= idleTimeoutNs / 2)
                {
                    return;
                }
                deadline = now.AddTicks(idleTimeoutNs / 100);
                lastDeadline = deadline;
            }
            c1.SetReadDeadline(deadline);
            c2.SetReadDeadline(deadline);
        }
        RefreshDeadlines(true);

        void CopyDatagrams(INetConn dst, INetConn src)
        {
            byte[] buf = System.Buffers.ArrayPool<byte>.Shared.Rent(MaxUDPDatagramSize);
            try
            {
                while (true)
                {
                    GoError? err = src.Read(buf.AsSpan(0, MaxUDPDatagramSize), out int nr);
                    if (nr > 0 || err is null)
                    {
                        RefreshDeadlines(false);
                        if (dst.Write(buf.AsSpan(0, nr), out _) is not null)
                        {
                            break;
                        }
                    }
                    if (err is not null)
                    {
                        break;
                    }
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(buf);
            }
            dst.Close();
            src.Close();
        }

        var t = new Thread(() => CopyDatagrams(c2, c1)) { IsBackground = true, Name = "netgofer-udp-out" };
        t.Start();
        CopyDatagrams(c1, c2);
        t.Join();
        c1.SetReadDeadline(default);
        c2.SetReadDeadline(default);
    }

    // Go: closeWrite. Half-closes c, or closes it when it cannot half-close.
    private static void CloseWrite(INetConn c)
    {
        if (c.CloseWrite() is { } err && ReferenceEquals(err, NetConns.ErrUnsupported))
        {
            c.Close();
        }
    }

    /// <summary>
    /// Copies data both ways, propagating a half-close when one direction
    /// reaches EOF and closing both connections when one direction fails or
    /// both complete (Go: splice).
    /// </summary>
    internal static void Splice(INetConn c1, INetConn c2)
    {
        static void CopyOneWay(INetConn dst, INetConn src)
        {
            GoError? err = NetConns.Copy(dst, src);
            if (err is not null)
            {
                dst.Close();
                src.Close();
                return;
            }
            CloseWrite(dst);
        }
        var t = new Thread(() => CopyOneWay(c2, c1)) { IsBackground = true, Name = "netgofer-tcp-out" };
        t.Start();
        CopyOneWay(c1, c2);
        t.Join();
        c1.Close();
        c2.Close();
    }
}
