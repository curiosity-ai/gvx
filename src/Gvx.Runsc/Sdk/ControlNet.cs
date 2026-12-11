// Port of pkg/gvx/control_net.go (port.list, port.add, port.remove,
// net.dial, and the NAT control tunnel accounting) and the handlers of
// nat_policy.go (net.policy_get, net.policy_set).

using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using GvxStream = Gvx.GvxControl.Stream;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;
using IpAddr = Gvx.GoNetip.Addr;
using Ipv4 = Gvx.Tcpip.Network.Ipv4.Ipv4;
using NetbackendPkg = Gvx.Netbackend.Netbackend;
using NetStack = Gvx.Tcpip.Stack.Stack;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Sdk;

/// <summary>
/// The NAT control tunnels admitted under one rate setting (Go:
/// natTunnelGroup). A tunnel stays in its group until it closes.
/// </summary>
internal sealed class NatTunnelGroup
{
    public long Active;
    public bool Shaped;
}

public sealed partial class Sandbox
{
    private NatTunnelGroup? _natTunnelGroup;
    private long _shapedNATTunnels;

    // Go: toPortRuleInfo.
    private static PortRuleInfo ToPortRuleInfo(BoundPortRule b) => new()
    {
        Proto = b.Rule.Proto,
        HostIP = b.Rule.HostIP,
        HostPort = b.Rule.HostPort,
        HostSocket = b.Rule.HostSocket,
        GuestIP = b.Rule.GuestIP,
        GuestPort = b.Rule.GuestPort,
        GuestSocket = b.Rule.GuestSocket,
        Source = b.Source,
    };

    // Go: listPortRuleInfos.
    private List<PortRuleInfo>? ListPortRuleInfos()
    {
        PortForwarder? pf = _portForwarder;
        if (pf is null)
        {
            return null;
        }
        BoundPortRule[] bound = pf.BoundRulesWithSource();
        var out_ = new List<PortRuleInfo>(bound.Length);
        foreach (BoundPortRule b in bound)
        {
            out_.Add(ToPortRuleInfo(b));
        }
        return out_;
    }

    // Go: handlePortList.
    private void HandlePortList(GvxStream stream) => stream.Reply(new PortListResponse { Ports = ListPortRuleInfos() });

    // Go: portEventAttrs.
    private static Dictionary<string, string> PortEventAttrs(string source, PortForwardRule rule)
    {
        var attrs = new Dictionary<string, string> { ["source"] = source, ["proto"] = rule.Proto };
        if (rule.GuestSocket.Length != 0)
        {
            attrs["guest_socket"] = rule.GuestSocket;
        }
        else
        {
            attrs["guest_port"] = GvxSdk.Itoa(rule.GuestPort);
        }
        if (rule.HostSocket.Length != 0)
        {
            attrs["host_socket"] = rule.HostSocket;
        }
        else
        {
            attrs["host_ip"] = rule.HostIP;
            attrs["host_port"] = GvxSdk.Itoa(rule.HostPort);
        }
        return attrs;
    }

    // Go: handlePortAdd.
    private void HandlePortAdd(GvxStream stream, byte[]? raw)
    {
        PortAddRequest req = DecodeParams<PortAddRequest>(raw);
        if (req.Specs is null || req.Specs.Count == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "at least one port spec is required");
        }
        PortForwarder pf = _portForwarder ?? throw ControlErrors.New(ErrorCode.Unsupported, "host port publishing requires -net=nat; use port-forward for client-side tunneling");

        bool locked;
        bool canLoopback;
        List<string>? allowedAddrs = null;
        TuningValues curTune;
        string netMode;
        lock (_mu)
        {
            locked = _lockdown.Applied;
            netMode = _cfg.NetworkMode;
            canLoopback = !locked || (netMode == NetworkMode.NAT && (_cfg.AutoPublishPorts || _cfg.DynamicPorts));
            if (netMode == NetworkMode.NAT)
            {
                allowedAddrs = [.. _cfg.DynamicPortAddrs ?? []];
            }
            curTune = _cfg.Tuning;
        }

        List<string> caps = ControlCapabilities();
        var parsed = new List<PortForwardRule>();
        foreach (string spec in req.Specs)
        {
            GoError? perr = NetbackendPkg.ParsePortForwardSpecs(spec, true, true, curTune, out PortForwardRule[] rules);
            if (perr is not null)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, perr.Message);
            }
            foreach (PortForwardRule rule in rules)
            {
                PortForwardRule r = rule;
                if (r.GuestSocket.Length == 0 && netMode != NetworkMode.NAT)
                {
                    throw ControlErrors.New(ErrorCode.Unsupported, "host port publishing requires -net=nat; use port-forward for client-side tunneling");
                }
                if (r.HostSocket.Length != 0)
                {
                    if (locked)
                    {
                        throw ControlErrors.New(ErrorCode.LockdownDenied, "dynamic Unix socket publishing is denied under host lockdown; use -lockdown=false or port-forward");
                    }
                    if (!caps.Contains(Cap.PortAnyBind))
                    {
                        throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "dynamic Unix socket publishing is disabled by control policy");
                    }
                    try
                    {
                        r.HostSocket = GvxSdk.ResolvePublishedHostSocketWith(r.HostSocket, _initWorkDir, _initHomeDir, !locked);
                    }
                    catch (GvxException e)
                    {
                        throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
                    }
                }
                else
                {
                    string hostIP = r.HostIP.Length == 0 ? "127.0.0.1" : r.HostIP;
                    if (!GvxSdk.TryParseBareIPAddr(hostIP, out IpAddr addr, out string? aerr))
                    {
                        throw ControlErrors.New(ErrorCode.InvalidArgument, $"invalid bind IP {GoText.Quote(r.HostIP)}: {aerr}");
                    }
                    r.HostIP = addr.ToString();
                    if (!addr.IsLoopback)
                    {
                        bool listed = GvxSdk.DynamicBindAddrAllowed(allowedAddrs, r.HostIP);
                        if (locked)
                        {
                            if (!listed)
                            {
                                throw ControlErrors.New(ErrorCode.LockdownDenied, $"binding non-loopback address {GoText.Quote(r.HostIP)} is denied under host lockdown; start sandbox with --dynamic-ports-addr {r.HostIP}, bind 127.0.0.1, or use port-forward");
                            }
                            if (!caps.Contains(Cap.PortDynamicAny))
                            {
                                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, $"non-loopback dynamic port publishing ({Cap.PortDynamicAny}) is disabled by control policy");
                            }
                        }
                        else if (!caps.Contains(Cap.PortAnyBind) && !(listed && caps.Contains(Cap.PortDynamicAny)))
                        {
                            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "non-loopback dynamic port publishing is disabled by control policy");
                        }
                    }
                    else
                    {
                        if (!canLoopback && !GvxSdk.DynamicBindAddrAllowed(allowedAddrs, r.HostIP))
                        {
                            throw ControlErrors.New(ErrorCode.LockdownDenied, "dynamic loopback port publishing is disabled under lockdown; start sandbox with --dynamic-ports or --auto-publish, or use rungvx port-forward");
                        }
                        if (!caps.Contains(Cap.PortDynamicLoopback) && !caps.Contains(Cap.PortAnyBind))
                        {
                            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "dynamic loopback port publishing is disabled by control policy");
                        }
                    }
                }
                parsed.Add(r);
            }
        }

        ListenFunc? listenTCP = null;
        ListenPacketFunc? listenUDP = null;
        if (locked)
        {
            listenTCP = LockedListenTCP;
            listenUDP = LockedListenUDP;
        }
        GoError? err = pf.AddDynamicRules(parsed, req.Replace, listenTCP, listenUDP, out PortForwardRule[] boundRules);
        if (err is not null)
        {
            if (err.Is(NetbackendPkg.ErrPortRuleExists))
            {
                throw ControlErrors.New(ErrorCode.AlreadyExists, err.Message);
            }
            if (err.Is(NetbackendPkg.ErrDynamicPortLimit))
            {
                throw ControlErrors.New(ErrorCode.LimitExceeded, err.Message);
            }
            throw ControlErrors.New(ErrorCode.Internal, err.Message);
        }
        var added = new List<PortRuleInfo>(boundRules.Length);
        foreach (PortForwardRule bound in boundRules)
        {
            added.Add(ToPortRuleInfo(new BoundPortRule(bound, NetbackendPkg.PortSourceDynamic)));
            EmitEvent("port", "add", PortEventAttrs(NetbackendPkg.PortSourceDynamic, bound));
        }
        stream.Reply(new PortAddResponse { Ports = added });
    }

    // hostlockdown.ListenAllowed as a netbackend listen function.
    private static GoError? LockedListenTCP(string network, string address, out INetListener? ln)
    {
        try
        {
            ln = new SocketListener(HostlockdownPkg.ListenAllowed(network, address));
            return null;
        }
        catch (Exception e) when (e is Gvx.Hostlockdown.LockdownException or System.Net.Sockets.SocketException or IOException)
        {
            ln = null;
            return new GoError(e.Message);
        }
    }

    // hostlockdown.ListenPacketAllowed as a netbackend listen function.
    private static GoError? LockedListenUDP(string network, string address, out IUdpPacketConn? pc)
    {
        try
        {
            pc = new SocketUdpConn(HostlockdownPkg.ListenPacketAllowed(network, address));
            return null;
        }
        catch (Exception e) when (e is Gvx.Hostlockdown.LockdownException or System.Net.Sockets.SocketException or IOException)
        {
            pc = null;
            return new GoError(e.Message);
        }
    }

    // Go: handlePortRemove.
    private void HandlePortRemove(GvxStream stream, byte[]? raw)
    {
        PortRemoveRequest req = DecodeParams<PortRemoveRequest>(raw);
        PortForwarder pf = _portForwarder ?? throw ControlErrors.New(ErrorCode.NotFound, "no port forwarder active");
        if (req.AllDynamic)
        {
            BoundPortRule[] removed = pf.RemoveAllDynamic();
            var out_ = new List<PortRuleInfo>(removed.Length);
            foreach (BoundPortRule b in removed)
            {
                out_.Add(ToPortRuleInfo(b));
                EmitEvent("port", "remove", PortEventAttrs(b.Source, b.Rule));
            }
            stream.Reply(new PortRemoveResponse { Removed = out_ });
            return;
        }
        if (req.Specs is null || req.Specs.Count == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "provide port specs or --all-dynamic");
        }
        bool locked;
        string workDir, homeDir;
        lock (_mu)
        {
            locked = _lockdown.Applied;
            workDir = _initWorkDir;
            homeDir = _initHomeDir;
        }
        List<PortRuleInfo>? allRemoved = null;
        foreach (string spec in req.Specs)
        {
            PortForwardRule q;
            try
            {
                q = GvxSdk.ParsePortRemoveQueryWith(spec, workDir, homeDir, !locked);
            }
            catch (GvxException e)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, e.Message);
            }
            GoError? err = pf.RemoveRule(q, req.Force, out BoundPortRule[] removed);
            if (err is not null)
            {
                if (err.Is(NetbackendPkg.ErrStaticRuleRequiresForce))
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, "static -p port rule requires --force to remove");
                }
                if (err.Is(NetbackendPkg.ErrPortRuleNotFound))
                {
                    throw ControlErrors.New(ErrorCode.NotFound, $"no active port rule matches {GoText.Quote(spec)}");
                }
                throw ControlErrors.New(ErrorCode.Internal, err.Message);
            }
            foreach (BoundPortRule b in removed)
            {
                (allRemoved ??= []).Add(ToPortRuleInfo(b));
                EmitEvent("port", "remove", PortEventAttrs(b.Source, b.Rule));
            }
        }
        stream.Reply(new PortRemoveResponse { Removed = allRemoved });
    }

    // Go: handleNetDial.
    private void HandleNetDial(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        NetDialRequest req = DecodeParams<NetDialRequest>(raw);
        string proto = GoText.TrimSpace(req.Proto).ToLowerInvariant();
        if (proto.Length == 0)
        {
            proto = "tcp";
        }
        if (proto != "tcp")
        {
            throw ControlErrors.New(ErrorCode.Unsupported, $"net.dial currently supports tcp only, got {GoText.Quote(proto)}");
        }
        if (req.GuestPort == 0)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, "guest_port must be non-zero");
        }
        _ = ActiveKernelChecked(ctx);
        NatTunnelGroup? tunnels = AdmitNATControlTunnel();
        try
        {
            NetDialWithTunnel(ctx, stream, req);
        }
        finally
        {
            if (tunnels is not null)
            {
                ReleaseNATControlTunnel(tunnels);
            }
        }
    }

    private void NetDialWithTunnel(CancellationToken ct, GvxStream stream, NetDialRequest req)
    {
        NetStack? st;
        string netMode;
        lock (_mu)
        {
            st = _netStack;
            netMode = _cfg.NetworkMode;
        }
        if (st is null)
        {
            throw ControlErrors.New(ErrorCode.Unsupported, "sandbox network stack is not available");
        }

        string guestIP = GoText.TrimSpace(req.GuestIP);
        bool fallback = req.LoopbackFallback;
        if (guestIP.Length == 0)
        {
            if (netMode == NetworkMode.None)
            {
                guestIP = "127.0.0.1";
            }
            else
            {
                guestIP = NetbackendPkg.DefaultGuestIPv4;
                fallback = true;
            }
        }

        IpAddr client = default;
        if (_natPolicy is not null)
        {
            if (stream.PeerNetwork == "tcp" && GoNet.SplitHostPort(stream.PeerAddr, out string host, out _, out _) && GvxSdk.TryParseAddr(host, out IpAddr peer))
            {
                client = peer.Unmap();
            }
            else if (stream.PeerNetwork == "unix")
            {
                // The local administration socket represents 127.0.0.1 for net.dial only.
                client = IpAddr.From4([127, 0, 0, 1]);
            }
        }

        GoContext ctx = GoContext.WithCancel(GoContext.Background, out Action cancelCtx);
        using CancellationTokenRegistration ctxReg = ct.Register(cancelCtx);
        try
        {
            GoContext? flowCtx = null;
            Action? untrack = null;
            Exception? DialAddr(string ipStr, out TcpConn? conn, out string remote)
            {
                conn = null;
                remote = "";
                IpAddr addr;
                try
                {
                    addr = GoNetip.ParseAddr(ipStr);
                }
                catch (GoNetipException)
                {
                    return ControlErrors.New(ErrorCode.InvalidArgument, $"invalid guest IPv4 {GoText.Quote(ipStr)}");
                }
                if (!addr.Is4)
                {
                    return ControlErrors.New(ErrorCode.InvalidArgument, $"invalid guest IPv4 {GoText.Quote(ipStr)}");
                }
                int nic = addr.IsLoopback ? NetbackendPkg.LoopbackNICID : NetbackendPkg.Eth0NICID;
                byte[] a4 = addr.AsSlice();
                var full = new FullAddress { NIC = (NICID)nic, Addr = Address.AddrFrom4(a4), Port = req.GuestPort };
                IpAddr target = addr.IsUnspecified ? IpAddr.From4([127, 0, 0, 1]) : addr;
                NATPolicyFlow[] flows = [new(NATPolicyDirection.Ingress, (byte)Gvx.Tcpip.Header.Header.TCPProtocolNumber, target, client, Port: req.GuestPort, PortKnown: true)];
                if (!_natPolicy.Track(ctx, flows, out GoContext attemptCtx, out Action? release))
                {
                    if (ctx.Err() is not null)
                    {
                        return CtxErr();
                    }
                    return ControlErrors.New(ErrorCode.ForbiddenByPolicy, "NAT policy denied net.dial");
                }
                try
                {
                    conn = Gonet.DialContextTCP(st, full, Ipv4.ProtocolNumber, attemptCtx.Done);
                }
                catch (Exception e) when (e is IOException or OperationCanceledException)
                {
                    GoError dErr = e is OperationCanceledException ? (attemptCtx.Cause() ?? GoContext.Canceled) : (attemptCtx.Cause() ?? NetConns.FromException(e));
                    release!();
                    return new GoErrorException(dErr);
                }
                flowCtx = attemptCtx;
                untrack = release;
                remote = GoNet.JoinHostPort(ipStr, GvxSdk.Itoa(req.GuestPort));
                return null;
            }

            Exception? err = DialAddr(guestIP, out TcpConn? guestConn, out string remoteAddr);
            if (err is not null && fallback && guestIP != "127.0.0.1" && ctx.Err() is null && !NetDialCanceled(err))
            {
                Exception? fbErr = DialAddr("127.0.0.1", out TcpConn? fbConn, out string fbAddr);
                if (fbErr is null)
                {
                    (guestConn, remoteAddr, err) = (fbConn, fbAddr, null);
                }
                else if (NetDialCanceled(fbErr) || ControlErrors.IsCode(fbErr, ErrorCode.ForbiddenByPolicy))
                {
                    err = fbErr;
                }
            }
            if (err is null)
            {
                try
                {
                    if (flowCtx!.Cause() is { } cause)
                    {
                        err = new GoErrorException(cause);
                    }
                    else
                    {
                        RelayNetDial(stream, guestConn!, remoteAddr, flowCtx);
                        return;
                    }
                }
                finally
                {
                    guestConn!.Dispose();
                    untrack!();
                }
            }
            if (err is GoErrorException ge && ge.Error.Is(NatPolicy.ErrNATPolicyRevoked))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "NAT policy revoked net.dial");
            }
            if (NetDialCanceled(err) || ControlErrors.IsCode(err, ErrorCode.ForbiddenByPolicy))
            {
                throw err is GoErrorException ? CtxErr() : err;
            }
            if (ctx.Err() is not null)
            {
                throw CtxErr();
            }
            throw ControlErrors.New(ErrorCode.NotFound, $"dial guest {guestIP}:{req.GuestPort}: {err.Message}");
        }
        finally
        {
            cancelCtx();
        }
    }

    // Relays the stream's generic channel and an established guest
    // connection until both directions end.
    private void RelayNetDial(GvxStream stream, TcpConn guestConn, string remoteAddr, GoContext flowCtx)
    {
        Func<bool> stop = flowCtx.AfterFunc(guestConn.Dispose);
        try
        {
            stream.SendResponse(new NetDialResponse { RemoteAddr = remoteAddr });
            BandwidthShaper? bw = _bandwidth;
            var rx = new Thread(() =>
            {
                using System.IO.Stream r = stream.ChannelReader(flowCtx.Done, Channel.Generic);
                _ = bw.Copy(flowCtx, BandwidthDirection.RX, guestConn, r);
                try
                {
                    guestConn.CloseWrite();
                }
                catch (Exception e) when (e is IOException or ObjectDisposedException)
                {
                }
            })
            { IsBackground = true, Name = "gvx-netdial-rx" };
            rx.Start();
            System.IO.Stream w = stream.ChannelWriter(flowCtx.Done, Channel.Generic, false);
            _ = bw.Copy(flowCtx, BandwidthDirection.TX, w, guestConn);
            try
            {
                w.Close();
            }
            catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException)
            {
            }
            rx.Join();
        }
        finally
        {
            stop();
        }
    }

    // Go: netDialCanceled.
    private static bool NetDialCanceled(Exception err)
    {
        if (err is GoErrorException ge)
        {
            return ge.Error.Is(NatPolicy.ErrNATPolicyRevoked) || ge.Error.Is(GoContext.Canceled) || ge.Error.Is(GoContext.DeadlineExceeded);
        }
        return ControlErrors.Is(err, ControlErrors.Canceled);
    }

    // Go: admitNATControlTunnel.
    private NatTunnelGroup? AdmitNATControlTunnel()
    {
        if (_bandwidth is null)
        {
            return null;
        }
        if (!_opMu.TryRLock())
        {
            throw ControlErrors.New(ErrorCode.Busy, "sandbox lifecycle operation is active");
        }
        try
        {
            lock (_mu)
            {
                if (_closed || _activeKernel is null)
                {
                    throw ControlErrors.New(ErrorCode.Busy, "sandbox is not running");
                }
                _natTunnelGroup ??= new NatTunnelGroup { Shaped = _bandwidth.Rates() != default };
                NatTunnelGroup g = _natTunnelGroup;
                g.Active++;
                if (g.Shaped)
                {
                    _shapedNATTunnels++;
                }
                return g;
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
    }

    // Go: releaseNATControlTunnel.
    private void ReleaseNATControlTunnel(NatTunnelGroup g)
    {
        lock (_mu)
        {
            g.Active--;
            if (g.Shaped)
            {
                _shapedNATTunnels--;
            }
            if (g.Active == 0 && ReferenceEquals(g, _natTunnelGroup))
            {
                _natTunnelGroup = null;
            }
        }
    }

    // Go: setNATBandwidth. The caller holds _opMu for reading.
    private void SetNATBandwidth(BandwidthRates rates)
    {
        lock (_mu)
        {
            if (_natTunnelGroup is { } g)
            {
                if (rates == default)
                {
                    if (g.Shaped)
                    {
                        _natTunnelGroup = null;
                    }
                }
                else if (!g.Shaped)
                {
                    g.Shaped = true;
                    _shapedNATTunnels += g.Active;
                }
            }
            _bandwidth!.SetRates(rates);
        }
    }

    // Go: handleNATPolicyGet.
    private void HandleNATPolicyGet(GvxStream stream)
    {
        NATPolicy p = _natPolicy ?? throw ControlErrors.New(ErrorCode.Unsupported, "NAT policy is unavailable for this sandbox");
        ReplyNATPolicy(stream, p.Config());
    }

    // Go: handleNATPolicySet.
    private void HandleNATPolicySet(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        NATPolicy p = _natPolicy ?? throw ControlErrors.New(ErrorCode.Unsupported, "NAT policy is unavailable for this sandbox");
        NATPolicyState req = DecodeParams<NATPolicyState>(raw);
        GoError? err = NatPolicy.ParseNATPolicy(req.Policy ?? [], out NATPolicyConfig cfg);
        if (err is not null)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, err.Message);
        }
        err = NatPolicy.CompileNATPolicy(cfg, out CompiledNATPolicy? compiled);
        if (err is not null)
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, err.Message);
        }
        _opMu.RLock();
        try
        {
            if (ctx.IsCancellationRequested)
            {
                throw CtxErr();
            }
            if (p.Replace(compiled) is { } rerr)
            {
                throw MapControlErr(new GoErrorException(rerr));
            }
        }
        finally
        {
            _opMu.RUnlock();
        }
        ReplyNATPolicy(stream, cfg);
    }

    // Go: replyNATPolicy.
    private static void ReplyNATPolicy(GvxStream stream, NATPolicyConfig? cfg) =>
        stream.Reply(new NATPolicyState { Policy = System.Text.Encoding.UTF8.GetBytes(cfg is null ? "null" : cfg.ToJson()) });
}

public static partial class GvxSdk
{
    /// <summary>netip.ParseAddr that reports failure instead of throwing.</summary>
    internal static bool TryParseAddr(string s, out IpAddr addr)
    {
        try
        {
            addr = GoNetip.ParseAddr(s);
            return true;
        }
        catch (GoNetipException)
        {
            addr = default;
            return false;
        }
    }

    /// <summary>strconv.Itoa.</summary>
    internal static string Itoa(long n) => n.ToString(System.Globalization.CultureInfo.InvariantCulture);

    // Go: isLoopbackBindIP.
    private static bool IsLoopbackBindIP(string ipStr)
    {
        if (ipStr.Length == 0 || ipStr == "localhost")
        {
            return true;
        }
        return GvxSdk.TryParseAddr(ipStr, out IpAddr addr) && addr.Zone.Length == 0 && addr.Unmap().IsLoopback;
    }

    /// <summary>Go: hasLoopbackBindAddr.</summary>
    internal static bool HasLoopbackBindAddr(List<string>? addrs) => addrs is not null && addrs.Any(IsLoopbackBindIP);

    /// <summary>Go: hasNonLoopbackBindAddr.</summary>
    internal static bool HasNonLoopbackBindAddr(List<string>? addrs) => addrs is not null && addrs.Any(s => !IsLoopbackBindIP(s));

    /// <summary>Go: dynamicBindAddrAllowed.</summary>
    internal static bool DynamicBindAddrAllowed(List<string>? allowed, string ipStr)
    {
        if (allowed is null || allowed.Count == 0)
        {
            return false;
        }
        if (ipStr.Length == 0)
        {
            ipStr = "127.0.0.1";
        }
        if (!GvxSdk.TryParseAddr(ipStr, out IpAddr target) || target.Zone.Length != 0)
        {
            return false;
        }
        target = target.Unmap();
        foreach (string raw in allowed)
        {
            if (GvxSdk.TryParseAddr(raw, out IpAddr a) && a.Zone.Length == 0 && a.Unmap() == target)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Parses a port.remove query (Go: parsePortRemoveQueryWith). Throws GvxException.</summary>
    internal static PortForwardRule ParsePortRemoveQueryWith(string spec, string workDir, string homeDir, bool allowHostLookup)
    {
        string s = GoText.TrimSpace(spec);
        if (s.Length == 0)
        {
            throw new GvxException("empty port specification");
        }
        if (s.StartsWith("unix:", StringComparison.Ordinal))
        {
            if (NetbackendPkg.ParsePortForwardSpec(s, true, false, out PortForwardRule rule) is null)
            {
                rule.HostSocket = ResolvePublishedHostSocketWith(rule.HostSocket, workDir, homeDir, allowHostLookup);
                return rule;
            }
            string hostSock = GoText.TrimSpace(s["unix:".Length..]);
            if (hostSock.Length == 0)
            {
                throw new GvxException($"invalid unix port specification {GoText.Quote(spec)}");
            }
            return new PortForwardRule(HostSocket: ResolvePublishedHostSocketWith(hostSock, workDir, homeDir, allowHostLookup));
        }
        if (s.Contains(":unix:", StringComparison.Ordinal))
        {
            return ParseSpecOrThrow(s);
        }
        string proto = "";
        int idx = s.LastIndexOf('/');
        if (idx != -1)
        {
            proto = GoText.TrimSpace(s[(idx + 1)..]).ToLowerInvariant();
            s = s[..idx];
            if (proto is not ("tcp" or "udp" or "unix"))
            {
                throw new GvxException($"unsupported protocol {GoText.Quote(proto)}");
            }
        }
        if (!s.Contains(':', StringComparison.Ordinal))
        {
            if (!GoText.TryParseUint(s, 10, 16, out ulong port, out _) || port == 0)
            {
                throw new GvxException($"invalid port {GoText.Quote(spec)}");
            }
            return new PortForwardRule(Proto: proto, HostPort: (ushort)port);
        }
        PortForwardRule r = ParseSpecOrThrow(spec);
        if (proto.Length == 0)
        {
            r.Proto = "";
        }
        return r;

        static PortForwardRule ParseSpecOrThrow(string spec)
        {
            GoError? err = NetbackendPkg.ParsePortForwardSpec(spec, true, false, out PortForwardRule rule);
            return err is null ? rule : throw new GvxException(err.Message);
        }
    }
}
