// Port of pkg/netbackend/dynamic_forwarder.go and dynamic_control.go:
// automatic host loopback publishing of guest TCP listeners and iptables
// DNAT ports, and the control socket's runtime add and remove of rules.
//
// Go walks maps in random order where it removes several rules; the port
// walks them in insertion order, which is one of Go's possible orders.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using static Gvx.Tcpip.Header.Header;
using NetStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Netbackend;

/// <summary>Configures automatic host publishing of guest ports (Go: DynamicForwardOptions).</summary>
public sealed class DynamicForwardOptions
{
    /// <summary>The host IP address of automatic listeners; empty selects 127.0.0.1.</summary>
    public string BindIP = "";

    /// <summary>Binds a host TCP listener; null selects HostSockets.ListenTCP.</summary>
    public ListenFunc? ListenTCP;

    /// <summary>Binds a host UDP socket; null selects HostSockets.ListenUDP.</summary>
    public ListenPacketFunc? ListenUDP;

    /// <summary>Bounds the dynamic listeners open at once; zero selects 64.</summary>
    public long MaxPorts;

    /// <summary>How often the guest stack is reconciled, in nanoseconds; zero selects 200 ms.</summary>
    public long PollInterval;

    /// <summary>Called after a dynamic forward opens (true) or closes (false).</summary>
    public Action<PortForwardRule, bool>? OnPublish;

    /// <summary>Called once per guest port when binding fails.</summary>
    public Action<string, ushort, GoError>? OnBindError;

    internal DynamicForwardOptions Clone() => (DynamicForwardOptions)MemberwiseClone();
}

/// <summary>A protocol and guest port (dynPortKey).</summary>
internal readonly record struct DynPortKey(string Proto, ushort Port);

public sealed partial class PortForwarder
{
    private const long DefaultDynamicMaxPorts = 64;
    private const long DefaultDynamicPollInterval = 200_000_000;

    private static readonly Address s_defaultGuestIPv4Addr = Address.AddrFrom4(10, 0, 2, 15);

    // _dynMu serializes reconcileDynamicPorts calls (lock order: _dynMu before _mu); _mu guards the fields below.
    private readonly Lock _dynMu = new();
    private bool _dynEnabled;
    private DynamicForwardOptions _dynOpts = new();
    private AutoResetEvent? _dynPollCh;
    private readonly Dictionary<DynPortKey, BoundTCPForward> _dynTCP = [];
    private readonly Dictionary<DynPortKey, BoundUDPForward> _dynUDP = [];
    private readonly HashSet<DynPortKey> _dynFailed = [];

    // Control-socket dynamic rules (precedence: static > dynamic > auto).
    private readonly long _maxDynamicPorts;
    private readonly List<BoundTCPForward> _manualTCP = [];
    private readonly List<BoundUDPForward> _manualUDP = [];

    internal static int CompareDynPortKey(DynPortKey a, DynPortKey b)
    {
        int c = string.CompareOrdinal(a.Proto, b.Proto);
        return c != 0 ? c : a.Port.CompareTo(b.Port);
    }

    /// <summary>Updates the reconcile interval of auto-published ports (SetDynamicPollInterval).</summary>
    public void SetDynamicPollInterval(long d)
    {
        if (d <= 0)
        {
            return;
        }
        AutoResetEvent? ch;
        lock (_mu)
        {
            _dynOpts.PollInterval = d;
            ch = _dynPollCh;
        }
        ch?.Set();
    }

    /// <summary>
    /// Publishes guest TCP listeners and iptables DNAT ports on host loopback
    /// automatically. Static rules take precedence (EnableDynamicLoopback).
    /// </summary>
    public void EnableDynamicLoopback(DynamicForwardOptions opts)
    {
        opts = opts.Clone();
        if (opts.BindIP.Length == 0)
        {
            opts.BindIP = "127.0.0.1";
        }
        opts.ListenTCP ??= HostSockets.ListenTCP;
        opts.ListenUDP ??= HostSockets.ListenUDP;
        if (opts.MaxPorts <= 0)
        {
            opts.MaxPorts = DefaultDynamicMaxPorts;
        }
        if (opts.PollInterval <= 0)
        {
            opts.PollInterval = DefaultDynamicPollInterval;
        }
        bool startNow;
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            bool alreadyRunning = _dynEnabled && _started;
            _dynEnabled = true;
            _dynOpts = opts;
            _dynPollCh ??= new AutoResetEvent(false);
            startNow = _started && !alreadyRunning;
            if (startNow)
            {
                _wg.Add(1);
            }
        }
        if (startNow)
        {
            Go.Run(RunDynamicLoop, "netbe-pf-dyn");
        }
    }

    private void RunDynamicLoop()
    {
        try
        {
            ReconcileDynamicPorts();
            long interval;
            AutoResetEvent pollCh;
            lock (_mu)
            {
                interval = _dynOpts.PollInterval;
                pollCh = _dynPollCh!;
            }
            long next = Environment.TickCount64 + (interval / 1_000_000);
            while (true)
            {
                long wait = Math.Max(0, next - Environment.TickCount64);
                int which = WaitHandle.WaitAny([_ctx.Done.WaitHandle, pollCh], (int)Math.Min(wait, int.MaxValue));
                if (which == 0)
                {
                    return;
                }
                if (which == 1)
                {
                    long n;
                    lock (_mu)
                    {
                        n = _dynOpts.PollInterval;
                    }
                    if (n > 0 && n != interval)
                    {
                        interval = n;
                        next = Environment.TickCount64 + (interval / 1_000_000);
                    }
                    continue;
                }
                ReconcileDynamicPorts();
                next += interval / 1_000_000;
                if (next < Environment.TickCount64)
                {
                    // A ticker drops ticks for a slow receiver.
                    next = Environment.TickCount64 + (interval / 1_000_000);
                }
            }
        }
        finally
        {
            _wg.Done();
        }
    }

    private static void AddStaticKeys(HashSet<DynPortKey> keys, string proto, PortForwardRule r)
    {
        if (r.GuestPort != 0)
        {
            keys.Add(new DynPortKey(proto, r.GuestPort));
        }
        if (r.HostPort != 0)
        {
            keys.Add(new DynPortKey(proto, r.HostPort));
        }
    }

    /// <summary>One reconcile pass of the auto-published ports (reconcileDynamicPorts).</summary>
    internal void ReconcileDynamicPorts()
    {
        lock (_dynMu)
        {
            NetStack s;
            DynamicForwardOptions opts;
            var staticKeys = new HashSet<DynPortKey>();
            lock (_mu)
            {
                if (_closed || _resumed is not null || _stack is null || !_dynEnabled)
                {
                    return;
                }
                s = _stack;
                opts = _dynOpts.Clone();
                foreach (BoundTCPForward b in _tcpList)
                {
                    AddStaticKeys(staticKeys, "tcp", b.Rule);
                }
                foreach (BoundUDPForward b in _udpList)
                {
                    AddStaticKeys(staticKeys, "udp", b.Rule);
                }
                foreach (BoundTCPForward b in _manualTCP)
                {
                    AddStaticKeys(staticKeys, "tcp", b.Rule);
                }
                foreach (BoundUDPForward b in _manualUDP)
                {
                    AddStaticKeys(staticKeys, "udp", b.Rule);
                }
            }

            Dictionary<DynPortKey, string> discovered = DiscoverGuestPublishedPorts(s);

            var remTCP = new List<BoundTCPForward>();
            var remUDP = new List<(BoundUDPForward Fwd, List<UdpForwardSession> Sessions)>();
            var toAdd = new List<(DynPortKey Key, string GuestIP)>();
            lock (_mu)
            {
                if (_closed || _resumed is not null || _stack != s)
                {
                    return;
                }
                foreach ((DynPortKey k, BoundTCPForward b) in _dynTCP.ToArray())
                {
                    if (!discovered.TryGetValue(k, out string? guestIP) || guestIP != b.Rule.GuestIP)
                    {
                        _dynTCP.Remove(k);
                        remTCP.Add(b);
                    }
                }
                foreach ((DynPortKey k, BoundUDPForward b) in _dynUDP.ToArray())
                {
                    if (!discovered.TryGetValue(k, out string? guestIP) || guestIP != b.Rule.GuestIP)
                    {
                        b.Closed = true;
                        _dynUDP.Remove(k);
                        remUDP.Add((b, b.DetachSessions(null)));
                    }
                }
                _dynFailed.RemoveWhere(k => !discovered.ContainsKey(k));

                int activeCount = _dynTCP.Count + _dynUDP.Count;
                var keys = new List<DynPortKey>(discovered.Keys);
                keys.Sort(CompareDynPortKey);
                foreach (DynPortKey k in keys)
                {
                    if (activeCount + toAdd.Count >= opts.MaxPorts)
                    {
                        break;
                    }
                    if (staticKeys.Contains(k) || _dynFailed.Contains(k))
                    {
                        continue;
                    }
                    if (k.Proto == "tcp" ? _dynTCP.ContainsKey(k) : _dynUDP.ContainsKey(k))
                    {
                        continue;
                    }
                    toAdd.Add((k, discovered[k]));
                }
            }

            foreach (BoundTCPForward r in remTCP)
            {
                r.Listener.Close();
                opts.OnPublish?.Invoke(r.Rule, false);
            }
            foreach ((BoundUDPForward fwd, List<UdpForwardSession> sessions) in remUDP)
            {
                fwd.PacketConn.Close();
                foreach (UdpForwardSession sess in sessions)
                {
                    sess.Close();
                }
                opts.OnPublish?.Invoke(fwd.Rule, false);
            }
            foreach ((DynPortKey key, string guestIP) in toAdd)
            {
                BindDynamicCandidate(s, opts, key, guestIP);
            }
        }
    }

    private void BindDynamicCandidate(NetStack s, DynamicForwardOptions opts, DynPortKey key, string guestIP)
    {
        string bindIP = opts.BindIP.Length == 0 ? "127.0.0.1" : opts.BindIP;
        (string tcpNet, string udpNet) = ("tcp4", "udp4");
        try
        {
            if (GoNetip.ParseAddr(bindIP).Unmap().Is6)
            {
                (tcpNet, udpNet) = ("tcp6", "udp6");
            }
        }
        catch (GoNetipException)
        {
        }
        string bindAddr = DnsConfig.JoinHostPort(bindIP, key.Port.ToString(System.Globalization.CultureInfo.InvariantCulture));
        var rule = new PortForwardRule(Proto: key.Proto, HostIP: bindIP, HostPort: key.Port, GuestIP: guestIP, GuestPort: key.Port);
        switch (key.Proto)
        {
            case "tcp":
            {
                GoError? err = opts.ListenTCP!(tcpNet, bindAddr, out INetListener? ln);
                if (err is not null)
                {
                    RecordDynamicBindError(opts, key, err);
                    return;
                }
                var entry = new BoundTCPForward(rule, ln!);
                lock (_mu)
                {
                    if (_closed || _resumed is not null || _stack != s || _dynTCP.Count + _dynUDP.Count >= opts.MaxPorts || _dynTCP.ContainsKey(key))
                    {
                        ln!.Close();
                        return;
                    }
                    _dynTCP[key] = entry;
                    StartServeTCPLocked(entry);
                }
                opts.OnPublish?.Invoke(rule, true);
                break;
            }
            case "udp":
            {
                GoError? err = opts.ListenUDP!(udpNet, bindAddr, out IUdpPacketConn? pc);
                if (err is not null)
                {
                    RecordDynamicBindError(opts, key, err);
                    return;
                }
                UdpRelay.WidenUDPSend(pc is SocketUdpConn su ? su.Socket : pc!);
                var entry = new BoundUDPForward(rule, pc!);
                lock (_mu)
                {
                    if (_closed || _resumed is not null || _stack != s || _dynTCP.Count + _dynUDP.Count >= opts.MaxPorts || _dynUDP.ContainsKey(key))
                    {
                        pc!.Close();
                        return;
                    }
                    _dynUDP[key] = entry;
                    StartServeUDPLocked(entry);
                }
                opts.OnPublish?.Invoke(rule, true);
                break;
            }
        }
    }

    private void RecordDynamicBindError(DynamicForwardOptions opts, DynPortKey key, GoError err)
    {
        bool notify = false;
        lock (_mu)
        {
            if (!_closed && _dynFailed.Add(key))
            {
                notify = true;
            }
        }
        if (notify)
        {
            opts.OnBindError?.Invoke(key.Proto, key.Port, err);
        }
    }

    private static bool Ipv4MatchesSubnet(Address addr, Address dst, Address mask)
    {
        if (dst.Len() == 0 || mask.Len() == 0)
        {
            return true;
        }
        if (addr.Len() != 4 || dst.Len() != 4 || mask.Len() != 4)
        {
            return false;
        }
        ReadOnlySpan<byte> a = addr.AsSlice(), d = dst.AsSlice(), m = mask.AsSlice();
        for (int i = 0; i < 4; i++)
        {
            if ((a[i] & m[i]) != (d[i] & m[i]))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// discoverGuestPublishedPorts: TCP listeners and IPv4 iptables NAT DNAT
    /// rules that target the wildcard, eth0 (10.0.2.15), or loopback addresses.
    /// </summary>
    internal static Dictionary<DynPortKey, string> DiscoverGuestPublishedPorts(NetStack? s)
    {
        var output = new Dictionary<DynPortKey, string>();
        if (s is null)
        {
            return output;
        }
        void Put(DynPortKey key, string guestIP)
        {
            if (!output.TryGetValue(key, out string? prev) || (prev == "127.0.0.1" && guestIP == Netbackend.DefaultGuestIPv4))
            {
                output[key] = guestIP;
            }
        }
        foreach (BoundEndpoint ep in s.ListeningEndpoints())
        {
            if (ep.LocalPort == 0 || ep.TransProto != TCPProtocolNumber)
            {
                continue;
            }
            if (GuestIPForListener(ep.NetProto, ep.LocalAddr, out string guestIP))
            {
                Put(new DynPortKey("tcp", ep.LocalPort), guestIP);
            }
        }
        IPTables? it = s.IPTables();
        if (it is not null)
        {
            Table natTable = it.GetTable(TableID.NATID, false);
            foreach (Rule rule in natTable.Rules ?? [])
            {
                if (rule.Target is not IDNATTargetMarker dt || !dt.IsDNATTarget())
                {
                    continue;
                }
                if (!rule.Filter.CheckProtocol)
                {
                    continue;
                }
                string proto;
                if (rule.Filter.Protocol == TCPProtocolNumber)
                {
                    proto = "tcp";
                }
                else if (rule.Filter.Protocol == UDPProtocolNumber)
                {
                    proto = "udp";
                }
                else
                {
                    continue;
                }
                if (!GuestIPForDNATFilter(rule.Filter, out string guestIP))
                {
                    continue;
                }
                foreach (IMatcher m in rule.Matchers ?? [])
                {
                    if (m is not IDestinationPortRangeMatcher pm)
                    {
                        continue;
                    }
                    (ushort start, ushort end, bool inverted) = pm.DestinationPortRange();
                    if (inverted || start == 0 || start != end)
                    {
                        continue;
                    }
                    Put(new DynPortKey(proto, start), guestIP);
                }
            }
        }
        return output;
    }

    // guestIPForListener: IPv4 listeners (including the IPv4 entry of a dual-stack [::] socket).
    private static bool GuestIPForListener(NetworkProtocolNumber netProto, Address addr, out string guestIP)
    {
        guestIP = "";
        if (netProto != IPv4ProtocolNumber)
        {
            return false;
        }
        if (addr.Len() == 0 || addr == s_defaultGuestIPv4Addr)
        {
            guestIP = Netbackend.DefaultGuestIPv4;
            return true;
        }
        if (addr == s_guestLoopbackIPv4)
        {
            guestIP = "127.0.0.1";
            return true;
        }
        return false;
    }

    private static bool GuestIPForDNATFilter(IPHeaderFilter f, out string guestIP)
    {
        guestIP = "";
        if (f.DstInvert)
        {
            return false;
        }
        if (Ipv4MatchesSubnet(s_defaultGuestIPv4Addr, f.Dst, f.DstMask))
        {
            guestIP = Netbackend.DefaultGuestIPv4;
            return true;
        }
        if (Ipv4MatchesSubnet(s_guestLoopbackIPv4, f.Dst, f.DstMask))
        {
            guestIP = "127.0.0.1";
            return true;
        }
        return false;
    }

    // --- dynamic_control.go ---

    private static bool IsStreamForwardProto(string proto) => proto is "tcp" or "unix";

    private static bool PortBindingsMatch(PortForwardRule a, PortForwardRule b)
    {
        if (a.HostSocket.Length != 0 || b.HostSocket.Length != 0)
        {
            return a.HostSocket.Length != 0 && a.HostSocket == b.HostSocket;
        }
        if (IsStreamForwardProto(a.Proto) != IsStreamForwardProto(b.Proto))
        {
            return false;
        }
        return a.HostPort != 0 && a.HostPort == b.HostPort && a.HostIP == b.HostIP;
    }

    private enum UndoKind : byte
    {
        AddedTCP = 1,
        AddedUDP,
        ReplaceManualTCP,
        PromoteAutoTCP,
        ReplaceManualUDP,
        PromoteAutoUDP,
    }

    private readonly record struct RuleUndo(UndoKind Kind, BoundTCPForward? Tcp, BoundUDPForward? Udp, PortForwardRule PrevRule, DynPortKey AutoKey);

    /// <summary>
    /// Binds one runtime control-socket rule and starts relaying when the
    /// forwarder runs. Static rules win; an auto-published rule on the same
    /// host binding is promoted in place (AddDynamicRule).
    /// </summary>
    public GoError? AddDynamicRule(PortForwardRule rule, bool replace, ListenFunc? listenTCP, ListenPacketFunc? listenUDP, out PortForwardRule bound)
    {
        lock (_dynMu)
        {
            return AddDynamicRuleLocked(rule, replace, listenTCP, listenUDP, out bound, out _);
        }
    }

    /// <summary>
    /// Binds a batch of rules atomically: a failure rolls back the earlier
    /// entries in reverse order (AddDynamicRules).
    /// </summary>
    public GoError? AddDynamicRules(IReadOnlyList<PortForwardRule> rules, bool replace, ListenFunc? listenTCP, ListenPacketFunc? listenUDP, out PortForwardRule[] bound)
    {
        lock (_dynMu)
        {
            var b = new List<PortForwardRule>(rules.Count);
            var undos = new List<RuleUndo>(rules.Count);
            foreach (PortForwardRule r in rules)
            {
                GoError? err = AddDynamicRuleLocked(r, replace, listenTCP, listenUDP, out PortForwardRule one, out RuleUndo undo);
                if (err is not null)
                {
                    RollbackDynamicRulesLocked(undos);
                    bound = [];
                    return err;
                }
                b.Add(one);
                undos.Add(undo);
            }
            bound = [.. b];
            return null;
        }
    }

    private void RollbackDynamicRulesLocked(List<RuleUndo> undos)
    {
        if (undos.Count == 0)
        {
            return;
        }
        var closeTCP = new List<BoundTCPForward>();
        var closeUDP = new List<BoundUDPForward>();
        List<UdpForwardSession> closeSessions = [];
        lock (_mu)
        {
            if (_closed)
            {
                return;
            }
            for (int i = undos.Count - 1; i >= 0; i--)
            {
                RuleUndo u = undos[i];
                switch (u.Kind)
                {
                    case UndoKind.AddedTCP:
                        _manualTCP.Remove(u.Tcp!);
                        closeTCP.Add(u.Tcp!);
                        break;
                    case UndoKind.AddedUDP:
                        _manualUDP.Remove(u.Udp!);
                        u.Udp!.Closed = true;
                        closeSessions = u.Udp.DetachSessions(closeSessions);
                        closeUDP.Add(u.Udp);
                        break;
                    case UndoKind.ReplaceManualTCP:
                        u.Tcp!.Rule = u.PrevRule;
                        break;
                    case UndoKind.PromoteAutoTCP:
                        _manualTCP.Remove(u.Tcp!);
                        u.Tcp!.Rule = u.PrevRule;
                        _dynTCP[u.AutoKey] = u.Tcp;
                        break;
                    case UndoKind.ReplaceManualUDP:
                        u.Udp!.Rule = u.PrevRule;
                        closeSessions = u.Udp.DetachSessions(closeSessions);
                        break;
                    case UndoKind.PromoteAutoUDP:
                        _manualUDP.Remove(u.Udp!);
                        u.Udp!.Rule = u.PrevRule;
                        closeSessions = u.Udp.DetachSessions(closeSessions);
                        _dynUDP[u.AutoKey] = u.Udp;
                        break;
                }
            }
        }
        foreach (BoundTCPForward b in closeTCP)
        {
            b.Listener.Close();
        }
        foreach (BoundUDPForward b in closeUDP)
        {
            b.PacketConn.Close();
        }
        foreach (UdpForwardSession sess in closeSessions)
        {
            sess.Close();
        }
    }

    private GoError? AddDynamicRuleLocked(PortForwardRule rule, bool replace, ListenFunc? listenTCP, ListenPacketFunc? listenUDP, out PortForwardRule bound, out RuleUndo undo)
    {
        bound = default;
        undo = default;
        listenTCP ??= HostSockets.ListenTCP;
        listenUDP ??= HostSockets.ListenUDP;
        string proto = rule.Proto.Trim().ToLowerInvariant();
        if (proto.Length == 0)
        {
            proto = rule.GuestSocket.Length != 0 ? "unix" : "tcp";
        }
        if (proto is not ("tcp" or "udp" or "unix"))
        {
            return new GoError($"netbackend: unsupported protocol {GoText.Quote(proto)}");
        }
        if (rule.GuestSocket.Length != 0)
        {
            if (proto != "unix")
            {
                return new GoError($"netbackend: guest Unix socket {rule.GuestSocket} requires protocol unix, not {proto}");
            }
            if (rule.GuestPort != 0)
            {
                return new GoError($"netbackend: guest Unix socket {rule.GuestSocket} cannot also specify guest port {rule.GuestPort}");
            }
            GoError? verr = Netbackend.ValidateGuestUnixSocketPath(rule.GuestSocket);
            if (verr is not null)
            {
                return new GoError($"netbackend: invalid guest Unix socket {GoText.Quote(rule.GuestSocket)}: {verr.Message}", verr);
            }
        }
        else
        {
            if (proto == "unix")
            {
                return new GoError("netbackend: protocol unix requires GuestSocket");
            }
            if (rule.GuestPort == 0)
            {
                return new GoError("netbackend: guest port must be non-zero");
            }
            if (rule.HostSocket.Length != 0 && proto != "tcp")
            {
                return new GoError($"netbackend: unix socket {rule.HostSocket} forwards tcp only");
            }
        }
        string hostIP = rule.HostIP.Length == 0 && rule.HostSocket.Length == 0 ? "127.0.0.1" : rule.HostIP;
        string guestIP = rule.GuestIP.Length == 0 && rule.GuestSocket.Length == 0 ? Netbackend.DefaultGuestIPv4 : rule.GuestIP;
        var norm = new PortForwardRule(proto, hostIP, rule.HostPort, guestIP, rule.GuestPort, rule.HostSocket, rule.GuestSocket);

        List<UdpForwardSession>? stale = null;
        lock (_mu)
        {
            if (_closed)
            {
                return new GoError("netbackend: PortForwarder is closed");
            }
            // Check capacity and static conflicts before mutating any active listener.
            BoundTCPForward? matchManualTCP = null, matchDynTCP = null;
            BoundUDPForward? matchManualUDP = null, matchDynUDP = null;
            DynPortKey matchDynTCPKey = default, matchDynUDPKey = default;
            if (norm.HostPort != 0 || norm.HostSocket.Length != 0)
            {
                foreach (BoundTCPForward b in _tcpList)
                {
                    if (PortBindingsMatch(b.Rule, norm))
                    {
                        return new GoError($"{ErrPortRuleExists.Message}: static rule already bound", ErrPortRuleExists);
                    }
                }
                foreach (BoundUDPForward b in _udpList)
                {
                    if (PortBindingsMatch(b.Rule, norm))
                    {
                        return new GoError($"{ErrPortRuleExists.Message}: static rule already bound", ErrPortRuleExists);
                    }
                }
                if (IsStreamForwardProto(proto))
                {
                    foreach (BoundTCPForward b in _manualTCP)
                    {
                        if (PortBindingsMatch(b.Rule, norm))
                        {
                            if (!replace)
                            {
                                return new GoError($"{ErrPortRuleExists.Message}: dynamic rule already bound", ErrPortRuleExists);
                            }
                            matchManualTCP = b;
                            break;
                        }
                    }
                    foreach ((DynPortKey k, BoundTCPForward b) in _dynTCP)
                    {
                        if (PortBindingsMatch(b.Rule, norm))
                        {
                            matchDynTCPKey = k;
                            matchDynTCP = b;
                            break;
                        }
                    }
                }
                else
                {
                    foreach (BoundUDPForward b in _manualUDP)
                    {
                        if (PortBindingsMatch(b.Rule, norm))
                        {
                            if (!replace)
                            {
                                return new GoError($"{ErrPortRuleExists.Message}: dynamic rule already bound", ErrPortRuleExists);
                            }
                            matchManualUDP = b;
                            break;
                        }
                    }
                    foreach ((DynPortKey k, BoundUDPForward b) in _dynUDP)
                    {
                        if (PortBindingsMatch(b.Rule, norm))
                        {
                            matchDynUDPKey = k;
                            matchDynUDP = b;
                            break;
                        }
                    }
                }
            }

            // Update an existing dynamic or auto-published binding in place so
            // replacing a rule never drops the bound host socket.
            if (matchManualTCP is not null)
            {
                PortForwardRule prev = matchManualTCP.Rule;
                matchManualTCP.Rule = norm;
                bound = norm;
                undo = new RuleUndo(UndoKind.ReplaceManualTCP, matchManualTCP, null, prev, default);
                return null;
            }
            if (matchDynTCP is not null)
            {
                PortForwardRule prev = matchDynTCP.Rule;
                _dynTCP.Remove(matchDynTCPKey);
                matchDynTCP.Rule = norm;
                _manualTCP.Add(matchDynTCP);
                bound = norm;
                undo = new RuleUndo(UndoKind.PromoteAutoTCP, matchDynTCP, null, prev, matchDynTCPKey);
                return null;
            }
            if (matchManualUDP is not null)
            {
                PortForwardRule prev = matchManualUDP.Rule;
                matchManualUDP.Rule = norm;
                stale = matchManualUDP.DetachSessions(null);
                bound = norm;
                undo = new RuleUndo(UndoKind.ReplaceManualUDP, null, matchManualUDP, prev, default);
            }
            else if (matchDynUDP is not null)
            {
                PortForwardRule prev = matchDynUDP.Rule;
                _dynUDP.Remove(matchDynUDPKey);
                matchDynUDP.Rule = norm;
                stale = matchDynUDP.DetachSessions(null);
                _manualUDP.Add(matchDynUDP);
                bound = norm;
                undo = new RuleUndo(UndoKind.PromoteAutoUDP, null, matchDynUDP, prev, matchDynUDPKey);
            }
            else
            {
                long activeDynamic = _manualTCP.Count + _manualUDP.Count + _dynTCP.Count + _dynUDP.Count;
                if (_maxDynamicPorts > 0 && activeDynamic >= _maxDynamicPorts)
                {
                    return new GoError($"{ErrDynamicPortLimit.Message} ({_maxDynamicPorts} active)", ErrDynamicPortLimit);
                }
            }
        }
        if (stale is not null)
        {
            foreach (UdpForwardSession sess in stale)
            {
                sess.Close();
            }
            return null;
        }

        if (norm.HostSocket.Length != 0)
        {
            if (!IsStreamForwardProto(proto))
            {
                return new GoError($"netbackend: unix socket {norm.HostSocket} forwards tcp or unix only");
            }
            GoError? uerr = HostSockets.ListenUnixSocket(norm.HostSocket, out INetListener? uln);
            if (uerr is not null)
            {
                return uerr;
            }
            return AddManualTCP(norm, uln!, out bound, out undo);
        }

        (string tcpNet, string udpNet) = ("tcp4", "udp4");
        try
        {
            if (GoNetip.ParseAddr(norm.HostIP).Unmap().Is6)
            {
                (tcpNet, udpNet) = ("tcp6", "udp6");
            }
        }
        catch (GoNetipException)
        {
        }
        string bindAddr = DnsConfig.JoinHostPort(norm.HostIP, norm.HostPort.ToString(System.Globalization.CultureInfo.InvariantCulture));
        switch (proto)
        {
            case "tcp":
            case "unix":
            {
                GoError? err = listenTCP(tcpNet, bindAddr, out INetListener? ln);
                if (err is not null)
                {
                    return new GoError($"netbackend: bind tcp {bindAddr}: {err.Message}", err);
                }
                norm.HostPort = ListenerPort(ln!, norm.HostPort);
                return AddManualTCP(norm, ln!, out bound, out undo);
            }
            case "udp":
            {
                GoError? err = listenUDP(udpNet, bindAddr, out IUdpPacketConn? pc);
                if (err is not null)
                {
                    return new GoError($"netbackend: bind udp {bindAddr}: {err.Message}", err);
                }
                UdpRelay.WidenUDPSend(pc is SocketUdpConn su ? su.Socket : pc!);
                norm.HostPort = pc!.LocalPort;
                var entry = new BoundUDPForward(norm, pc);
                lock (_mu)
                {
                    if (_closed)
                    {
                        pc.Close();
                        return new GoError("netbackend: PortForwarder is closed");
                    }
                    _manualUDP.Add(entry);
                    if (_started)
                    {
                        StartServeUDPLocked(entry);
                    }
                }
                bound = norm;
                undo = new RuleUndo(UndoKind.AddedUDP, null, entry, default, default);
                return null;
            }
        }
        return new GoError($"netbackend: unsupported protocol {GoText.Quote(proto)}");
    }

    private GoError? AddManualTCP(PortForwardRule norm, INetListener ln, out PortForwardRule bound, out RuleUndo undo)
    {
        bound = default;
        undo = default;
        var entry = new BoundTCPForward(norm, ln);
        lock (_mu)
        {
            if (_closed)
            {
                ln.Close();
                return new GoError("netbackend: PortForwarder is closed");
            }
            _manualTCP.Add(entry);
            if (_started)
            {
                StartServeTCPLocked(entry);
            }
        }
        bound = norm;
        undo = new RuleUndo(UndoKind.AddedTCP, entry, null, default, default);
        return null;
    }

    private static bool RuleMatchesRemoveQuery(PortForwardRule rule, PortForwardRule query)
    {
        if (query.Proto.Length != 0 && rule.Proto != query.Proto)
        {
            return false;
        }
        if (query.HostSocket.Length != 0)
        {
            return rule.HostSocket == query.HostSocket &&
                (query.GuestPort == 0 || rule.GuestPort == query.GuestPort) &&
                (query.GuestSocket.Length == 0 || rule.GuestSocket == query.GuestSocket);
        }
        if (query.HostPort != 0)
        {
            return rule.HostPort == query.HostPort &&
                (query.HostIP.Length == 0 || rule.HostIP == query.HostIP) &&
                (query.GuestPort == 0 || rule.GuestPort == query.GuestPort) &&
                (query.GuestSocket.Length == 0 || rule.GuestSocket == query.GuestSocket);
        }
        if (query.GuestSocket.Length != 0)
        {
            return rule.GuestSocket == query.GuestSocket;
        }
        if (query.GuestPort != 0)
        {
            return rule.GuestPort == query.GuestPort;
        }
        return false;
    }

    /// <summary>
    /// Closes and removes every active forward matching query. A static rule
    /// needs force (RemoveRule).
    /// </summary>
    public GoError? RemoveRule(PortForwardRule query, bool force, out BoundPortRule[] removed)
    {
        removed = [];
        lock (_dynMu)
        {
            var rem = new List<BoundPortRule>();
            var closeTCP = new List<BoundTCPForward>();
            var closeUDP = new List<BoundUDPForward>();
            List<UdpForwardSession> closeSessions = [];
            lock (_mu)
            {
                if (_closed)
                {
                    return new GoError("netbackend: PortForwarder is closed");
                }
                if (!force && (_tcpList.Any(b => RuleMatchesRemoveQuery(b.Rule, query)) || _udpList.Any(b => RuleMatchesRemoveQuery(b.Rule, query))))
                {
                    return ErrStaticRuleRequiresForce;
                }
                if (force)
                {
                    _tcpList.RemoveAll(b =>
                    {
                        if (!RuleMatchesRemoveQuery(b.Rule, query))
                        {
                            return false;
                        }
                        rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceStatic));
                        closeTCP.Add(b);
                        return true;
                    });
                    _udpList.RemoveAll(b =>
                    {
                        if (!RuleMatchesRemoveQuery(b.Rule, query))
                        {
                            return false;
                        }
                        b.Closed = true;
                        closeSessions = b.DetachSessions(closeSessions);
                        rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceStatic));
                        closeUDP.Add(b);
                        return true;
                    });
                }
                _manualTCP.RemoveAll(b =>
                {
                    if (!RuleMatchesRemoveQuery(b.Rule, query))
                    {
                        return false;
                    }
                    rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
                    closeTCP.Add(b);
                    return true;
                });
                _manualUDP.RemoveAll(b =>
                {
                    if (!RuleMatchesRemoveQuery(b.Rule, query))
                    {
                        return false;
                    }
                    b.Closed = true;
                    closeSessions = b.DetachSessions(closeSessions);
                    rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
                    closeUDP.Add(b);
                    return true;
                });
                foreach ((DynPortKey k, BoundTCPForward b) in _dynTCP.ToArray())
                {
                    if (RuleMatchesRemoveQuery(b.Rule, query))
                    {
                        _dynTCP.Remove(k);
                        rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceAuto));
                        closeTCP.Add(b);
                    }
                }
                foreach ((DynPortKey k, BoundUDPForward b) in _dynUDP.ToArray())
                {
                    if (RuleMatchesRemoveQuery(b.Rule, query))
                    {
                        b.Closed = true;
                        closeSessions = b.DetachSessions(closeSessions);
                        _dynUDP.Remove(k);
                        rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceAuto));
                        closeUDP.Add(b);
                    }
                }
            }
            foreach (BoundTCPForward b in closeTCP)
            {
                b.Listener.Close();
            }
            foreach (BoundUDPForward b in closeUDP)
            {
                b.PacketConn.Close();
            }
            foreach (UdpForwardSession sess in closeSessions)
            {
                sess.Close();
            }
            if (rem.Count == 0)
            {
                return ErrPortRuleNotFound;
            }
            removed = [.. rem];
            return null;
        }
    }

    /// <summary>Closes and removes every control-socket rule, keeping static and auto rules (RemoveAllDynamic).</summary>
    public BoundPortRule[] RemoveAllDynamic()
    {
        lock (_dynMu)
        {
            var rem = new List<BoundPortRule>();
            List<BoundTCPForward> closeTCP;
            List<BoundUDPForward> closeUDP;
            List<UdpForwardSession> closeSessions = [];
            lock (_mu)
            {
                closeTCP = [.. _manualTCP];
                foreach (BoundTCPForward b in _manualTCP)
                {
                    rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
                }
                _manualTCP.Clear();
                closeUDP = [.. _manualUDP];
                foreach (BoundUDPForward b in _manualUDP)
                {
                    b.Closed = true;
                    closeSessions = b.DetachSessions(closeSessions);
                    rem.Add(new BoundPortRule(b.Rule, Netbackend.PortSourceDynamic));
                }
                _manualUDP.Clear();
            }
            foreach (BoundTCPForward b in closeTCP)
            {
                b.Listener.Close();
            }
            foreach (BoundUDPForward b in closeUDP)
            {
                b.PacketConn.Close();
            }
            foreach (UdpForwardSession sess in closeSessions)
            {
                sess.Close();
            }
            return [.. rem];
        }
    }
}
