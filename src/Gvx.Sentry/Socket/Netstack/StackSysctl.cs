// Port of the sysctl state of pkg/sentry/socket/netstack:
// sysctl_store_xplat.go, sysctl_xplat.go, rpfilter_xplat.go,
// linkconf_values_xplat.go, conntrack_sysctl_xplat.go,
// bridge_netfilter_xplat.go, and neighbor_xplat.go.

using System.Globalization;
using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using H = Gvx.Tcpip.Header.Header;
using TcpProtocol = Gvx.Tcpip.Transport.Tcp.Tcp;

namespace Gvx.Sentry.Socket.Netstack;

// The netstack satisfies the stack interfaces of the procfs sysctl files, as
// Go's netstack.Stack satisfies their anonymous interfaces.
public sealed partial class Stack : Fsimpl.Proc.ISysctlStore, Fsimpl.Proc.IForwardingStack, Fsimpl.Proc.IConntrackStack,
    Fsimpl.Proc.ISysctlApplyStack, Fsimpl.Proc.ILinkRouteLocalnet, Fsimpl.Proc.IBridgeNetfilterStack, Fsimpl.Proc.ILinkConfStack,
    Fsimpl.Proc.ILinkForwardingStack, Fsimpl.Proc.IRPFilterStack, Fsimpl.Proc.ILinkRPFilterStack
{
    /// <summary>The sysctl key of ip_unprivileged_port_start.</summary>
    public const string UnprivilegedPortStartKey = "ipv4/ip_unprivileged_port_start";

    /// <summary>Linux's default ip_unprivileged_port_start.</summary>
    public const int DefaultUnprivilegedPortStart = 1024;

    /// <summary>The conf directory of IPv4 link values.</summary>
    public const string ConfDirIPv4 = "ipv4/conf";

    /// <summary>The neigh directory of IPv4 link values.</summary>
    public const string NeighDirIPv4 = "ipv4/neigh";

    private readonly Lock _sysctlsMu = new();
    private Dictionary<string, string>? _sysctls;

    private readonly Lock _rpFilterMu = new();
    private int _rpFilterAll;
    private int _rpFilterDef;
    private Dictionary<NICID, int>? _rpFilterLinks;

    private readonly Lock _linkConfMu = new();
    private Dictionary<NICID, Dictionary<string, int>>? _linkConf;

    // ---- sysctl_store_xplat.go ----

    /// <summary>Returns a stored /proc/sys/net value (Go: SysctlValue).</summary>
    public bool SysctlValue(string key, out string value)
    {
        lock (_sysctlsMu)
        {
            value = "";
            return _sysctls is not null && _sysctls.TryGetValue(key, out value!);
        }
    }

    /// <summary>Stores a /proc/sys/net value (Go: SetSysctlValue).</summary>
    public void SetSysctlValue(string key, string value)
    {
        lock (_sysctlsMu)
        {
            _sysctls ??= [];
            _sysctls[key] = value;
        }
    }

    private static bool TryAtoi(string s, out long v) => TryParseInt(s, 64, out v);

    private static bool TryParseInt(string s, int bitSize, out long v)
    {
        try
        {
            v = GoText.ParseInt(s, 10, bitSize);
            return true;
        }
        catch (GoNumError)
        {
            v = 0;
            return false;
        }
    }

    /// <summary>The ip_unprivileged_port_start value (Go: UnprivilegedPortStart).</summary>
    public long UnprivilegedPortStart()
    {
        if (SysctlValue(UnprivilegedPortStartKey, out string v) && TryAtoi(v, out long port))
        {
            return port;
        }
        return DefaultUnprivilegedPortStart;
    }

    /// <summary>Sets ip_unprivileged_port_start (Go: SetUnprivilegedPortStart).</summary>
    public void SetUnprivilegedPortStart(long port) => SetSysctlValue(UnprivilegedPortStartKey, port.ToString(CultureInfo.InvariantCulture));

    private static string ForwardingKey(NetworkProtocolNumber protocol, bool isDefault)
    {
        string family = protocol == H.IPv6ProtocolNumber ? "ipv6" : "ipv4";
        return family + (isDefault ? "/forwarding_default" : "/forwarding_all");
    }

    /// <summary>The stored all or default forwarding switch (Go: Forwarding).</summary>
    public bool Forwarding(NetworkProtocolNumber protocol, bool isDefault)
    {
        SysctlValue(ForwardingKey(protocol, isDefault), out string v);
        return v == "1";
    }

    /// <summary>Sets the all or default forwarding switch (Go: SetForwardingSwitch).</summary>
    public Errno SetForwardingSwitch(NetworkProtocolNumber protocol, bool isDefault, bool enable)
    {
        string value = enable ? "1" : "0";
        if (isDefault)
        {
            TcpipStack.SetForwardingDefault(protocol, enable);
            SetSysctlValue(ForwardingKey(protocol, true), value);
            return Errno.NOERRNO;
        }
        Errno err = SetForwarding(protocol, enable);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        SetSysctlValue(ForwardingKey(protocol, true), value);
        SetSysctlValue(ForwardingKey(protocol, false), value);
        return Errno.NOERRNO;
    }

    /// <summary>Copies the IPv4 forwarding switches of root (Go: InheritForwarding).</summary>
    public Errno InheritForwarding(Stack root)
    {
        Errno err = SetForwardingSwitch(H.IPv4ProtocolNumber, false, root.Forwarding(H.IPv4ProtocolNumber, false));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetForwardingSwitch(H.IPv4ProtocolNumber, true, root.Forwarding(H.IPv4ProtocolNumber, true));
    }

    // ---- sysctl_xplat.go ----

    /// <summary>Sets tcp_fin_timeout (Go: SetTCPFinTimeout).</summary>
    public Errno SetTCPFinTimeout(long d) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber, new TCPLingerTimeoutOption { Value = new Gvx.Time.Duration(d) })).ToError();

    /// <summary>Sets tcp_syncookies=2 (Go: SetTCPAlwaysUseSynCookies).</summary>
    public Errno SetTCPAlwaysUseSynCookies(bool always) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber, new TCPAlwaysUseSynCookies { Value = always })).ToError();

    /// <summary>Sets the keepalive defaults (Go: SetTCPKeepaliveDefaults).</summary>
    public Errno SetTCPKeepaliveDefaults(long idle, long interval, long probes) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetTransportProtocolOption(TcpProtocol.ProtocolNumber,
            new TCPKeepaliveDefaultsOption { Idle = new Gvx.Time.Duration(idle), Interval = new Gvx.Time.Duration(interval), Count = probes })).ToError();

    // ---- rpfilter_xplat.go ----

    /// <summary>conf/all/rp_filter.</summary>
    public int RPFilterAll()
    {
        lock (_rpFilterMu)
        {
            return _rpFilterAll;
        }
    }

    public void SetRPFilterAll(int v)
    {
        lock (_rpFilterMu)
        {
            _rpFilterAll = v;
        }
    }

    /// <summary>conf/default/rp_filter.</summary>
    public int RPFilterDefault()
    {
        lock (_rpFilterMu)
        {
            return _rpFilterDef;
        }
    }

    public void SetRPFilterDefault(int v)
    {
        lock (_rpFilterMu)
        {
            _rpFilterDef = v;
        }
    }

    /// <summary>conf/&lt;link&gt;/rp_filter (Go: LinkRPFilter).</summary>
    public Errno LinkRPFilter(int id, out int v)
    {
        v = 0;
        if (!TcpipStack.SingleNICInfo((NICID)id, out _))
        {
            return SyserrNetstack.ErrUnknownNICID.ToError();
        }
        v = LinkRPFilterCore((NICID)id);
        return Errno.NOERRNO;
    }

    private int LinkRPFilterCore(NICID id)
    {
        lock (_rpFilterMu)
        {
            return _rpFilterLinks is not null && _rpFilterLinks.TryGetValue(id, out int v) ? v : _rpFilterDef;
        }
    }

    /// <summary>Sets conf/&lt;link&gt;/rp_filter (Go: SetLinkRPFilter).</summary>
    public Errno SetLinkRPFilter(int id, int v)
    {
        var nic = (NICID)id;
        if (!TcpipStack.SingleNICInfo(nic, out _))
        {
            return SyserrNetstack.ErrUnknownNICID.ToError();
        }
        lock (_rpFilterMu)
        {
            if (_rpFilterLinks is not null)
            {
                foreach (NICID other in _rpFilterLinks.Keys.ToArray())
                {
                    if (!TcpipStack.SingleNICInfo(other, out _))
                    {
                        _rpFilterLinks.Remove(other);
                    }
                }
            }
            _rpFilterLinks ??= [];
            _rpFilterLinks[nic] = v;
        }
        return Errno.NOERRNO;
    }

    /// <summary>The rp_filter in effect on id: the larger of all and the link value.</summary>
    public int EffectiveRPFilter(NICID id)
    {
        lock (_rpFilterMu)
        {
            int v = _rpFilterLinks is not null && _rpFilterLinks.TryGetValue(id, out int lv) ? lv : _rpFilterDef;
            return Math.Max(_rpFilterAll, v);
        }
    }

    /// <summary>Copies the all and default rp_filter values of root (Go: InheritRPFilter).</summary>
    public void InheritRPFilter(Stack root)
    {
        int all = root.RPFilterAll(), def = root.RPFilterDefault();
        lock (_rpFilterMu)
        {
            _rpFilterAll = all;
            _rpFilterDef = def;
        }
    }

    private void DropLinkRPFilter(NICID id)
    {
        lock (_rpFilterMu)
        {
            _rpFilterLinks?.Remove(id);
        }
    }

    // ---- linkconf_values_xplat.go ----

    private int ConfDefault(string dir, string name, int def)
    {
        if (SysctlValue(dir + "/default/" + name, out string text) && TryParseInt(text, 32, out long v))
        {
            return (int)v;
        }
        return def;
    }

    /// <summary>A per-link conf or neigh value (Go: LinkConfValue).</summary>
    public Errno LinkConfValue(int id, string dir, string name, int def, out int v)
    {
        v = 0;
        if (!TcpipStack.SingleNICInfo((NICID)id, out _))
        {
            return SyserrNetstack.ErrUnknownNICID.ToError();
        }
        v = LinkConfValueCore((NICID)id, dir, name, def);
        return Errno.NOERRNO;
    }

    private int LinkConfValueCore(NICID id, string dir, string name, int def)
    {
        lock (_linkConfMu)
        {
            if (_linkConf is not null && _linkConf.TryGetValue(id, out var vals) && vals.TryGetValue(dir + "/" + name, out int v))
            {
                return v;
            }
        }
        return ConfDefault(dir, name, def);
    }

    /// <summary>Sets a per-link conf or neigh value (Go: SetLinkConfValue).</summary>
    public Errno SetLinkConfValue(int id, string dir, string name, int v)
    {
        var nic = (NICID)id;
        if (!TcpipStack.SingleNICInfo(nic, out _))
        {
            return SyserrNetstack.ErrUnknownNICID.ToError();
        }
        lock (_linkConfMu)
        {
            if (_linkConf is not null)
            {
                foreach (NICID other in _linkConf.Keys.ToArray())
                {
                    if (!TcpipStack.SingleNICInfo(other, out _))
                    {
                        _linkConf.Remove(other);
                    }
                }
            }
            _linkConf ??= [];
            if (!_linkConf.TryGetValue(nic, out var vals))
            {
                _linkConf[nic] = vals = [];
            }
            vals[dir + "/" + name] = v;
        }
        return Errno.NOERRNO;
    }

    private void DropLinkConf(NICID id)
    {
        lock (_linkConfMu)
        {
            _linkConf?.Remove(id);
        }
    }

    private bool ProxyARPEnabled(NICID id)
    {
        if (SysctlValue(ConfDirIPv4 + "/all/proxy_arp", out string text) && TryParseInt(text, 32, out long v) && v != 0)
        {
            return true;
        }
        return LinkConfValueCore(id, ConfDirIPv4, "proxy_arp", 0) != 0;
    }

    private (int Mode, bool SrcValidMark) RPFilterPolicy(NICID id)
    {
        int mode = EffectiveRPFilter(id);
        if (mode != 1 && mode != 2)
        {
            return (0, false);
        }
        if (SysctlValue(ConfDirIPv4 + "/all/src_valid_mark", out string text) && TryParseInt(text, 32, out long v) && v != 0)
        {
            return (mode, true);
        }
        return (mode, LinkConfValueCore(id, ConfDirIPv4, "src_valid_mark", 0) != 0);
    }

    /// <summary>conf/&lt;link&gt;/forwarding for IPv4 (Go: LinkForwarding).</summary>
    public Errno LinkForwarding(int id, out bool on)
    {
        if (TcpipStack.NICForwarding((NICID)id, H.IPv4ProtocolNumber, out on) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err).ToError();
        }
        return Errno.NOERRNO;
    }

    /// <summary>Sets conf/&lt;link&gt;/forwarding for IPv4 (Go: SetLinkForwarding).</summary>
    public Errno SetLinkForwarding(int id, bool enable)
    {
        if (TcpipStack.SetNICForwarding((NICID)id, H.IPv4ProtocolNumber, enable, out _) is { } err)
        {
            return SyserrNetstack.TranslateNetstackError(err).ToError();
        }
        return Errno.NOERRNO;
    }

    // ---- conntrack_sysctl_xplat.go ----

    /// <summary>Shares root's conntrack limit, or makes the root limit (Go: InitConntrackLimit).</summary>
    public void InitConntrackLimit(Stack? root)
    {
        if (root is null)
        {
            TcpipStack.SetConntrackLimit(ConntrackLimit.NewConntrackLimit(ConnTrack.DefaultConntrackMax));
            return;
        }
        TcpipStack.SetConntrackLimit(root.TcpipStack.ConntrackLimit());
    }

    /// <summary>nf_conntrack_max.</summary>
    public int ConntrackMax() => TcpipStack.ConntrackLimit() is { } l ? (int)l.Max() : 0;

    public void SetConntrackMax(int max)
    {
        if (TcpipStack.ConntrackLimit() is { } l)
        {
            l.SetMax((uint)max);
            return;
        }
        TcpipStack.SetConntrackLimit(ConntrackLimit.NewConntrackLimit((uint)max));
    }

    /// <summary>nf_conntrack_count.</summary>
    public long ConntrackCount() => TcpipStack.ConntrackCount();

    /// <summary>nf_conntrack_buckets.</summary>
    public long ConntrackBuckets() => TcpipStack.ConntrackBuckets();

    public long ConntrackTimeout(ConntrackTimeout t) => TcpipStack.ConntrackTimeout(t).Nanoseconds();

    public void SetConntrackTimeout(ConntrackTimeout t, long d) => TcpipStack.SetConntrackTimeout(t, new Gvx.Time.Duration(d));

    public void SetConntrackTCPMaxRetrans(byte n) => TcpipStack.SetConntrackTCPMaxRetrans(n);

    // ---- bridge_netfilter_xplat.go ----

    private static string BridgeNetfilterKey(NetworkProtocolNumber protocol) =>
        protocol == H.IPv6ProtocolNumber ? "bridge/bridge-nf-call-ip6tables" : "bridge/bridge-nf-call-iptables";

    /// <summary>bridge-nf-call-ip(6)tables.</summary>
    public bool BridgeNetfilter(NetworkProtocolNumber protocol) => TcpipStack.BridgeNetfilter(protocol);

    public void SetBridgeNetfilter(NetworkProtocolNumber protocol, bool enable)
    {
        SetSysctlValue(BridgeNetfilterKey(protocol), enable ? "1" : "0");
        TcpipStack.SetBridgeNetfilter(protocol, enable);
    }

    // ---- neighbor_xplat.go ----

    /// <summary>Sets the neighbor table gc_thresh values (Go: SetNeighborGCThresholds).</summary>
    public Errno SetNeighborGCThresholds(NetworkProtocolNumber protocol, int thresh1, int thresh2, int thresh3) =>
        SyserrNetstack.TranslateNetstackError(TcpipStack.SetNeighborGCThresholds(protocol, new NeighborGCThresholds { Thresh1 = thresh1, Thresh2 = thresh2, Thresh3 = thresh3 })).ToError();
}
