// Port of pkg/tcpip/stack/fib_xplat.go, the policy routing of the stack, and
// hostAddress of pkg/tcpip/stack/hostaddr_xplat.go.
//
// Go walks the rules with an iter.Seq. Here a RouteLookup struct is the
// cursor: NextFibRoute yields one route per call and keeps the rule and
// table position, so a lookup allocates nothing and stops as early as the
// Go loop does. The table count cache of tablecount_xplat.go only skips
// empty tables, so the walk drops it.

using Gvx.Errors;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tcpip.Stack;

/// <summary>What a policy rule does when it matches (stack.RuleAction).</summary>
public enum RuleAction : byte
{
    /// <summary>Looks the destination up in Table.</summary>
    RuleActionToTable = 1,

    /// <summary>Jumps to the rule with priority Goto.</summary>
    RuleActionGoto = 2,

    /// <summary>Does nothing.</summary>
    RuleActionNop = 3,

    /// <summary>Drops the packet silently.</summary>
    RuleActionBlackhole = 6,

    /// <summary>Fails with network unreachable.</summary>
    RuleActionUnreachable = 7,

    /// <summary>Fails with a prohibited error.</summary>
    RuleActionProhibit = 8,
}

/// <summary>A routing policy rule (stack.PolicyRule).</summary>
public struct PolicyRule
{
    public uint Priority;
    public RuleAction Action;

    /// <summary>The table of RuleActionToTable.</summary>
    public uint Table;

    /// <summary>The target priority of RuleActionGoto.</summary>
    public uint Goto;

    /// <summary>Negates the match.</summary>
    public bool Invert;

    public Address Src;
    public Address Dst;
    public byte SrcLen;
    public byte DstLen;
    public string InputName;
    public string OutputName;
    public uint Mark;
    public uint MarkMask;

    /// <summary>Rejects routes whose prefix is at most this long; -1 disables it.</summary>
    public int SuppressPrefixLen;

    public byte Protocol;
    public byte TOS;
    public uint Flags;

    internal Subnet SrcSubnet;
    internal Subnet DstSubnet;

    internal readonly bool SameAs(in PolicyRule n) =>
        !(Action != n.Action
            || Table != n.Table
            || Priority != n.Priority
            || (InputName ?? "") != (n.InputName ?? "")
            || (OutputName ?? "") != (n.OutputName ?? "")
            || Mark != n.Mark
            || MarkMask != n.MarkMask
            || SuppressPrefixLen != n.SuppressPrefixLen
            || Protocol != n.Protocol
            || Invert != n.Invert
            || (n.Action == RuleAction.RuleActionGoto && Goto != n.Goto)
            || (n.SrcLen != 0 && (SrcLen != n.SrcLen || !Src.Equal(n.Src)))
            || (n.DstLen != 0 && (DstLen != n.DstLen || !Dst.Equal(n.Dst)))
            || (n.TOS != 0 && TOS != n.TOS));

    /// <summary>Validates the rule and computes its subnets (prepare).</summary>
    internal GoError? Prepare(bool v6)
    {
        int bits = v6 ? Header.Header.IPv6AddressSizeBits : Header.Header.IPv4AddressSizeBits;
        int size = v6 ? Header.Header.IPv6AddressSize : Header.Header.IPv4AddressSize;
        if (SrcLen > bits || DstLen > bits)
        {
            return Stack.ErrRuleInvalid;
        }
        switch (Action)
        {
            case RuleAction.RuleActionToTable:
                if (Table == 0)
                {
                    return Stack.ErrRuleInvalid;
                }
                break;
            case RuleAction.RuleActionGoto:
                if (Goto <= Priority)
                {
                    return Stack.ErrRuleInvalid;
                }
                break;
            case RuleAction.RuleActionNop or RuleAction.RuleActionBlackhole or RuleAction.RuleActionUnreachable or RuleAction.RuleActionProhibit:
                break;
            default:
                return Stack.ErrRuleInvalid;
        }
        InputName ??= "";
        OutputName ??= "";
        if (RuleSubnet(Src, SrcLen, size, out SrcSubnet) is { } err)
        {
            return err;
        }
        return RuleSubnet(Dst, DstLen, size, out DstSubnet);
    }

    private static GoError? RuleSubnet(Address addr, byte length, int size, out Subnet subnet)
    {
        subnet = default;
        if (length == 0)
        {
            return null;
        }
        if (addr.Len() != size)
        {
            return Stack.ErrRuleInvalid;
        }
        subnet = new AddressWithPrefix(addr, length).Subnet();
        return null;
    }
}

/// <summary>How AddRule treats an equal rule (stack.RuleInsert).</summary>
public struct RuleInsert
{
    /// <summary>Fails with ErrRuleExists when an equal rule exists.</summary>
    public bool Excl;
}

/// <summary>Selects the rule DeleteRule removes (stack.RuleMatch). Null fields match anything.</summary>
public struct RuleMatch
{
    public RuleAction Action;
    public uint Table;
    public bool HasTable;
    public uint Priority;
    public bool HasPrio;
    public string? InputName;
    public string? OutName;
    public uint? Mark;
    public uint? MarkMask;
    public uint? Goto;
    public byte? Protocol;
    public int? Suppress;
    public Address? Src;
    public Address? Dst;
    public byte SrcLen;
    public byte DstLen;
    public byte TOS;

    internal readonly bool Matches(in PolicyRule r) =>
        !((Action != 0 && Action != r.Action)
            || (HasTable && Table != r.Table)
            || (HasPrio && Priority != r.Priority)
            || (InputName is not null && InputName != r.InputName)
            || (OutName is not null && OutName != r.OutputName)
            || (Mark is { } mark && mark != r.Mark)
            || (MarkMask is { } mask && mask != r.MarkMask)
            || (Goto is { } go && go != r.Goto)
            || (Protocol is { } proto && proto != r.Protocol)
            || (Suppress is { } suppress && suppress != r.SuppressPrefixLen)
            || (SrcLen != 0 && SrcLen != r.SrcLen)
            || (DstLen != 0 && DstLen != r.DstLen)
            || (SrcLen != 0 && Src is { } src && !src.Equal(r.Src))
            || (DstLen != 0 && Dst is { } dst && !dst.Equal(r.Dst))
            || (TOS != 0 && TOS != r.TOS));
}

/// <summary>How InsertRoute treats routes with the same key (stack.RouteInsert, the NLM_F_* flags).</summary>
public struct RouteInsert
{
    public bool Create;
    public bool Excl;
    public bool Replace;
    public bool Append;
}

/// <summary>What InsertRoute did (stack.RouteInsertResult).</summary>
public struct RouteInsertResult
{
    public bool Added;
    public bool Replaced;

    /// <summary>Whether a route of the same table had the same destination.</summary>
    public bool SameDestination;
}

/// <summary>Selects the route DeleteRoute removes (stack.RouteMatch). Zero fields match anything, except Table, Destination and TOS.</summary>
public struct RouteMatch
{
    public uint Table;
    public Subnet Destination;
    public byte TOS;
    public uint Metric;
    public RouteType Type;
    public byte Scope;
    public bool HasScope;
    public byte Protocol;
    public Address Gateway;
    public NICID NIC;
    public Address PrefSrc;

    internal readonly bool Matches(TcpipRoute r) =>
        !(r.RouteAttrs.TableID() != Table
            || !r.Destination.Equal(Destination)
            || r.RouteAttrs.TOS != TOS
            || (Metric != 0 && r.RouteAttrs.Metric != Metric)
            || (Type != 0 && r.RouteAttrs.RouteType() != Type)
            || (HasScope && r.RouteAttrs.EffectiveScope(r.Gateway.BitLen() != 0) != Scope)
            || (Protocol != 0 && r.RouteAttrs.Protocol != Protocol)
            || (Gateway.BitLen() != 0 && !Gateway.Equal(r.Gateway))
            || (NIC != 0 && NIC != r.NIC)
            || (PrefSrc.BitLen() != 0 && !PrefSrc.Equal(r.SourceHint)));
}

/// <summary>How ReversePathValid checks the source (stack.ReversePathMode).</summary>
public enum ReversePathMode
{
    ReversePathStrict,
    ReversePathLoose,
}

/// <summary>
/// One route lookup through the policy rules (routeLookup) and the cursor
/// of the walk that fibRoutes does with an iterator in Go.
/// </summary>
internal struct RouteLookup
{
    internal RouteFlow Flow;
    internal NICID OutputID;
    internal Address Src;
    internal Address Dst;
    internal bool V6;

    /// <summary>The error of a reject rule or route that ended the walk.</summary>
    internal Error? Err;

    internal PolicyRule[]? Rules;
    internal int RuleIndex;
    internal TcpipRoute? Node;
    internal bool InTable;
    internal bool Done;

    internal RouteLookup(RouteFlow flow, NICID outputID, Address src, Address dst, NetworkProtocolNumber proto)
    {
        if (src.BitLen() == 0)
        {
            src = flow.Source;
        }
        Flow = flow;
        OutputID = outputID;
        Src = src;
        Dst = dst;
        V6 = proto == Header.Header.IPv6ProtocolNumber;
    }
}

public sealed partial class Stack
{
    public static readonly GoError ErrRuleExists = new("routing rule exists");
    public static readonly GoError ErrRuleNotFound = new("routing rule not found");
    public static readonly GoError ErrRuleInvalid = new("invalid routing rule");
    public static readonly GoError ErrRouteExists = new("route exists");
    public static readonly GoError ErrRouteNotFound = new("route not found");

    private static readonly PolicyRule[] DefaultRules4 =
    [
        new() { Priority = 0, Action = RuleAction.RuleActionToTable, Table = Tcpip.RouteTableLocal, SuppressPrefixLen = -1, InputName = "", OutputName = "" },
        new() { Priority = 32766, Action = RuleAction.RuleActionToTable, Table = Tcpip.RouteTableMain, SuppressPrefixLen = -1, InputName = "", OutputName = "" },
        new() { Priority = 32767, Action = RuleAction.RuleActionToTable, Table = Tcpip.RouteTableDefault, SuppressPrefixLen = -1, InputName = "", OutputName = "" },
    ];

    private static readonly PolicyRule[] DefaultRules6 = DefaultRules4[..2];

    // The rules of each family; null means the default rules (fibRules).
    // Lists are never changed in place, so a lookup can hold one.
    internal PolicyRule[]? _rules4;
    internal PolicyRule[]? _rules6;

    private PolicyRule[] RulesOf(bool v6) => v6 ? _rules6 ?? DefaultRules6 : _rules4 ?? DefaultRules4;

    private void SetRules(bool v6, PolicyRule[] rules)
    {
        if (v6)
        {
            _rules6 = rules;
        }
        else
        {
            _rules4 = rules;
        }
    }

    /// <summary>A copy of the policy rules of a protocol, in priority order (Rules).</summary>
    public PolicyRule[] Rules(NetworkProtocolNumber proto)
    {
        _routeMu.RLock();
        try
        {
            return (PolicyRule[])RulesOf(IsV6Protocol(proto)).Clone();
        }
        finally
        {
            _routeMu.RUnlock();
        }
    }

    /// <summary>The priority of a rule added with no priority: one less than the second rule (DefaultRulePriority).</summary>
    public uint DefaultRulePriority(NetworkProtocolNumber proto)
    {
        _routeMu.RLock();
        try
        {
            PolicyRule[] rules = RulesOf(IsV6Protocol(proto));
            if (rules.Length > 1 && rules[1].Priority > 0)
            {
                return rules[1].Priority - 1;
            }
            return 0;
        }
        finally
        {
            _routeMu.RUnlock();
        }
    }

    /// <summary>Adds a policy rule after the rules of the same priority (AddRule).</summary>
    public GoError? AddRule(NetworkProtocolNumber proto, PolicyRule r, RuleInsert mode)
    {
        bool v6 = IsV6Protocol(proto);
        if (r.Prepare(v6) is { } err)
        {
            return err;
        }
        _routeMu.Lock();
        try
        {
            PolicyRule[] rules = RulesOf(v6);
            if (mode.Excl)
            {
                foreach (ref readonly PolicyRule have in rules.AsSpan())
                {
                    if (have.SameAs(r))
                    {
                        return ErrRuleExists;
                    }
                }
            }
            int at = rules.Length;
            for (int i = 0; i < rules.Length; i++)
            {
                if (rules[i].Priority > r.Priority)
                {
                    at = i;
                    break;
                }
            }
            var next = new PolicyRule[rules.Length + 1];
            rules.AsSpan(0, at).CopyTo(next);
            next[at] = r;
            rules.AsSpan(at).CopyTo(next.AsSpan(at + 1));
            SetRules(v6, next);
            return null;
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    /// <summary>Removes the first rule that m matches (DeleteRule).</summary>
    public GoError? DeleteRule(NetworkProtocolNumber proto, RuleMatch m, out PolicyRule removed)
    {
        removed = default;
        bool v6 = IsV6Protocol(proto);
        _routeMu.Lock();
        try
        {
            PolicyRule[] rules = RulesOf(v6);
            int i = 0;
            while (i < rules.Length && !m.Matches(rules[i]))
            {
                i++;
            }
            if (i == rules.Length)
            {
                return ErrRuleNotFound;
            }
            removed = rules[i];
            var next = new PolicyRule[rules.Length - 1];
            rules.AsSpan(0, i).CopyTo(next);
            rules.AsSpan(i + 1).CopyTo(next.AsSpan(i));
            SetRules(v6, next);
            return null;
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    private bool RuleConditionsHold(in PolicyRule r, ref RouteLookup l)
    {
        if (r.InputName.Length != 0)
        {
            NICID id = l.Flow.InputNIC;
            if (id == 0 && _loopbackNIC is not null)
            {
                id = _loopbackNIC.ID();
            }
            if (!_nics.TryGetValue(id, out Nic? n) || n.Name() != r.InputName)
            {
                return false;
            }
        }
        if (r.OutputName.Length != 0)
        {
            if (!_nics.TryGetValue(l.OutputID, out Nic? n) || n.Name() != r.OutputName)
            {
                return false;
            }
        }
        if (r.MarkMask != 0 && ((l.Flow.Mark ^ r.Mark) & r.MarkMask) != 0)
        {
            return false;
        }
        // Lookups carry no TOS yet, so a rule with a TOS never matches.
        if (r.TOS != 0)
        {
            return false;
        }
        if (r.SrcLen != 0 && (l.Src.BitLen() == 0 || !r.SrcSubnet.Contains(l.Src)))
        {
            return false;
        }
        if (r.DstLen != 0 && (l.Dst.BitLen() == 0 || !r.DstSubnet.Contains(l.Dst)))
        {
            return false;
        }
        return true;
    }

    /// <summary>
    /// The next route a lookup may use, in the order of Linux: the rules by
    /// priority, then the routes of each table a rule selects (fibRoutes and
    /// walkTable). Returns false at the end, with l.Err set when a reject rule
    /// or route ended the walk. The caller holds _mu and _routeMu for reading.
    /// </summary>
    private bool NextFibRoute(ref RouteLookup l, out TcpipRoute route)
    {
        route = null!;
        if (l.Done)
        {
            return false;
        }
        PolicyRule[] rules = l.Rules ??= RulesOf(l.V6);
        while (l.RuleIndex < rules.Length)
        {
            ref readonly PolicyRule r = ref rules[l.RuleIndex];
            if (!l.InTable)
            {
                if (RuleConditionsHold(r, ref l) == r.Invert)
                {
                    l.RuleIndex++;
                    continue;
                }
                switch (r.Action)
                {
                    case RuleAction.RuleActionToTable:
                        l.InTable = true;
                        l.Node = _routeTable.Front();
                        break;
                    case RuleAction.RuleActionGoto:
                        for (int j = l.RuleIndex + 1; j < rules.Length; j++)
                        {
                            if (rules[j].Priority == r.Goto)
                            {
                                // The increment below lands on the target.
                                l.RuleIndex = j - 1;
                                break;
                            }
                        }
                        l.RuleIndex++;
                        continue;
                    case RuleAction.RuleActionBlackhole:
                        return End(ref l, RejectError(RouteType.RouteTypeBlackhole));
                    case RuleAction.RuleActionUnreachable:
                        return End(ref l, ErrNetworkUnreachable.Instance);
                    case RuleAction.RuleActionProhibit:
                        return End(ref l, RejectError(RouteType.RouteTypeProhibit));
                    default:
                        l.RuleIndex++;
                        continue;
                }
            }

            uint table = r.Table;
            for (TcpipRoute? n = l.Node; n is not null; n = n.Next())
            {
                if (n.RouteAttrs.TableID() != table || n.RouteAttrs.TOS != 0)
                {
                    continue;
                }
                if (l.Dst.BitLen() != 0 && !n.Destination.Contains(l.Dst))
                {
                    continue;
                }
                RouteType t = n.RouteAttrs.RouteType();
                if (t == RouteType.RouteTypeThrow)
                {
                    if (l.Dst.BitLen() == 0)
                    {
                        continue;
                    }
                    // A throw route ends the table; the next rule continues.
                    break;
                }
                if (t.IsReject())
                {
                    if (l.Dst.BitLen() == 0)
                    {
                        continue;
                    }
                    return End(ref l, RejectError(t));
                }
                if (r.SuppressPrefixLen >= 0 && n.Destination.Prefix() <= r.SuppressPrefixLen)
                {
                    continue;
                }
                l.Node = n.Next();
                route = n;
                return true;
            }
            l.InTable = false;
            l.Node = null;
            l.RuleIndex++;
        }
        l.Done = true;
        return false;
    }

    private static bool End(ref RouteLookup l, Error err)
    {
        l.Err = err;
        l.Done = true;
        return false;
    }

    /// <summary>Adds or replaces a route with the NLM_F_* semantics of Linux (InsertRoute).</summary>
    public GoError? InsertRoute(TcpipRoute route, RouteInsert mode, out RouteInsertResult res)
    {
        res = default;
        route = route.Copy();
        route.RouteEntry = default;
        _routeMu.Lock();
        try
        {
            TcpipRoute? first = null;
            for (TcpipRoute? r = _routeTable.Front(); r is not null; r = r.Next())
            {
                if (r.RouteAttrs.TableID() != route.RouteAttrs.TableID() || !r.Destination.Equal(route.Destination))
                {
                    continue;
                }
                res.SameDestination = true;
                if (first is null && SameRouteKey(r, route))
                {
                    first = r;
                }
            }
            if (first is not null)
            {
                if (mode.Excl)
                {
                    return ErrRouteExists;
                }
                if (mode.Replace)
                {
                    // Go assigns the value over the listed route and keeps its links.
                    first.RouteAttrs = route.RouteAttrs;
                    first.Destination = route.Destination;
                    first.Gateway = route.Gateway;
                    first.NIC = route.NIC;
                    first.SourceHint = route.SourceHint;
                    first.MTU = route.MTU;
                    res.Replaced = true;
                    return null;
                }
                if (SameRouteNextHop(first, route))
                {
                    return ErrRouteExists;
                }
            }
            if (!mode.Create)
            {
                return ErrRouteNotFound;
            }
            InsertRouteLocked(route, !mode.Append);
            res.Added = true;
            return null;
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    private static bool SameRouteKey(TcpipRoute a, TcpipRoute b) =>
        a.RouteAttrs.TableID() == b.RouteAttrs.TableID() && a.Destination.Equal(b.Destination)
        && a.RouteAttrs.TOS == b.RouteAttrs.TOS && a.RouteAttrs.Metric == b.RouteAttrs.Metric;

    private static bool SameRouteNextHop(TcpipRoute a, TcpipRoute b) =>
        a.RouteAttrs.RouteType() == b.RouteAttrs.RouteType() && a.NIC == b.NIC && a.Gateway == b.Gateway
        && a.SourceHint == b.SourceHint && a.RouteAttrs.Protocol == b.RouteAttrs.Protocol
        && a.RouteAttrs.EffectiveScope(a.Gateway.BitLen() != 0) == b.RouteAttrs.EffectiveScope(b.Gateway.BitLen() != 0)
        && a.MTU == b.MTU && a.RouteAttrs.Flags == b.RouteAttrs.Flags;

    /// <summary>Inserts by prefix length then metric; first puts the route before equal metrics (insertRouteLocked).</summary>
    private void InsertRouteLocked(TcpipRoute route, bool first)
    {
        RoutesChanged();
        int prefix = route.Destination.Prefix();
        for (TcpipRoute? n = _routeTable.Front(); n is not null; n = n.Next())
        {
            int np = n.Destination.Prefix();
            if (np < prefix || (np == prefix && (n.RouteAttrs.Metric > route.RouteAttrs.Metric || (first && n.RouteAttrs.Metric == route.RouteAttrs.Metric))))
            {
                _routeTable.InsertBefore(n, route);
                return;
            }
        }
        _routeTable.PushBack(route);
    }

    /// <summary>Removes the first route that m matches and returns a copy of it (DeleteRoute).</summary>
    public bool DeleteRoute(RouteMatch m, out TcpipRoute? removed)
    {
        removed = null;
        _routeMu.Lock();
        try
        {
            RoutesChanged();
            for (TcpipRoute? r = _routeTable.Front(); r is not null; r = r.Next())
            {
                if (!m.Matches(r))
                {
                    continue;
                }
                removed = r.Copy();
                _routeTable.Remove(r);
                removed.RouteEntry = default;
                return true;
            }
            return false;
        }
        finally
        {
            _routeMu.Unlock();
        }
    }

    /// <summary>The route the policy rules pick for dst through an enabled NIC (LookupRoute).</summary>
    public Error? LookupRoute(RouteFlow flow, NICID outputNIC, Address src, Address dst, NetworkProtocolNumber proto, out TcpipRoute? route)
    {
        route = null;
        _mu.RLock();
        try
        {
            _routeMu.RLock();
            try
            {
                var l = new RouteLookup(flow, outputNIC, src, dst, proto);
                while (NextFibRoute(ref l, out TcpipRoute r))
                {
                    if (outputNIC != 0 && r.NIC != outputNIC)
                    {
                        continue;
                    }
                    if (!_nics.TryGetValue(r.NIC, out Nic? nic) || !nic.Enabled())
                    {
                        continue;
                    }
                    route = r.Copy();
                    route.RouteEntry = default;
                    return null;
                }
                return l.Err ?? ErrNetworkUnreachable.Instance;
            }
            finally
            {
                _routeMu.RUnlock();
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    /// <summary>
    /// Reports whether a packet from src received on inNIC passes the
    /// reverse path filter of Linux (ReversePathValid).
    /// </summary>
    public bool ReversePathValid(NICID inNIC, Address src, Address dst, uint mark, NetworkProtocolNumber proto, ReversePathMode mode, bool acceptLocal)
    {
        _mu.RLock();
        try
        {
            if (HostAddressRLocked(src, proto))
            {
                return acceptLocal;
            }
            _routeMu.RLock();
            try
            {
                Address from = default;
                if (!Header.Header.IsV4MulticastAddress(dst) && !Header.Header.IsV6MulticastAddress(dst) && dst != Header.Header.IPv4Broadcast)
                {
                    from = dst;
                }
                var l = new RouteLookup(new RouteFlow { Mark = mark }, 0, from, src, proto);
                bool linkLocal = Header.Header.IsV6LinkLocalUnicastAddress(src);
                while (NextFibRoute(ref l, out TcpipRoute r))
                {
                    if (!_nics.ContainsKey(r.NIC))
                    {
                        continue;
                    }
                    if (linkLocal && r.NIC != inNIC)
                    {
                        continue;
                    }
                    return mode == ReversePathMode.ReversePathLoose || r.NIC == inNIC;
                }
                return false;
            }
            finally
            {
                _routeMu.RUnlock();
            }
        }
        finally
        {
            _mu.RUnlock();
        }
    }

    internal long _hostAddrGen;
    internal HostAddrSnapshot? _hostAddrs;

    /// <summary>The IPv4 addresses of the host at generation Gen (hostAddrSnapshot).</summary>
    internal sealed class HostAddrSnapshot(long gen)
    {
        internal readonly long Gen = gen;
        internal readonly HashSet<Address> V4 = [];
    }

    /// <summary>
    /// Reports whether addr is an address of the host (hostAddress). IPv4
    /// lookups use a snapshot of the permanent addresses that NIC and address
    /// changes mark stale, as in Go. The caller holds _mu for reading.
    /// </summary>
    private bool HostAddressRLocked(Address addr, NetworkProtocolNumber proto)
    {
        if (proto != Header.Header.IPv4ProtocolNumber)
        {
            foreach (Nic nic in _nics.Values)
            {
                if (nic.HasAddress(proto, addr))
                {
                    return true;
                }
            }
            return false;
        }
        long gen = Volatile.Read(ref _hostAddrGen);
        HostAddrSnapshot? snap = Volatile.Read(ref _hostAddrs);
        if (snap is null || snap.Gen != gen)
        {
            snap = new HostAddrSnapshot(gen);
            foreach (Nic nic in _nics.Values)
            {
                foreach (ProtocolAddress pa in nic.AllPermanentAddresses())
                {
                    Address a = pa.AddressWithPrefix.Address;
                    if (pa.Protocol == Header.Header.IPv4ProtocolNumber && nic.HasAddress(pa.Protocol, a))
                    {
                        snap.V4.Add(a);
                    }
                }
            }
            Volatile.Write(ref _hostAddrs, snap);
        }
        return snap.V4.Contains(addr);
    }

    /// <summary>Replaces the routes equal to route (same destination and NIC) with route (ReplaceRoute).</summary>
    public void ReplaceRoute(TcpipRoute route)
    {
        _routeMu.Lock();
        try
        {
            RoutesChanged();
            for (TcpipRoute? r = _routeTable.Front(); r is not null;)
            {
                TcpipRoute? next = r.Next();
                if (r.Equal(route))
                {
                    _routeTable.Remove(r);
                }
                r = next;
            }
            AddRouteLocked(route.Copy());
        }
        finally
        {
            _routeMu.Unlock();
        }
    }
}
