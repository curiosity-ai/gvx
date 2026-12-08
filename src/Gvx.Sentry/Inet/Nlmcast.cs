// Port of pkg/sentry/inet/nlmcast.go and nlmcast_table_mutex.go.
//
// Go keeps each protocol's members in a map, so ForEachMcastSock visits
// them in a random order. The port visits them in HashSet order, which is
// one of Go's possible orders.

using Gvx.Abi;
using Lock = System.Threading.Lock;

namespace Gvx.Sentry.Inet;

/// <summary>
/// The netlink request that triggered a change relayed to multicast group
/// members (Go NetlinkOrigin). It corresponds to the NETLINK_CB(skb).portid
/// and nlh->nlmsg_seq values that Linux passes to rtmsg_ifa() and the FIB
/// notifiers.
/// </summary>
public struct NetlinkOrigin : IEquatable<NetlinkOrigin>
{
    /// <summary>The port ID of the requesting socket.</summary>
    public int PortID;

    /// <summary>The sequence number of the request.</summary>
    public uint Seq;

    public readonly bool Equals(NetlinkOrigin other) => PortID == other.PortID && Seq == other.Seq;

    public override readonly bool Equals(object? obj) => obj is NetlinkOrigin o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(PortID, Seq);

    public static bool operator ==(NetlinkOrigin a, NetlinkOrigin b) => a.Equals(b);

    public static bool operator !=(NetlinkOrigin a, NetlinkOrigin b) => !a.Equals(b);
}

/// <summary>Receives interface events from a stack (Go InterfaceEventSubscriber).</summary>
public interface IInterfaceEventSubscriber
{
    /// <summary>Called when an interface changes.</summary>
    void OnInterfaceChangeEvent(IContext ctx, int idx, Interface i);

    /// <summary>Called when an interface is deleted.</summary>
    void OnInterfaceDeleteEvent(IContext ctx, int idx, Interface i);

    /// <summary>
    /// Called when an address is added to (added is true) or removed from the
    /// interface idx. The Linux parallels are rtmsg_ifa() and inet6_ifa_notify().
    /// </summary>
    void OnAddressEvent(IContext ctx, int idx, Interface i, InterfaceAddr a, bool added);

    /// <summary>
    /// Called when a route is added or replaced (added is true) or removed.
    /// nlFlags are the NLM_F_* flags of the notification. The Linux parallels
    /// are rtmsg_fib() and inet6_rt_notify().
    /// </summary>
    void OnRouteEvent(IContext ctx, Route rt, bool added, ushort nlFlags);
}

/// <summary>The interface event publishing aspect of a stack (Go InterfaceEventPublisher).</summary>
public interface IInterfaceEventPublisher
{
    void AddInterfaceEventSubscriber(IInterfaceEventSubscriber sub);
}

/// <summary>A netlink socket (Go NetlinkSocket).</summary>
public interface INetlinkSocket
{
    /// <summary>The netlink protocol.</summary>
    int Protocol();

    /// <summary>The bitmap of multicast groups the socket is bound to.</summary>
    ulong Groups();

    /// <summary>Called on RTNLGRP_LINK members when an interface changes.</summary>
    void HandleInterfaceChangeEvent(IContext ctx, int idx, Interface i);

    /// <summary>Called on RTNLGRP_LINK members when an interface is deleted.</summary>
    void HandleInterfaceDeleteEvent(IContext ctx, int idx, Interface i);

    /// <summary>Called on RTNLGRP_IPV4_IFADDR or RTNLGRP_IPV6_IFADDR members when an address changes.</summary>
    void HandleAddressEvent(IContext ctx, int idx, Interface i, InterfaceAddr a, bool added);

    /// <summary>Called on RTNLGRP_IPV4_ROUTE or RTNLGRP_IPV6_ROUTE members when a route changes.</summary>
    void HandleRouteEvent(IContext ctx, Route rt, bool added, ushort nlFlags);
}

/// <summary>
/// Multicast group membership of netlink sockets (Go McastTable). It
/// corresponds roughly to Linux's struct netlink_table.
/// </summary>
public sealed partial class McastTable : IInterfaceEventSubscriber
{
    private const int RouteProtocol = Linux.NETLINK_ROUTE;
    private const int RouteLinkMcastGroup = Linux.RTNLGRP_LINK;

    private readonly Lock _mu = new();
    private readonly Dictionary<int, HashSet<INetlinkSocket>> _socks = [];

    /// <summary>Runs fn with the table locked.</summary>
    public void WithTableLocked(Action fn)
    {
        lock (_mu)
        {
            fn();
        }
    }

    /// <summary>Adds s to the table. The table must be locked.</summary>
    public void AddSocket(INetlinkSocket s)
    {
        int p = s.Protocol();
        if (!_socks.TryGetValue(p, out HashSet<INetlinkSocket>? set))
        {
            set = new HashSet<INetlinkSocket>(ReferenceEqualityComparer.Instance);
            _socks[p] = set;
        }
        set.Add(s);
    }

    /// <summary>Removes s from the table. The table must be locked.</summary>
    public void RemoveSocket(INetlinkSocket s)
    {
        if (_socks.TryGetValue(s.Protocol(), out HashSet<INetlinkSocket>? set))
        {
            set.Remove(s);
        }
    }

    // InGroup reports whether groups has mcastGroup, with Go's shift rules.
    private static bool InGroup(ulong groups, int mcastGroup)
    {
        int n = mcastGroup - 1;
        if (n < 0)
        {
            throw new OverflowException("negative shift amount");
        }
        return n < 64 && (groups & (1UL << n)) != 0;
    }

    /// <summary>Calls fn on each socket of protocol that is a member of mcastGroup.</summary>
    public void ForEachMcastSock(int protocol, int mcastGroup, Action<INetlinkSocket> fn)
    {
        lock (_mu)
        {
            if (!_socks.TryGetValue(protocol, out HashSet<INetlinkSocket>? set))
            {
                return;
            }
            foreach (INetlinkSocket s in set)
            {
                // Skip sockets that are not bound to the group.
                if (InGroup(s.Groups(), mcastGroup))
                {
                    fn(s);
                }
            }
        }
    }

    // The event relays below iterate inline rather than through
    // ForEachMcastSock, so that they do not allocate a closure.

    public void OnInterfaceChangeEvent(IContext ctx, int idx, Interface i)
    {
        lock (_mu)
        {
            if (_socks.TryGetValue(RouteProtocol, out HashSet<INetlinkSocket>? set))
            {
                foreach (INetlinkSocket s in set)
                {
                    if (InGroup(s.Groups(), RouteLinkMcastGroup))
                    {
                        s.HandleInterfaceChangeEvent(ctx, idx, i);
                    }
                }
            }
        }
    }

    public void OnInterfaceDeleteEvent(IContext ctx, int idx, Interface i)
    {
        lock (_mu)
        {
            if (_socks.TryGetValue(RouteProtocol, out HashSet<INetlinkSocket>? set))
            {
                foreach (INetlinkSocket s in set)
                {
                    if (InGroup(s.Groups(), RouteLinkMcastGroup))
                    {
                        s.HandleInterfaceDeleteEvent(ctx, idx, i);
                    }
                }
            }
        }
    }

    public void OnAddressEvent(IContext ctx, int idx, Interface i, InterfaceAddr a, bool added)
    {
        int group;
        switch (a.Family)
        {
            case Linux.AF_INET:
                group = Linux.RTNLGRP_IPV4_IFADDR;
                break;
            case Linux.AF_INET6:
                group = Linux.RTNLGRP_IPV6_IFADDR;
                break;
            default:
                return;
        }
        lock (_mu)
        {
            if (_socks.TryGetValue(RouteProtocol, out HashSet<INetlinkSocket>? set))
            {
                foreach (INetlinkSocket s in set)
                {
                    if (InGroup(s.Groups(), group))
                    {
                        s.HandleAddressEvent(ctx, idx, i, a, added);
                    }
                }
            }
        }
    }

    public void OnRouteEvent(IContext ctx, Route rt, bool added, ushort nlFlags)
    {
        int group;
        switch (rt.Family)
        {
            case Linux.AF_INET:
                group = Linux.RTNLGRP_IPV4_ROUTE;
                break;
            case Linux.AF_INET6:
                group = Linux.RTNLGRP_IPV6_ROUTE;
                break;
            default:
                return;
        }
        lock (_mu)
        {
            if (_socks.TryGetValue(RouteProtocol, out HashSet<INetlinkSocket>? set))
            {
                foreach (INetlinkSocket s in set)
                {
                    if (InGroup(s.Groups(), group))
                    {
                        s.HandleRouteEvent(ctx, rt, added, nlFlags);
                    }
                }
            }
        }
    }

    /// <summary>Creates a new McastTable (Go NewNetlinkMcastTable).</summary>
    public static McastTable NewNetlinkMcastTable() => new();
}
