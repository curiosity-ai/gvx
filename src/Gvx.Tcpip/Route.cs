// Port of tcpip.Route (pkg/tcpip/tcpip.go) and tcpip.RouteAttrs
// (pkg/tcpip/route_xplat.go).
//
// Pending: Go embeds RouteEntry (the intrusive list link of route_list.go).
// The route table owns ordering; it returns with the ilist template port.

using System.Globalization;
using System.Text;

namespace Gvx.Tcpip;

/// <summary>Linux route attributes of a route (tcpip.RouteAttrs).</summary>
public struct RouteAttrs : IEquatable<RouteAttrs>
{
    /// <summary>The routing table. 0 means the table main.</summary>
    public uint Table;

    /// <summary>The route priority; lower wins between routes with the same prefix length.</summary>
    public uint Metric;

    /// <summary>The origin of the route, an RTPROT_* constant of Linux.</summary>
    public byte Protocol;

    /// <summary>The distance to the destination, an RT_SCOPE_* constant of Linux.</summary>
    public byte Scope;

    /// <summary>Whether a client chose Scope.</summary>
    public bool ScopeSet;

    /// <summary>The route type. 0 means RouteTypeUnicast.</summary>
    public RouteType Type;

    /// <summary>The type of service a lookup must match.</summary>
    public byte TOS;

    /// <summary>The RTNH_F_* and RTM_F_* flags.</summary>
    public uint Flags;

    /// <summary>The table the route belongs to; 0 maps to the table main.</summary>
    public readonly uint TableID() => Table == 0 ? Tcpip.RouteTableMain : Table;

    /// <summary>The scope of the route: Scope if set, else universe with a gateway and link without.</summary>
    public readonly byte EffectiveScope(bool hasGateway)
    {
        if (ScopeSet)
        {
            return Scope;
        }
        return hasGateway ? (byte)0 : (byte)253;
    }

    /// <summary>The route type; 0 maps to RouteTypeUnicast.</summary>
    public readonly RouteType RouteType() => Type == 0 ? global::Gvx.Tcpip.RouteType.RouteTypeUnicast : Type;

    public readonly bool Equals(RouteAttrs o) =>
        Table == o.Table && Metric == o.Metric && Protocol == o.Protocol && Scope == o.Scope &&
        ScopeSet == o.ScopeSet && Type == o.Type && TOS == o.TOS && Flags == o.Flags;

    public override readonly bool Equals(object? obj) => obj is RouteAttrs o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Table, Metric, Protocol, Scope, ScopeSet, Type, TOS, Flags);

    public static bool operator ==(RouteAttrs a, RouteAttrs b) => a.Equals(b);

    public static bool operator !=(RouteAttrs a, RouteAttrs b) => !a.Equals(b);
}

/// <summary>A row in the routing table (tcpip.Route).</summary>
public struct Route
{
    /// <summary>The embedded Go RouteAttrs.</summary>
    public RouteAttrs RouteAttrs;

    /// <summary>The target subnet a destination must be in for this row to be viable.</summary>
    public Subnet Destination;

    /// <summary>The gateway used if this row is viable.</summary>
    public Address Gateway;

    /// <summary>The NIC used if this row is viable.</summary>
    public NICID NIC;

    /// <summary>The preferred source address when the NIC has several.</summary>
    public Address SourceHint;

    /// <summary>The MTU of this route; 0 means the NIC MTU.</summary>
    public uint MTU;

    /// <summary>Formats like Go: "10.0.0.0/8 via 10.0.0.1 nic 1".</summary>
    public override readonly string ToString()
    {
        var sb = new StringBuilder();
        sb.Append(Destination.ToString());
        if (Gateway.Len() > 0)
        {
            sb.Append(" via ").Append(Gateway.ToString());
        }
        sb.Append(" nic ").Append(((int)NIC).ToString(CultureInfo.InvariantCulture));
        return sb.ToString();
    }

    /// <summary>Reports whether the destination and NIC match.</summary>
    public readonly bool Equal(Route to) => Destination.Equal(to.Destination) && NIC == to.NIC;
}
