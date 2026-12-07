// Small value types of pkg/tcpip/stack that PacketBuffer carries:
// NetworkPacketInfo, PacketLooping, GSOType, GSO, SupportedGSO
// (registration.go) and RouteInfo (route.go).

namespace Gvx.Tcpip.Stack;

/// <summary>Information about a network packet (stack.NetworkPacketInfo).</summary>
public struct NetworkPacketInfo : IEquatable<NetworkPacketInfo>
{
    /// <summary>The packet's local address is a broadcast address.</summary>
    public bool LocalAddressBroadcast;

    /// <summary>The packet's local address is a temporary address.</summary>
    public bool LocalAddressTemporary;

    /// <summary>The packet is being forwarded.</summary>
    public bool IsForwardedPacket;

    public readonly bool Equals(NetworkPacketInfo o) =>
        LocalAddressBroadcast == o.LocalAddressBroadcast && LocalAddressTemporary == o.LocalAddressTemporary && IsForwardedPacket == o.IsForwardedPacket;

    public override readonly bool Equals(object? obj) => obj is NetworkPacketInfo o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(LocalAddressBroadcast, LocalAddressTemporary, IsForwardedPacket);

    public static bool operator ==(NetworkPacketInfo a, NetworkPacketInfo b) => a.Equals(b);

    public static bool operator !=(NetworkPacketInfo a, NetworkPacketInfo b) => !a.Equals(b);
}

/// <summary>Where an outgoing packet goes (stack.PacketLooping).</summary>
[Flags]
public enum PacketLooping : byte
{
    /// <summary>The packet goes out on the wire.</summary>
    PacketOut = 1,

    /// <summary>The packet loops back to the stack.</summary>
    PacketLoop = 2,
}

/// <summary>A segmentation offload type (stack.GSOType).</summary>
public enum GSOType : long
{
    GSONone,
    GSOTCPv4,
    GSOTCPv6,

    /// <summary>gVisor GSO segments, sent by endpoint.WritePackets.</summary>
    GSOGvisor,
}

/// <summary>The kind of segmentation offload a link supports (stack.SupportedGSO).</summary>
public enum SupportedGSO : long
{
    GSONotSupported,
    HostGSOSupported,
    GVisorGSOSupported,
}

/// <summary>Generic segmentation offload properties (stack.GSO).</summary>
public struct GSO : IEquatable<GSO>
{
    public GSOType Type;

    /// <summary>Checksum offload is on.</summary>
    public bool NeedsCsum;

    /// <summary>The offset after which to place the checksum.</summary>
    public ushort CsumOffset;

    /// <summary>The maximum segment size.</summary>
    public ushort MSS;

    /// <summary>The L3 (IP) header length.</summary>
    public ushort L3HdrLen;

    /// <summary>The maximum GSO packet size.</summary>
    public uint MaxSize;

    public readonly bool Equals(GSO o) =>
        Type == o.Type && NeedsCsum == o.NeedsCsum && CsumOffset == o.CsumOffset && MSS == o.MSS && L3HdrLen == o.L3HdrLen && MaxSize == o.MaxSize;

    public override readonly bool Equals(object? obj) => obj is GSO o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Type, NeedsCsum, CsumOffset, MSS, L3HdrLen, MaxSize);

    public static bool operator ==(GSO a, GSO b) => a.Equals(b);

    public static bool operator !=(GSO a, GSO b) => !a.Equals(b);
}

/// <summary>The fields of a route that a packet carries (stack.RouteInfo with its embedded routeInfo).</summary>
public struct RouteInfo : IEquatable<RouteInfo>
{
    /// <summary>The route's destination.</summary>
    public Address RemoteAddress;

    /// <summary>The route's local address.</summary>
    public Address LocalAddress;

    /// <summary>The route's local link address.</summary>
    public LinkAddress LocalLinkAddress;

    /// <summary>The next hop; empty when the destination is on link.</summary>
    public Address NextHop;

    /// <summary>The network protocol.</summary>
    public NetworkProtocolNumber NetProto;

    /// <summary>Where packets on the route go.</summary>
    public PacketLooping Loop;

    /// <summary>The link address of the next hop.</summary>
    public LinkAddress RemoteLinkAddress;

    public readonly bool Equals(RouteInfo o) =>
        RemoteAddress == o.RemoteAddress && LocalAddress == o.LocalAddress && LocalLinkAddress == o.LocalLinkAddress && NextHop == o.NextHop
        && NetProto == o.NetProto && Loop == o.Loop && RemoteLinkAddress == o.RemoteLinkAddress;

    public override readonly bool Equals(object? obj) => obj is RouteInfo o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(RemoteAddress, LocalAddress, NextHop, NetProto, Loop);

    public static bool operator ==(RouteInfo a, RouteInfo b) => a.Equals(b);

    public static bool operator !=(RouteInfo a, RouteInfo b) => !a.Equals(b);
}
