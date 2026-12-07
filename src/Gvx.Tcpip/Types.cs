// Port of the small named types and constants in pkg/tcpip/tcpip.go.
//
// Go named integer types become enums: they keep the Go width, compile to
// constants, and work in switch statements. Undefined values print as numbers.

namespace Gvx.Tcpip;

/// <summary>Package-level constants and functions of pkg/tcpip. Use with `using static Gvx.Tcpip.Tcpip;`.</summary>
public static partial class Tcpip
{
    /// <summary>The size of a MAC address.</summary>
    public const int LinkAddressSize = 6;

    /// <summary>The maximum allowed size of a software GSO segment.</summary>
    public const int GVisorGSOMaxSize = 1 << 16;

    /// <summary>The IPv4TTLOption value that selects the protocol default TTL.</summary>
    public const int UseDefaultIPv4TTL = 0;

    /// <summary>The IPv6HopLimitOption value that selects the protocol default hop limit.</summary>
    public const int UseDefaultIPv6HopLimit = -1;

    /// <summary>The table "default".</summary>
    public const uint RouteTableDefault = 253;

    /// <summary>The table "main". A route with table 0 belongs to it.</summary>
    public const uint RouteTableMain = 254;

    /// <summary>The table "local".</summary>
    public const uint RouteTableLocal = 255;

    /// <summary>The IPv4 zero address bytes (tcpip.IPv4Zero).</summary>
    public static ReadOnlySpan<byte> IPv4Zero => [0, 0, 0, 0];

    /// <summary>The IPv6 zero address bytes (tcpip.IPv6Zero).</summary>
    public static ReadOnlySpan<byte> IPv6Zero => [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
}

/// <summary>A number that uniquely identifies a NIC (Go int32).</summary>
public enum NICID : int
{
}

/// <summary>The EtherType of a network protocol (Go uint32).</summary>
public enum NetworkProtocolNumber : uint
{
}

/// <summary>The number of a transport protocol (Go uint32).</summary>
public enum TransportProtocolNumber : uint
{
}

/// <summary>Flags for Endpoint.Shutdown. They can be OR'ed together.</summary>
[Flags]
public enum ShutdownFlags : long
{
    ShutdownRead = 1 << 0,
    ShutdownWrite = 1 << 1,
}

/// <summary>The destination of a packet.</summary>
public enum PacketType : byte
{
    /// <summary>A packet addressed to the local host.</summary>
    PacketHost = 0,

    /// <summary>An incoming frame addressed to another host's link address.</summary>
    PacketOtherHost = 1,

    /// <summary>A packet from the local host looped back to a packet socket.</summary>
    PacketOutgoing = 2,

    /// <summary>A link layer broadcast packet.</summary>
    PacketBroadcast = 3,

    /// <summary>A link layer multicast packet.</summary>
    PacketMulticast = 4,
}

/// <summary>Socket options whose values have the int type.</summary>
public enum SockOptInt : long
{
    KeepaliveCountOption = 0,
    IPv4TOSOption,
    IPv6TrafficClassOption,
    MaxSegOption,
    MTUDiscoverOption,
    MulticastTTLOption,
    ReceiveQueueSizeOption,
    SendQueueSizeOption,
    IPv4TTLOption,
    IPv6HopLimitOption,
    TCPSynCountOption,
    TCPWindowClampOption,
    IPv6Checksum,
    PacketMMapVersionOption,
    PacketMMapReserveOption,
    IPv6MulticastInterfaceOption,
}

/// <summary>The kind of path MTU discovery to perform.</summary>
public enum PMTUDStrategy : long
{
    /// <summary>Use per-route settings.</summary>
    PMTUDiscoveryWant = 0,

    /// <summary>Disable path MTU discovery.</summary>
    PMTUDiscoveryDont,

    /// <summary>Always do path MTU discovery.</summary>
    PMTUDiscoveryDo,

    /// <summary>Set DF but ignore path MTU.</summary>
    PMTUDiscoveryProbe,
}

/// <summary>The state of an endpoint; values are protocol specific.</summary>
public enum EndpointState : byte
{
}

/// <summary>The congestion control state of a TCP sender.</summary>
public enum CongestionControlState : long
{
    /// <summary>Acks arrive in order; no loss or duplicate acks seen.</summary>
    Open = 0,

    /// <summary>An RTO occurred and the sender is in RTO recovery.</summary>
    RTORecovery,

    /// <summary>Fast recovery after duplicate acks (SACK not in use).</summary>
    FastRecovery,

    /// <summary>SACK based recovery.</summary>
    SACKRecovery,

    /// <summary>The sender received SACK blocks or duplicate acks.</summary>
    Disorder,
}

/// <summary>A route type (route_xplat.go).</summary>
public enum RouteType : byte
{
    /// <summary>A route to a gateway or a link.</summary>
    RouteTypeUnicast = 1,

    /// <summary>Drops a packet without a reply. A local sender gets EINVAL.</summary>
    RouteTypeBlackhole = 6,

    /// <summary>Drops a packet and answers "host unreachable".</summary>
    RouteTypeUnreachable = 7,

    /// <summary>Drops a packet and answers "administratively prohibited".</summary>
    RouteTypeProhibit = 8,

    /// <summary>Ends the lookup in its table, so the next rule applies.</summary>
    RouteTypeThrow = 9,
}

/// <summary>Methods of RouteType.</summary>
public static class RouteTypeExtensions
{
    /// <summary>Reports whether t drops packets.</summary>
    public static bool IsReject(this RouteType t) =>
        t is RouteType.RouteTypeBlackhole or RouteType.RouteTypeUnreachable or RouteType.RouteTypeProhibit;
}

/// <summary>Link layer information of a received packet (tcpip.LinkPacketInfo).</summary>
public struct LinkPacketInfo
{
    /// <summary>The network protocol of the packet.</summary>
    public NetworkProtocolNumber Protocol;

    /// <summary>The destination of the packet.</summary>
    public PacketType PktType;
}

/// <summary>Options for Endpoint.Read (tcpip.ReadOptions).</summary>
public struct ReadOptions
{
    /// <summary>The read is a peek.</summary>
    public bool Peek;

    /// <summary>Return the remote address, if supported.</summary>
    public bool NeedRemoteAddr;

    /// <summary>Return the link-layer information, if supported.</summary>
    public bool NeedLinkPacketInfo;

    /// <summary>Return the experiment option of the last received packet, if supported.</summary>
    public bool NeedReceivedExperimentOption;
}

/// <summary>The message structure for IP_PKTINFO (tcpip.IPPacketInfo).</summary>
public struct IPPacketInfo
{
    /// <summary>The ID of the NIC to be used.</summary>
    public NICID NIC;

    /// <summary>The local address.</summary>
    public Address LocalAddr;

    /// <summary>The destination address found in the IP header.</summary>
    public Address DestinationAddr;
}

/// <summary>The message structure for IPV6_PKTINFO (tcpip.IPv6PacketInfo).</summary>
public struct IPv6PacketInfo
{
    public Address Addr;
    public NICID NIC;
}

/// <summary>Socket control messages that can be written (tcpip.SendableControlMessages).</summary>
public struct SendableControlMessages
{
    public bool HasTTL;
    public byte TTL;
    public bool HasHopLimit;
    public byte HopLimit;
    public bool HasIPv6PacketInfo;
    public IPv6PacketInfo IPv6PacketInfo;
}

/// <summary>Socket control messages that can be received (tcpip.ReceivableControlMessages).</summary>
public struct ReceivableControlMessages
{
    /// <summary>The time the last packet of the read data arrived.</summary>
    public DateTime Timestamp;

    public bool HasInq;
    public int Inq;
    public bool HasTOS;
    public byte TOS;
    public bool HasTTL;
    public byte TTL;
    public bool HasHopLimit;
    public byte HopLimit;
    public bool HasTimestamp;
    public bool HasTClass;
    public uint TClass;
    public bool HasIPPacketInfo;
    public IPPacketInfo PacketInfo;
    public bool HasIPv6PacketInfo;
    public IPv6PacketInfo IPv6PacketInfo;
    public bool HasOriginalDstAddress;
    public FullAddress OriginalDstAddress;

    /// <summary>The dequeued socket error on recvmsg(MSG_ERRQUEUE).</summary>
    public SockError? SockErr;
}

/// <summary>The result of a successful Endpoint.Read (tcpip.ReadResult).</summary>
public struct ReadResult
{
    /// <summary>The number of bytes received and written to the buffer.</summary>
    public long Count;

    /// <summary>The number of bytes of the received packet.</summary>
    public long Total;

    public ReceivableControlMessages ControlMessages;
    public FullAddress RemoteAddr;
    public LinkPacketInfo LinkPacketInfo;
    public ushort ReceivedExperimentOption;
}

/// <summary>Options for Endpoint.Write (tcpip.WriteOptions).</summary>
public struct WriteOptions
{
    /// <summary>If set, write to this address instead of the endpoint's peer (Go *FullAddress).</summary>
    public FullAddress? To;

    /// <summary>Linux MSG_MORE semantics.</summary>
    public bool More;

    /// <summary>Linux MSG_EOR semantics.</summary>
    public bool EndOfRecord;

    /// <summary>All data from the Payloader must be written.</summary>
    public bool Atomic;

    public SendableControlMessages ControlMessages;
}

/// <summary>Provides the UID and GID of a packet (tcpip.PacketOwner).</summary>
public interface IPacketOwner
{
    uint KUID();

    uint KGID();
}

/// <summary>Marker for transport endpoint info structs (tcpip.EndpointInfo).</summary>
public interface IEndpointInfo
{
    void IsEndpointInfo();
}

/// <summary>Marker for endpoint stats structs (tcpip.EndpointStats).</summary>
public interface IEndpointStats
{
    void IsEndpointStats();
}

/// <summary>The duration for which a socket lingers before returning from Close (tcpip.LingerOption).</summary>
public struct LingerOption : IEquatable<LingerOption>
{
    public bool Enabled;
    public Time.Duration Timeout;

    public readonly bool Equals(LingerOption other) => Enabled == other.Enabled && Timeout == other.Timeout;

    public override readonly bool Equals(object? obj) => obj is LingerOption o && Equals(o);

    public override readonly int GetHashCode() => HashCode.Combine(Enabled, Timeout);

    public static bool operator ==(LingerOption a, LingerOption b) => a.Equals(b);

    public static bool operator !=(LingerOption a, LingerOption b) => !a.Equals(b);
}
