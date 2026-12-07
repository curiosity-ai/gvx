// Port of the socket, network protocol, and transport protocol option types
// in pkg/tcpip/tcpip.go and pkg/tcpip/keepalive_xplat.go.
//
// Go passes options by pointer through marker interfaces, and the callee
// writes the result through the pointer. Each option is a sealed class here,
// so the same object carries the value in and out. Scalar Go options keep
// their value in a Value field.

using Gvx.Time;

namespace Gvx.Tcpip;

/// <summary>Marker for network protocol options that may be queried.</summary>
public interface IGettableNetworkProtocolOption;

/// <summary>Marker for network protocol options that may be set.</summary>
public interface ISettableNetworkProtocolOption;

/// <summary>Marker for transport protocol options that may be queried.</summary>
public interface IGettableTransportProtocolOption;

/// <summary>Marker for transport protocol options that may be set.</summary>
public interface ISettableTransportProtocolOption;

/// <summary>Marker for socket options that may be queried.</summary>
public interface IGettableSocketOption;

/// <summary>Marker for socket options that may be set.</summary>
public interface ISettableSocketOption;

/// <summary>A default TTL (Go uint8).</summary>
public sealed class DefaultTTLOption : IGettableNetworkProtocolOption, ISettableNetworkProtocolOption
{
    public byte Value;
}

/// <summary>Accepts martian loopback packets on non-loopback NICs (Linux route_localnet).</summary>
public sealed class AllowExternalLoopbackTrafficOption : IGettableNetworkProtocolOption, ISettableNetworkProtocolOption
{
    public bool Value;
}

/// <summary>The SACK option for TCP (RFC 2018).</summary>
public sealed class TCPSACKEnabled : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public bool Value;
}

/// <summary>The loss detection algorithm used by TCP (Go int32 flags).</summary>
public sealed class TCPRecovery : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    /// <summary>RACK is used for loss detection and recovery.</summary>
    public const int TCPRACKLossDetection = 1 << 0;

    /// <summary>The reordering window is not adjusted when DSACK is received.</summary>
    public const int TCPRACKStaticReoWnd = 1 << 1;

    /// <summary>RACK does not use the three duplicate acks rule.</summary>
    public const int TCPRACKNoDupTh = 1 << 2;

    public int Value;
}

/// <summary>Unconditional use of syncookies.</summary>
public sealed class TCPAlwaysUseSynCookies : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public bool Value;
}

/// <summary>Enables or disables Nagle's algorithm.</summary>
public sealed class TCPDelayEnabled : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public bool Value;
}

/// <summary>The send buffer size range for TCP.</summary>
public sealed class TCPSendBufferSizeRangeOption : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public long Min;
    public long Default;
    public long Max;
}

/// <summary>The receive buffer size range for TCP.</summary>
public sealed class TCPReceiveBufferSizeRangeOption : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public long Min;
    public long Default;
    public long Max;
}

/// <summary>The supported congestion control algorithms for TCP (space separated).</summary>
public sealed class TCPAvailableCongestionControlOption : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public string Value = "";
}

/// <summary>Enables delayed ACKs for TCP.</summary>
public sealed class TCPDelayedACKEnabled : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public bool Value;
}

/// <summary>Enables receive buffer moderation for TCP.</summary>
public sealed class TCPModerateReceiveBufferOption : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public bool Value;
}

/// <summary>A filter for ICMPv6 types.</summary>
public sealed class ICMPv6Filter : IGettableSocketOption, ISettableSocketOption
{
    /// <summary>One bit per ICMPv6 type; a set bit blocks the type.</summary>
    public readonly uint[] DenyType = new uint[8];

    /// <summary>Reports whether the ICMPv6 type should be denied.</summary>
    public bool ShouldDeny(byte icmpType) => (DenyType[icmpType / 32] & (1u << (icmpType % 32))) != 0;
}

/// <summary>The tpacket_req structure of packet_mmap.</summary>
public sealed class TpacketReq : ISettableSocketOption
{
    public uint TpBlockSize;
    public uint TpBlockNr;
    public uint TpFrameSize;
    public uint TpFrameNr;
}

/// <summary>Statistics for a packet_mmap ring buffer.</summary>
public sealed class TpacketStats : IGettableSocketOption
{
    public uint Packets;
    public uint Dropped;
}

/// <summary>TCP statistics exposed by GetSockOpt.</summary>
public sealed class TCPInfoOption : IGettableSocketOption
{
    public Duration RTT;
    public Duration RTTVar;
    public Duration RTO;
    public EndpointState State;
    public CongestionControlState CcState;
    public uint SndCwnd;
    public uint SndMss;
    public uint TotalRetrans;
    public uint SndSsthresh;
    public bool ReorderSeen;
    public bool Timestamps;
    public bool SACKPermitted;
}

/// <summary>The idle time before the first TCP keepalive probe.</summary>
public sealed class KeepaliveIdleOption : IGettableSocketOption, ISettableSocketOption
{
    public Duration Value;
}

/// <summary>The interval between TCP keepalive probes.</summary>
public sealed class KeepaliveIntervalOption : IGettableSocketOption, ISettableSocketOption
{
    public Duration Value;
}

/// <summary>The user timeout of a TCP connection (RFC 5482).</summary>
public sealed class TCPUserTimeoutOption : IGettableSocketOption, ISettableSocketOption
{
    public Duration Value;
}

/// <summary>The congestion control algorithm.</summary>
public sealed class CongestionControlOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public string Value = "";
}

/// <summary>The maximum time a socket lingers in FIN_WAIT_2.</summary>
public sealed class TCPLingerTimeoutOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public Duration Value;
}

/// <summary>The maximum time a socket lingers in TIME_WAIT.</summary>
public sealed class TCPTimeWaitTimeoutOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public Duration Value;
}

/// <summary>Accept returns a connection only once data arrives, up to this timeout.</summary>
public sealed class TCPDeferAcceptOption : IGettableSocketOption, ISettableSocketOption
{
    public Duration Value;
}

/// <summary>Overrides the stack's default minimum RTO.</summary>
public sealed class TCPMinRTOOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public Duration Value;
}

/// <summary>Overrides the stack's default maximum RTO.</summary>
public sealed class TCPMaxRTOOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public Duration Value;
}

/// <summary>The number of retransmits after which the connection times out.</summary>
public sealed class TCPMaxRetriesOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public ulong Value;
}

/// <summary>The stack-wide default number of SYN retransmits.</summary>
public sealed class TCPSynRetriesOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    public byte Value;
}

/// <summary>The default interface for multicast.</summary>
public sealed class MulticastInterfaceOption : IGettableSocketOption, ISettableSocketOption
{
    public NICID NIC;
    public Address InterfaceAddr;
}

/// <summary>A multicast membership on an interface.</summary>
public struct MembershipOption
{
    public NICID NIC;
    public Address InterfaceAddr;
    public Address MulticastAddr;
}

/// <summary>A multicast group to join on some interface.</summary>
public sealed class AddMembershipOption : ISettableSocketOption
{
    public NICID NIC;
    public Address InterfaceAddr;
    public Address MulticastAddr;
}

/// <summary>A multicast group to leave on some interface.</summary>
public sealed class RemoveMembershipOption : ISettableSocketOption
{
    public NICID NIC;
    public Address InterfaceAddr;
    public Address MulticastAddr;
}

/// <summary>Detaches a classic BPF filter from an endpoint.</summary>
public sealed class SocketDetachFilterOption : ISettableSocketOption
{
    public long Value;
}

/// <summary>The original destination address and port of a redirected packet.</summary>
public sealed class OriginalDestinationOption : IGettableSocketOption
{
    public NICID NIC;
    public Address Addr;
    public ushort Port;
    public LinkAddress LinkAddr;
}

/// <summary>Whether the stack may reuse a port held by an endpoint in TIME-WAIT.</summary>
public sealed class TCPTimeWaitReuseOption : IGettableSocketOption, ISettableSocketOption, IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    /// <summary>Ports in TIME-WAIT are never reused.</summary>
    public const byte TCPTimeWaitReuseDisabled = 0;

    /// <summary>Ports in TIME-WAIT are reused regardless of addresses.</summary>
    public const byte TCPTimeWaitReuseGlobal = 1;

    /// <summary>Ports in TIME-WAIT are reused only for loopback connections.</summary>
    public const byte TCPTimeWaitReuseLoopbackOnly = 2;

    public byte Value;
}

/// <summary>Stack send buffer limits.</summary>
public sealed class SendBufferSizeOption
{
    public long Min;
    public long Default;
    public long Max;

    public override string ToString() => $"tcpip.SendBufferSizeOption{{Min:{Min}, Default:{Default}, Max:{Max}}}";
}

/// <summary>Stack receive buffer limits.</summary>
public sealed class ReceiveBufferSizeOption
{
    public long Min;
    public long Default;
    public long Max;

    public override string ToString() => $"tcpip.ReceiveBufferSizeOption{{Min:{Min}, Default:{Default}, Max:{Max}}}";
}

/// <summary>Stack-wide TCP keepalive defaults (keepalive_xplat.go).</summary>
public sealed class TCPKeepaliveDefaultsOption : IGettableTransportProtocolOption, ISettableTransportProtocolOption
{
    /// <summary>The idle time before the first probe.</summary>
    public Duration Idle;

    /// <summary>The time between two probes.</summary>
    public Duration Interval;

    /// <summary>The number of unanswered probes that end the connection.</summary>
    public long Count;
}
