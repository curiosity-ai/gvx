// Port of the statistics structs in pkg/tcpip/tcpip.go.
//
// Transcribed by a script from tcpip.go; tests/golden/tcpip/stats.txt pins the
// field tree against Go reflection (TcpipStatsGoldenTests). Go structs of
// *StatCounter stay structs of StatCounter references, so copying a stats
// struct shares counters as in Go. Go fills nil counters by reflection
// (InitStatCounters); each struct here has a generated Init method instead.
// Embedded Go structs become a field named after the type plus read-only
// properties for the promoted counters.

namespace Gvx.Tcpip;

/// <summary>ICMPv4PacketStats enumerates counts for all ICMPv4 packet types.</summary>
public struct ICMPv4PacketStats
{
    /// <summary>EchoRequest is the number of ICMPv4 echo packets counted.</summary>
    public StatCounter EchoRequest;

    /// <summary>EchoReply is the number of ICMPv4 echo reply packets counted.</summary>
    public StatCounter EchoReply;

    /// <summary>DstUnreachable is the number of ICMPv4 destination unreachable packets counted.</summary>
    public StatCounter DstUnreachable;

    /// <summary>SrcQuench is the number of ICMPv4 source quench packets counted.</summary>
    public StatCounter SrcQuench;

    /// <summary>Redirect is the number of ICMPv4 redirect packets counted.</summary>
    public StatCounter Redirect;

    /// <summary>TimeExceeded is the number of ICMPv4 time exceeded packets counted.</summary>
    public StatCounter TimeExceeded;

    /// <summary>ParamProblem is the number of ICMPv4 parameter problem packets counted.</summary>
    public StatCounter ParamProblem;

    /// <summary>Timestamp is the number of ICMPv4 timestamp packets counted.</summary>
    public StatCounter Timestamp;

    /// <summary>TimestampReply is the number of ICMPv4 timestamp reply packets counted.</summary>
    public StatCounter TimestampReply;

    /// <summary>InfoRequest is the number of ICMPv4 information request packets counted.</summary>
    public StatCounter InfoRequest;

    /// <summary>InfoReply is the number of ICMPv4 information reply packets counted.</summary>
    public StatCounter InfoReply;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        EchoRequest ??= new StatCounter();
        EchoReply ??= new StatCounter();
        DstUnreachable ??= new StatCounter();
        SrcQuench ??= new StatCounter();
        Redirect ??= new StatCounter();
        TimeExceeded ??= new StatCounter();
        ParamProblem ??= new StatCounter();
        Timestamp ??= new StatCounter();
        TimestampReply ??= new StatCounter();
        InfoRequest ??= new StatCounter();
        InfoReply ??= new StatCounter();
    }
}

/// <summary>ICMPv4SentPacketStats collects outbound ICMPv4-specific stats.</summary>
public struct ICMPv4SentPacketStats
{
    public ICMPv4PacketStats ICMPv4PacketStats;

    /// <summary>Dropped is the number of ICMPv4 packets dropped due to link layer errors.</summary>
    public StatCounter Dropped;

    /// <summary>RateLimited is the number of ICMPv4 packets dropped due to rate limit being exceeded.</summary>
    public StatCounter RateLimited;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter EchoRequest => ICMPv4PacketStats.EchoRequest;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter EchoReply => ICMPv4PacketStats.EchoReply;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter DstUnreachable => ICMPv4PacketStats.DstUnreachable;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter SrcQuench => ICMPv4PacketStats.SrcQuench;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter Redirect => ICMPv4PacketStats.Redirect;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter TimeExceeded => ICMPv4PacketStats.TimeExceeded;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter ParamProblem => ICMPv4PacketStats.ParamProblem;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter Timestamp => ICMPv4PacketStats.Timestamp;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter TimestampReply => ICMPv4PacketStats.TimestampReply;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter InfoRequest => ICMPv4PacketStats.InfoRequest;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter InfoReply => ICMPv4PacketStats.InfoReply;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        ICMPv4PacketStats.Init();
        Dropped ??= new StatCounter();
        RateLimited ??= new StatCounter();
    }
}

/// <summary>ICMPv4ReceivedPacketStats collects inbound ICMPv4-specific stats.</summary>
public struct ICMPv4ReceivedPacketStats
{
    public ICMPv4PacketStats ICMPv4PacketStats;

    /// <summary>Invalid is the number of invalid ICMPv4 packets received.</summary>
    public StatCounter Invalid;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter EchoRequest => ICMPv4PacketStats.EchoRequest;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter EchoReply => ICMPv4PacketStats.EchoReply;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter DstUnreachable => ICMPv4PacketStats.DstUnreachable;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter SrcQuench => ICMPv4PacketStats.SrcQuench;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter Redirect => ICMPv4PacketStats.Redirect;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter TimeExceeded => ICMPv4PacketStats.TimeExceeded;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter ParamProblem => ICMPv4PacketStats.ParamProblem;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter Timestamp => ICMPv4PacketStats.Timestamp;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter TimestampReply => ICMPv4PacketStats.TimestampReply;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter InfoRequest => ICMPv4PacketStats.InfoRequest;

    /// <summary>Promoted from ICMPv4PacketStats.</summary>
    public readonly StatCounter InfoReply => ICMPv4PacketStats.InfoReply;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        ICMPv4PacketStats.Init();
        Invalid ??= new StatCounter();
    }
}

/// <summary>ICMPv4Stats collects ICMPv4-specific stats.</summary>
public struct ICMPv4Stats
{
    /// <summary>PacketsSent contains statistics about sent packets.</summary>
    public ICMPv4SentPacketStats PacketsSent;

    /// <summary>PacketsReceived contains statistics about received packets.</summary>
    public ICMPv4ReceivedPacketStats PacketsReceived;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsSent.Init();
        PacketsReceived.Init();
    }
}

/// <summary>ICMPv6PacketStats enumerates counts for all ICMPv6 packet types.</summary>
public struct ICMPv6PacketStats
{
    /// <summary>EchoRequest is the number of ICMPv6 echo request packets counted.</summary>
    public StatCounter EchoRequest;

    /// <summary>EchoReply is the number of ICMPv6 echo reply packets counted.</summary>
    public StatCounter EchoReply;

    /// <summary>DstUnreachable is the number of ICMPv6 destination unreachable packets counted.</summary>
    public StatCounter DstUnreachable;

    /// <summary>PacketTooBig is the number of ICMPv6 packet too big packets counted.</summary>
    public StatCounter PacketTooBig;

    /// <summary>TimeExceeded is the number of ICMPv6 time exceeded packets counted.</summary>
    public StatCounter TimeExceeded;

    /// <summary>ParamProblem is the number of ICMPv6 parameter problem packets counted.</summary>
    public StatCounter ParamProblem;

    /// <summary>RouterSolicit is the number of ICMPv6 router solicit packets counted.</summary>
    public StatCounter RouterSolicit;

    /// <summary>RouterAdvert is the number of ICMPv6 router advert packets counted.</summary>
    public StatCounter RouterAdvert;

    /// <summary>NeighborSolicit is the number of ICMPv6 neighbor solicit packets counted.</summary>
    public StatCounter NeighborSolicit;

    /// <summary>NeighborAdvert is the number of ICMPv6 neighbor advert packets counted.</summary>
    public StatCounter NeighborAdvert;

    /// <summary>RedirectMsg is the number of ICMPv6 redirect message packets counted.</summary>
    public StatCounter RedirectMsg;

    /// <summary>MulticastListenerQuery is the number of Multicast Listener Query messages counted.</summary>
    public StatCounter MulticastListenerQuery;

    /// <summary>MulticastListenerReport is the number of Multicast Listener Report messages counted.</summary>
    public StatCounter MulticastListenerReport;

    /// <summary>MulticastListenerReportV2 is the number of Multicast Listener Report messages counted.</summary>
    public StatCounter MulticastListenerReportV2;

    /// <summary>MulticastListenerDone is the number of Multicast Listener Done messages counted.</summary>
    public StatCounter MulticastListenerDone;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        EchoRequest ??= new StatCounter();
        EchoReply ??= new StatCounter();
        DstUnreachable ??= new StatCounter();
        PacketTooBig ??= new StatCounter();
        TimeExceeded ??= new StatCounter();
        ParamProblem ??= new StatCounter();
        RouterSolicit ??= new StatCounter();
        RouterAdvert ??= new StatCounter();
        NeighborSolicit ??= new StatCounter();
        NeighborAdvert ??= new StatCounter();
        RedirectMsg ??= new StatCounter();
        MulticastListenerQuery ??= new StatCounter();
        MulticastListenerReport ??= new StatCounter();
        MulticastListenerReportV2 ??= new StatCounter();
        MulticastListenerDone ??= new StatCounter();
    }
}

/// <summary>ICMPv6SentPacketStats collects outbound ICMPv6-specific stats.</summary>
public struct ICMPv6SentPacketStats
{
    public ICMPv6PacketStats ICMPv6PacketStats;

    /// <summary>Dropped is the number of ICMPv6 packets dropped due to link layer errors.</summary>
    public StatCounter Dropped;

    /// <summary>RateLimited is the number of ICMPv6 packets dropped due to rate limit being exceeded.</summary>
    public StatCounter RateLimited;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter EchoRequest => ICMPv6PacketStats.EchoRequest;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter EchoReply => ICMPv6PacketStats.EchoReply;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter DstUnreachable => ICMPv6PacketStats.DstUnreachable;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter PacketTooBig => ICMPv6PacketStats.PacketTooBig;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter TimeExceeded => ICMPv6PacketStats.TimeExceeded;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter ParamProblem => ICMPv6PacketStats.ParamProblem;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RouterSolicit => ICMPv6PacketStats.RouterSolicit;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RouterAdvert => ICMPv6PacketStats.RouterAdvert;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter NeighborSolicit => ICMPv6PacketStats.NeighborSolicit;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter NeighborAdvert => ICMPv6PacketStats.NeighborAdvert;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RedirectMsg => ICMPv6PacketStats.RedirectMsg;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerQuery => ICMPv6PacketStats.MulticastListenerQuery;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerReport => ICMPv6PacketStats.MulticastListenerReport;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerReportV2 => ICMPv6PacketStats.MulticastListenerReportV2;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerDone => ICMPv6PacketStats.MulticastListenerDone;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        ICMPv6PacketStats.Init();
        Dropped ??= new StatCounter();
        RateLimited ??= new StatCounter();
    }
}

/// <summary>ICMPv6ReceivedPacketStats collects inbound ICMPv6-specific stats.</summary>
public struct ICMPv6ReceivedPacketStats
{
    public ICMPv6PacketStats ICMPv6PacketStats;

    /// <summary>Unrecognized is the number of ICMPv6 packets received that the transport layer does not know how to parse.</summary>
    public StatCounter Unrecognized;

    /// <summary>Invalid is the number of invalid ICMPv6 packets received.</summary>
    public StatCounter Invalid;

    /// <summary>RouterOnlyPacketsDroppedByHost is the number of ICMPv6 packets dropped due to being router-specific packets.</summary>
    public StatCounter RouterOnlyPacketsDroppedByHost;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter EchoRequest => ICMPv6PacketStats.EchoRequest;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter EchoReply => ICMPv6PacketStats.EchoReply;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter DstUnreachable => ICMPv6PacketStats.DstUnreachable;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter PacketTooBig => ICMPv6PacketStats.PacketTooBig;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter TimeExceeded => ICMPv6PacketStats.TimeExceeded;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter ParamProblem => ICMPv6PacketStats.ParamProblem;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RouterSolicit => ICMPv6PacketStats.RouterSolicit;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RouterAdvert => ICMPv6PacketStats.RouterAdvert;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter NeighborSolicit => ICMPv6PacketStats.NeighborSolicit;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter NeighborAdvert => ICMPv6PacketStats.NeighborAdvert;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter RedirectMsg => ICMPv6PacketStats.RedirectMsg;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerQuery => ICMPv6PacketStats.MulticastListenerQuery;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerReport => ICMPv6PacketStats.MulticastListenerReport;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerReportV2 => ICMPv6PacketStats.MulticastListenerReportV2;

    /// <summary>Promoted from ICMPv6PacketStats.</summary>
    public readonly StatCounter MulticastListenerDone => ICMPv6PacketStats.MulticastListenerDone;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        ICMPv6PacketStats.Init();
        Unrecognized ??= new StatCounter();
        Invalid ??= new StatCounter();
        RouterOnlyPacketsDroppedByHost ??= new StatCounter();
    }
}

/// <summary>ICMPv6Stats collects ICMPv6-specific stats.</summary>
public struct ICMPv6Stats
{
    /// <summary>PacketsSent contains statistics about sent packets.</summary>
    public ICMPv6SentPacketStats PacketsSent;

    /// <summary>PacketsReceived contains statistics about received packets.</summary>
    public ICMPv6ReceivedPacketStats PacketsReceived;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsSent.Init();
        PacketsReceived.Init();
    }
}

/// <summary>ICMPStats collects ICMP-specific stats (both v4 and v6).</summary>
public struct ICMPStats
{
    /// <summary>V4 contains the ICMPv4-specifics stats.</summary>
    public ICMPv4Stats V4;

    /// <summary>V6 contains the ICMPv4-specifics stats.</summary>
    public ICMPv6Stats V6;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        V4.Init();
        V6.Init();
    }
}

/// <summary>IGMPPacketStats enumerates counts for all IGMP packet types.</summary>
public struct IGMPPacketStats
{
    /// <summary>MembershipQuery is the number of Membership Query messages counted.</summary>
    public StatCounter MembershipQuery;

    /// <summary>V1MembershipReport is the number of Version 1 Membership Report messages counted.</summary>
    public StatCounter V1MembershipReport;

    /// <summary>V2MembershipReport is the number of Version 2 Membership Report messages counted.</summary>
    public StatCounter V2MembershipReport;

    /// <summary>V3MembershipReport is the number of Version 3 Membership Report messages counted.</summary>
    public StatCounter V3MembershipReport;

    /// <summary>LeaveGroup is the number of Leave Group messages counted.</summary>
    public StatCounter LeaveGroup;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        MembershipQuery ??= new StatCounter();
        V1MembershipReport ??= new StatCounter();
        V2MembershipReport ??= new StatCounter();
        V3MembershipReport ??= new StatCounter();
        LeaveGroup ??= new StatCounter();
    }
}

/// <summary>IGMPSentPacketStats collects outbound IGMP-specific stats.</summary>
public struct IGMPSentPacketStats
{
    public IGMPPacketStats IGMPPacketStats;

    /// <summary>Dropped is the number of IGMP packets dropped.</summary>
    public StatCounter Dropped;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter MembershipQuery => IGMPPacketStats.MembershipQuery;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V1MembershipReport => IGMPPacketStats.V1MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V2MembershipReport => IGMPPacketStats.V2MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V3MembershipReport => IGMPPacketStats.V3MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter LeaveGroup => IGMPPacketStats.LeaveGroup;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        IGMPPacketStats.Init();
        Dropped ??= new StatCounter();
    }
}

/// <summary>IGMPReceivedPacketStats collects inbound IGMP-specific stats.</summary>
public struct IGMPReceivedPacketStats
{
    public IGMPPacketStats IGMPPacketStats;

    /// <summary>Invalid is the number of invalid IGMP packets received.</summary>
    public StatCounter Invalid;

    /// <summary>ChecksumErrors is the number of IGMP packets dropped due to bad checksums.</summary>
    public StatCounter ChecksumErrors;

    /// <summary>Unrecognized is the number of unrecognized messages counted, these are silently ignored for forward-compatibility.</summary>
    public StatCounter Unrecognized;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter MembershipQuery => IGMPPacketStats.MembershipQuery;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V1MembershipReport => IGMPPacketStats.V1MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V2MembershipReport => IGMPPacketStats.V2MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter V3MembershipReport => IGMPPacketStats.V3MembershipReport;

    /// <summary>Promoted from IGMPPacketStats.</summary>
    public readonly StatCounter LeaveGroup => IGMPPacketStats.LeaveGroup;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        IGMPPacketStats.Init();
        Invalid ??= new StatCounter();
        ChecksumErrors ??= new StatCounter();
        Unrecognized ??= new StatCounter();
    }
}

/// <summary>IGMPStats collects IGMP-specific stats.</summary>
public struct IGMPStats
{
    /// <summary>PacketsSent contains statistics about sent packets.</summary>
    public IGMPSentPacketStats PacketsSent;

    /// <summary>PacketsReceived contains statistics about received packets.</summary>
    public IGMPReceivedPacketStats PacketsReceived;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsSent.Init();
        PacketsReceived.Init();
    }
}

/// <summary>IPForwardingStats collects stats related to IP forwarding (both v4 and v6).</summary>
public struct IPForwardingStats
{
    /// <summary>Unrouteable is the number of IP packets received which were dropped because a route to their destination could not be constructed.</summary>
    public StatCounter Unrouteable;

    /// <summary>ExhaustedTTL is the number of IP packets received which were dropped because their TTL was exhausted.</summary>
    public StatCounter ExhaustedTTL;

    /// <summary>InitializingSource is the number of IP packets which were dropped because they contained a source address that may only be used on the local network as part of initialization work.</summary>
    public StatCounter InitializingSource;

    /// <summary>LinkLocalSource is the number of IP packets which were dropped because they contained a link-local source address.</summary>
    public StatCounter LinkLocalSource;

    /// <summary>LinkLocalDestination is the number of IP packets which were dropped because they contained a link-local destination address.</summary>
    public StatCounter LinkLocalDestination;

    /// <summary>PacketTooBig is the number of IP packets which were dropped because they were too big for the outgoing MTU.</summary>
    public StatCounter PacketTooBig;

    /// <summary>HostUnreachable is the number of IP packets received which could not be successfully forwarded due to an unresolvable next hop.</summary>
    public StatCounter HostUnreachable;

    /// <summary>ExtensionHeaderProblem is the number of IP packets which were dropped because of a problem encountered when processing an IPv6 extension header.</summary>
    public StatCounter ExtensionHeaderProblem;

    /// <summary>UnexpectedMulticastInputInterface is the number of multicast packets that were received on an interface that did not match the corresponding route's expected input interface.</summary>
    public StatCounter UnexpectedMulticastInputInterface;

    /// <summary>UnknownOutputEndpoint is the number of packets that could not be forwarded because the output endpoint could not be found.</summary>
    public StatCounter UnknownOutputEndpoint;

    /// <summary>NoMulticastPendingQueueBufferSpace is the number of multicast packets that were dropped due to insufficient buffer space in the pending packet queue.</summary>
    public StatCounter NoMulticastPendingQueueBufferSpace;

    /// <summary>OutgoingDeviceNoBufferSpace is the number of packets that were dropped due to insufficient space in the outgoing device.</summary>
    public StatCounter OutgoingDeviceNoBufferSpace;

    /// <summary>Errors is the number of IP packets received which could not be successfully forwarded.</summary>
    public StatCounter Errors;

    /// <summary>OutgoingDeviceClosedForSend is the number of packets that were dropped due to the outgoing device being closed for send.</summary>
    public StatCounter OutgoingDeviceClosedForSend;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        Unrouteable ??= new StatCounter();
        ExhaustedTTL ??= new StatCounter();
        InitializingSource ??= new StatCounter();
        LinkLocalSource ??= new StatCounter();
        LinkLocalDestination ??= new StatCounter();
        PacketTooBig ??= new StatCounter();
        HostUnreachable ??= new StatCounter();
        ExtensionHeaderProblem ??= new StatCounter();
        UnexpectedMulticastInputInterface ??= new StatCounter();
        UnknownOutputEndpoint ??= new StatCounter();
        NoMulticastPendingQueueBufferSpace ??= new StatCounter();
        OutgoingDeviceNoBufferSpace ??= new StatCounter();
        Errors ??= new StatCounter();
        OutgoingDeviceClosedForSend ??= new StatCounter();
    }
}

/// <summary>IPStats collects IP-specific stats (both v4 and v6).</summary>
public struct IPStats
{
    /// <summary>PacketsReceived is the number of IP packets received from the link layer.</summary>
    public StatCounter PacketsReceived;

    /// <summary>ValidPacketsReceived is the number of valid IP packets that reached the IP layer.</summary>
    public StatCounter ValidPacketsReceived;

    /// <summary>DisabledPacketsReceived is the number of IP packets received from the link layer when the IP layer is disabled.</summary>
    public StatCounter DisabledPacketsReceived;

    /// <summary>InvalidDestinationAddressesReceived is the number of IP packets received with an unknown or invalid destination address.</summary>
    public StatCounter InvalidDestinationAddressesReceived;

    /// <summary>InvalidSourceAddressesReceived is the number of IP packets received with a source address that should never have been received on the wire.</summary>
    public StatCounter InvalidSourceAddressesReceived;

    /// <summary>PacketsDelivered is the number of incoming IP packets that are successfully delivered to the transport layer.</summary>
    public StatCounter PacketsDelivered;

    /// <summary>PacketsSent is the number of IP packets sent via WritePacket.</summary>
    public StatCounter PacketsSent;

    /// <summary>OutgoingPacketErrors is the number of IP packets which failed to write to a link-layer endpoint.</summary>
    public StatCounter OutgoingPacketErrors;

    /// <summary>MalformedPacketsReceived is the number of IP Packets that were dropped due to the IP packet header failing validation checks.</summary>
    public StatCounter MalformedPacketsReceived;

    /// <summary>MalformedFragmentsReceived is the number of IP Fragments that were dropped due to the fragment failing validation checks.</summary>
    public StatCounter MalformedFragmentsReceived;

    /// <summary>IPTablesPreroutingDropped is the number of IP packets dropped in the Prerouting chain.</summary>
    public StatCounter IPTablesPreroutingDropped;

    /// <summary>IPTablesInputDropped is the number of IP packets dropped in the Input chain.</summary>
    public StatCounter IPTablesInputDropped;

    /// <summary>IPTablesForwardDropped is the number of IP packets dropped in the Forward chain.</summary>
    public StatCounter IPTablesForwardDropped;

    /// <summary>IPTablesOutputDropped is the number of IP packets dropped in the Output chain.</summary>
    public StatCounter IPTablesOutputDropped;

    /// <summary>IPTablesPostroutingDropped is the number of IP packets dropped in the Postrouting chain.</summary>
    public StatCounter IPTablesPostroutingDropped;

    /// <summary>of IPStats. OptionTimestampReceived is the number of Timestamp options seen.</summary>
    public StatCounter OptionTimestampReceived;

    /// <summary>OptionRecordRouteReceived is the number of Record Route options seen.</summary>
    public StatCounter OptionRecordRouteReceived;

    /// <summary>OptionRouterAlertReceived is the number of Router Alert options seen.</summary>
    public StatCounter OptionRouterAlertReceived;

    /// <summary>OptionUnknownReceived is the number of unknown IP options seen.</summary>
    public StatCounter OptionUnknownReceived;

    /// <summary>Forwarding collects stats related to IP forwarding.</summary>
    public IPForwardingStats Forwarding;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsReceived ??= new StatCounter();
        ValidPacketsReceived ??= new StatCounter();
        DisabledPacketsReceived ??= new StatCounter();
        InvalidDestinationAddressesReceived ??= new StatCounter();
        InvalidSourceAddressesReceived ??= new StatCounter();
        PacketsDelivered ??= new StatCounter();
        PacketsSent ??= new StatCounter();
        OutgoingPacketErrors ??= new StatCounter();
        MalformedPacketsReceived ??= new StatCounter();
        MalformedFragmentsReceived ??= new StatCounter();
        IPTablesPreroutingDropped ??= new StatCounter();
        IPTablesInputDropped ??= new StatCounter();
        IPTablesForwardDropped ??= new StatCounter();
        IPTablesOutputDropped ??= new StatCounter();
        IPTablesPostroutingDropped ??= new StatCounter();
        OptionTimestampReceived ??= new StatCounter();
        OptionRecordRouteReceived ??= new StatCounter();
        OptionRouterAlertReceived ??= new StatCounter();
        OptionUnknownReceived ??= new StatCounter();
        Forwarding.Init();
    }
}

/// <summary>ARPStats collects ARP-specific stats.</summary>
public struct ARPStats
{
    /// <summary>PacketsReceived is the number of ARP packets received from the link layer.</summary>
    public StatCounter PacketsReceived;

    /// <summary>DisabledPacketsReceived is the number of ARP packets received from the link layer when the ARP layer is disabled.</summary>
    public StatCounter DisabledPacketsReceived;

    /// <summary>MalformedPacketsReceived is the number of ARP packets that were dropped due to being malformed.</summary>
    public StatCounter MalformedPacketsReceived;

    /// <summary>RequestsReceived is the number of ARP requests received.</summary>
    public StatCounter RequestsReceived;

    /// <summary>RequestsReceivedUnknownTargetAddress is the number of ARP requests that were targeted to an interface different from the one it was received on.</summary>
    public StatCounter RequestsReceivedUnknownTargetAddress;

    /// <summary>OutgoingRequestInterfaceHasNoLocalAddressErrors is the number of failures to send an ARP request because the interface has no network address assigned to it.</summary>
    public StatCounter OutgoingRequestInterfaceHasNoLocalAddressErrors;

    /// <summary>OutgoingRequestBadLocalAddressErrors is the number of failures to send an ARP request with a bad local address.</summary>
    public StatCounter OutgoingRequestBadLocalAddressErrors;

    /// <summary>OutgoingRequestsDropped is the number of ARP requests which failed to write to a link-layer endpoint.</summary>
    public StatCounter OutgoingRequestsDropped;

    /// <summary>OutgoingRequestSent is the number of ARP requests successfully written to a link-layer endpoint.</summary>
    public StatCounter OutgoingRequestsSent;

    /// <summary>RepliesReceived is the number of ARP replies received.</summary>
    public StatCounter RepliesReceived;

    /// <summary>OutgoingRepliesDropped is the number of ARP replies which failed to write to a link-layer endpoint.</summary>
    public StatCounter OutgoingRepliesDropped;

    /// <summary>OutgoingRepliesSent is the number of ARP replies successfully written to a link-layer endpoint.</summary>
    public StatCounter OutgoingRepliesSent;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsReceived ??= new StatCounter();
        DisabledPacketsReceived ??= new StatCounter();
        MalformedPacketsReceived ??= new StatCounter();
        RequestsReceived ??= new StatCounter();
        RequestsReceivedUnknownTargetAddress ??= new StatCounter();
        OutgoingRequestInterfaceHasNoLocalAddressErrors ??= new StatCounter();
        OutgoingRequestBadLocalAddressErrors ??= new StatCounter();
        OutgoingRequestsDropped ??= new StatCounter();
        OutgoingRequestsSent ??= new StatCounter();
        RepliesReceived ??= new StatCounter();
        OutgoingRepliesDropped ??= new StatCounter();
        OutgoingRepliesSent ??= new StatCounter();
    }
}

/// <summary>TCPStats collects TCP-specific stats.</summary>
public struct TCPStats
{
    /// <summary>ActiveConnectionOpenings is the number of connections opened successfully via Connect.</summary>
    public StatCounter ActiveConnectionOpenings;

    /// <summary>PassiveConnectionOpenings is the number of connections opened successfully via Listen.</summary>
    public StatCounter PassiveConnectionOpenings;

    /// <summary>CurrentEstablished is the number of TCP connections for which the current state is ESTABLISHED.</summary>
    public StatCounter CurrentEstablished;

    /// <summary>CurrentConnected is the number of TCP connections that are in connected state.</summary>
    public StatCounter CurrentConnected;

    /// <summary>EstablishedResets is the number of times TCP connections have made a direct transition to the CLOSED state from either the ESTABLISHED state or the CLOSE-WAIT state.</summary>
    public StatCounter EstablishedResets;

    /// <summary>EstablishedClosed is the number of times established TCP connections made a transition to CLOSED state.</summary>
    public StatCounter EstablishedClosed;

    /// <summary>EstablishedTimedout is the number of times an established connection was reset because of keep-alive time out.</summary>
    public StatCounter EstablishedTimedout;

    /// <summary>ListenOverflowSynDrop is the number of times the listen queue overflowed and a SYN was dropped.</summary>
    public StatCounter ListenOverflowSynDrop;

    /// <summary>ListenOverflowAckDrop is the number of times the final ACK in the handshake was dropped due to overflow.</summary>
    public StatCounter ListenOverflowAckDrop;

    /// <summary>ListenOverflowCookieSent is the number of times a SYN cookie was sent.</summary>
    public StatCounter ListenOverflowSynCookieSent;

    /// <summary>ListenOverflowSynCookieRcvd is the number of times a valid SYN cookie was received.</summary>
    public StatCounter ListenOverflowSynCookieRcvd;

    /// <summary>ListenOverflowInvalidSynCookieRcvd is the number of times an invalid SYN cookie was received.</summary>
    public StatCounter ListenOverflowInvalidSynCookieRcvd;

    /// <summary>FailedConnectionAttempts is the number of calls to Connect or Listen (active and passive openings, respectively) that end in an error.</summary>
    public StatCounter FailedConnectionAttempts;

    /// <summary>ValidSegmentsReceived is the number of TCP segments received that the transport layer successfully parsed.</summary>
    public StatCounter ValidSegmentsReceived;

    /// <summary>InvalidSegmentsReceived is the number of TCP segments received that the transport layer could not parse.</summary>
    public StatCounter InvalidSegmentsReceived;

    /// <summary>SegmentsSent is the number of TCP segments sent.</summary>
    public StatCounter SegmentsSent;

    /// <summary>SegmentSendErrors is the number of TCP segments failed to be sent.</summary>
    public StatCounter SegmentSendErrors;

    /// <summary>ResetsSent is the number of TCP resets sent.</summary>
    public StatCounter ResetsSent;

    /// <summary>ResetsReceived is the number of TCP resets received.</summary>
    public StatCounter ResetsReceived;

    /// <summary>Retransmits is the number of TCP segments retransmitted.</summary>
    public StatCounter Retransmits;

    /// <summary>FastRecovery is the number of times Fast Recovery was used to recover from packet loss.</summary>
    public StatCounter FastRecovery;

    /// <summary>SACKRecovery is the number of times SACK Recovery was used to recover from packet loss.</summary>
    public StatCounter SACKRecovery;

    /// <summary>TLPRecovery is the number of times recovery was accomplished by the tail loss probe.</summary>
    public StatCounter TLPRecovery;

    /// <summary>SlowStartRetransmits is the number of segments retransmitted in slow start.</summary>
    public StatCounter SlowStartRetransmits;

    /// <summary>FastRetransmit is the number of segments retransmitted in fast recovery.</summary>
    public StatCounter FastRetransmit;

    /// <summary>Timeouts is the number of times the RTO expired.</summary>
    public StatCounter Timeouts;

    /// <summary>ChecksumErrors is the number of segments dropped due to bad checksums.</summary>
    public StatCounter ChecksumErrors;

    /// <summary>FailedPortReservations is the number of times TCP failed to reserve a port.</summary>
    public StatCounter FailedPortReservations;

    /// <summary>SegmentsAckedWithDSACK is the number of segments acknowledged with DSACK.</summary>
    public StatCounter SegmentsAckedWithDSACK;

    /// <summary>SpuriousRecovery is the number of times the connection entered loss recovery spuriously.</summary>
    public StatCounter SpuriousRecovery;

    /// <summary>SpuriousRTORecovery is the number of spurious RTOs.</summary>
    public StatCounter SpuriousRTORecovery;

    /// <summary>DelayedACKs is the number of ACKs sent by the delayed ACK timer.</summary>
    public StatCounter DelayedACKs;

    /// <summary>ForwardMaxInFlightDrop is the number of connection requests that are dropped due to exceeding the maximum number of in-flight connection requests.</summary>
    public StatCounter ForwardMaxInFlightDrop;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        ActiveConnectionOpenings ??= new StatCounter();
        PassiveConnectionOpenings ??= new StatCounter();
        CurrentEstablished ??= new StatCounter();
        CurrentConnected ??= new StatCounter();
        EstablishedResets ??= new StatCounter();
        EstablishedClosed ??= new StatCounter();
        EstablishedTimedout ??= new StatCounter();
        ListenOverflowSynDrop ??= new StatCounter();
        ListenOverflowAckDrop ??= new StatCounter();
        ListenOverflowSynCookieSent ??= new StatCounter();
        ListenOverflowSynCookieRcvd ??= new StatCounter();
        ListenOverflowInvalidSynCookieRcvd ??= new StatCounter();
        FailedConnectionAttempts ??= new StatCounter();
        ValidSegmentsReceived ??= new StatCounter();
        InvalidSegmentsReceived ??= new StatCounter();
        SegmentsSent ??= new StatCounter();
        SegmentSendErrors ??= new StatCounter();
        ResetsSent ??= new StatCounter();
        ResetsReceived ??= new StatCounter();
        Retransmits ??= new StatCounter();
        FastRecovery ??= new StatCounter();
        SACKRecovery ??= new StatCounter();
        TLPRecovery ??= new StatCounter();
        SlowStartRetransmits ??= new StatCounter();
        FastRetransmit ??= new StatCounter();
        Timeouts ??= new StatCounter();
        ChecksumErrors ??= new StatCounter();
        FailedPortReservations ??= new StatCounter();
        SegmentsAckedWithDSACK ??= new StatCounter();
        SpuriousRecovery ??= new StatCounter();
        SpuriousRTORecovery ??= new StatCounter();
        DelayedACKs ??= new StatCounter();
        ForwardMaxInFlightDrop ??= new StatCounter();
    }
}

/// <summary>UDPStats collects UDP-specific stats.</summary>
public struct UDPStats
{
    /// <summary>PacketsReceived is the number of UDP datagrams received via HandlePacket.</summary>
    public StatCounter PacketsReceived;

    /// <summary>UnknownPortErrors is the number of incoming UDP datagrams dropped because they did not have a known destination port.</summary>
    public StatCounter UnknownPortErrors;

    /// <summary>ReceiveBufferErrors is the number of incoming UDP datagrams dropped due to the receiving buffer being in an invalid state.</summary>
    public StatCounter ReceiveBufferErrors;

    /// <summary>MalformedPacketsReceived is the number of incoming UDP datagrams dropped due to the UDP header being in a malformed state.</summary>
    public StatCounter MalformedPacketsReceived;

    /// <summary>PacketsSent is the number of UDP datagrams sent via sendUDP.</summary>
    public StatCounter PacketsSent;

    /// <summary>PacketSendErrors is the number of datagrams failed to be sent.</summary>
    public StatCounter PacketSendErrors;

    /// <summary>ChecksumErrors is the number of datagrams dropped due to bad checksums.</summary>
    public StatCounter ChecksumErrors;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        PacketsReceived ??= new StatCounter();
        UnknownPortErrors ??= new StatCounter();
        ReceiveBufferErrors ??= new StatCounter();
        MalformedPacketsReceived ??= new StatCounter();
        PacketsSent ??= new StatCounter();
        PacketSendErrors ??= new StatCounter();
        ChecksumErrors ??= new StatCounter();
    }
}

/// <summary>NICNeighborStats holds metrics for the neighbor table.</summary>
public struct NICNeighborStats
{
    /// <summary>UnreachableEntryLookups counts the number of lookups performed on an entry in Unreachable state.</summary>
    public StatCounter UnreachableEntryLookups;

    /// <summary>DroppedConfirmationForNoninitiatedNeighbor counts the number of neighbor responses that were dropped because they didn't match an entry in the cache.</summary>
    public StatCounter DroppedConfirmationForNoninitiatedNeighbor;

    /// <summary>DroppedInvalidLinkAddressConfirmations counts the number of neighbor responses that were ignored because they had an invalid source link-layer address.</summary>
    public StatCounter DroppedInvalidLinkAddressConfirmations;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        UnreachableEntryLookups ??= new StatCounter();
        DroppedConfirmationForNoninitiatedNeighbor ??= new StatCounter();
        DroppedInvalidLinkAddressConfirmations ??= new StatCounter();
    }
}

/// <summary>NICPacketStats holds basic packet statistics.</summary>
public struct NICPacketStats
{
    /// <summary>Packets is the number of packets counted.</summary>
    public StatCounter Packets;

    /// <summary>Bytes is the number of bytes counted.</summary>
    public StatCounter Bytes;

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        Packets ??= new StatCounter();
        Bytes ??= new StatCounter();
    }
}

/// <summary>NICStats holds NIC statistics.</summary>
public struct NICStats
{
    /// <summary>UnknownL3ProtocolRcvdPacketCounts records the number of packets received for each unknown or unsupported network protocol number.</summary>
    public IntegralStatCounterMap UnknownL3ProtocolRcvdPacketCounts;

    /// <summary>UnknownL4ProtocolRcvdPacketCounts records the number of packets received for each unknown or unsupported transport protocol number.</summary>
    public IntegralStatCounterMap UnknownL4ProtocolRcvdPacketCounts;

    /// <summary>MalformedL4RcvdPackets is the number of packets received by a NIC that could not be delivered to a transport endpoint because the L4 header could not be parsed.</summary>
    public StatCounter MalformedL4RcvdPackets;

    /// <summary>Tx contains statistics about transmitted packets.</summary>
    public NICPacketStats Tx;

    /// <summary>TxPacketsDroppedNoBufferSpace is the number of packets dropepd due to the NIC not having enough buffer space to send the packet.  Packets may be dropped with a no buffer space error when the device TX queue is full.</summary>
    public StatCounter TxPacketsDroppedNoBufferSpace;

    /// <summary>Rx contains statistics about received packets.</summary>
    public NICPacketStats Rx;

    /// <summary>DisabledRx contains statistics about received packets on disabled NICs.</summary>
    public NICPacketStats DisabledRx;

    /// <summary>Neighbor contains statistics about neighbor entries.</summary>
    public NICNeighborStats Neighbor;

    /// <summary>FillIn returns a copy of this struct with every nil counter allocated.</summary>
    public readonly NICStats FillIn()
    {
        NICStats s = this;
        s.Init();
        return s;
    }

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        UnknownL3ProtocolRcvdPacketCounts ??= IntegralStatCounterMap.New();
        UnknownL4ProtocolRcvdPacketCounts ??= IntegralStatCounterMap.New();
        MalformedL4RcvdPackets ??= new StatCounter();
        Tx.Init();
        TxPacketsDroppedNoBufferSpace ??= new StatCounter();
        Rx.Init();
        DisabledRx.Init();
        Neighbor.Init();
    }
}

/// <summary>Stats holds statistics about the networking stack.</summary>
public struct Stats
{
    /// <summary>DroppedPackets is the number of packets dropped at the transport layer.</summary>
    public StatCounter DroppedPackets;

    /// <summary>NICs is an aggregation of every NIC's statistics. These should not be incremented using this field, but using the relevant NIC multicounters.</summary>
    public NICStats NICs;

    /// <summary>ICMP is an aggregation of every NetworkEndpoint's ICMP statistics (both v4 and v6). These should not be incremented using this field, but using the relevant NetworkEndpoint ICMP multicounters.</summary>
    public ICMPStats ICMP;

    /// <summary>IGMP is an aggregation of every NetworkEndpoint's IGMP statistics. These should not be incremented using this field, but using the relevant NetworkEndpoint IGMP multicounters.</summary>
    public IGMPStats IGMP;

    /// <summary>IP is an aggregation of every NetworkEndpoint's IP statistics. These should not be incremented using this field, but using the relevant NetworkEndpoint IP multicounters.</summary>
    public IPStats IP;

    /// <summary>ARP is an aggregation of every NetworkEndpoint's ARP statistics. These should not be incremented using this field, but using the relevant NetworkEndpoint ARP multicounters.</summary>
    public ARPStats ARP;

    /// <summary>TCP holds TCP-specific stats.</summary>
    public TCPStats TCP;

    /// <summary>UDP holds UDP-specific stats.</summary>
    public UDPStats UDP;

    /// <summary>FillIn returns a copy of this struct with every nil counter allocated.</summary>
    public readonly Stats FillIn()
    {
        Stats s = this;
        s.Init();
        return s;
    }

    /// <summary>Allocates every nil counter in place (Go InitStatCounters).</summary>
    internal void Init()
    {
        DroppedPackets ??= new StatCounter();
        NICs.Init();
        ICMP.Init();
        IGMP.Init();
        IP.Init();
        ARP.Init();
        TCP.Init();
        UDP.Init();
    }
}

/// <summary>ReceiveErrors collects packet receive errors within transport endpoint.</summary>
public sealed class ReceiveErrors
{
    /// <summary>ReceiveBufferOverflow is the number of received packets dropped due to the receive buffer being full.</summary>
    public readonly StatCounter ReceiveBufferOverflow = new();

    /// <summary>MalformedPacketsReceived is the number of incoming packets dropped due to the packet header being in a malformed state.</summary>
    public readonly StatCounter MalformedPacketsReceived = new();

    /// <summary>ClosedReceiver is the number of received packets dropped because of receiving endpoint state being closed.</summary>
    public readonly StatCounter ClosedReceiver = new();

    /// <summary>ChecksumErrors is the number of packets dropped due to bad checksums.</summary>
    public readonly StatCounter ChecksumErrors = new();

    internal void AddTo(ReceiveErrors dst)
    {
        dst.ReceiveBufferOverflow.IncrementBy(ReceiveBufferOverflow.Value());
        dst.MalformedPacketsReceived.IncrementBy(MalformedPacketsReceived.Value());
        dst.ClosedReceiver.IncrementBy(ClosedReceiver.Value());
        dst.ChecksumErrors.IncrementBy(ChecksumErrors.Value());
    }
}

/// <summary>SendErrors collects packet send errors within the transport layer for an endpoint.</summary>
public sealed class SendErrors
{
    /// <summary>SendToNetworkFailed is the number of packets failed to be written to the network endpoint.</summary>
    public readonly StatCounter SendToNetworkFailed = new();

    /// <summary>NoRoute is the number of times we failed to resolve IP route.</summary>
    public readonly StatCounter NoRoute = new();

    internal void AddTo(SendErrors dst)
    {
        dst.SendToNetworkFailed.IncrementBy(SendToNetworkFailed.Value());
        dst.NoRoute.IncrementBy(NoRoute.Value());
    }
}

/// <summary>ReadErrors collects segment read errors from an endpoint read call.</summary>
public sealed class ReadErrors
{
    /// <summary>ReadClosed is the number of received packet drops because the endpoint was shutdown for read.</summary>
    public readonly StatCounter ReadClosed = new();

    /// <summary>InvalidEndpointState is the number of times we found the endpoint state to be unexpected.</summary>
    public readonly StatCounter InvalidEndpointState = new();

    /// <summary>NotConnected is the number of times we tried to read but found that the endpoint was not connected.</summary>
    public readonly StatCounter NotConnected = new();

    internal void AddTo(ReadErrors dst)
    {
        dst.ReadClosed.IncrementBy(ReadClosed.Value());
        dst.InvalidEndpointState.IncrementBy(InvalidEndpointState.Value());
        dst.NotConnected.IncrementBy(NotConnected.Value());
    }
}

/// <summary>WriteErrors collects packet write errors from an endpoint write call.</summary>
public sealed class WriteErrors
{
    /// <summary>WriteClosed is the number of packet drops because the endpoint was shutdown for write.</summary>
    public readonly StatCounter WriteClosed = new();

    /// <summary>InvalidEndpointState is the number of times we found the endpoint state to be unexpected.</summary>
    public readonly StatCounter InvalidEndpointState = new();

    /// <summary>InvalidArgs is the number of times invalid input arguments were provided for endpoint Write call.</summary>
    public readonly StatCounter InvalidArgs = new();

    internal void AddTo(WriteErrors dst)
    {
        dst.WriteClosed.IncrementBy(WriteClosed.Value());
        dst.InvalidEndpointState.IncrementBy(InvalidEndpointState.Value());
        dst.InvalidArgs.IncrementBy(InvalidArgs.Value());
    }
}

/// <summary>TransportEndpointStats collects statistics about the endpoint.</summary>
public sealed class TransportEndpointStats : IEndpointStats
{
    /// <summary>PacketsReceived is the number of successful packet receives.</summary>
    public readonly StatCounter PacketsReceived = new();

    /// <summary>PacketsSent is the number of successful packet sends.</summary>
    public readonly StatCounter PacketsSent = new();

    /// <summary>ReceiveErrors collects packet receive errors within transport layer.</summary>
    public readonly ReceiveErrors ReceiveErrors = new();

    /// <summary>ReadErrors collects packet read errors from an endpoint read call.</summary>
    public readonly ReadErrors ReadErrors = new();

    /// <summary>SendErrors collects packet send errors within the transport layer.</summary>
    public readonly SendErrors SendErrors = new();

    /// <summary>WriteErrors collects packet write errors from an endpoint write call.</summary>
    public readonly WriteErrors WriteErrors = new();

    /// <summary>Marks this type as endpoint stats.</summary>
    public void IsEndpointStats()
    {
    }

    /// <summary>Clone adds every counter of this object into dst, as Go's Clone does.</summary>
    public void Clone(TransportEndpointStats dst) => AddTo(dst);

    internal void AddTo(TransportEndpointStats dst)
    {
        dst.PacketsReceived.IncrementBy(PacketsReceived.Value());
        dst.PacketsSent.IncrementBy(PacketsSent.Value());
        ReceiveErrors.AddTo(dst.ReceiveErrors);
        ReadErrors.AddTo(dst.ReadErrors);
        SendErrors.AddTo(dst.SendErrors);
        WriteErrors.AddTo(dst.WriteErrors);
    }
}
