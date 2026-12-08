// Port of pkg/tcpip/network/ipv6/stats.go.

using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Network.Ipv6;

/// <summary>The stats of an IPv6 endpoint (ipv6.Stats).</summary>
public sealed class Stats : IIPNetworkEndpointStats
{
    public Gvx.Tcpip.IPStats IP;
    public ICMPv6Stats ICMP;

    /// <summary>The number of Router Advertisements that were observed but not handled.</summary>
    public StatCounter UnhandledRouterAdvertisements = new();

    public void IsNetworkEndpointStats()
    {
    }

    public Gvx.Tcpip.IPStats IPStats() => IP;
}

/// <summary>ipv6.sharedStats.</summary>
internal sealed class SharedStats
{
    internal readonly Stats LocalStats = new();
    internal MultiCounterIPStats IP;
    internal MultiCounterICMPv6Stats ICMP;
}

/// <summary>ipv6.multiCounterICMPv6PacketStats.</summary>
internal struct MultiCounterICMPv6PacketStats
{
    internal MultiCounterStat EchoRequest;
    internal MultiCounterStat EchoReply;
    internal MultiCounterStat DstUnreachable;
    internal MultiCounterStat PacketTooBig;
    internal MultiCounterStat TimeExceeded;
    internal MultiCounterStat ParamProblem;
    internal MultiCounterStat RouterSolicit;
    internal MultiCounterStat RouterAdvert;
    internal MultiCounterStat NeighborSolicit;
    internal MultiCounterStat NeighborAdvert;
    internal MultiCounterStat RedirectMsg;
    internal MultiCounterStat MulticastListenerQuery;
    internal MultiCounterStat MulticastListenerReport;
    internal MultiCounterStat MulticastListenerReportV2;
    internal MultiCounterStat MulticastListenerDone;

    internal void Init(in ICMPv6PacketStats a, in ICMPv6PacketStats b)
    {
        EchoRequest.Init(a.EchoRequest, b.EchoRequest);
        EchoReply.Init(a.EchoReply, b.EchoReply);
        DstUnreachable.Init(a.DstUnreachable, b.DstUnreachable);
        PacketTooBig.Init(a.PacketTooBig, b.PacketTooBig);
        TimeExceeded.Init(a.TimeExceeded, b.TimeExceeded);
        ParamProblem.Init(a.ParamProblem, b.ParamProblem);
        RouterSolicit.Init(a.RouterSolicit, b.RouterSolicit);
        RouterAdvert.Init(a.RouterAdvert, b.RouterAdvert);
        NeighborSolicit.Init(a.NeighborSolicit, b.NeighborSolicit);
        NeighborAdvert.Init(a.NeighborAdvert, b.NeighborAdvert);
        RedirectMsg.Init(a.RedirectMsg, b.RedirectMsg);
        MulticastListenerQuery.Init(a.MulticastListenerQuery, b.MulticastListenerQuery);
        MulticastListenerReport.Init(a.MulticastListenerReport, b.MulticastListenerReport);
        MulticastListenerReportV2.Init(a.MulticastListenerReportV2, b.MulticastListenerReportV2);
        MulticastListenerDone.Init(a.MulticastListenerDone, b.MulticastListenerDone);
    }
}

/// <summary>ipv6.multiCounterICMPv6SentPacketStats.</summary>
internal struct MultiCounterICMPv6SentPacketStats
{
    internal MultiCounterICMPv6PacketStats P;
    internal MultiCounterStat Dropped;
    internal MultiCounterStat RateLimited;

    internal void Init(in ICMPv6SentPacketStats a, in ICMPv6SentPacketStats b)
    {
        P.Init(a.ICMPv6PacketStats, b.ICMPv6PacketStats);
        Dropped.Init(a.Dropped, b.Dropped);
        RateLimited.Init(a.RateLimited, b.RateLimited);
    }
}

/// <summary>ipv6.multiCounterICMPv6ReceivedPacketStats.</summary>
internal struct MultiCounterICMPv6ReceivedPacketStats
{
    internal MultiCounterICMPv6PacketStats P;
    internal MultiCounterStat Unrecognized;
    internal MultiCounterStat Invalid;
    internal MultiCounterStat RouterOnlyPacketsDroppedByHost;

    internal void Init(in ICMPv6ReceivedPacketStats a, in ICMPv6ReceivedPacketStats b)
    {
        P.Init(a.ICMPv6PacketStats, b.ICMPv6PacketStats);
        Unrecognized.Init(a.Unrecognized, b.Unrecognized);
        Invalid.Init(a.Invalid, b.Invalid);
        RouterOnlyPacketsDroppedByHost.Init(a.RouterOnlyPacketsDroppedByHost, b.RouterOnlyPacketsDroppedByHost);
    }
}

/// <summary>ipv6.multiCounterICMPv6Stats.</summary>
internal struct MultiCounterICMPv6Stats
{
    internal MultiCounterICMPv6SentPacketStats PacketsSent;
    internal MultiCounterICMPv6ReceivedPacketStats PacketsReceived;

    internal void Init(in ICMPv6Stats a, in ICMPv6Stats b)
    {
        PacketsSent.Init(a.PacketsSent, b.PacketsSent);
        PacketsReceived.Init(a.PacketsReceived, b.PacketsReceived);
    }
}
