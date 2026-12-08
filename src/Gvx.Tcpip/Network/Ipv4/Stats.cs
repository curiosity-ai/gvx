// Port of pkg/tcpip/network/ipv4/stats.go.

using Gvx.Tcpip.Network.Internal.Ip;
using Gvx.Tcpip.Stack;

namespace Gvx.Tcpip.Network.Ipv4;

/// <summary>The stats of an IPv4 endpoint (ipv4.Stats).</summary>
public sealed class Stats : IIPNetworkEndpointStats
{
    public Gvx.Tcpip.IPStats IP;
    public IGMPStats IGMP;
    public ICMPv4Stats ICMP;

    public void IsNetworkEndpointStats()
    {
    }

    public Gvx.Tcpip.IPStats IPStats() => IP;
}

/// <summary>ipv4.sharedStats.</summary>
internal sealed class SharedStats
{
    internal readonly Stats LocalStats = new();
    internal MultiCounterIPStats IP;
    internal MultiCounterICMPv4Stats ICMP;
    internal MultiCounterIGMPStats IGMP;
}

/// <summary>ipv4.multiCounterICMPv4PacketStats.</summary>
internal struct MultiCounterICMPv4PacketStats
{
    internal MultiCounterStat EchoRequest;
    internal MultiCounterStat EchoReply;
    internal MultiCounterStat DstUnreachable;
    internal MultiCounterStat SrcQuench;
    internal MultiCounterStat Redirect;
    internal MultiCounterStat TimeExceeded;
    internal MultiCounterStat ParamProblem;
    internal MultiCounterStat Timestamp;
    internal MultiCounterStat TimestampReply;
    internal MultiCounterStat InfoRequest;
    internal MultiCounterStat InfoReply;

    internal void Init(in ICMPv4PacketStats a, in ICMPv4PacketStats b)
    {
        EchoRequest.Init(a.EchoRequest, b.EchoRequest);
        EchoReply.Init(a.EchoReply, b.EchoReply);
        DstUnreachable.Init(a.DstUnreachable, b.DstUnreachable);
        SrcQuench.Init(a.SrcQuench, b.SrcQuench);
        Redirect.Init(a.Redirect, b.Redirect);
        TimeExceeded.Init(a.TimeExceeded, b.TimeExceeded);
        ParamProblem.Init(a.ParamProblem, b.ParamProblem);
        Timestamp.Init(a.Timestamp, b.Timestamp);
        TimestampReply.Init(a.TimestampReply, b.TimestampReply);
        InfoRequest.Init(a.InfoRequest, b.InfoRequest);
        InfoReply.Init(a.InfoReply, b.InfoReply);
    }
}

/// <summary>ipv4.multiCounterICMPv4SentPacketStats.</summary>
internal struct MultiCounterICMPv4SentPacketStats
{
    internal MultiCounterICMPv4PacketStats P;
    internal MultiCounterStat Dropped;
    internal MultiCounterStat RateLimited;

    internal void Init(in ICMPv4SentPacketStats a, in ICMPv4SentPacketStats b)
    {
        P.Init(a.ICMPv4PacketStats, b.ICMPv4PacketStats);
        Dropped.Init(a.Dropped, b.Dropped);
        RateLimited.Init(a.RateLimited, b.RateLimited);
    }
}

/// <summary>ipv4.multiCounterICMPv4ReceivedPacketStats.</summary>
internal struct MultiCounterICMPv4ReceivedPacketStats
{
    internal MultiCounterICMPv4PacketStats P;
    internal MultiCounterStat Invalid;

    internal void Init(in ICMPv4ReceivedPacketStats a, in ICMPv4ReceivedPacketStats b)
    {
        P.Init(a.ICMPv4PacketStats, b.ICMPv4PacketStats);
        Invalid.Init(a.Invalid, b.Invalid);
    }
}

/// <summary>ipv4.multiCounterICMPv4Stats.</summary>
internal struct MultiCounterICMPv4Stats
{
    internal MultiCounterICMPv4SentPacketStats PacketsSent;
    internal MultiCounterICMPv4ReceivedPacketStats PacketsReceived;

    internal void Init(in ICMPv4Stats a, in ICMPv4Stats b)
    {
        PacketsSent.Init(a.PacketsSent, b.PacketsSent);
        PacketsReceived.Init(a.PacketsReceived, b.PacketsReceived);
    }
}

/// <summary>ipv4.multiCounterIGMPPacketStats.</summary>
internal struct MultiCounterIGMPPacketStats
{
    internal MultiCounterStat MembershipQuery;
    internal MultiCounterStat V1MembershipReport;
    internal MultiCounterStat V2MembershipReport;
    internal MultiCounterStat V3MembershipReport;
    internal MultiCounterStat LeaveGroup;

    internal void Init(in IGMPPacketStats a, in IGMPPacketStats b)
    {
        MembershipQuery.Init(a.MembershipQuery, b.MembershipQuery);
        V1MembershipReport.Init(a.V1MembershipReport, b.V1MembershipReport);
        V2MembershipReport.Init(a.V2MembershipReport, b.V2MembershipReport);
        V3MembershipReport.Init(a.V3MembershipReport, b.V3MembershipReport);
        LeaveGroup.Init(a.LeaveGroup, b.LeaveGroup);
    }
}

/// <summary>ipv4.multiCounterIGMPSentPacketStats.</summary>
internal struct MultiCounterIGMPSentPacketStats
{
    internal MultiCounterIGMPPacketStats P;
    internal MultiCounterStat Dropped;

    internal void Init(in IGMPSentPacketStats a, in IGMPSentPacketStats b)
    {
        P.Init(a.IGMPPacketStats, b.IGMPPacketStats);
        Dropped.Init(a.Dropped, b.Dropped);
    }
}

/// <summary>ipv4.multiCounterIGMPReceivedPacketStats.</summary>
internal struct MultiCounterIGMPReceivedPacketStats
{
    internal MultiCounterIGMPPacketStats P;
    internal MultiCounterStat Invalid;
    internal MultiCounterStat ChecksumErrors;
    internal MultiCounterStat Unrecognized;

    internal void Init(in IGMPReceivedPacketStats a, in IGMPReceivedPacketStats b)
    {
        P.Init(a.IGMPPacketStats, b.IGMPPacketStats);
        Invalid.Init(a.Invalid, b.Invalid);
        ChecksumErrors.Init(a.ChecksumErrors, b.ChecksumErrors);
        Unrecognized.Init(a.Unrecognized, b.Unrecognized);
    }
}

/// <summary>ipv4.multiCounterIGMPStats.</summary>
internal struct MultiCounterIGMPStats
{
    internal MultiCounterIGMPSentPacketStats PacketsSent;
    internal MultiCounterIGMPReceivedPacketStats PacketsReceived;

    internal void Init(in IGMPStats a, in IGMPStats b)
    {
        PacketsSent.Init(a.PacketsSent, b.PacketsSent);
        PacketsReceived.Init(a.PacketsReceived, b.PacketsReceived);
    }
}
