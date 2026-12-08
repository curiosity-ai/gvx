// Port of pkg/tcpip/network/internal/ip/stats.go.

namespace Gvx.Tcpip.Network.Internal.Ip;

/// <summary>Forwarding stats kept per endpoint and per stack (ip.MultiCounterIPForwardingStats).</summary>
public struct MultiCounterIPForwardingStats
{
    public MultiCounterStat Unrouteable;
    public MultiCounterStat ExhaustedTTL;
    public MultiCounterStat InitializingSource;
    public MultiCounterStat LinkLocalSource;
    public MultiCounterStat LinkLocalDestination;
    public MultiCounterStat PacketTooBig;
    public MultiCounterStat HostUnreachable;
    public MultiCounterStat ExtensionHeaderProblem;
    public MultiCounterStat UnexpectedMulticastInputInterface;
    public MultiCounterStat UnknownOutputEndpoint;
    public MultiCounterStat NoMulticastPendingQueueBufferSpace;
    public MultiCounterStat OutgoingDeviceNoBufferSpace;
    public MultiCounterStat Errors;
    public MultiCounterStat OutgoingDeviceClosedForSend;

    public void Init(in IPForwardingStats a, in IPForwardingStats b)
    {
        Unrouteable.Init(a.Unrouteable, b.Unrouteable);
        ExhaustedTTL.Init(a.ExhaustedTTL, b.ExhaustedTTL);
        InitializingSource.Init(a.InitializingSource, b.InitializingSource);
        LinkLocalSource.Init(a.LinkLocalSource, b.LinkLocalSource);
        LinkLocalDestination.Init(a.LinkLocalDestination, b.LinkLocalDestination);
        PacketTooBig.Init(a.PacketTooBig, b.PacketTooBig);
        HostUnreachable.Init(a.HostUnreachable, b.HostUnreachable);
        ExtensionHeaderProblem.Init(a.ExtensionHeaderProblem, b.ExtensionHeaderProblem);
        UnexpectedMulticastInputInterface.Init(a.UnexpectedMulticastInputInterface, b.UnexpectedMulticastInputInterface);
        UnknownOutputEndpoint.Init(a.UnknownOutputEndpoint, b.UnknownOutputEndpoint);
        NoMulticastPendingQueueBufferSpace.Init(a.NoMulticastPendingQueueBufferSpace, b.NoMulticastPendingQueueBufferSpace);
        OutgoingDeviceNoBufferSpace.Init(a.OutgoingDeviceNoBufferSpace, b.OutgoingDeviceNoBufferSpace);
        Errors.Init(a.Errors, b.Errors);
        OutgoingDeviceClosedForSend.Init(a.OutgoingDeviceClosedForSend, b.OutgoingDeviceClosedForSend);
    }
}

/// <summary>IP stats kept per endpoint and per stack (ip.MultiCounterIPStats).</summary>
public struct MultiCounterIPStats
{
    public MultiCounterStat PacketsReceived;
    public MultiCounterStat ValidPacketsReceived;
    public MultiCounterStat DisabledPacketsReceived;
    public MultiCounterStat InvalidDestinationAddressesReceived;
    public MultiCounterStat InvalidSourceAddressesReceived;
    public MultiCounterStat PacketsDelivered;
    public MultiCounterStat PacketsSent;
    public MultiCounterStat OutgoingPacketErrors;
    public MultiCounterStat MalformedPacketsReceived;
    public MultiCounterStat MalformedFragmentsReceived;
    public MultiCounterStat IPTablesPreroutingDropped;
    public MultiCounterStat IPTablesInputDropped;
    public MultiCounterStat IPTablesForwardDropped;
    public MultiCounterStat IPTablesOutputDropped;
    public MultiCounterStat IPTablesPostroutingDropped;
    public MultiCounterStat OptionTimestampReceived;
    public MultiCounterStat OptionRecordRouteReceived;
    public MultiCounterStat OptionRouterAlertReceived;
    public MultiCounterStat OptionUnknownReceived;
    public MultiCounterIPForwardingStats Forwarding;

    public void Init(in IPStats a, in IPStats b)
    {
        PacketsReceived.Init(a.PacketsReceived, b.PacketsReceived);
        ValidPacketsReceived.Init(a.ValidPacketsReceived, b.ValidPacketsReceived);
        DisabledPacketsReceived.Init(a.DisabledPacketsReceived, b.DisabledPacketsReceived);
        InvalidDestinationAddressesReceived.Init(a.InvalidDestinationAddressesReceived, b.InvalidDestinationAddressesReceived);
        InvalidSourceAddressesReceived.Init(a.InvalidSourceAddressesReceived, b.InvalidSourceAddressesReceived);
        PacketsDelivered.Init(a.PacketsDelivered, b.PacketsDelivered);
        PacketsSent.Init(a.PacketsSent, b.PacketsSent);
        OutgoingPacketErrors.Init(a.OutgoingPacketErrors, b.OutgoingPacketErrors);
        MalformedPacketsReceived.Init(a.MalformedPacketsReceived, b.MalformedPacketsReceived);
        MalformedFragmentsReceived.Init(a.MalformedFragmentsReceived, b.MalformedFragmentsReceived);
        IPTablesPreroutingDropped.Init(a.IPTablesPreroutingDropped, b.IPTablesPreroutingDropped);
        IPTablesInputDropped.Init(a.IPTablesInputDropped, b.IPTablesInputDropped);
        IPTablesForwardDropped.Init(a.IPTablesForwardDropped, b.IPTablesForwardDropped);
        IPTablesOutputDropped.Init(a.IPTablesOutputDropped, b.IPTablesOutputDropped);
        IPTablesPostroutingDropped.Init(a.IPTablesPostroutingDropped, b.IPTablesPostroutingDropped);
        OptionTimestampReceived.Init(a.OptionTimestampReceived, b.OptionTimestampReceived);
        OptionRecordRouteReceived.Init(a.OptionRecordRouteReceived, b.OptionRecordRouteReceived);
        OptionRouterAlertReceived.Init(a.OptionRouterAlertReceived, b.OptionRouterAlertReceived);
        OptionUnknownReceived.Init(a.OptionUnknownReceived, b.OptionUnknownReceived);
        Forwarding.Init(a.Forwarding, b.Forwarding);
    }
}
