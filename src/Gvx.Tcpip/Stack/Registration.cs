// Port of pkg/tcpip/stack/registration.go: the contracts between the stack,
// link endpoints, network protocols, and transport protocols.
//
// Pending: packet mmap endpoints. RawFactory lives in StackEndpoints.cs.

using Gvx.Tcpip.Header;
using Gvx.Time;
using Gvx.Waiter;

namespace Gvx.Tcpip.Stack;

/// <summary>Identifies a network endpoint (stack.NetworkEndpointID).</summary>
public readonly record struct NetworkEndpointID(Address LocalAddress);

/// <summary>Identifies a transport endpoint by its 4-tuple (stack.TransportEndpointID).</summary>
public readonly record struct TransportEndpointID(ushort LocalPort, Address LocalAddress, ushort RemotePort, Address RemoteAddress);

/// <summary>The kind of an error delivered to a transport endpoint (stack.TransportErrorKind).</summary>
public enum TransportErrorKind : long
{
    PacketTooBigTransportError,
    DestinationHostUnreachableTransportError,
    DestinationPortUnreachableTransportError,
    DestinationNetworkUnreachableTransportError,
    DestinationProtoUnreachableTransportError,
    SourceRouteFailedTransportError,
    SourceHostIsolatedTransportError,
    DestinationHostDownTransportError,
}

/// <summary>An error delivered to a transport endpoint (stack.TransportError).</summary>
public interface ITransportError : ISockErrorCause
{
    TransportErrorKind Kind();
}

/// <summary>A transport endpoint that receives demultiplexed packets (stack.TransportEndpoint).</summary>
public interface ITransportEndpoint
{
    /// <summary>Handles a packet addressed to this endpoint. The stack keeps its reference.</summary>
    void HandlePacket(TransportEndpointID id, PacketBuffer pkt);

    /// <summary>Handles an error for a packet this endpoint sent.</summary>
    void HandleError(ITransportError err, PacketBuffer pkt);

    /// <summary>Closes the endpoint quickly.</summary>
    void Abort();

    /// <summary>Waits for the endpoint's goroutines to finish.</summary>
    void Wait();
}

/// <summary>A raw transport endpoint (stack.RawTransportEndpoint).</summary>
public interface IRawTransportEndpoint
{
    void HandlePacket(PacketBuffer pkt);
}

/// <summary>A packet socket endpoint (stack.PacketEndpoint).</summary>
public interface IPacketEndpoint
{
    void HandlePacket(NICID nicID, NetworkProtocolNumber netProto, PacketBuffer pkt);
}

/// <summary>What a transport protocol did with a packet for no endpoint (stack.UnknownDestinationPacketDisposition).</summary>
public enum UnknownDestinationPacketDisposition : long
{
    UnknownDestinationPacketMalformed,
    UnknownDestinationPacketUnhandled,
    UnknownDestinationPacketHandled,
}

/// <summary>A transport protocol (stack.TransportProtocol).</summary>
public interface ITransportProtocol
{
    TransportProtocolNumber Number();

    Error? NewEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep);

    Error? NewRawEndpoint(NetworkProtocolNumber netProto, Queue waitQueue, out IEndpoint? ep);

    /// <summary>The ports of a transport header in b.</summary>
    Error? ParsePorts(ReadOnlySpan<byte> b, out ushort src, out ushort dst);

    UnknownDestinationPacketDisposition HandleUnknownDestinationPacket(TransportEndpointID id, PacketBuffer pkt);

    Error? SetOption(ISettableTransportProtocolOption option);

    Error? Option(IGettableTransportProtocolOption option);

    void Close();

    void Wait();

    void Pause();

    void Resume();

    void Restore();

    /// <summary>Sets the transport header of pkt. Returns false if it is malformed.</summary>
    bool Parse(PacketBuffer pkt);
}

/// <summary>The result of delivering a transport packet (stack.TransportPacketDisposition).</summary>
public enum TransportPacketDisposition : long
{
    TransportPacketHandled,
    TransportPacketProtocolUnreachable,
    TransportPacketDestinationPortUnreachable,
}

/// <summary>Delivers packets from network endpoints to transport endpoints (stack.TransportDispatcher).</summary>
public interface ITransportDispatcher
{
    TransportPacketDisposition DeliverTransportPacket(TransportProtocolNumber protocol, PacketBuffer pkt);

    void DeliverTransportError(Address local, Address remote, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, ITransportError err, PacketBuffer pkt);

    void DeliverRawPacket(TransportProtocolNumber protocol, PacketBuffer pkt);
}

/// <summary>A transport dispatcher that reports default handler delivery (stack.TransportDispatcherWithDefaultHandlerResult).</summary>
public interface ITransportDispatcherWithDefaultHandlerResult : ITransportDispatcher
{
    /// <summary>Delivers pkt; handledByDefault is true when the per-stack default handler took it.</summary>
    TransportPacketDisposition DeliverTransportPacketWithDefaultHandlerResult(TransportProtocolNumber protocol, PacketBuffer pkt, out bool handledByDefault);
}

/// <summary>
/// A transport protocol that takes packets through QueuePacket instead of the
/// endpoint's HandlePacket (stack.queuedTransportProtocol).
/// </summary>
public interface IQueuedTransportProtocol
{
    void QueuePacket(ITransportEndpoint ep, TransportEndpointID id, PacketBuffer pkt);
}

/// <summary>A protocol that reports its send buffer limits (stack.SendBufSizeProto).</summary>
public interface ISendBufSizeProto
{
    (long Min, long Default, long Max) SendBufferSize();
}

/// <summary>Parameters of an outgoing network header (stack.NetworkHeaderParams).</summary>
public struct NetworkHeaderParams
{
    public TransportProtocolNumber Protocol;
    public byte TTL;
    public byte TOS;
    public bool DF;
    public ushort ExperimentOptionValue;
}

/// <summary>An endpoint that can join multicast groups (stack.GroupAddressableEndpoint).</summary>
public interface IGroupAddressableEndpoint
{
    Error? JoinGroup(Address group);

    Error? LeaveGroup(Address group);

    bool IsInGroup(Address group);
}

/// <summary>When an address may be a primary address (stack.PrimaryEndpointBehavior).</summary>
public enum PrimaryEndpointBehavior : long
{
    CanBePrimaryEndpoint,
    FirstPrimaryEndpoint,
    NeverPrimaryEndpoint,
}

/// <summary>How an address was configured (stack.AddressConfigType).</summary>
public enum AddressConfigType : long
{
    AddressConfigStatic,
    AddressConfigSlaac,
}

/// <summary>Address lifetimes (stack.AddressLifetimes).</summary>
public readonly record struct AddressLifetimes(bool Deprecated, MonotonicTime PreferredUntil, MonotonicTime ValidUntil);

/// <summary>Properties of a new address (stack.AddressProperties).</summary>
public struct AddressProperties
{
    public PrimaryEndpointBehavior PEB;
    public AddressConfigType ConfigType;
    public AddressLifetimes Lifetimes;
    public bool Temporary;
    public IAddressDispatcher? Disp;
}

/// <summary>An address of an endpoint (stack.AddressInfo).</summary>
public readonly record struct AddressInfo(AddressWithPrefix AddressWithPrefix, bool Permanent);

/// <summary>An address with its protocol (stack.ProtocolAddressInfo).</summary>
public readonly record struct ProtocolAddressInfo(NetworkProtocolNumber Protocol, AddressWithPrefix AddressWithPrefix, bool Permanent);

/// <summary>The assignment state of an address (stack.AddressAssignmentState).</summary>
public enum AddressAssignmentState : long
{
    AddressDisabled = 1,
    AddressTentative,
    AddressAssigned,
}

/// <summary>Why an address was removed (stack.AddressRemovalReason).</summary>
public enum AddressRemovalReason : long
{
    AddressRemovalManualAction = 1,
    AddressRemovalInterfaceRemoved,
    AddressRemovalDADFailed,
    AddressRemovalInvalidated,
}

/// <summary>The kind of an address endpoint (stack.AddressKind).</summary>
public enum AddressKind : long
{
    PermanentTentative,
    Permanent,
    PermanentExpired,
    Temporary,
}

/// <summary>Go String methods and predicates of the registration enums.</summary>
public static class RegistrationExtensions
{
    public static string String(this PrimaryEndpointBehavior peb) => peb switch
    {
        PrimaryEndpointBehavior.CanBePrimaryEndpoint => "CanBePrimaryEndpoint",
        PrimaryEndpointBehavior.FirstPrimaryEndpoint => "FirstPrimaryEndpoint",
        PrimaryEndpointBehavior.NeverPrimaryEndpoint => "NeverPrimaryEndpoint",
        _ => throw new InvalidOperationException($"unknown primary endpoint behavior: {(long)peb}"),
    };

    public static string String(this AddressAssignmentState state) => state switch
    {
        AddressAssignmentState.AddressDisabled => "Disabled",
        AddressAssignmentState.AddressTentative => "Tentative",
        AddressAssignmentState.AddressAssigned => "Assigned",
        _ => throw new InvalidOperationException($"unknown address assignment state: {(long)state}"),
    };

    public static string String(this AddressRemovalReason reason) => reason switch
    {
        AddressRemovalReason.AddressRemovalManualAction => "ManualAction",
        AddressRemovalReason.AddressRemovalInterfaceRemoved => "InterfaceRemoved",
        AddressRemovalReason.AddressRemovalDADFailed => "DADFailed",
        AddressRemovalReason.AddressRemovalInvalidated => "Invalidated",
        _ => throw new InvalidOperationException($"unknown address removal reason: {(long)reason}"),
    };

    /// <summary>Reports whether the kind is permanent. Throws (Go panics) on unknown kinds.</summary>
    public static bool IsPermanent(this AddressKind k) => k switch
    {
        AddressKind.Permanent or AddressKind.PermanentTentative => true,
        AddressKind.Temporary or AddressKind.PermanentExpired => false,
        _ => throw new InvalidOperationException($"unrecognized address kind = {(long)k}"),
    };
}

/// <summary>Receives address state changes (stack.AddressDispatcher).</summary>
public interface IAddressDispatcher
{
    void OnChanged(AddressLifetimes lifetimes, AddressAssignmentState state);

    void OnRemoved(AddressRemovalReason reason);
}

/// <summary>An address that can be used as a route's local address (stack.AssignableAddressEndpoint).</summary>
public interface IAssignableAddressEndpoint
{
    AddressWithPrefix AddressWithPrefix();

    Subnet Subnet();

    bool IsAssigned(bool allowExpired);

    bool TryIncRef();

    void DecRef();
}

/// <summary>An address added to an addressable endpoint (stack.AddressEndpoint).</summary>
public interface IAddressEndpoint : IAssignableAddressEndpoint
{
    AddressKind GetKind();

    void SetKind(AddressKind kind);

    AddressConfigType ConfigType();

    bool Deprecated();

    void SetDeprecated(bool d);

    AddressLifetimes Lifetimes();

    void SetLifetimes(AddressLifetimes lifetimes);

    bool Temporary();

    void RegisterDispatcher(IAddressDispatcher? disp);
}

/// <summary>An endpoint with addresses (stack.AddressableEndpoint).</summary>
public interface IAddressableEndpoint
{
    Error? AddAndAcquirePermanentAddress(AddressWithPrefix addr, AddressProperties properties, out IAddressEndpoint? ep);

    Error? RemovePermanentAddress(Address addr);

    Error? SetLifetimes(Address addr, AddressLifetimes lifetimes);

    AddressWithPrefix MainAddress();

    IAddressEndpoint? AcquireAssignedAddress(Address localAddr, bool allowTemp, PrimaryEndpointBehavior tempPEB, bool readOnly);

    IAddressEndpoint? AcquireOutgoingPrimaryAddress(Address remoteAddr, Address srcHint, bool allowExpired);

    List<AddressWithPrefix> PrimaryAddresses();

    List<AddressWithPrefix> PermanentAddresses();

    List<AddressInfo> AddressInfos();
}

/// <summary>A NIC as seen by its network endpoints (stack.NetworkInterface).</summary>
public interface INetworkInterface : INetworkLinkEndpoint
{
    NICID ID();

    bool IsLoopback();

    string Name();

    bool Enabled();

    bool Promiscuous();

    bool Spoofing();

    bool AllowExternalIPv4LoopbackTraffic();

    Error? PrimaryAddress(NetworkProtocolNumber proto, out AddressWithPrefix addr);

    bool CheckLocalAddress(NetworkProtocolNumber proto, Address addr);

    Error? WritePacketToRemote(LinkAddress remote, PacketBuffer pkt);

    Error? WritePacket(Route r, PacketBuffer pkt);

    Error? HandleNeighborProbe(NetworkProtocolNumber proto, Address addr, LinkAddress linkAddr);

    Error? HandleNeighborConfirmation(NetworkProtocolNumber proto, Address addr, LinkAddress linkAddr, ReachabilityConfirmationFlags flags);
}

/// <summary>A network endpoint that needs to hear about failed link resolution (stack.LinkResolvableNetworkEndpoint).</summary>
public interface ILinkResolvableNetworkEndpoint
{
    void HandleLinkResolutionFailure(PacketBuffer pkt);
}

/// <summary>Marker for network endpoint stats (stack.NetworkEndpointStats).</summary>
public interface INetworkEndpointStats
{
    void IsNetworkEndpointStats();
}

/// <summary>A network endpoint bound to one NIC (stack.NetworkEndpoint).</summary>
public interface INetworkEndpoint
{
    Error? Enable();

    bool Enabled();

    void Disable();

    byte DefaultTTL();

    uint MTU();

    uint EndpointHeaderSize();

    ushort MaxHeaderLength();

    Error? WritePacket(Route r, NetworkHeaderParams parameters, PacketBuffer pkt);

    Error? WriteHeaderIncludedPacket(Route r, PacketBuffer pkt);

    /// <summary>Handles an incoming packet. The caller keeps its reference.</summary>
    void HandlePacket(PacketBuffer pkt);

    void Close();

    NetworkProtocolNumber NetworkProtocolNumber();

    INetworkEndpointStats Stats();
}

/// <summary>A network endpoint that restores state after a checkpoint load (stack.RestorableNetworkEndpoint).</summary>
public interface IRestorableNetworkEndpoint
{
    void Restore();
}

/// <summary>Network endpoint stats that track IP statistics (stack.IPNetworkEndpointStats).</summary>
public interface IIPNetworkEndpointStats : INetworkEndpointStats
{
    IPStats IPStats();
}

/// <summary>A network endpoint that can forward (stack.ForwardingNetworkEndpoint).</summary>
public interface IForwardingNetworkEndpoint
{
    bool Forwarding();

    bool SetForwarding(bool v);
}

/// <summary>A network endpoint that can forward multicast packets (stack.MulticastForwardingNetworkEndpoint).</summary>
public interface IMulticastForwardingNetworkEndpoint : IForwardingNetworkEndpoint
{
    bool MulticastForwarding();

    bool SetMulticastForwarding(bool v);
}

/// <summary>A network protocol (stack.NetworkProtocol).</summary>
public interface INetworkProtocol
{
    NetworkProtocolNumber Number();

    /// <summary>The source and destination addresses of a network header in b.</summary>
    (Address Src, Address Dst) ParseAddresses(ReadOnlySpan<byte> b);

    /// <summary>A network endpoint on nic that delivers to dispatcher.</summary>
    INetworkEndpoint NewEndpoint(INetworkInterface nic, ITransportDispatcher dispatcher);

    Error? SetOption(ISettableNetworkProtocolOption option);

    Error? Option(IGettableNetworkProtocolOption option);

    void Close();

    void Wait();

    /// <summary>Sets the network header of pkt and returns the transport protocol.</summary>
    bool Parse(PacketBuffer pkt, out TransportProtocolNumber proto, out bool hasTransportHdr);
}

/// <summary>Receives packets from a link endpoint (stack.NetworkDispatcher).</summary>
public interface INetworkDispatcher
{
    /// <summary>Delivers a packet to the network layer. The caller keeps its reference.</summary>
    void DeliverNetworkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt);

    /// <summary>Delivers a packet to link-level (packet socket) endpoints.</summary>
    void DeliverLinkPacket(NetworkProtocolNumber protocol, PacketBuffer pkt);
}

/// <summary>Capabilities of a link endpoint (stack.LinkEndpointCapabilities).</summary>
[Flags]
public enum LinkEndpointCapabilities : ulong
{
    CapabilityNone = 0,
    CapabilityTXChecksumOffload = 1 << 1,
    CapabilityRXChecksumOffload = 1 << 2,
    CapabilityResolutionRequired = 1 << 3,
    CapabilitySaveRestore = 1 << 4,
    CapabilityLoopback = 1 << 5,
}

/// <summary>Writes packets to a link (stack.LinkWriter).</summary>
public interface ILinkWriter
{
    /// <summary>Writes the packets and returns how many were written. The list keeps its references.</summary>
    Error? WritePackets(PacketBufferList pkts, out long n);
}

/// <summary>The link-side contract of a link endpoint (stack.NetworkLinkEndpoint).</summary>
public interface INetworkLinkEndpoint
{
    uint MTU();

    void SetMTU(uint mtu);

    ushort MaxHeaderLength();

    LinkAddress LinkAddress();

    void SetLinkAddress(LinkAddress addr);

    LinkEndpointCapabilities Capabilities();

    void Attach(INetworkDispatcher? dispatcher);

    bool IsAttached();

    void Wait();

    ARPHardwareType ARPHardwareType();

    void AddHeader(PacketBuffer pkt);

    bool ParseHeader(PacketBuffer pkt);

    void Close();

    void SetOnCloseAction(Action? action);
}

/// <summary>A link endpoint (stack.LinkEndpoint).</summary>
public interface ILinkEndpoint : INetworkLinkEndpoint, ILinkWriter;

/// <summary>A queueing discipline in front of a link endpoint (stack.QueueingDiscipline).</summary>
public interface IQueueingDiscipline
{
    Error? WritePacket(PacketBuffer pkt);

    void Close();
}

/// <summary>Resolves link addresses for a network protocol (stack.LinkAddressResolver).</summary>
public interface ILinkAddressResolver
{
    Error? LinkAddressRequest(Address targetAddr, Address localAddr, LinkAddress remoteLinkAddr);

    bool ResolveStaticAddress(Address addr, out LinkAddress linkAddr);

    NetworkProtocolNumber LinkAddressProtocol();
}

/// <summary>Duplicate address detection settings (stack.DADConfigurations).</summary>
public struct DADConfigurations
{
    public byte DupAddrDetectTransmits;
    public Duration RetransmitTimer;

    /// <summary>The defaults: one probe, one second apart.</summary>
    public static DADConfigurations DefaultDADConfigurations() => new()
    {
        DupAddrDetectTransmits = 1,
        RetransmitTimer = NUDConfigurations.DefaultRetransmitTimer,
    };

    /// <summary>Replaces an invalid retransmit timer with the default.</summary>
    public void Validate()
    {
        if (RetransmitTimer < NUDConfigurations.MinimumRetransmitTimer)
        {
            RetransmitTimer = NUDConfigurations.DefaultRetransmitTimer;
        }
    }
}

/// <summary>The result of duplicate address detection (stack.DADResult).</summary>
public abstract class DADResult
{
    private protected DADResult()
    {
    }
}

/// <summary>DAD found no duplicate (stack.DADSucceeded).</summary>
public sealed class DADSucceeded : DADResult
{
    public static readonly DADSucceeded Instance = new();
}

/// <summary>DAD hit an error (stack.DADError).</summary>
public sealed class DADError(Error err) : DADResult
{
    public readonly Error Err = err;
}

/// <summary>DAD was aborted (stack.DADAborted).</summary>
public sealed class DADAborted : DADResult
{
    public static readonly DADAborted Instance = new();
}

/// <summary>DAD found a duplicate address (stack.DADDupAddrDetected).</summary>
public sealed class DADDupAddrDetected(LinkAddress holderLinkAddress) : DADResult
{
    /// <summary>The link address of the node that holds the address.</summary>
    public readonly LinkAddress HolderLinkAddress = holderLinkAddress;
}

/// <summary>Called when duplicate address detection completes (stack.DADCompletionHandler).</summary>
public delegate void DADCompletionHandler(DADResult result);

/// <summary>A network endpoint that detects duplicate addresses (stack.DuplicateAddressDetector).</summary>
public interface IDuplicateAddressDetector
{
    /// <summary>Starts DAD for addr if not running; h runs when it completes.</summary>
    DADCheckAddressDisposition CheckDuplicateAddress(Address addr, DADCompletionHandler h);

    /// <summary>Sets the DAD configurations.</summary>
    void SetDADConfigurations(DADConfigurations c);

    /// <summary>The network protocol of the detector.</summary>
    NetworkProtocolNumber DuplicateAddressProtocol();
}

/// <summary>The outcome of starting duplicate address detection (stack.DADCheckAddressDisposition).</summary>
public enum DADCheckAddressDisposition : long
{
    DADDisabled = 1,
    DADStarting,
    DADAlreadyRunning,
}

/// <summary>The key of a multicast route (stack.UnicastSourceAndMulticastDestination).</summary>
public readonly record struct UnicastSourceAndMulticastDestination(Address Source, Address Destination);

/// <summary>An interface a multicast route forwards to (stack.MulticastRouteOutgoingInterface).</summary>
public readonly record struct MulticastRouteOutgoingInterface(NICID ID, byte MinTTL);

/// <summary>A multicast route (stack.MulticastRoute).</summary>
public struct MulticastRoute
{
    /// <summary>The interface packets must arrive on.</summary>
    public NICID ExpectedInputInterface;

    /// <summary>The interfaces packets go out of.</summary>
    public MulticastRouteOutgoingInterface[] OutgoingInterfaces;
}

/// <summary>A network protocol that supports multicast forwarding (stack.MulticastForwardingNetworkProtocol).</summary>
public interface IMulticastForwardingNetworkProtocol : INetworkProtocol
{
    Error? AddMulticastRoute(UnicastSourceAndMulticastDestination addresses, MulticastRoute route);

    Error? RemoveMulticastRoute(UnicastSourceAndMulticastDestination addresses);

    Error? MulticastRouteLastUsedTime(UnicastSourceAndMulticastDestination addresses, out MonotonicTime t);

    /// <summary>Enables forwarding; alreadyEnabled reports a previous enable.</summary>
    Error? EnableMulticastForwarding(IMulticastForwardingEventDispatcher? disp, out bool alreadyEnabled);

    void DisableMulticastForwarding();
}

/// <summary>The packet that triggered a multicast forwarding event (stack.MulticastPacketContext).</summary>
public readonly record struct MulticastPacketContext(UnicastSourceAndMulticastDestination SourceAndDestination, NICID InputInterface);

/// <summary>Receives multicast forwarding events (stack.MulticastForwardingEventDispatcher).</summary>
public interface IMulticastForwardingEventDispatcher
{
    void OnMissingRoute(MulticastPacketContext context);

    void OnUnexpectedInputInterface(MulticastPacketContext context, NICID expectedInputInterface);
}
