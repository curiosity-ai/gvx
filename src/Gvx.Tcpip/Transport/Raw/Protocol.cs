// Port of pkg/tcpip/transport/raw/protocol.go and the exported NewEndpoint of
// endpoint.go.
//
// EndpointFactory.NewPacketEndpoint returns ErrNotSupported until
// pkg/tcpip/transport/packet is ported.

using Gvx.Tcpip.Stack;
using Gvx.Waiter;
using StackT = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Tcpip.Transport.Raw;

/// <summary>The package-level functions of pkg/tcpip/transport/raw.</summary>
public static class Raw
{
    /// <summary>Returns a raw endpoint associated with transProto (NewEndpoint).</summary>
    public static Error? NewEndpoint(StackT stack, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, out IEndpoint? ep) =>
        Endpoint.NewEndpoint(stack, netProto, transProto, waiterQueue, associated: true, out ep);
}

/// <summary>Builds raw and packet endpoints (raw.EndpointFactory).</summary>
public sealed class EndpointFactory : IRawFactory
{
    /// <summary>Creates a write-only endpoint for header-included packets (NewUnassociatedEndpoint).</summary>
    public Error? NewUnassociatedEndpoint(StackT stack, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, out IEndpoint? ep) =>
        Endpoint.NewEndpoint(stack, netProto, transProto, waiterQueue, associated: false, out ep);

    /// <summary>Creates a packet socket (NewPacketEndpoint). Pending the port of transport/packet.</summary>
    public Error? NewPacketEndpoint(StackT stack, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotSupported.Instance;
    }
}

/// <summary>Builds endpoints that can be created but not used (raw.CreateOnlyFactory).</summary>
public sealed class CreateOnlyFactory : IRawFactory
{
    /// <summary>Returns a no-op endpoint (NewUnassociatedEndpoint).</summary>
    public Error? NewUnassociatedEndpoint(StackT stack, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, out IEndpoint? ep)
    {
        ep = Internal.Noop.Noop.New(stack);
        return null;
    }

    /// <summary>Not implemented, because nothing needs it (NewPacketEndpoint).</summary>
    public Error? NewPacketEndpoint(StackT stack, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue, out IEndpoint? ep)
    {
        ep = null;
        return ErrNotPermitted.Instance;
    }
}
