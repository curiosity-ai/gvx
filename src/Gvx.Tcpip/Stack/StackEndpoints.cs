// Port of the endpoint constructors of pkg/tcpip/stack/stack.go (NewEndpoint,
// NewRawEndpoint, NewPacketEndpoint) and the RawFactory interface of
// registration.go.

using Gvx.Time;
using Gvx.Waiter;

namespace Gvx.Tcpip.Stack;

/// <summary>Produces endpoints for writing raw packets (stack.RawFactory).</summary>
public interface IRawFactory
{
    /// <summary>
    /// Produces endpoints for writing packets not associated with a transport
    /// protocol. They write arbitrary packets that include the network header.
    /// </summary>
    Error? NewUnassociatedEndpoint(Stack stack, NetworkProtocolNumber netProto, TransportProtocolNumber transProto, Queue waiterQueue, out IEndpoint? ep);

    /// <summary>
    /// Produces endpoints that read and write packets with network and, unless
    /// cooked, link layer headers.
    /// </summary>
    Error? NewPacketEndpoint(Stack stack, bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue, out IEndpoint? ep);
}

public sealed partial class Stack
{
    private static readonly Gvx.ILogger NetRawMissingLogger = Gvx.Log.BasicRateLimitedLogger(Duration.Minute.Nanoseconds());

    internal readonly IRawFactory? _rawFactory;

    /// <summary>Creates a transport endpoint of the given protocols (NewEndpoint).</summary>
    public Error? NewEndpoint(TransportProtocolNumber transport, NetworkProtocolNumber network, Queue waiterQueue, out IEndpoint? ep)
    {
        if (!TransportProtocols.TryGetValue(transport, out TransportProtocolState? t))
        {
            ep = null;
            return ErrUnknownProtocol.Instance;
        }
        return t.Proto.NewEndpoint(network, waiterQueue, out ep);
    }

    /// <summary>
    /// Creates a raw endpoint of the given protocol. Raw endpoints receive all
    /// traffic of the protocol regardless of address (NewRawEndpoint).
    /// </summary>
    public Error? NewRawEndpoint(TransportProtocolNumber transport, NetworkProtocolNumber network, Queue waiterQueue, bool associated, out IEndpoint? ep)
    {
        if (_rawFactory is null)
        {
            NetRawMissingLogger.Infof($"A process tried to create a raw socket, but --net-raw was not specified. Should runsc be run with --net-raw?");
            ep = null;
            return ErrNotPermitted.Instance;
        }

        if (!associated)
        {
            return _rawFactory.NewUnassociatedEndpoint(this, network, transport, waiterQueue, out ep);
        }

        if (!TransportProtocols.TryGetValue(transport, out TransportProtocolState? t))
        {
            ep = null;
            return ErrUnknownProtocol.Instance;
        }
        return t.Proto.NewRawEndpoint(network, waiterQueue, out ep);
    }

    /// <summary>Creates a packet endpoint for netProto (NewPacketEndpoint).</summary>
    public Error? NewPacketEndpoint(bool cooked, NetworkProtocolNumber netProto, Queue waiterQueue, out IEndpoint? ep)
    {
        if (_rawFactory is null)
        {
            ep = null;
            return ErrNotPermitted.Instance;
        }
        return _rawFactory.NewPacketEndpoint(this, cooked, netProto, waiterQueue, out ep);
    }
}
