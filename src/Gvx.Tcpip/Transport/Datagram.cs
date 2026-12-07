// Port of pkg/tcpip/transport/datagram.go and transport.go.

namespace Gvx.Tcpip.Transport;

/// <summary>The state of a datagram (UDP, ICMP, raw) endpoint (transport.DatagramEndpointState).</summary>
public enum DatagramEndpointState : byte
{
    /// <summary>The endpoint is newly created.</summary>
    DatagramEndpointStateInitial = 1,

    /// <summary>The endpoint is bound.</summary>
    DatagramEndpointStateBound,

    /// <summary>The endpoint is connected.</summary>
    DatagramEndpointStateConnected,

    /// <summary>The endpoint is closed.</summary>
    DatagramEndpointStateClosed,
}

/// <summary>Go String for <see cref="DatagramEndpointState"/>.</summary>
public static class DatagramEndpointStateExtensions
{
    /// <summary>The Go name. Throws (Go panics) for values without a name.</summary>
    public static string String(this DatagramEndpointState s) => s switch
    {
        DatagramEndpointState.DatagramEndpointStateInitial => "INITIAL",
        DatagramEndpointState.DatagramEndpointStateBound => "BOUND",
        DatagramEndpointState.DatagramEndpointStateConnected => "CONNECTED",
        DatagramEndpointState.DatagramEndpointStateClosed => "CLOSED",
        _ => throw new InvalidOperationException($"unhandled transport.DatagramEndpointState variant = {(byte)s}"),
    };
}
