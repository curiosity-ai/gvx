// Port of pkg/tcpip/network/internal/ip/errors.go.

namespace Gvx.Tcpip.Network.Internal.Ip;

/// <summary>An error from packet forwarding (ip.ForwardingError).</summary>
public abstract class ForwardingError
{
    private protected ForwardingError()
    {
    }
}

/// <summary>ip.ErrTTLExceeded.</summary>
public sealed class ErrTTLExceeded : ForwardingError
{
    public static readonly ErrTTLExceeded Instance = new();

    private ErrTTLExceeded()
    {
    }

    public override string ToString() => "ttl exceeded";
}

/// <summary>ip.ErrOutgoingDeviceNoBufferSpace.</summary>
public sealed class ErrOutgoingDeviceNoBufferSpace : ForwardingError
{
    public static readonly ErrOutgoingDeviceNoBufferSpace Instance = new();

    private ErrOutgoingDeviceNoBufferSpace()
    {
    }

    public override string ToString() => "no device buffer space";
}

/// <summary>ip.ErrParameterProblem.</summary>
public sealed class ErrParameterProblem : ForwardingError
{
    public static readonly ErrParameterProblem Instance = new();

    private ErrParameterProblem()
    {
    }

    public override string ToString() => "parameter problem";
}

/// <summary>ip.ErrInitializingSourceAddress.</summary>
public sealed class ErrInitializingSourceAddress : ForwardingError
{
    public static readonly ErrInitializingSourceAddress Instance = new();

    private ErrInitializingSourceAddress()
    {
    }

    public override string ToString() => "initializing source address";
}

/// <summary>ip.ErrLinkLocalSourceAddress.</summary>
public sealed class ErrLinkLocalSourceAddress : ForwardingError
{
    public static readonly ErrLinkLocalSourceAddress Instance = new();

    private ErrLinkLocalSourceAddress()
    {
    }

    public override string ToString() => "link local source address";
}

/// <summary>ip.ErrLinkLocalDestinationAddress.</summary>
public sealed class ErrLinkLocalDestinationAddress : ForwardingError
{
    public static readonly ErrLinkLocalDestinationAddress Instance = new();

    private ErrLinkLocalDestinationAddress()
    {
    }

    public override string ToString() => "link local destination address";
}

/// <summary>ip.ErrHostUnreachable.</summary>
public sealed class ErrHostUnreachable : ForwardingError
{
    public static readonly ErrHostUnreachable Instance = new();

    private ErrHostUnreachable()
    {
    }

    public override string ToString() => "no route to host";
}

/// <summary>ip.ErrMessageTooLong.</summary>
public sealed class ErrMessageTooLong : ForwardingError
{
    public static readonly ErrMessageTooLong Instance = new();

    private ErrMessageTooLong()
    {
    }

    public override string ToString() => "message too long";
}

/// <summary>ip.ErrNoMulticastPendingQueueBufferSpace.</summary>
public sealed class ErrNoMulticastPendingQueueBufferSpace : ForwardingError
{
    public static readonly ErrNoMulticastPendingQueueBufferSpace Instance = new();

    private ErrNoMulticastPendingQueueBufferSpace()
    {
    }

    public override string ToString() => "no buffer space";
}

/// <summary>ip.ErrUnexpectedMulticastInputInterface.</summary>
public sealed class ErrUnexpectedMulticastInputInterface : ForwardingError
{
    public static readonly ErrUnexpectedMulticastInputInterface Instance = new();

    private ErrUnexpectedMulticastInputInterface()
    {
    }

    public override string ToString() => "unexpected input interface";
}

/// <summary>ip.ErrUnknownOutputEndpoint.</summary>
public sealed class ErrUnknownOutputEndpoint : ForwardingError
{
    public static readonly ErrUnknownOutputEndpoint Instance = new();

    private ErrUnknownOutputEndpoint()
    {
    }

    public override string ToString() => "unknown endpoint";
}

/// <summary>Any other tcpip error (ip.ErrOther).</summary>
public sealed class ErrOther(Error err) : ForwardingError
{
    public readonly Error Err = err;

    public override string ToString() => $"other tcpip error: {Err}";
}
