// Port of pkg/tcpip/errors.go, the error types of pkg/tcpip/route_xplat.go,
// and TranslateErrno from pkg/tcpip/errors_linux.go.
//
// Go returns pointers to zero-size structs (&tcpip.ErrWouldBlock{}), which do
// not allocate, and callers type-switch on them. Each C# error is a sealed
// class with one shared Instance, so returning an error never allocates and
// callers match with `is ErrWouldBlock` or a switch on the type.
// The classes were transcribed by a script from errors.go.

using Gvx.Errors;

namespace Gvx.Tcpip;

/// <summary>An error in the netstack error space (tcpip.Error). null is the nil error.</summary>
public abstract class Error
{
    private protected Error()
    {
    }

    /// <summary>Reports whether this error is excluded from failure counts in Stats.</summary>
    public abstract bool IgnoreStats();

    /// <summary>The Go String() text.</summary>
    public abstract override string ToString();
}

/// <summary>tcpip.ErrAborted: operation aborted.</summary>
public sealed class ErrAborted : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrAborted Instance = new();

    private ErrAborted()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "operation aborted";
}

/// <summary>tcpip.ErrAddressFamilyNotSupported: address family not supported by protocol.</summary>
public sealed class ErrAddressFamilyNotSupported : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrAddressFamilyNotSupported Instance = new();

    private ErrAddressFamilyNotSupported()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "address family not supported by protocol";
}

/// <summary>tcpip.ErrAlreadyBound: endpoint already bound.</summary>
public sealed class ErrAlreadyBound : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrAlreadyBound Instance = new();

    private ErrAlreadyBound()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "endpoint already bound";
}

/// <summary>tcpip.ErrAlreadyConnected: endpoint is already connected.</summary>
public sealed class ErrAlreadyConnected : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrAlreadyConnected Instance = new();

    private ErrAlreadyConnected()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "endpoint is already connected";
}

/// <summary>tcpip.ErrAlreadyConnecting: endpoint is already connecting.</summary>
public sealed class ErrAlreadyConnecting : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrAlreadyConnecting Instance = new();

    private ErrAlreadyConnecting()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "endpoint is already connecting";
}

/// <summary>tcpip.ErrBadAddress: bad address.</summary>
public sealed class ErrBadAddress : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrBadAddress Instance = new();

    private ErrBadAddress()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "bad address";
}

/// <summary>tcpip.ErrBadBuffer: bad buffer.</summary>
public sealed class ErrBadBuffer : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrBadBuffer Instance = new();

    private ErrBadBuffer()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "bad buffer";
}

/// <summary>tcpip.ErrBadLocalAddress: bad local address.</summary>
public sealed class ErrBadLocalAddress : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrBadLocalAddress Instance = new();

    private ErrBadLocalAddress()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "bad local address";
}

/// <summary>tcpip.ErrBroadcastDisabled: broadcast socket option disabled.</summary>
public sealed class ErrBroadcastDisabled : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrBroadcastDisabled Instance = new();

    private ErrBroadcastDisabled()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "broadcast socket option disabled";
}

/// <summary>tcpip.ErrClosedForReceive: endpoint is closed for receive.</summary>
public sealed class ErrClosedForReceive : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrClosedForReceive Instance = new();

    private ErrClosedForReceive()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "endpoint is closed for receive";
}

/// <summary>tcpip.ErrClosedForSend: endpoint is closed for send.</summary>
public sealed class ErrClosedForSend : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrClosedForSend Instance = new();

    private ErrClosedForSend()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "endpoint is closed for send";
}

/// <summary>tcpip.ErrConnectStarted: connection attempt started.</summary>
public sealed class ErrConnectStarted : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrConnectStarted Instance = new();

    private ErrConnectStarted()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "connection attempt started";
}

/// <summary>tcpip.ErrConnectionAborted: connection aborted.</summary>
public sealed class ErrConnectionAborted : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrConnectionAborted Instance = new();

    private ErrConnectionAborted()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "connection aborted";
}

/// <summary>tcpip.ErrConnectionRefused: connection was refused.</summary>
public sealed class ErrConnectionRefused : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrConnectionRefused Instance = new();

    private ErrConnectionRefused()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "connection was refused";
}

/// <summary>tcpip.ErrConnectionReset: connection reset by peer.</summary>
public sealed class ErrConnectionReset : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrConnectionReset Instance = new();

    private ErrConnectionReset()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "connection reset by peer";
}

/// <summary>tcpip.ErrDestinationRequired: destination address is required.</summary>
public sealed class ErrDestinationRequired : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrDestinationRequired Instance = new();

    private ErrDestinationRequired()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "destination address is required";
}

/// <summary>tcpip.ErrDuplicateAddress: duplicate address.</summary>
public sealed class ErrDuplicateAddress : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrDuplicateAddress Instance = new();

    private ErrDuplicateAddress()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "duplicate address";
}

/// <summary>tcpip.ErrDuplicateNICID: duplicate nic id.</summary>
public sealed class ErrDuplicateNICID : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrDuplicateNICID Instance = new();

    private ErrDuplicateNICID()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "duplicate nic id";
}

/// <summary>tcpip.ErrInvalidNICID: invalid nic id.</summary>
public sealed class ErrInvalidNICID : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrInvalidNICID Instance = new();

    private ErrInvalidNICID()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "invalid nic id";
}

/// <summary>tcpip.ErrInvalidEndpointState: endpoint is in invalid state.</summary>
public sealed class ErrInvalidEndpointState : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrInvalidEndpointState Instance = new();

    private ErrInvalidEndpointState()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "endpoint is in invalid state";
}

/// <summary>tcpip.ErrInvalidOptionValue: invalid option value specified.</summary>
public sealed class ErrInvalidOptionValue : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrInvalidOptionValue Instance = new();

    private ErrInvalidOptionValue()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "invalid option value specified";
}

/// <summary>tcpip.ErrInvalidPortRange: invalid port range.</summary>
public sealed class ErrInvalidPortRange : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrInvalidPortRange Instance = new();

    private ErrInvalidPortRange()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "invalid port range";
}

/// <summary>tcpip.ErrMalformedHeader: header is malformed.</summary>
public sealed class ErrMalformedHeader : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrMalformedHeader Instance = new();

    private ErrMalformedHeader()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "header is malformed";
}

/// <summary>tcpip.ErrMessageTooLong: message too long.</summary>
public sealed class ErrMessageTooLong : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrMessageTooLong Instance = new();

    private ErrMessageTooLong()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "message too long";
}

/// <summary>tcpip.ErrNetworkUnreachable: network is unreachable.</summary>
public sealed class ErrNetworkUnreachable : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNetworkUnreachable Instance = new();

    private ErrNetworkUnreachable()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "network is unreachable";
}

/// <summary>tcpip.ErrNoBufferSpace: no buffer space available.</summary>
public sealed class ErrNoBufferSpace : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNoBufferSpace Instance = new();

    private ErrNoBufferSpace()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "no buffer space available";
}

/// <summary>tcpip.ErrNoPortAvailable: no ports are available.</summary>
public sealed class ErrNoPortAvailable : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNoPortAvailable Instance = new();

    private ErrNoPortAvailable()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "no ports are available";
}

/// <summary>tcpip.ErrHostUnreachable: no route to host.</summary>
public sealed class ErrHostUnreachable : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrHostUnreachable Instance = new();

    private ErrHostUnreachable()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "no route to host";
}

/// <summary>tcpip.ErrHostDown: host is down.</summary>
public sealed class ErrHostDown : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrHostDown Instance = new();

    private ErrHostDown()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "host is down";
}

/// <summary>tcpip.ErrNoNet: machine is not on the network.</summary>
public sealed class ErrNoNet : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNoNet Instance = new();

    private ErrNoNet()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "machine is not on the network";
}

/// <summary>tcpip.ErrNoSuchFile: no such file.</summary>
public sealed class ErrNoSuchFile : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNoSuchFile Instance = new();

    private ErrNoSuchFile()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "no such file";
}

/// <summary>tcpip.ErrNotConnected: endpoint not connected.</summary>
public sealed class ErrNotConnected : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNotConnected Instance = new();

    private ErrNotConnected()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "endpoint not connected";
}

/// <summary>tcpip.ErrNotPermitted: operation not permitted.</summary>
public sealed class ErrNotPermitted : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNotPermitted Instance = new();

    private ErrNotPermitted()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "operation not permitted";
}

/// <summary>tcpip.ErrNotSupported: operation not supported.</summary>
public sealed class ErrNotSupported : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrNotSupported Instance = new();

    private ErrNotSupported()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "operation not supported";
}

/// <summary>tcpip.ErrPortInUse: port is in use.</summary>
public sealed class ErrPortInUse : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrPortInUse Instance = new();

    private ErrPortInUse()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "port is in use";
}

/// <summary>tcpip.ErrQueueSizeNotSupported: queue size querying not supported.</summary>
public sealed class ErrQueueSizeNotSupported : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrQueueSizeNotSupported Instance = new();

    private ErrQueueSizeNotSupported()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "queue size querying not supported";
}

/// <summary>tcpip.ErrTimeout: operation timed out.</summary>
public sealed class ErrTimeout : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrTimeout Instance = new();

    private ErrTimeout()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "operation timed out";
}

/// <summary>tcpip.ErrUnknownDevice: unknown device.</summary>
public sealed class ErrUnknownDevice : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrUnknownDevice Instance = new();

    private ErrUnknownDevice()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "unknown device";
}

/// <summary>tcpip.ErrUnknownNICID: unknown nic id.</summary>
public sealed class ErrUnknownNICID : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrUnknownNICID Instance = new();

    private ErrUnknownNICID()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "unknown nic id";
}

/// <summary>tcpip.ErrUnknownProtocol: unknown protocol.</summary>
public sealed class ErrUnknownProtocol : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrUnknownProtocol Instance = new();

    private ErrUnknownProtocol()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "unknown protocol";
}

/// <summary>tcpip.ErrUnknownProtocolOption: unknown option for protocol.</summary>
public sealed class ErrUnknownProtocolOption : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrUnknownProtocolOption Instance = new();

    private ErrUnknownProtocolOption()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "unknown option for protocol";
}

/// <summary>tcpip.ErrWouldBlock: operation would block.</summary>
public sealed class ErrWouldBlock : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrWouldBlock Instance = new();

    private ErrWouldBlock()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "operation would block";
}

/// <summary>tcpip.ErrMissingRequiredFields: missing required fields.</summary>
public sealed class ErrMissingRequiredFields : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrMissingRequiredFields Instance = new();

    private ErrMissingRequiredFields()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "missing required fields";
}

/// <summary>tcpip.ErrMulticastInputCannotBeOutput: output cannot contain input.</summary>
public sealed class ErrMulticastInputCannotBeOutput : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrMulticastInputCannotBeOutput Instance = new();

    private ErrMulticastInputCannotBeOutput()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "output cannot contain input";
}

/// <summary>tcpip.ErrEndpointBusy: operation cannot be completed because the endpoint is busy.</summary>
public sealed class ErrEndpointBusy : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrEndpointBusy Instance = new();

    private ErrEndpointBusy()
    {
    }

    public override bool IgnoreStats() => true;

    public override string ToString() => "operation cannot be completed because the endpoint is busy";
}

/// <summary>tcpip.ErrRouteBlackhole: invalid argument.</summary>
public sealed class ErrRouteBlackhole : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrRouteBlackhole Instance = new();

    private ErrRouteBlackhole()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "invalid argument";
}

/// <summary>tcpip.ErrRouteProhibited: permission denied.</summary>
public sealed class ErrRouteProhibited : Error
{
    /// <summary>The shared instance.</summary>
    public static readonly ErrRouteProhibited Instance = new();

    private ErrRouteProhibited()
    {
    }

    public override bool IgnoreStats() => false;

    public override string ToString() => "permission denied";
}

/// <summary>Errno translation (errors_linux.go).</summary>
public static partial class Tcpip
{
    /// <summary>
    /// TranslateErrno: translates an errno into a tcpip Error. Unrecognized
    /// values, including zero, become ErrInvalidEndpointState (EINVAL).
    /// </summary>
    public static Error TranslateErrno(Errno e) => e switch
    {
        Errno.EEXIST => ErrDuplicateAddress.Instance,
        Errno.ENETUNREACH => ErrHostUnreachable.Instance,
        Errno.EINVAL => ErrInvalidEndpointState.Instance,
        Errno.EALREADY => ErrAlreadyConnecting.Instance,
        Errno.EISCONN => ErrAlreadyConnected.Instance,
        Errno.EADDRINUSE => ErrPortInUse.Instance,
        Errno.EADDRNOTAVAIL => ErrBadLocalAddress.Instance,
        Errno.EPIPE => ErrClosedForSend.Instance,
        Errno.EWOULDBLOCK => ErrWouldBlock.Instance,
        Errno.ECONNREFUSED => ErrConnectionRefused.Instance,
        Errno.ETIMEDOUT => ErrTimeout.Instance,
        Errno.EINPROGRESS => ErrConnectStarted.Instance,
        Errno.EDESTADDRREQ => ErrDestinationRequired.Instance,
        Errno.EOPNOTSUPP => ErrNotSupported.Instance,
        Errno.ENOTTY => ErrQueueSizeNotSupported.Instance,
        Errno.ENOTCONN => ErrNotConnected.Instance,
        Errno.ECONNRESET => ErrConnectionReset.Instance,
        Errno.ECONNABORTED => ErrConnectionAborted.Instance,
        Errno.EMSGSIZE => ErrMessageTooLong.Instance,
        Errno.ENOBUFS => ErrNoBufferSpace.Instance,
        _ => ErrInvalidEndpointState.Instance,
    };
}

/// <summary>A failed save due to unsupported networking state (tcpip.ErrSaveRejection).</summary>
public sealed class ErrSaveRejection(Exception err) : Exception("save rejected due to unsupported networking state: " + err.Message, err)
{
    /// <summary>The underlying error.</summary>
    public Exception Err { get; } = err;
}
