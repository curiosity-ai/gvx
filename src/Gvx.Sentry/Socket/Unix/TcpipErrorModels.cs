// The state model of tcpip.Error values (pkg/tcpip/errors.go and
// tcpip_state_autogen.go). Every Go error type is a pointer to an empty
// struct, which the state encoder saves as one zero-sized object per
// type; the port's errors are singletons.

using MTcpip = Gvx.Sentry.StateModel.Tcpip;
using Tcpip = Gvx.Tcpip;

namespace Gvx.Sentry.Socket.Unix.Transport;

/// <summary>Converts tcpip.Error values to their models and back.</summary>
internal static class TcpipErrorModels
{
    /// <summary>The model of err, or null for an error that only the port has.</summary>
    internal static object? Model(Tcpip.Error err) => err switch
    {
        Tcpip.ErrAborted => new MTcpip.ErrAborted(),
        Tcpip.ErrAddressFamilyNotSupported => new MTcpip.ErrAddressFamilyNotSupported(),
        Tcpip.ErrAlreadyBound => new MTcpip.ErrAlreadyBound(),
        Tcpip.ErrAlreadyConnected => new MTcpip.ErrAlreadyConnected(),
        Tcpip.ErrAlreadyConnecting => new MTcpip.ErrAlreadyConnecting(),
        Tcpip.ErrBadAddress => new MTcpip.ErrBadAddress(),
        Tcpip.ErrBadBuffer => new MTcpip.ErrBadBuffer(),
        Tcpip.ErrBadLocalAddress => new MTcpip.ErrBadLocalAddress(),
        Tcpip.ErrBroadcastDisabled => new MTcpip.ErrBroadcastDisabled(),
        Tcpip.ErrClosedForReceive => new MTcpip.ErrClosedForReceive(),
        Tcpip.ErrClosedForSend => new MTcpip.ErrClosedForSend(),
        Tcpip.ErrConnectStarted => new MTcpip.ErrConnectStarted(),
        Tcpip.ErrConnectionAborted => new MTcpip.ErrConnectionAborted(),
        Tcpip.ErrConnectionRefused => new MTcpip.ErrConnectionRefused(),
        Tcpip.ErrConnectionReset => new MTcpip.ErrConnectionReset(),
        Tcpip.ErrDestinationRequired => new MTcpip.ErrDestinationRequired(),
        Tcpip.ErrDuplicateAddress => new MTcpip.ErrDuplicateAddress(),
        Tcpip.ErrDuplicateNICID => new MTcpip.ErrDuplicateNICID(),
        Tcpip.ErrEndpointBusy => new MTcpip.ErrEndpointBusy(),
        Tcpip.ErrHostDown => new MTcpip.ErrHostDown(),
        Tcpip.ErrHostUnreachable => new MTcpip.ErrHostUnreachable(),
        Tcpip.ErrInvalidEndpointState => new MTcpip.ErrInvalidEndpointState(),
        Tcpip.ErrInvalidNICID => new MTcpip.ErrInvalidNICID(),
        Tcpip.ErrInvalidOptionValue => new MTcpip.ErrInvalidOptionValue(),
        Tcpip.ErrInvalidPortRange => new MTcpip.ErrInvalidPortRange(),
        Tcpip.ErrMalformedHeader => new MTcpip.ErrMalformedHeader(),
        Tcpip.ErrMessageTooLong => new MTcpip.ErrMessageTooLong(),
        Tcpip.ErrMissingRequiredFields => new MTcpip.ErrMissingRequiredFields(),
        Tcpip.ErrMulticastInputCannotBeOutput => new MTcpip.ErrMulticastInputCannotBeOutput(),
        Tcpip.ErrNetworkUnreachable => new MTcpip.ErrNetworkUnreachable(),
        Tcpip.ErrNoBufferSpace => new MTcpip.ErrNoBufferSpace(),
        Tcpip.ErrNoNet => new MTcpip.ErrNoNet(),
        Tcpip.ErrNoPortAvailable => new MTcpip.ErrNoPortAvailable(),
        Tcpip.ErrNoSuchFile => new MTcpip.ErrNoSuchFile(),
        Tcpip.ErrNotConnected => new MTcpip.ErrNotConnected(),
        Tcpip.ErrNotPermitted => new MTcpip.ErrNotPermitted(),
        Tcpip.ErrNotSupported => new MTcpip.ErrNotSupported(),
        Tcpip.ErrPortInUse => new MTcpip.ErrPortInUse(),
        Tcpip.ErrQueueSizeNotSupported => new MTcpip.ErrQueueSizeNotSupported(),
        Tcpip.ErrTimeout => new MTcpip.ErrTimeout(),
        Tcpip.ErrUnknownDevice => new MTcpip.ErrUnknownDevice(),
        Tcpip.ErrUnknownNICID => new MTcpip.ErrUnknownNICID(),
        Tcpip.ErrUnknownProtocol => new MTcpip.ErrUnknownProtocol(),
        Tcpip.ErrUnknownProtocolOption => new MTcpip.ErrUnknownProtocolOption(),
        Tcpip.ErrWouldBlock => new MTcpip.ErrWouldBlock(),
        _ => null,
    };

    /// <summary>The live error of a model, or null if m is not an error model.</summary>
    internal static Tcpip.Error? Live(object m) => m switch
    {
        MTcpip.ErrAborted => Tcpip.ErrAborted.Instance,
        MTcpip.ErrAddressFamilyNotSupported => Tcpip.ErrAddressFamilyNotSupported.Instance,
        MTcpip.ErrAlreadyBound => Tcpip.ErrAlreadyBound.Instance,
        MTcpip.ErrAlreadyConnected => Tcpip.ErrAlreadyConnected.Instance,
        MTcpip.ErrAlreadyConnecting => Tcpip.ErrAlreadyConnecting.Instance,
        MTcpip.ErrBadAddress => Tcpip.ErrBadAddress.Instance,
        MTcpip.ErrBadBuffer => Tcpip.ErrBadBuffer.Instance,
        MTcpip.ErrBadLocalAddress => Tcpip.ErrBadLocalAddress.Instance,
        MTcpip.ErrBroadcastDisabled => Tcpip.ErrBroadcastDisabled.Instance,
        MTcpip.ErrClosedForReceive => Tcpip.ErrClosedForReceive.Instance,
        MTcpip.ErrClosedForSend => Tcpip.ErrClosedForSend.Instance,
        MTcpip.ErrConnectStarted => Tcpip.ErrConnectStarted.Instance,
        MTcpip.ErrConnectionAborted => Tcpip.ErrConnectionAborted.Instance,
        MTcpip.ErrConnectionRefused => Tcpip.ErrConnectionRefused.Instance,
        MTcpip.ErrConnectionReset => Tcpip.ErrConnectionReset.Instance,
        MTcpip.ErrDestinationRequired => Tcpip.ErrDestinationRequired.Instance,
        MTcpip.ErrDuplicateAddress => Tcpip.ErrDuplicateAddress.Instance,
        MTcpip.ErrDuplicateNICID => Tcpip.ErrDuplicateNICID.Instance,
        MTcpip.ErrEndpointBusy => Tcpip.ErrEndpointBusy.Instance,
        MTcpip.ErrHostDown => Tcpip.ErrHostDown.Instance,
        MTcpip.ErrHostUnreachable => Tcpip.ErrHostUnreachable.Instance,
        MTcpip.ErrInvalidEndpointState => Tcpip.ErrInvalidEndpointState.Instance,
        MTcpip.ErrInvalidNICID => Tcpip.ErrInvalidNICID.Instance,
        MTcpip.ErrInvalidOptionValue => Tcpip.ErrInvalidOptionValue.Instance,
        MTcpip.ErrInvalidPortRange => Tcpip.ErrInvalidPortRange.Instance,
        MTcpip.ErrMalformedHeader => Tcpip.ErrMalformedHeader.Instance,
        MTcpip.ErrMessageTooLong => Tcpip.ErrMessageTooLong.Instance,
        MTcpip.ErrMissingRequiredFields => Tcpip.ErrMissingRequiredFields.Instance,
        MTcpip.ErrMulticastInputCannotBeOutput => Tcpip.ErrMulticastInputCannotBeOutput.Instance,
        MTcpip.ErrNetworkUnreachable => Tcpip.ErrNetworkUnreachable.Instance,
        MTcpip.ErrNoBufferSpace => Tcpip.ErrNoBufferSpace.Instance,
        MTcpip.ErrNoNet => Tcpip.ErrNoNet.Instance,
        MTcpip.ErrNoPortAvailable => Tcpip.ErrNoPortAvailable.Instance,
        MTcpip.ErrNoSuchFile => Tcpip.ErrNoSuchFile.Instance,
        MTcpip.ErrNotConnected => Tcpip.ErrNotConnected.Instance,
        MTcpip.ErrNotPermitted => Tcpip.ErrNotPermitted.Instance,
        MTcpip.ErrNotSupported => Tcpip.ErrNotSupported.Instance,
        MTcpip.ErrPortInUse => Tcpip.ErrPortInUse.Instance,
        MTcpip.ErrQueueSizeNotSupported => Tcpip.ErrQueueSizeNotSupported.Instance,
        MTcpip.ErrTimeout => Tcpip.ErrTimeout.Instance,
        MTcpip.ErrUnknownDevice => Tcpip.ErrUnknownDevice.Instance,
        MTcpip.ErrUnknownNICID => Tcpip.ErrUnknownNICID.Instance,
        MTcpip.ErrUnknownProtocol => Tcpip.ErrUnknownProtocol.Instance,
        MTcpip.ErrUnknownProtocolOption => Tcpip.ErrUnknownProtocolOption.Instance,
        MTcpip.ErrWouldBlock => Tcpip.ErrWouldBlock.Instance,
        _ => null,
    };
}
