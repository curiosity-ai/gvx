// Port of pkg/syserr/netstack.go. It lives in Gvx.Tcpip because Gvx.Base,
// which holds the rest of syserr, cannot reference the netstack errors.

using Gvx.Errors;
using SysErr = Gvx.Syserr.Error;

namespace Gvx.Tcpip;

/// <summary>The syserr values of netstack errors and their translation (Go syserr netstack.go).</summary>
public static class SyserrNetstack
{
    public static readonly SysErr ErrUnknownProtocol = Syserr.New(global::Gvx.Tcpip.ErrUnknownProtocol.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrUnknownNICID = Syserr.New(global::Gvx.Tcpip.ErrUnknownNICID.Instance.ToString(), Errno.ENODEV);

    public static readonly SysErr ErrUnknownDevice = Syserr.New(global::Gvx.Tcpip.ErrUnknownDevice.Instance.ToString(), Errno.ENODEV);

    public static readonly SysErr ErrUnknownProtocolOption = Syserr.New(global::Gvx.Tcpip.ErrUnknownProtocolOption.Instance.ToString(), Errno.ENOPROTOOPT);

    public static readonly SysErr ErrDuplicateNICID = Syserr.New(global::Gvx.Tcpip.ErrDuplicateNICID.Instance.ToString(), Errno.EEXIST);

    public static readonly SysErr ErrDuplicateAddress = Syserr.New(global::Gvx.Tcpip.ErrDuplicateAddress.Instance.ToString(), Errno.EEXIST);

    public static readonly SysErr ErrAlreadyBound = Syserr.New(global::Gvx.Tcpip.ErrAlreadyBound.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrInvalidEndpointState = Syserr.New(global::Gvx.Tcpip.ErrInvalidEndpointState.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrAlreadyConnecting = Syserr.New(global::Gvx.Tcpip.ErrAlreadyConnecting.Instance.ToString(), Errno.EALREADY);

    public static readonly SysErr ErrNoPortAvailable = Syserr.New(global::Gvx.Tcpip.ErrNoPortAvailable.Instance.ToString(), Errno.EAGAIN);

    public static readonly SysErr ErrPortInUse = Syserr.New(global::Gvx.Tcpip.ErrPortInUse.Instance.ToString(), Errno.EADDRINUSE);

    public static readonly SysErr ErrBadLocalAddress = Syserr.New(global::Gvx.Tcpip.ErrBadLocalAddress.Instance.ToString(), Errno.EADDRNOTAVAIL);

    public static readonly SysErr ErrClosedForSend = Syserr.New(global::Gvx.Tcpip.ErrClosedForSend.Instance.ToString(), Errno.EPIPE);

    public static readonly SysErr ErrClosedForReceive = Syserr.New(global::Gvx.Tcpip.ErrClosedForReceive.Instance.ToString(), Errno.NOERRNO);

    public static readonly SysErr ErrTimeout = Syserr.New(global::Gvx.Tcpip.ErrTimeout.Instance.ToString(), Errno.ETIMEDOUT);

    public static readonly SysErr ErrAborted = Syserr.New(global::Gvx.Tcpip.ErrAborted.Instance.ToString(), Errno.EPIPE);

    public static readonly SysErr ErrConnectStarted = Syserr.New(global::Gvx.Tcpip.ErrConnectStarted.Instance.ToString(), Errno.EINPROGRESS);

    public static readonly SysErr ErrDestinationRequired = Syserr.New(global::Gvx.Tcpip.ErrDestinationRequired.Instance.ToString(), Errno.EDESTADDRREQ);

    public static readonly SysErr ErrNotSupported = Syserr.New(global::Gvx.Tcpip.ErrNotSupported.Instance.ToString(), Errno.EOPNOTSUPP);

    public static readonly SysErr ErrQueueSizeNotSupported = Syserr.New(global::Gvx.Tcpip.ErrQueueSizeNotSupported.Instance.ToString(), Errno.ENOTTY);

    public static readonly SysErr ErrNoSuchFile = Syserr.New(global::Gvx.Tcpip.ErrNoSuchFile.Instance.ToString(), Errno.ENOENT);

    public static readonly SysErr ErrInvalidOptionValue = Syserr.New(global::Gvx.Tcpip.ErrInvalidOptionValue.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrBroadcastDisabled = Syserr.New(global::Gvx.Tcpip.ErrBroadcastDisabled.Instance.ToString(), Errno.EACCES);

    public static readonly SysErr ErrNotPermittedNet = Syserr.New(global::Gvx.Tcpip.ErrNotPermitted.Instance.ToString(), Errno.EPERM);

    public static readonly SysErr ErrBadBuffer = Syserr.New(global::Gvx.Tcpip.ErrBadBuffer.Instance.ToString(), Errno.EFAULT);

    public static readonly SysErr ErrMalformedHeader = Syserr.New(global::Gvx.Tcpip.ErrMalformedHeader.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrInvalidPortRange = Syserr.New(global::Gvx.Tcpip.ErrInvalidPortRange.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrMulticastInputCannotBeOutput = Syserr.New(global::Gvx.Tcpip.ErrMulticastInputCannotBeOutput.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrMissingRequiredFields = Syserr.New(global::Gvx.Tcpip.ErrMissingRequiredFields.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrNoNet = Syserr.New(global::Gvx.Tcpip.ErrNoNet.Instance.ToString(), Errno.ENONET);

    public static readonly SysErr ErrEndpointBusy = Syserr.New(global::Gvx.Tcpip.ErrEndpointBusy.Instance.ToString(), Errno.EBUSY);

    public static readonly SysErr ErrRouteBlackhole = Syserr.New(global::Gvx.Tcpip.ErrRouteBlackhole.Instance.ToString(), Errno.EINVAL);

    public static readonly SysErr ErrRouteProhibited = Syserr.New(global::Gvx.Tcpip.ErrRouteProhibited.Instance.ToString(), Errno.EACCES);

    /// <summary>
    /// Converts a netstack error to a syserr error (Go TranslateNetstackError).
    /// Returns null for null; throws for an unknown error, as Go panics.
    /// </summary>
    public static SysErr? TranslateNetstackError(Error? err) => err switch
    {
        null => null,
        global::Gvx.Tcpip.ErrUnknownProtocol => SyserrNetstack.ErrUnknownProtocol,
        global::Gvx.Tcpip.ErrUnknownNICID => SyserrNetstack.ErrUnknownNICID,
        global::Gvx.Tcpip.ErrUnknownDevice => SyserrNetstack.ErrUnknownDevice,
        global::Gvx.Tcpip.ErrUnknownProtocolOption => SyserrNetstack.ErrUnknownProtocolOption,
        global::Gvx.Tcpip.ErrDuplicateNICID => SyserrNetstack.ErrDuplicateNICID,
        global::Gvx.Tcpip.ErrDuplicateAddress => SyserrNetstack.ErrDuplicateAddress,
        global::Gvx.Tcpip.ErrHostUnreachable => Syserr.ErrHostUnreachable,
        global::Gvx.Tcpip.ErrHostDown => Syserr.ErrHostDown,
        global::Gvx.Tcpip.ErrNoNet => SyserrNetstack.ErrNoNet,
        global::Gvx.Tcpip.ErrAlreadyBound => SyserrNetstack.ErrAlreadyBound,
        global::Gvx.Tcpip.ErrInvalidEndpointState => SyserrNetstack.ErrInvalidEndpointState,
        global::Gvx.Tcpip.ErrAlreadyConnecting => SyserrNetstack.ErrAlreadyConnecting,
        global::Gvx.Tcpip.ErrAlreadyConnected => Syserr.ErrAlreadyConnected,
        global::Gvx.Tcpip.ErrNoPortAvailable => SyserrNetstack.ErrNoPortAvailable,
        global::Gvx.Tcpip.ErrPortInUse => SyserrNetstack.ErrPortInUse,
        global::Gvx.Tcpip.ErrBadLocalAddress => SyserrNetstack.ErrBadLocalAddress,
        global::Gvx.Tcpip.ErrClosedForSend => SyserrNetstack.ErrClosedForSend,
        global::Gvx.Tcpip.ErrClosedForReceive => SyserrNetstack.ErrClosedForReceive,
        global::Gvx.Tcpip.ErrWouldBlock => Syserr.ErrWouldBlock,
        global::Gvx.Tcpip.ErrConnectionRefused => Syserr.ErrConnectionRefused,
        global::Gvx.Tcpip.ErrTimeout => SyserrNetstack.ErrTimeout,
        global::Gvx.Tcpip.ErrAborted => SyserrNetstack.ErrAborted,
        global::Gvx.Tcpip.ErrConnectStarted => SyserrNetstack.ErrConnectStarted,
        global::Gvx.Tcpip.ErrDestinationRequired => SyserrNetstack.ErrDestinationRequired,
        global::Gvx.Tcpip.ErrNotSupported => SyserrNetstack.ErrNotSupported,
        global::Gvx.Tcpip.ErrQueueSizeNotSupported => SyserrNetstack.ErrQueueSizeNotSupported,
        global::Gvx.Tcpip.ErrNotConnected => Syserr.ErrNotConnected,
        global::Gvx.Tcpip.ErrConnectionReset => Syserr.ErrConnectionReset,
        global::Gvx.Tcpip.ErrConnectionAborted => Syserr.ErrConnectionAborted,
        global::Gvx.Tcpip.ErrNoSuchFile => SyserrNetstack.ErrNoSuchFile,
        global::Gvx.Tcpip.ErrInvalidOptionValue => SyserrNetstack.ErrInvalidOptionValue,
        global::Gvx.Tcpip.ErrBadAddress => Syserr.ErrBadAddress,
        global::Gvx.Tcpip.ErrNetworkUnreachable => Syserr.ErrNetworkUnreachable,
        global::Gvx.Tcpip.ErrMessageTooLong => Syserr.ErrMessageTooLong,
        global::Gvx.Tcpip.ErrNoBufferSpace => Syserr.ErrNoBufferSpace,
        global::Gvx.Tcpip.ErrBroadcastDisabled => SyserrNetstack.ErrBroadcastDisabled,
        global::Gvx.Tcpip.ErrNotPermitted => SyserrNetstack.ErrNotPermittedNet,
        global::Gvx.Tcpip.ErrAddressFamilyNotSupported => Syserr.ErrAddressFamilyNotSupported,
        global::Gvx.Tcpip.ErrBadBuffer => SyserrNetstack.ErrBadBuffer,
        global::Gvx.Tcpip.ErrMalformedHeader => SyserrNetstack.ErrMalformedHeader,
        global::Gvx.Tcpip.ErrInvalidPortRange => SyserrNetstack.ErrInvalidPortRange,
        global::Gvx.Tcpip.ErrMulticastInputCannotBeOutput => SyserrNetstack.ErrMulticastInputCannotBeOutput,
        global::Gvx.Tcpip.ErrMissingRequiredFields => SyserrNetstack.ErrMissingRequiredFields,
        global::Gvx.Tcpip.ErrEndpointBusy => SyserrNetstack.ErrEndpointBusy,
        global::Gvx.Tcpip.ErrRouteBlackhole => SyserrNetstack.ErrRouteBlackhole,
        global::Gvx.Tcpip.ErrRouteProhibited => SyserrNetstack.ErrRouteProhibited,
        _ => throw new InvalidOperationException($"unknown error {err.GetType().Name}"),
    };
}
