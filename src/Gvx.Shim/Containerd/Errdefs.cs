// The subset of github.com/containerd/errdefs v1.0.0 (errors.go, resolve.go)
// and errdefs/pkg/errgrpc v0.3.0 (grpc.go) that the shim uses.
//
// Go wraps sentinel errors with %w and finds them with errors.Is. Here a
// sentinel is an ErrdefsException; wrapping builds a RunscException whose
// InnerException chain leads to it, and Resolve walks that chain. ToGRPC
// turns the kind into a Grpc.Core.RpcException, which the ttRPC server
// sends as the status.

using Grpc.Core;
using Gvx.Runsc;

namespace Gvx.Containerd;

/// <summary>The errdefs error kinds.</summary>
public enum ErrKind
{
    Unknown,
    InvalidArgument,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    ResourceExhausted,
    FailedPrecondition,
    Conflict,
    NotModified,
    Aborted,
    OutOfRange,
    NotImplemented,
    Internal,
    Unavailable,
    DataLoss,
    Unauthenticated,
}

/// <summary>An errdefs sentinel error (Go: errdefs.ErrNotFound and friends).</summary>
public sealed class ErrdefsException(ErrKind kind, string message) : RunscException(message)
{
    /// <summary>The kind of the error.</summary>
    public ErrKind Kind { get; } = kind;
}

/// <summary>Package-level sentinels and helpers (Go: package errdefs).</summary>
public static class Errdefs
{
    public static readonly ErrdefsException ErrUnknown = new(ErrKind.Unknown, "unknown");
    public static readonly ErrdefsException ErrInvalidArgument = new(ErrKind.InvalidArgument, "invalid argument");
    public static readonly ErrdefsException ErrNotFound = new(ErrKind.NotFound, "not found");
    public static readonly ErrdefsException ErrAlreadyExists = new(ErrKind.AlreadyExists, "already exists");
    public static readonly ErrdefsException ErrPermissionDenied = new(ErrKind.PermissionDenied, "permission denied");
    public static readonly ErrdefsException ErrResourceExhausted = new(ErrKind.ResourceExhausted, "resource exhausted");
    public static readonly ErrdefsException ErrFailedPrecondition = new(ErrKind.FailedPrecondition, "failed precondition");
    public static readonly ErrdefsException ErrConflict = new(ErrKind.Conflict, "conflict");
    public static readonly ErrdefsException ErrNotModified = new(ErrKind.NotModified, "not modified");
    public static readonly ErrdefsException ErrAborted = new(ErrKind.Aborted, "aborted");
    public static readonly ErrdefsException ErrOutOfRange = new(ErrKind.OutOfRange, "out of range");
    public static readonly ErrdefsException ErrNotImplemented = new(ErrKind.NotImplemented, "not implemented");
    public static readonly ErrdefsException ErrInternal = new(ErrKind.Internal, "internal");
    public static readonly ErrdefsException ErrUnavailable = new(ErrKind.Unavailable, "unavailable");
    public static readonly ErrdefsException ErrDataLoss = new(ErrKind.DataLoss, "data loss");
    public static readonly ErrdefsException ErrUnauthenticated = new(ErrKind.Unauthenticated, "unauthenticated");

    /// <summary>Go: fmt.Errorf("&lt;prefix&gt;: %w", err).</summary>
    public static RunscException Wrap(string prefix, Exception err) => new($"{prefix}: {err.Message}", err);

    /// <summary>
    /// The first errdefs kind in the error's chain, or null (Go: errdefs.Resolve
    /// for the kinds the shim produces).
    /// </summary>
    public static ErrKind? Resolve(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is ErrdefsException d)
            {
                return d.Kind;
            }
        }
        return null;
    }

    /// <summary>Go: errors.Is(err, target) along the InnerException chain.</summary>
    public static bool Is(Exception? e, Exception target)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (ReferenceEquals(e, target))
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>Go: package errgrpc.</summary>
public static class Errgrpc
{
    /// <summary>
    /// Converts an error into a gRPC status error by its errdefs kind (Go:
    /// ToGRPC). Context errors map to Canceled and DeadlineExceeded, errors
    /// without a kind to Unknown, and status errors pass through.
    /// </summary>
    public static Exception ToGRPC(Exception err)
    {
        if (err is RpcException)
        {
            return err;
        }
        StatusCode? code = Errdefs.Resolve(err) switch
        {
            ErrKind.InvalidArgument => StatusCode.InvalidArgument,
            ErrKind.NotFound => StatusCode.NotFound,
            ErrKind.AlreadyExists => StatusCode.AlreadyExists,
            ErrKind.PermissionDenied => StatusCode.PermissionDenied,
            ErrKind.ResourceExhausted => StatusCode.ResourceExhausted,
            ErrKind.FailedPrecondition or ErrKind.Conflict or ErrKind.NotModified => StatusCode.FailedPrecondition,
            ErrKind.Aborted => StatusCode.Aborted,
            ErrKind.OutOfRange => StatusCode.OutOfRange,
            ErrKind.NotImplemented => StatusCode.Unimplemented,
            ErrKind.Internal => StatusCode.Internal,
            ErrKind.Unavailable => StatusCode.Unavailable,
            ErrKind.DataLoss => StatusCode.DataLoss,
            ErrKind.Unauthenticated => StatusCode.Unauthenticated,
            ErrKind.Unknown => StatusCode.Unknown,
            _ => ContextCode(err) ?? StatusCode.Unknown,
        };
        return code is { } c ? new RpcException(new Status(c, err.Message)) : err;
    }

    private static StatusCode? ContextCode(Exception err)
    {
        for (Exception? e = err; e is not null; e = e.InnerException)
        {
            if (ReferenceEquals(e, Gvx.Internal.Gvxshim.ShimContext.DeadlineExceeded))
            {
                return StatusCode.DeadlineExceeded;
            }
            if (ReferenceEquals(e, Gvx.Internal.Gvxshim.ShimContext.Canceled))
            {
                return StatusCode.Cancelled;
            }
        }
        return null;
    }

    /// <summary>Go: ToGRPCf(err, format, args...): ToGRPC(fmt.Errorf("%s: %w", msg, err)).</summary>
    public static Exception ToGRPCf(Exception err, string message) => ToGRPC(Errdefs.Wrap(message, err));

    /// <summary>
    /// The text Go's error.Error() gives for e: "rpc error: code = X desc = Y"
    /// for a status error, the message otherwise.
    /// </summary>
    public static string GoText(Exception e) => e is RpcException r
        ? $"rpc error: code = {CodeName(r.StatusCode)} desc = {r.Status.Detail}"
        : e.Message;

    /// <summary>Go's codes.Code.String().</summary>
    public static string CodeName(StatusCode c) => c switch
    {
        StatusCode.OK => "OK",
        StatusCode.Cancelled => "Canceled",
        _ => c.ToString(),
    };
}
