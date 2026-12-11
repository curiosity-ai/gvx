// Error values of pkg/gvx: the sentinels of config.go, resources.go,
// command.go, sandbox.go, checkpoint.go, and restore.go, and the error
// wrapping that callers test with errors.Is.

using GoError = Gvx.Errors.GoError;
using OciErrors = Gvx.Oci.OciErrors;
using OciException = Gvx.Oci.OciException;

namespace Gvx.Sdk;

/// <summary>
/// A Go error of pkg/gvx: the message text plus the errors that its %w verbs
/// (or errors.Join) wrap. InnerException is the first wrapped error.
/// </summary>
public class GvxException : Exception
{
    /// <summary>errors.New(message).</summary>
    public GvxException(string message)
        : base(message)
    {
        Wrapped = [];
    }

    /// <summary>fmt.Errorf with one or more %w verbs: message is the full text.</summary>
    public GvxException(string message, params Exception[] wrapped)
        : base(message, wrapped.Length > 0 ? wrapped[0] : null)
    {
        Wrapped = wrapped;
    }

    /// <summary>The wrapped errors in order.</summary>
    public IReadOnlyList<Exception> Wrapped { get; }
}

/// <summary>A Go sentinel error (errors.New) that callers compare with errors.Is.</summary>
public sealed class GvxSentinel(string message) : GvxException(message)
{
}

/// <summary>A Go error value of another package (a GoError) carried as an exception.</summary>
public sealed class GoErrorException(GoError error) : Exception(error.Message)
{
    /// <summary>The Go error.</summary>
    public GoError Error { get; } = error;
}

/// <summary>The sentinel errors of pkg/gvx and errors.Is over its wrap chains.</summary>
public static class GvxErrors
{
    /// <summary>ErrInvalidConfig: New rejects the Config before it opens any host handle.</summary>
    public static readonly GvxSentinel ErrInvalidConfig = new("gvx: invalid configuration");

    /// <summary>ErrMemoryLimit: the guest passed its memory limit and the sandbox killed it.</summary>
    public static readonly GvxSentinel ErrMemoryLimit = new("gvx: the guest passed its memory limit");

    /// <summary>ErrPlatformUnavailable: the requested backend has no implementation on this host.</summary>
    public static readonly GvxSentinel ErrPlatformUnavailable = new("gvx: execution platform unavailable");

    /// <summary>ErrCheckpointExecActive.</summary>
    public static readonly GvxSentinel ErrCheckpointExecActive = new("gvx: active exec sessions prevent checkpoint; pass Force to detach them");

    /// <summary>ErrCheckpointRPCFSActive.</summary>
    public static readonly GvxSentinel ErrCheckpointRPCFSActive = new("gvx: unmount active rpcfs proxy mounts before checkpointing");

    /// <summary>ErrCheckpointNATTunnelActive.</summary>
    public static readonly GvxSentinel ErrCheckpointNATTunnelActive = new("gvx: close active NAT control tunnels that used bandwidth limits before checkpointing");

    /// <summary>ErrCheckpointEphemeralVolume.</summary>
    public static readonly GvxSentinel ErrCheckpointEphemeralVolume = new("gvx: sandboxes with ephemeral ext4lite volumes cannot be checkpointed");

    /// <summary>ErrCheckpointExtensionUnsupported (extension.go).</summary>
    public static readonly GvxSentinel ErrCheckpointExtensionUnsupported = new("gvx: active extension or imported shared memory does not support checkpointing");

    /// <summary>ErrCheckpointManifest.</summary>
    public static readonly GvxSentinel ErrCheckpointManifest = new("gvx: invalid checkpoint manifest");

    /// <summary>errNoCommand.</summary>
    internal static readonly GvxSentinel ErrNoCommand = new("gvx: no command: the image has no Entrypoint or Cmd, and the caller gave none");

    /// <summary>ErrVolumeNotFound: a named volume does not exist in the local store.</summary>
    public static readonly GvxSentinel ErrVolumeNotFound = new("gvx: volume not found");

    /// <summary>ErrVolumeInUse (ext4lite.ErrVolumeInUse): another sandbox holds a lock on a volume.</summary>
    public static readonly Ext4ErrorException ErrVolumeInUse = new(Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.ErrVolumeInUse);

    /// <summary>errUnknownUser.</summary>
    internal static readonly GvxSentinel ErrUnknownUser = new("unable to find user");

    /// <summary>errUnknownGroup.</summary>
    internal static readonly GvxSentinel ErrUnknownGroup = new("unable to find group");

    /// <summary>errors.Is(e, target) over GvxException, GoError, and pkg/oci wrap chains.</summary>
    public static bool Is(Exception? e, Exception target)
    {
        if (e is null)
        {
            return false;
        }
        if (ReferenceEquals(e, target))
        {
            return true;
        }
        switch (e)
        {
            case GvxException g:
                foreach (Exception w in g.Wrapped)
                {
                    if (Is(w, target))
                    {
                        return true;
                    }
                }
                return false;
            case OciException:
                return OciErrors.Is(e, target);
            case Ext4ErrorException x:
                return target is Ext4ErrorException t && x.Error.Is(t.Error);
            case Gvx.Sentry.Platform.Hvcommon.WrappedError w:
                foreach (Exception x in w.Wrapped)
                {
                    if (Is(x, target))
                    {
                        return true;
                    }
                }
                return false;
            case AggregateException a:
                foreach (Exception x in a.InnerExceptions)
                {
                    if (Is(x, target))
                    {
                        return true;
                    }
                }
                return false;
            default:
                return Is(e.InnerException, target);
        }
    }

    /// <summary>errors.Is(e, target) where target is a Go error value of another package.</summary>
    public static bool Is(Exception? e, GoError target)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is GoErrorException ge && ge.Error.Is(target))
            {
                return true;
            }
            if (e is GvxException g)
            {
                foreach (Exception w in g.Wrapped)
                {
                    if (Is(w, target))
                    {
                        return true;
                    }
                }
                return false;
            }
        }
        return false;
    }

    /// <summary>fmt.Errorf(message) with the given %w operands.</summary>
    internal static GvxException Errorf(string message, params Exception[] wrapped) => new(message, wrapped);

    /// <summary>Wraps a GoError as an exception.</summary>
    internal static Exception Of(GoError e) => new GoErrorException(e);

    /// <summary>errors.Join of the non-null errors; null when every error is null.</summary>
    internal static Exception? Join(params Exception?[] errs)
    {
        var list = new List<Exception>();
        foreach (Exception? e in errs)
        {
            if (e is not null)
            {
                list.Add(e);
            }
        }
        if (list.Count == 0)
        {
            return null;
        }
        return new GvxException(string.Join("\n", list.Select(static e => e.Message)), [.. list]);
    }
}
