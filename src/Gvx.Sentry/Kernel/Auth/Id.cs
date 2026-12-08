// Port of pkg/sentry/kernel/auth/id.go, context.go, landlock.go, and
// atomicptr_credentials_unsafe.go.
//
// The *_state_autogen.go files are not ported: Credentials and
// UserNamespace hold segment sets and locks whose Go save code is
// hand-tuned, so checkpointing waits for the sentry's state support.

namespace Gvx.Sentry.Kernel.Auth;

/// <summary>A user ID in some user namespace.</summary>
public readonly record struct UID(uint Value)
{
    /// <summary>Reports whether the ID is not NoID.</summary>
    public bool Ok() => Value != Auth.NoID;

    /// <summary>Returns the ID, or OverflowUID if it is NoID.</summary>
    public UID OrOverflow() => Ok() ? this : Auth.OverflowUID;

    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A group ID in some user namespace.</summary>
public readonly record struct GID(uint Value)
{
    public bool Ok() => Value != Auth.NoID;

    public GID OrOverflow() => Ok() ? this : Auth.OverflowGID;

    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A user ID in the root user namespace.</summary>
public readonly record struct KUID(uint Value)
{
    public bool Ok() => Value != Auth.NoID;

    /// <summary>Returns the UID that this KUID maps to in ns.</summary>
    public UID In(UserNamespace ns) => ns.MapFromKUID(this);

    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A group ID in the root user namespace.</summary>
public readonly record struct KGID(uint Value)
{
    public bool Ok() => Value != Auth.NoID;

    /// <summary>Returns the GID that this KGID maps to in ns.</summary>
    public GID In(UserNamespace ns) => ns.MapFromKGID(this);

    public override string ToString() => Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>Context.Value keys of the auth package (Go: auth.contextID).</summary>
public enum ContextID : long
{
    /// <summary>The key for the task's Credentials.</summary>
    CtxCredentials = 0,

    /// <summary>The key for the task's thread group ID (int).</summary>
    CtxThreadGroupID = 1,
}

/// <summary>A Landlock domain (Go: auth.LandlockDomain).</summary>
public interface ILandlockDomain
{
    /// <summary>Reports whether this domain may ptrace tracee.</summary>
    bool CanPtrace(ILandlockDomain tracee);
}

/// <summary>An atomically swappable Credentials reference (Go: AtomicPtrCredentials).</summary>
public struct AtomicPtrCredentials
{
    private Credentials? _ptr;

    public Credentials? Load() => Volatile.Read(ref _ptr);

    public void Store(Credentials? x) => Volatile.Write(ref _ptr, x);

    public Credentials? Swap(Credentials? x) => Interlocked.Exchange(ref _ptr, x);
}

/// <summary>Package-level constants and functions of pkg/sentry/kernel/auth.</summary>
public static partial class Auth
{
    /// <summary>uint32(-1), the "no ID" value of Linux syscalls.</summary>
    public const uint NoID = uint.MaxValue;

    public static readonly UID OverflowUID = new(65534);
    public static readonly GID OverflowGID = new(65534);
    public static readonly KUID NobodyKUID = new(65534);
    public static readonly KGID NobodyKGID = new(65534);
    public static readonly KUID RootKUID = new(0);
    public static readonly KGID RootKGID = new(0);
    public static readonly UID RootUID = new(0);
    public static readonly GID RootGID = new(0);

    public const ContextID CtxCredentials = ContextID.CtxCredentials;
    public const ContextID CtxThreadGroupID = ContextID.CtxThreadGroupID;

    // Boxed once so that lookups do not allocate.
    private static readonly object s_credsKey = CtxCredentials;
    private static readonly object s_tgidKey = CtxThreadGroupID;

    /// <summary>Returns the credentials in ctx, or new anonymous credentials.</summary>
    public static Credentials CredentialsFromContext(IContext ctx) =>
        ctx.Value(s_credsKey) is { } v ? (Credentials)v : Credentials.NewAnonymousCredentials();

    /// <summary>Returns the credentials in ctx, or null.</summary>
    public static Credentials? CredentialsOrNilFromContext(IContext ctx) => (Credentials?)ctx.Value(s_credsKey);

    /// <summary>Returns the thread group ID in ctx, if any.</summary>
    public static bool ThreadGroupIDFromContext(IContext ctx, out int tgid)
    {
        if (ctx.Value(s_tgidKey) is { } v)
        {
            tgid = (int)v;
            return true;
        }
        tgid = 0;
        return false;
    }

    /// <summary>Returns ctx with creds as its credentials.</summary>
    public static IContext ContextWithCredentials(IContext ctx, Credentials creds) => Context.WithValue(ctx, s_credsKey, creds);

    /// <summary>Reports whether tracer may ptrace tracee under Landlock.</summary>
    public static bool LandlockCanPtrace(ILandlockDomain? tracer, ILandlockDomain? tracee)
    {
        if (tracer is null)
        {
            return true;
        }
        if (tracee is null)
        {
            return false;
        }
        return tracer.CanPtrace(tracee);
    }
}
