// Port of pkg/sentry/uniqueid/context.go.

namespace Gvx.Sentry.UniqueId;

/// <summary>Context.Value keys of the uniqueid package (Go: uniqueid.contextID).</summary>
public enum ContextID : long
{
    /// <summary>The key for a system-wide unique identifier (ulong).</summary>
    CtxGlobalUniqueID = 0,

    /// <summary>The key for an <see cref="IProvider"/>.</summary>
    CtxGlobalUniqueIDProvider = 1,

    /// <summary>The key for a unique inotify event cookie (uint).</summary>
    CtxInotifyCookie = 2,
}

/// <summary>Generates unique identifiers, for lock ordering among others (Go: uniqueid.Provider).</summary>
public interface IProvider
{
    /// <summary>Returns a new unique identifier.</summary>
    ulong UniqueID();
}

/// <summary>Package-level functions of pkg/sentry/uniqueid.</summary>
/// <remarks>
/// Go's type assertions panic when the value is missing or has the wrong
/// type. The port throws <see cref="NullReferenceException"/> or
/// <see cref="InvalidCastException"/> instead.
/// </remarks>
public static class UniqueId
{
    public const ContextID CtxGlobalUniqueID = ContextID.CtxGlobalUniqueID;
    public const ContextID CtxGlobalUniqueIDProvider = ContextID.CtxGlobalUniqueIDProvider;
    public const ContextID CtxInotifyCookie = ContextID.CtxInotifyCookie;

    // Boxed once so that lookups do not allocate.
    private static readonly object s_globalKey = CtxGlobalUniqueID;
    private static readonly object s_providerKey = CtxGlobalUniqueIDProvider;
    private static readonly object s_cookieKey = CtxInotifyCookie;

    /// <summary>Returns the system-wide unique identifier stored in ctx.</summary>
    public static ulong GlobalFromContext(IContext ctx) => (ulong)ctx.Value(s_globalKey)!;

    /// <summary>Returns the unique identifier provider stored in ctx.</summary>
    public static IProvider GlobalProviderFromContext(IContext ctx) => (IProvider)ctx.Value(s_providerKey)!;

    /// <summary>Returns a unique inotify event cookie from ctx.</summary>
    public static uint InotifyCookie(IContext ctx) => (uint)ctx.Value(s_cookieKey)!;
}
