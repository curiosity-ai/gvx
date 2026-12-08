// Port of pkg/sentry/unimpl/events.go.
//
// The unimplemented_syscall_go_proto subpackage (protobuf messages) is not
// ported; it needs a protobuf runtime.

namespace Gvx.Sentry.Unimpl;

/// <summary>Context.Value keys of the unimpl package (Go: unimpl.contextID).</summary>
public enum ContextID : long
{
    /// <summary>The key for an <see cref="IEvents"/>.</summary>
    CtxEvents = 0,
}

/// <summary>Emits events about unimplemented features (Go: unimpl.Events).</summary>
public interface IEvents
{
    /// <summary>Reports an unimplemented syscall.</summary>
    void EmitUnimplementedEvent(IContext ctx, ulong sysno);
}

/// <summary>Package-level functions of pkg/sentry/unimpl.</summary>
public static class Unimpl
{
    /// <summary>The Context.Value key for an <see cref="IEvents"/>.</summary>
    public const ContextID CtxEvents = ContextID.CtxEvents;

    // Boxed once so that lookups do not allocate.
    private static readonly object s_ctxEventsKey = CtxEvents;

    /// <summary>
    /// Sends an unimplemented syscall event to the context's emitter, or logs
    /// a warning if there is none. Throws <see cref="InvalidCastException"/>
    /// if the value is not an <see cref="IEvents"/>, where Go panics.
    /// </summary>
    public static void EmitUnimplementedEvent(IContext ctx, ulong sysno)
    {
        object? e = ctx.Value(s_ctxEventsKey);
        if (e is null)
        {
            Log.Warningf($"Context.Value(CtxEvents) not present, unimplemented syscall event not reported.");
            return;
        }
        ((IEvents)e).EmitUnimplementedEvent(ctx, sysno);
    }
}
