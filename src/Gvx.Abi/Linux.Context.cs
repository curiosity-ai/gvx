// Port of pkg/abi/linux/context.go.

using Gvx.Errors;

namespace Gvx.Abi;

/// <summary>Context keys of pkg/abi/linux (Go linux.contextID).</summary>
public enum LinuxContextID : long
{
    /// <summary>The key for a function that sends a signal to the task (Go CtxSignalNoInfoFunc).</summary>
    CtxSignalNoInfoFunc = 0,
}

public static partial class Linux
{
    // Boxed once so that lookups do not allocate.
    private static readonly object s_ctxSignalNoInfoFunc = LinuxContextID.CtxSignalNoInfoFunc;

    /// <summary>The boxed key of <see cref="LinuxContextID.CtxSignalNoInfoFunc"/>.</summary>
    public static object CtxSignalNoInfoFuncKey => s_ctxSignalNoInfoFunc;

    /// <summary>Returns the function in ctx that sends a signal to the task, or null.</summary>
    public static Func<Signal, Errno>? SignalNoInfoFuncFromContext(IContext ctx) =>
        ctx.Value(s_ctxSignalNoInfoFunc) as Func<Signal, Errno>;
}
