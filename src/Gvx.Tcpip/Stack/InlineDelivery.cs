// No Go source: a port-only hand-off for loopback deliveries.
//
// Go's TCP dispatcher hands every segment to a processor goroutine, which
// costs a few hundred nanoseconds. A processor here is a thread, so each
// hand-off costs a host wakeup, and a loopback request and its response
// pay several. While a thread delivers loopback packets, transport
// protocols may defer their processing to the end of the delivery, where
// the delivering thread runs it after the link and demuxer locks are
// released.

namespace Gvx.Tcpip.Stack;

/// <summary>Work a transport protocol deferred during a loopback delivery.</summary>
internal interface IInlineWork
{
    /// <summary>Runs the deferred work of the calling thread.</summary>
    void RunDeferred();
}

/// <summary>Tracks loopback deliveries on the calling thread.</summary>
internal static class InlineDelivery
{
    [ThreadStatic]
    private static int t_depth;

    [ThreadStatic]
    private static bool t_draining;

    [ThreadStatic]
    private static IInlineWork? t_work;

    /// <summary>
    /// Reports whether the calling thread is inside a loopback delivery,
    /// so deferred work runs when it ends.
    /// </summary>
    internal static bool Active => t_depth > 0 || t_draining;

    /// <summary>Marks the start of a loopback delivery.</summary>
    internal static void Enter() => t_depth++;

    /// <summary>
    /// Marks the end of a loopback delivery; the outermost one runs the
    /// deferred work, including work that the run itself defers.
    /// </summary>
    internal static void Exit()
    {
        if (--t_depth != 0 || t_draining || t_work is null)
        {
            return;
        }
        t_draining = true;
        try
        {
            while (t_work is { } w)
            {
                t_work = null;
                w.RunDeferred();
            }
        }
        finally
        {
            t_draining = false;
        }
    }

    /// <summary>
    /// Asks for w.RunDeferred when the current delivery ends. Returns false
    /// when other work holds the slot; the caller then hands off as usual.
    /// </summary>
    internal static bool Defer(IInlineWork w)
    {
        if (t_work is not null && !ReferenceEquals(t_work, w))
        {
            return false;
        }
        t_work = w;
        return true;
    }
}
