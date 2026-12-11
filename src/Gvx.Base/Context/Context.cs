// Port of pkg/context/context.go.
//
// Go's Context also embeds a Go context.Context and a log.Logger. The port
// keeps Value and the blocking interface; logging goes through Gvx.Log.

using Gvx.Errors;
using Gvx.Sync;
using Gvx.Waiter;

namespace Gvx;

/// <summary>Blocking operations of a task (Go: context.Blocker). Times are nanoseconds.</summary>
public interface IBlocker
{
    /// <summary>Interrupts a current or future blocking call.</summary>
    void Interrupt();

    /// <summary>Reports whether an interrupt is pending.</summary>
    bool Interrupted();

    /// <summary>Reports whether the task is being killed.</summary>
    bool Killed();

    /// <summary>Blocks until w is ready for mask. Returns false if interrupted.</summary>
    bool BlockOn(IWaitable w, EventMask mask);

    /// <summary>Blocks until c is signalled. Returns EINTR if interrupted.</summary>
    Errno Block(Notification c);

    /// <summary>Blocks until c is signalled or the timeout expires. remaining is the unused time.</summary>
    Errno BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs);

    /// <summary>Blocks until w is ready or the timeout expires. Returns false on timeout or interrupt.</summary>
    bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs);

    /// <summary>Marks the start of an uninterruptible sleep.</summary>
    void UninterruptibleSleepStart();

    /// <summary>Marks the end of an uninterruptible sleep.</summary>
    void UninterruptibleSleepFinish();
}

/// <summary>A task context (Go: context.Context). Not safe for concurrent use.</summary>
public interface IContext : IBlocker
{
    /// <summary>Returns the value for key, or null.</summary>
    object? Value(object key);
}

/// <summary>Blocking for code that runs outside any task (Go: context.NoTask).</summary>
public class NoTask : IBlocker
{
    private readonly Notification _cancel = new();

    /// <inheritdoc/>
    public void Interrupt() => _cancel.Notify();

    /// <inheritdoc/>
    public bool Interrupted() => _cancel.Pending;

    /// <inheritdoc/>
    public bool Killed() => false;

    /// <inheritdoc/>
    public Errno Block(Notification c) =>
        Notification.ReceiveAny(_cancel, c, -1) == 0 ? Errno.EINTR : Errno.NOERRNO;

    /// <inheritdoc/>
    public bool BlockOn(IWaitable w, EventMask mask)
    {
        var e = Entry.NewChannelEntry(mask, out var ch);
        w.EventRegister(e);
        try
        {
            return Notification.ReceiveAny(_cancel, ch, -1) == 1;
        }
        finally
        {
            w.EventUnregister(e);
        }
    }

    /// <inheritdoc/>
    public Errno BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs)
    {
        if (!haveTimeout)
        {
            remainingNs = timeoutNs;
            return Block(c);
        }
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        int which = Notification.ReceiveAny(_cancel, c, timeoutNs);
        if (which < 0)
        {
            remainingNs = 0;
            return Errno.ETIMEDOUT;
        }
        long elapsed = (long)System.Diagnostics.Stopwatch.GetElapsedTime(start).TotalNanoseconds;
        remainingNs = Math.Max(0, timeoutNs - elapsed);
        return which == 0 ? Errno.EINTR : Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs)
    {
        var e = Entry.NewChannelEntry(mask, out var ch);
        w.EventRegister(e);
        try
        {
            return BlockWithTimeout(ch, true, timeoutNs, out remainingNs) == Errno.NOERRNO;
        }
        finally
        {
            w.EventUnregister(e);
        }
    }

    /// <inheritdoc/>
    public void UninterruptibleSleepStart()
    {
    }

    /// <inheritdoc/>
    public void UninterruptibleSleepFinish()
    {
    }
}

/// <summary>Package functions of pkg/context.</summary>
public static class Context
{
    private static readonly Lazy<IContext> s_background = new(() => new BackgroundContext());

    /// <summary>Returns a context for code that runs outside any task.</summary>
    public static IContext Background() => s_background.Value;

    /// <summary>Returns parent with key bound to val.</summary>
    public static IContext WithValue(IContext parent, object key, object? val) => new WithValueContext(parent, key, val);

    /// <summary>Returns parent with extra values. Returns parent itself when values is empty.</summary>
    public static IContext WithValues(IContext parent, IReadOnlyDictionary<object, object?> values) =>
        values.Count == 0 ? parent : new WithValuesContext(parent, values);

    private sealed class BackgroundContext : NoTask, IContext
    {
        public object? Value(object key) => null;
    }

    private abstract class Wrapper(IContext parent) : IContext
    {
        protected IContext Parent => parent;

        public abstract object? Value(object key);

        public void Interrupt() => parent.Interrupt();

        public bool Interrupted() => parent.Interrupted();

        public bool Killed() => parent.Killed();

        public bool BlockOn(IWaitable w, EventMask mask) => parent.BlockOn(w, mask);

        public Errno Block(Notification c) => parent.Block(c);

        public Errno BlockWithTimeout(Notification c, bool haveTimeout, long timeoutNs, out long remainingNs) =>
            parent.BlockWithTimeout(c, haveTimeout, timeoutNs, out remainingNs);

        public bool BlockWithTimeoutOn(IWaitable w, EventMask mask, long timeoutNs, out long remainingNs) =>
            parent.BlockWithTimeoutOn(w, mask, timeoutNs, out remainingNs);

        public void UninterruptibleSleepStart() => parent.UninterruptibleSleepStart();

        public void UninterruptibleSleepFinish() => parent.UninterruptibleSleepFinish();
    }

    private sealed class WithValueContext(IContext parent, object key, object? val) : Wrapper(parent)
    {
        // Go compares interface values with ==; Equals matches that for value keys.
        public override object? Value(object k) => Equals(k, key) ? val : Parent.Value(k);
    }

    private sealed class WithValuesContext(IContext parent, IReadOnlyDictionary<object, object?> values) : Wrapper(parent)
    {
        public override object? Value(object k) => values.TryGetValue(k, out var v) ? v : Parent.Value(k);
    }
}
