// Port of pkg/waiter/waiter.go and waiter_list.go.

using Gvx.Sync;

namespace Gvx.Waiter;

/// <summary>Poll-style event bits (Go: waiter.EventMask).</summary>
[Flags]
public enum EventMask : ulong
{
    /// <summary>No events.</summary>
    None = 0,

    /// <summary>POLLIN.</summary>
    EventIn = 0x01,

    /// <summary>POLLPRI.</summary>
    EventPri = 0x02,

    /// <summary>POLLOUT.</summary>
    EventOut = 0x04,

    /// <summary>POLLERR.</summary>
    EventErr = 0x08,

    /// <summary>POLLHUP.</summary>
    EventHUp = 0x10,

    /// <summary>POLLRDNORM.</summary>
    EventRdNorm = 0x0040,

    /// <summary>POLLWRNORM.</summary>
    EventWrNorm = 0x0100,

    /// <summary>Internal event, never reported to Linux.</summary>
    EventInternal = 0x1000,

    /// <summary>POLLRDHUP.</summary>
    EventRdHUp = 0x2000,

    /// <summary>Every event Linux can report.</summary>
    AllEvents = 0x1f | EventRdNorm | EventWrNorm | EventRdHUp,

    /// <summary>Events that mean readable.</summary>
    ReadableEvents = EventIn | EventRdNorm,

    /// <summary>Events that mean writable.</summary>
    WritableEvents = EventOut | EventWrNorm,
}

/// <summary>Conversions for <see cref="EventMask"/>.</summary>
public static class EventMasks
{
    /// <summary>Converts Linux poll bits, dropping unknown ones.</summary>
    public static EventMask FromLinux(uint e) => (EventMask)e & EventMask.AllEvents;

    /// <summary>Converts to Linux poll bits.</summary>
    public static uint ToLinux(this EventMask e) => (uint)e;
}

/// <summary>An object that reports readiness and wakes registered waiters (Go: waiter.Waitable).</summary>
public interface IWaitable
{
    /// <summary>Returns the ready events within mask.</summary>
    EventMask Readiness(EventMask mask);

    /// <summary>Registers e for events. Go returns an error; implementations return an errno.</summary>
    Errors.Errno EventRegister(Entry e);

    /// <summary>Unregisters e.</summary>
    void EventUnregister(Entry e);
}

/// <summary>Receives event notifications (Go: waiter.EventListener).</summary>
public interface IEventListener
{
    /// <summary>Called with the subset of events the entry wants.</summary>
    void NotifyEvent(EventMask mask);
}

/// <summary>A waiter queue entry (Go: waiter.Entry). It can be in one queue at a time.</summary>
public sealed class Entry
{
    internal Entry? Next;
    internal Entry? Prev;
    private IEventListener? _listener;
    internal EventMask MaskValue;

    /// <summary>Creates an entry with no listener.</summary>
    public Entry()
    {
    }

    /// <summary>Creates an entry for listener and mask.</summary>
    public Entry(IEventListener listener, EventMask mask)
    {
        Init(listener, mask);
    }

    /// <summary>Sets the listener and mask. Use before registering.</summary>
    public void Init(IEventListener listener, EventMask mask)
    {
        _listener = listener;
        MaskValue = mask;
    }

    /// <summary>Changes the mask of an entry that is in q.</summary>
    public void SetQueuedMask(Queue q, EventMask mask)
    {
        q.Mu.EnterWriteLock();
        MaskValue = mask;
        q.Mu.ExitWriteLock();
    }

    /// <summary>The events the entry wants.</summary>
    public EventMask Mask => MaskValue;

    /// <summary>The listener the entry notifies; checkpoints save it.</summary>
    public IEventListener? Listener => _listener;

    /// <summary>The next entry of the entry's queue; checkpoints walk it.</summary>
    public Entry? NextInQueue => Next;

    /// <summary>Forwards the wanted subset of mask to the listener.</summary>
    public void NotifyEvent(EventMask mask)
    {
        EventMask m = mask & MaskValue;
        if (m != 0)
        {
            _listener!.NotifyEvent(m);
        }
    }

    internal void Deliver(EventMask m) => _listener!.NotifyEvent(m);

    /// <summary>Returns an entry that signals a notification (Go: NewChannelEntry).</summary>
    public static Entry NewChannelEntry(EventMask mask, out Notification ch)
    {
        ch = new Notification();
        return new Entry(new ChannelNotifier(ch), mask);
    }

    /// <summary>Returns an entry that calls fn (Go: NewFunctionEntry).</summary>
    public static Entry NewFunctionEntry(EventMask mask, Action<EventMask> fn) => new(new FunctionNotifier(fn), mask);

    private sealed class FunctionNotifier(Action<EventMask> fn) : IEventListener
    {
        public void NotifyEvent(EventMask mask) => fn(mask);
    }
}

/// <summary>Signals a notification on any event (Go: ChannelNotifier).</summary>
public sealed class ChannelNotifier(Notification ch) : IEventListener
{
    /// <summary>The signalled notification.</summary>
    public Notification Channel => ch;

    /// <inheritdoc/>
    public void NotifyEvent(EventMask mask) => ch.Notify();
}

/// <summary>Ignores events (Go: NoopListener).</summary>
public sealed class NoopListener : IEventListener
{
    /// <summary>A shared instance.</summary>
    public static readonly NoopListener Instance = new();

    /// <inheritdoc/>
    public void NotifyEvent(EventMask mask)
    {
    }
}

/// <summary>A list of waiters (Go: waiter.Queue).</summary>
public sealed class Queue
{
    internal readonly ReaderWriterLockSlim Mu = new(LockRecursionPolicy.NoRecursion);
    private Entry? _head;
    private Entry? _tail;

    /// <summary>The first entry, in registration order; checkpoints walk the queue from it.</summary>
    public Entry? Front() => Volatile.Read(ref _head);

    /// <summary>Adds e at the back. e must not be in a queue.</summary>
    public void EventRegister(Entry e)
    {
        Mu.EnterWriteLock();
        try
        {
            e.Next = null;
            e.Prev = _tail;
            if (_tail is null)
            {
                _head = e;
            }
            else
            {
                _tail.Next = e;
            }
            _tail = e;
        }
        finally
        {
            Mu.ExitWriteLock();
        }
    }

    /// <summary>Removes e. e must be in this queue.</summary>
    public void EventUnregister(Entry e)
    {
        Mu.EnterWriteLock();
        try
        {
            if (e.Prev is null)
            {
                _head = e.Next;
            }
            else
            {
                e.Prev.Next = e.Next;
            }
            if (e.Next is null)
            {
                _tail = e.Prev;
            }
            else
            {
                e.Next.Prev = e.Prev;
            }
            e.Next = e.Prev = null;
        }
        finally
        {
            Mu.ExitWriteLock();
        }
    }

    /// <summary>Notifies every entry whose mask overlaps mask, in registration order.</summary>
    public void Notify(EventMask mask)
    {
        // An empty queue has nothing to notify. Go takes the read lock even
        // then; a register racing with this notify may be missed either way.
        if (Volatile.Read(ref _head) is null)
        {
            return;
        }
        Mu.EnterReadLock();
        try
        {
            for (Entry? e = _head; e is not null; e = e.Next)
            {
                EventMask m = mask & e.MaskValue;
                if (m != 0)
                {
                    e.Deliver(m);
                }
            }
        }
        finally
        {
            Mu.ExitReadLock();
        }
    }

    /// <summary>Returns the union of all entries' masks.</summary>
    public EventMask Events()
    {
        Mu.EnterReadLock();
        try
        {
            EventMask ret = 0;
            for (Entry? e = _head; e is not null; e = e.Next)
            {
                ret |= e.MaskValue;
            }
            return ret;
        }
        finally
        {
            Mu.ExitReadLock();
        }
    }

    /// <summary>Reports whether no entry is registered.</summary>
    public bool IsEmpty
    {
        get
        {
            Mu.EnterReadLock();
            try
            {
                return _head is null;
            }
            finally
            {
                Mu.ExitReadLock();
            }
        }
    }
}

/// <summary>A waitable that is never ready (Go: NeverReady).</summary>
public sealed class NeverReady : IWaitable
{
    /// <inheritdoc/>
    public EventMask Readiness(EventMask mask) => 0;

    /// <inheritdoc/>
    public Errors.Errno EventRegister(Entry e) => Errors.Errno.NOERRNO;

    /// <inheritdoc/>
    public void EventUnregister(Entry e)
    {
    }
}
