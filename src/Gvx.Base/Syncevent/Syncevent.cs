// Port of pkg/syncevent (syncevent.go, source.go, receiver.go,
// broadcaster.go, waiter_unsafe.go).
//
// gopark and goready become Gvx.Sync.Parker.Park and Unpark, as in
// Gvx.Sync.Gate.

using System.Runtime.CompilerServices;
using Gvx.Sync;

namespace Gvx.Syncevent;

/// <summary>A bitmask where each bit is a distinct user-defined event (Go: syncevent.Set).</summary>
[Flags]
public enum Set : ulong
{
    /// <summary>No events (Go: NoEvents).</summary>
    NoEvents = 0,

    /// <summary>All 64 events (Go: AllEvents).</summary>
    AllEvents = ulong.MaxValue,
}

/// <summary>Identifies a call to ISource.SubscribeEvents (Go: syncevent.SubscriptionID).</summary>
public enum SubscriptionID : ulong
{
}

/// <summary>An event source (Go: syncevent.Source).</summary>
public interface ISource
{
    /// <summary>Makes the source notify r of the events in filter.</summary>
    SubscriptionID SubscribeEvents(Receiver r, Set filter);

    /// <summary>Stops the subscription that returned id. Call at most once per id.</summary>
    void UnsubscribeEvents(SubscriptionID id);
}

/// <summary>A Source that never sends events (Go: syncevent.NoopSource).</summary>
public readonly struct NoopSource : ISource
{
    /// <summary>Returns 0.</summary>
    public SubscriptionID SubscribeEvents(Receiver r, Set filter) => 0;

    /// <summary>Does nothing.</summary>
    public void UnsubscribeEvents(SubscriptionID id)
    {
    }
}

/// <summary>Receives callbacks from a Receiver (Go: syncevent.ReceiverCallback).</summary>
public interface IReceiverCallback
{
    /// <summary>
    /// Called synchronously from Receiver.Notify when new events become
    /// pending. May run concurrently on several threads.
    /// </summary>
    void NotifyPending();
}

/// <summary>Package-level members of pkg/syncevent.</summary>
public static class Syncevent
{
    /// <summary>The number of distinct events a Set can hold (Go: MaxEvents).</summary>
    public const int MaxEvents = 64;

    [ThreadStatic]
    private static Waiter? t_waiter;

    /// <summary>Unsubscribes r from src and clears filter from r's pending events.</summary>
    public static void UnsubscribeAndAck(ISource src, Receiver r, Set filter, SubscriptionID id)
    {
        src.UnsubscribeEvents(id);
        r.Ack(filter);
    }

    /// <summary>Returns an unused Waiter; release it with PutWaiter (Go: GetWaiter).</summary>
    public static Waiter GetWaiter()
    {
        Waiter? w = t_waiter;
        if (w is not null)
        {
            t_waiter = null;
            return w;
        }
        return new Waiter();
    }

    /// <summary>Releases a Waiter returned by GetWaiter (Go: PutWaiter).</summary>
    public static void PutWaiter(Waiter w) => t_waiter = w;
}

/// <summary>
/// An event sink that holds pending events and calls a callback when new
/// events become pending (Go: syncevent.Receiver). Methods are thread-safe.
/// </summary>
public class Receiver
{
    private ulong _pending;
    private IReceiverCallback? _cb;

    /// <summary>Creates a Receiver; call Init before use.</summary>
    public Receiver()
    {
    }

    /// <summary>Creates a Receiver with callback cb.</summary>
    public Receiver(IReceiverCallback cb) => _cb = cb;

    /// <summary>Sets the callback. Call before first use.</summary>
    public void Init(IReceiverCallback cb) => _cb = cb;

    /// <summary>Returns the pending events.</summary>
    public Set Pending() => (Set)Volatile.Read(ref _pending);

    /// <summary>Marks es as pending and calls the callback unless all of es were already pending.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Notify(Set es)
    {
        ulong p = Volatile.Read(ref _pending);
        if ((p & (ulong)es) == (ulong)es)
        {
            return;
        }
        if (Interlocked.CompareExchange(ref _pending, p | (ulong)es, p) != p)
        {
            Interlocked.Or(ref _pending, (ulong)es);
        }
        // Waiter is the common callback; a type test lets the JIT call it directly.
        if (_cb is Waiter w)
        {
            w.NotifyPending();
        }
        else
        {
            _cb!.NotifyPending();
        }
    }

    /// <summary>Marks es as not pending.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Ack(Set es)
    {
        ulong p = Volatile.Read(ref _pending);
        if ((p & (ulong)es) == 0)
        {
            return;
        }
        if (Interlocked.CompareExchange(ref _pending, p & ~(ulong)es, p) != p)
        {
            Interlocked.And(ref _pending, ~(ulong)es);
        }
    }

    /// <summary>Clears all pending events and returns those that were pending.</summary>
    public Set PendingAndAckAll() => (Set)Interlocked.Exchange(ref _pending, 0);
}

/// <summary>
/// A Source with any number of subscribed Receivers (Go: syncevent.Broadcaster).
/// Subscriptions live in a Robin Hood hash table keyed by SubscriptionID.
/// </summary>
public sealed class Broadcaster : ISource
{
    private const int MinNonZeroTableSize = 2;
    private const int MaxLoadNum = 13;
    private const int MaxLoadDen = 16;

    private struct Slot
    {
        // Invariant: Receiver is null iff Filter and Id are 0.
        public Receiver? Receiver;
        public Set Filter;
        public SubscriptionID Id;
    }

    // Go's sync.Mutex has no owner; CrossGoroutineMutex is cheaper than Lock here.
    private CrossGoroutineMutex _mu;

    // Go: table is a slice; _len is its length and _table.Length its
    // capacity. _len is 0 or a power of 2.
    private Slot[] _table = [];
    private int _len;
    private int _load;
    private SubscriptionID _lastID;

    /// <inheritdoc/>
    public SubscriptionID SubscribeEvents(Receiver r, Set filter)
    {
        _mu.Lock();
        _lastID++;
        SubscriptionID id = _lastID;
        _load++;
        if (_load * MaxLoadDen > MaxLoadNum * _len)
        {
            int newlen = _len != 0 ? 2 * _len : MinNonZeroTableSize;
            if (newlen <= _table.Length)
            {
                // Reuse the spare capacity, moving entries that are not
                // in their first-probed slots.
                Span<Slot> newtable = _table.AsSpan(0, newlen);
                ulong newmask = (ulong)(newlen - 1);
                for (int i = 0; i < _len; i++)
                {
                    if (_table[i].Receiver is not null && ((ulong)_table[i].Id & newmask) != (ulong)i)
                    {
                        Slot entry = _table[i];
                        _table[i] = default;
                        Insert(newtable, entry.Id, entry.Receiver!, entry.Filter);
                    }
                }
            }
            else
            {
                var newtable = new Slot[newlen];
                for (int i = 0; i < _len; i++)
                {
                    if (_table[i].Receiver is not null)
                    {
                        Insert(newtable, _table[i].Id, _table[i].Receiver!, _table[i].Filter);
                    }
                }
                _table = newtable;
            }
            _len = newlen;
        }
        Insert(_table.AsSpan(0, _len), id, r, filter);
        _mu.Unlock();
        return id;
    }

    // Robin Hood insertion. Preconditions: table is not full; its length is a power of 2.
    private static void Insert(Span<Slot> table, SubscriptionID id, Receiver r, Set filter)
    {
        var entry = new Slot { Receiver = r, Filter = filter, Id = id };
        ulong mask = (ulong)(table.Length - 1);
        ulong i = (ulong)id & mask;
        ulong disp = 0;
        while (true)
        {
            ref Slot slot = ref table[(int)i];
            if (slot.Receiver is null)
            {
                slot = entry;
                return;
            }
            ulong slotDisp = (i - (ulong)slot.Id) & mask;
            if (disp > slotDisp)
            {
                (slot, entry) = (entry, slot);
                disp = slotDisp;
            }
            i = (i + 1) & mask;
            disp++;
        }
    }

    /// <inheritdoc/>
    public void UnsubscribeEvents(SubscriptionID id)
    {
        _mu.Lock();
        ulong mask = (ulong)(_len - 1);
        ulong i = (ulong)id & mask;
        while (true)
        {
            if (_table[(int)i].Id == id)
            {
                // Backward shift deletion.
                while (true)
                {
                    ulong next = (i + 1) & mask;
                    if (_table[(int)next].Receiver is null)
                    {
                        break;
                    }
                    if (((ulong)_table[(int)next].Id & mask) == next)
                    {
                        break;
                    }
                    _table[(int)i] = _table[(int)next];
                    i = next;
                }
                _table[(int)i] = default;
                break;
            }
            i = (i + 1) & mask;
        }

        // Halve the table if a quarter of it would still be under the
        // maximum load factor. Keep the array to avoid reallocating.
        _load--;
        if (_len > MinNonZeroTableSize && _load * (4 * MaxLoadDen) <= MaxLoadNum * _len)
        {
            int newlen = _len / 2;
            Span<Slot> newtable = _table.AsSpan(0, newlen);
            for (int j = newlen; j < _len; j++)
            {
                if (_table[j].Receiver is not null)
                {
                    Insert(newtable, _table[j].Id, _table[j].Receiver!, _table[j].Filter);
                    _table[j] = default;
                }
            }
            _len = newlen;
        }
        _mu.Unlock();
    }

    /// <summary>
    /// Notifies every subscribed Receiver of the events it subscribed to.
    /// Callbacks run with the broadcaster locked and must not reenter it. As
    /// in Go, which unlocks without defer, a throwing callback leaves the
    /// broadcaster locked.
    /// </summary>
    public void Broadcast(Set events)
    {
        _mu.Lock();
        Span<Slot> table = _table.AsSpan(0, _len);
        for (int i = 0; i < table.Length; i++)
        {
            ref Slot slot = ref table[i];
            Set intersection = events & slot.Filter;
            if (intersection != 0)
            {
                // A null receiver has a zero filter.
                slot.Receiver!.Notify(intersection);
            }
        }
        _mu.Unlock();
    }

    /// <summary>Returns the union of all subscribed filters.</summary>
    public Set FilteredEvents()
    {
        Set es = 0;
        _mu.Lock();
        for (int i = 0; i < _len; i++)
        {
            es |= _table[i].Filter;
        }
        _mu.Unlock();
        return es;
    }
}

/// <summary>
/// Lets one thread block on events delivered to its Receiver (Go:
/// syncevent.Waiter). Go embeds the Receiver; here Waiter derives from it, so
/// Notify and Ack are the Receiver's.
/// </summary>
public sealed class Waiter : Receiver, IReceiverCallback
{
    // null: no thread waits. Parker.Preparing: a thread prepares to sleep.
    // Otherwise: the Parker of the sleeping thread (Go: g).
    private Parker? _g;

    /// <summary>Creates an initialized Waiter.</summary>
    public Waiter() => Init(this);

    /// <summary>Does nothing: the constructor initializes the Waiter (Go: Init).</summary>
    public void Init()
    {
    }

    /// <summary>The Receiver whose events unblock Wait.</summary>
    public Receiver Receiver() => this;

    /// <summary>Blocks until an event is pending, then returns the pending events without acking them.</summary>
    public Set Wait() => WaitFor(Set.AllEvents);

    /// <summary>Blocks until an event in es is pending, then returns all pending events without acking them.</summary>
    public Set WaitFor(Set es)
    {
        while (true)
        {
            Set p = Pending();
            if ((p & es) != 0)
            {
                return p;
            }
            Interlocked.Exchange(ref _g, Parker.Preparing);
            p = Pending();
            if ((p & es) != 0)
            {
                Volatile.Write(ref _g, null);
                return p;
            }
            Sleep();
        }
    }

    // gopark with waiterCommit: sleep unless NotifyPending took the word.
    private void Sleep(bool spin = true)
    {
        Parker self = Parker.Current;
        if (Interlocked.CompareExchange(ref _g, self, Parker.Preparing) == Parker.Preparing)
        {
            if (spin)
            {
                self.Park();
            }
            else
            {
                self.ParkNoSpin();
            }
        }
    }

    /// <summary>
    /// Blocks until an event is pending, then clears and returns all pending
    /// events. With spin false the thread blocks at once, as a parked
    /// goroutine does, instead of spinning first.
    /// </summary>
    public Set WaitAndAckAll(bool spin = true)
    {
        if (Pending() != 0)
        {
            Set p = PendingAndAckAll();
            if (p != 0)
            {
                return p;
            }
        }
        while (true)
        {
            Interlocked.Exchange(ref _g, Parker.Preparing);
            if (Pending() != 0)
            {
                Set p = PendingAndAckAll();
                if (p != 0)
                {
                    Volatile.Write(ref _g, null);
                    return p;
                }
            }
            Sleep(spin);
            Set q = PendingAndAckAll();
            if (q != 0)
            {
                return q;
            }
        }
    }

    /// <summary>Implements IReceiverCallback. Users should not call it.</summary>
    public void NotifyPending()
    {
        if (Volatile.Read(ref _g) is null)
        {
            return;
        }
        Parker? g = Interlocked.Exchange(ref _g, null);
        if (g is not null && g != Parker.Preparing)
        {
            g.Unpark();
        }
    }
}
