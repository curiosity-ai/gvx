// Port of pkg/sleep/sleep_unsafe.go. gopark, goready, and wakep become
// Parker.Park and Parker.Unpark; the wakep hints have no .NET counterpart.

using Gvx.Sync;

namespace Gvx.Sleep;

/// <summary>
/// Lets one thread sleep on many wakers and receive their notifications in
/// O(1), like an edge-triggered epoll set (Go: sleep.Sleeper).
/// </summary>
/// <remarks>
/// <para>Usage, with one thread running the loop:</para>
/// <code>
/// var s = new Sleeper();
/// s.AddWaker(w1);
/// s.AddWaker(w2);
/// while (true)
/// {
///     Waker w = s.Fetch(true)!;
///     if (w == w1) { ... } else if (w == w2) { ... }
/// }
/// </code>
/// <para>
/// No two Sleeper methods may run at once. A waker added to sleeper A can be
/// added to another sleeper only after A.Done returns. These rules make the
/// implementation lock-free. Notifications are edge-triggered: several
/// asserts before a fetch yield one notification.
/// </para>
/// </remarks>
public sealed class Sleeper
{
    // Stored in Waker._s while the waker is asserted (Go: assertedSleeper).
    internal static readonly Sleeper Asserted = new();

    // Polls of the shared list before a blocking fetch parks, a few microseconds.
    private const int SpinIterations = 200;

    // A stack of asserted wakers. Wakers atomically push themselves here.
    private Waker? _sharedList;

    // Asserted wakers owned by the sleeping thread, in assertion order. It is
    // refilled from _sharedList when empty.
    private Waker? _localList;

    // Every waker added to this sleeper, for Done.
    private Waker? _allWakers;

    // null, Parker.Preparing, or the parked thread's Parker (Go: waitingG).
    private Parker? _waitingG;

    /// <summary>
    /// Associates w with this sleeper. If w is already asserted, it is
    /// queued at once. Throws InvalidOperationException, as Go panics, if
    /// w is owned by or queued in another sleeper.
    /// </summary>
    public void AddWaker(Waker w)
    {
        if (w._allWakersNext != null)
        {
            Throw("waker has non-nil allWakersNext; owned by another sleeper?");
        }
        if (w._next != null)
        {
            Throw("waker has non-nil next; queued in another sleeper?");
        }

        // Add the waker to the list of all wakers.
        w._allWakersNext = _allWakers;
        _allWakers = w;

        // Associate the waker with the sleeper, or queue it if asserted.
        while (true)
        {
            Sleeper? p = Volatile.Read(ref w._s);
            if (p == Asserted)
            {
                EnqueueAssertedWaker(w);
                return;
            }
            if (Interlocked.CompareExchange(ref w._s, this, p) == p)
            {
                return;
            }
        }
    }

    // Returns the next queued waker, blocking if block is set and none is queued.
    private Waker? NextWaker(bool block)
    {
        // Refill the local list if it is empty.
        if (_localList == null)
        {
            if (block && Volatile.Read(ref _sharedList) == null)
            {
                SpinForWaker();
            }
            while (Volatile.Read(ref _sharedList) == null)
            {
                if (!block)
                {
                    return null;
                }

                // Tell wakers that this thread is about to sleep. They abort
                // the sleep by clearing _waitingG. The exchange is a full
                // barrier before the load of _sharedList.
                Interlocked.Exchange(ref _waitingG, Parker.Preparing);

                // Check whether a waker was queued while preparing.
                if (Volatile.Read(ref _sharedList) != null)
                {
                    Volatile.Write(ref _waitingG, null);
                    break;
                }

                // gopark with commitSleep: sleep unless a waker already
                // cleared _waitingG. A wake that lands between the exchange
                // and Park leaves a permit, so nothing is lost.
                Parker self = Parker.Current;
                if (Interlocked.CompareExchange(ref _waitingG, self, Parker.Preparing) == Parker.Preparing)
                {
                    self.Park();
                }
            }

            // Take the shared stack and reverse it into the local list, so
            // wakers come out in assertion order.
            Waker? v = Interlocked.Exchange(ref _sharedList, null);
            while (v != null)
            {
                Waker cur = v;
                v = v._next;
                cur._next = _localList;
                _localList = cur;
            }
        }

        // Remove the waker at the front of the list.
        Waker w = _localList!;
        _localList = w._next;
        return w;
    }

    // Polls the shared list briefly before the park handshake. A waker that
    // asserts during the spin finds no waiting thread and skips the unpark.
    // Go needs no spin: goready hands the P over to the sleeper directly.
    private void SpinForWaker()
    {
        if (Environment.ProcessorCount == 1)
        {
            return;
        }
        for (int i = 0; i < SpinIterations; i++)
        {
            Thread.SpinWait(1);
            if (Volatile.Read(ref _sharedList) != null)
            {
                return;
            }
        }
    }

    private Waker? DoFetch(bool block)
    {
        while (true)
        {
            Waker? w = NextWaker(block);
            if (w == null)
            {
                return null;
            }
            // Associate the waker with this sleeper again. Return it if it
            // was still asserted; a cleared waker is skipped.
            if (Interlocked.Exchange(ref w._s, this) == Asserted)
            {
                return w;
            }
        }
    }

    /// <summary>
    /// Returns the next asserted waker. If none is ready, blocks when block
    /// is true and returns null otherwise. Only one thread at a time may call it.
    /// </summary>
    public Waker? Fetch(bool block) => DoFetch(block);

    /// <summary>
    /// Asserts n, then fetches the next asserted waker, blocking if needed.
    /// Only one thread at a time may call it.
    /// </summary>
    public Waker AssertAndFetch(Waker n)
    {
        n.DoAssert();
        return DoFetch(block: true)!;
    }

    /// <summary>
    /// Drops the association with every waker, so that they can be added to
    /// another sleeper once Done returns.
    /// </summary>
    public void Done()
    {
        // A waker that still points at this sleeper is not asserted. Setting
        // its _s to null keeps later asserts from queueing it. The others are
        // queued or about to be; dequeue one and drop it from the lists,
        // leaving it asserted.
        for (Waker? w = _allWakers; w != null; w = _allWakers)
        {
            Waker? next = w._allWakersNext;
            if (Interlocked.CompareExchange(ref w._s, null, this) == this)
            {
                w._allWakersNext = null;
                w._next = null;
                _allWakers = next;
                continue;
            }

            Waker? q = NextWaker(block: true);
            if (q != null)
            {
                if (_allWakers == q)
                {
                    _allWakers = q._allWakersNext;
                }
                else
                {
                    Waker prev = _allWakers!;
                    while (prev._allWakersNext != q)
                    {
                        prev = prev._allWakersNext!;
                    }
                    prev._allWakersNext = q._allWakersNext;
                }
                q._allWakersNext = null;
                q._next = null;
            }
        }
    }

    // Pushes an asserted waker on the shared stack and wakes the sleeping
    // thread, if any.
    internal void EnqueueAssertedWaker(Waker w)
    {
        while (true)
        {
            Waker? v = Volatile.Read(ref _sharedList);
            w._next = v;
            if (Interlocked.CompareExchange(ref _sharedList, w, v) == v)
            {
                break;
            }
        }

        // Nothing to do if no thread waits.
        if (Volatile.Read(ref _waitingG) == null)
        {
            return;
        }

        Parker? g = Interlocked.Exchange(ref _waitingG, null);
        if (g != null && g != Parker.Preparing)
        {
            g.Unpark();
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void Throw(string msg) => throw new InvalidOperationException(msg);
}

/// <summary>
/// A source of wake-up notifications for at most one sleeper at a time
/// (Go: sleep.Waker). It stays asserted until cleared or until a sleeper
/// consumes the assertion. All methods are thread-safe.
/// </summary>
public sealed class Waker
{
    // null: not asserted, and either unassociated or queued after an earlier
    // assert. Sleeper.Asserted: asserted. Any other sleeper: not asserted,
    // associated with that sleeper, which an assert wakes.
    internal Sleeper? _s;

    // Links asserted wakers in a sleeper.
    internal Waker? _next;

    // Links every waker added to a sleeper.
    internal Waker? _allWakersNext;

    internal void DoAssert()
    {
        // Already asserted: done without an interlocked operation.
        if (Volatile.Read(ref _s) == Sleeper.Asserted)
        {
            return;
        }

        // Mark the waker asserted and wake its sleeper, if any.
        Sleeper? s = Interlocked.Exchange(ref _s, Sleeper.Asserted);
        if (s != null && s != Sleeper.Asserted)
        {
            s.EnqueueAssertedWaker(this);
        }
    }

    /// <summary>Asserts the waker, waking its sleeper unless already asserted.</summary>
    public void Assert() => DoAssert();

    /// <summary>
    /// Moves the waker to the non-asserted state and reports whether it was
    /// asserted. A queued waker stays queued; the sleeper skips it.
    /// </summary>
    public bool Clear()
    {
        // Not asserted: done without an interlocked operation.
        if (Volatile.Read(ref _s) != Sleeper.Asserted)
        {
            return false;
        }
        return Interlocked.CompareExchange(ref _s, null, Sleeper.Asserted) == Sleeper.Asserted;
    }

    /// <summary>Reports whether the waker is asserted.</summary>
    public bool IsAsserted() => Volatile.Read(ref _s) == Sleeper.Asserted;
}
