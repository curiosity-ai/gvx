// Port of pkg/sync/gate_unsafe.go. gopark and goready become Parker.Park
// and Parker.Unpark.

using System.Runtime.CompilerServices;

namespace Gvx.Sync;

/// <summary>
/// Lets threads enter until it is closed (Go: sync.Gate). Close stops new
/// entries and waits until every thread inside has left. The zero value is
/// open. It must live in a field or local, never in a readonly field, and
/// must not be copied.
/// </summary>
/// <remarks>
/// Users: <c>if (!g.Enter()) return; try { ... } finally { g.Leave(); }</c>.
/// Closer: <c>g.Close();</c> then clean up.
/// </remarks>
public struct Gate
{
    private int _userCount;

    // null, Parker.Preparing, or the closer's Parker (Go: closingG).
    private Parker? _closingG;

    /// <summary>Creates a gate with raw state, for tests.</summary>
    internal Gate(int userCount, bool preparing)
    {
        _userCount = userCount;
        _closingG = preparing ? Parker.Preparing : null;
    }

    /// <summary>The raw user count, for tests.</summary>
    internal int UserCount => Volatile.Read(ref _userCount);

    /// <summary>The closingG word as Go prints it: 0, 1 (preparing), or 2 (a parked closer), for tests.</summary>
    internal int ClosingG
    {
        get
        {
            Parker? p = Volatile.Read(ref _closingG);
            return p == null ? 0 : p == Parker.Preparing ? 1 : 2;
        }
    }

    /// <summary>
    /// Tries to enter the gate. It succeeds unless the gate is closed; the
    /// caller must then call <see cref="Leave"/>. Thread-safe.
    /// </summary>
    public bool Enter()
    {
        if (Interlocked.Increment(ref _userCount) > 0)
        {
            return true;
        }
        LeaveAfterFailedEnter();
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void LeaveAfterFailedEnter()
    {
        if (Interlocked.Decrement(ref _userCount) == int.MinValue)
        {
            LeaveClosed();
        }
    }

    /// <summary>
    /// Leaves the gate after a successful Enter. The last thread to leave a
    /// closed gate wakes the closer. Thread-safe.
    /// </summary>
    public void Leave()
    {
        if (Interlocked.Decrement(ref _userCount) == int.MinValue)
        {
            LeaveClosed();
        }
    }

    private void LeaveClosed()
    {
        if (Volatile.Read(ref _closingG) == null)
        {
            return;
        }
        Parker? cG = Interlocked.Exchange(ref _closingG, null);
        if (cG != null && cG != Parker.Preparing)
        {
            cG.Unpark();
        }
    }

    /// <summary>
    /// Closes the gate and waits until every thread inside has left. Only one
    /// thread may call it. Calling it again on a closed, empty gate does nothing.
    /// </summary>
    public void Close()
    {
        if (Volatile.Read(ref _userCount) == int.MinValue)
        {
            // Already closed with nobody inside. Go allows this for legacy reasons.
            return;
        }
        int v = Interlocked.Add(ref _userCount, int.MinValue);
        if (v == int.MinValue)
        {
            // userCount was already 0.
            return;
        }
        if (v >= 0)
        {
            Throw("concurrent Close of sync.Gate");
        }

        Parker? cG = Interlocked.Exchange(ref _closingG, Parker.Preparing);
        if (cG != null)
        {
            Throw($"invalid sync.Gate.closingG during Close: {(cG == Parker.Preparing ? "0x1" : "0x" + RuntimeHelpers.GetHashCode(cG).ToString("x", System.Globalization.CultureInfo.InvariantCulture))}");
        }
        if (Volatile.Read(ref _userCount) == int.MinValue)
        {
            // The last Leave arrived while closingG was being set up.
            return;
        }
        // gopark with gateCommit: sleep unless a Leave already took the word.
        Parker self = Parker.Current;
        if (Interlocked.CompareExchange(ref _closingG, self, Parker.Preparing) == Parker.Preparing)
        {
            self.Park();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Throw(string msg) => throw new InvalidOperationException(msg);
}
