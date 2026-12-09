// Port of pkg/sentry/fsimpl/ext4lite/gate.go.
//
// The flush must write a state that never existed half done. The gate makes
// the snapshot a cut between guest operations: every operation that can
// change the allocator enters the gate first, and the flush closes the gate,
// waits until no operation runs, copies the state, and opens it again.
// EnterOp is the first entry of a guest operation and waits while the flush
// drains or copies. EnterInner never waits while another entry is active,
// because the caller is then nested or already awaited by the flush.

namespace Gvx.Sentry.Fsimpl.Ext4lite;

/// <summary>Coordinates guest operations with the snapshot of the flush (Go: opGate).</summary>
internal sealed class OpGate
{
    private readonly object _mu = new();

    // Counts the entries that did not exit yet.
    private int _active;

    // Set while the flush waits for the active entries.
    private bool _draining;

    // Set while the flush copies the state.
    private bool _copying;

    /// <summary>Starts a guest operation. The caller calls Exit once.</summary>
    public void EnterOp()
    {
        lock (_mu)
        {
            while (_draining || _copying)
            {
                Monitor.Wait(_mu);
            }
            _active++;
        }
    }

    /// <summary>Starts work that can run inside another operation. The caller calls Exit once.</summary>
    public void EnterInner()
    {
        lock (_mu)
        {
            while (_active == 0 && (_draining || _copying))
            {
                Monitor.Wait(_mu);
            }
            _active++;
        }
    }

    /// <summary>Ends an entry.</summary>
    public void Exit()
    {
        lock (_mu)
        {
            _active--;
            if (_active == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    /// <summary>Waits until no entry is active and keeps new entries out.</summary>
    public void CloseForCopy()
    {
        lock (_mu)
        {
            _draining = true;
            while (_active > 0)
            {
                Monitor.Wait(_mu);
            }
            _draining = false;
            _copying = true;
        }
    }

    /// <summary>Lets the waiting entries run.</summary>
    public void OpenAfterCopy()
    {
        lock (_mu)
        {
            _copying = false;
            Monitor.PulseAll(_mu);
        }
    }

    /// <summary>Reports whether a caller may change the allocator now.</summary>
    public bool Held()
    {
        lock (_mu)
        {
            return _active > 0 || _copying;
        }
    }
}
