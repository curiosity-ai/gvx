// Port of pkg/sentry/platform/interrupt/interrupt.go.

namespace Gvx.Sentry.Platform.Interrupt;

/// <summary>Receives interrupt notifications (Go: interrupt.Receiver).</summary>
public interface IReceiver
{
    void NotifyInterrupt();
}

/// <summary>
/// Forwards interrupts to <see cref="Dst"/> while enabled, and remembers one
/// that arrives while disabled (Go: interrupt.Forwarder).
/// </summary>
public sealed class Forwarder : IReceiver
{
    private const uint Disabled = 0;
    private const uint Pending = 1;
    private const uint Enabled = 2;

    private uint _state;

    public IReceiver? Dst { get; set; }

    /// <summary>
    /// Starts forwarding. Returns false, staying disabled, if an interrupt was
    /// pending. Throws if already enabled, as Go panics.
    /// </summary>
    public bool Enable()
    {
        if (Interlocked.CompareExchange(ref _state, Enabled, Disabled) == Disabled)
        {
            return true;
        }
        if (Interlocked.CompareExchange(ref _state, Disabled, Pending) != Pending)
        {
            throw new InvalidOperationException("already forwarding interrupts");
        }
        return false;
    }

    /// <summary>Stops forwarding.</summary>
    public void Disable() => Interlocked.CompareExchange(ref _state, Disabled, Enabled);

    public void NotifyInterrupt()
    {
        while (true)
        {
            switch (Volatile.Read(ref _state))
            {
                case Enabled:
                    Dst!.NotifyInterrupt();
                    return;
                case Pending:
                    return;
                default:
                    if (Interlocked.CompareExchange(ref _state, Pending, Disabled) == Disabled)
                    {
                        return;
                    }
                    break;
            }
        }
    }

    /// <summary>Forwards an interrupt only if enabled; never sets pending.</summary>
    public void Preempt()
    {
        if (Volatile.Read(ref _state) == Enabled)
        {
            Dst!.NotifyInterrupt();
        }
    }
}
