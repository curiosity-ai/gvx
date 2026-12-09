// The tcpip.Clock methods of Go's Timekeeper (timekeeper.go: Now,
// NowMonotonic, AfterFunc). runsc gives the sandbox netstack the Timekeeper
// as its clock, and a checkpoint saves the Timekeeper in its place.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Tcpip;

namespace Gvx.Sentry.Kernel;

/// <summary>A Timekeeper as a netstack clock (Go: Timekeeper's tcpip.Clock methods).</summary>
internal sealed class TimekeeperTcpipClock : IClock
{
    private static readonly ConditionalWeakTable<Timekeeper, TimekeeperTcpipClock> s_clocks = new();

    private readonly Timekeeper _tk;

    private TimekeeperTcpipClock(Timekeeper tk) => _tk = tk;

    /// <summary>The Timekeeper behind the clock.</summary>
    internal Timekeeper Timekeeper => _tk;

    /// <summary>The netstack clock of tk, one per Timekeeper.</summary>
    internal static TimekeeperTcpipClock Of(Timekeeper tk) => s_clocks.GetValue(tk, static t => new TimekeeperTcpipClock(t));

    /// <inheritdoc/>
    public DateTime Now()
    {
        if (!_tk.ClocksSet)
        {
            // Go's GetTime blocks until the restore sets the clocks; the
            // saved time is what it then reads.
            return DateTime.UnixEpoch.AddTicks(_tk.SavedRealtime / 100);
        }
        if (_tk.GetTime(Time.ClockID.Realtime, out long nsec) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("timekeeper.GetTime(sentrytime.Realtime) failed");
        }
        return DateTime.UnixEpoch.AddTicks(nsec / 100);
    }

    /// <inheritdoc/>
    public MonotonicTime NowMonotonic()
    {
        if (!_tk.ClocksSet)
        {
            return MonotonicTime.FromNanoseconds(_tk.SavedMonotonic);
        }
        if (_tk.GetTime(Time.ClockID.Monotonic, out long nsec) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("timekeeper.GetTime(sentrytime.Monotonic) failed");
        }
        return MonotonicTime.FromNanoseconds(nsec);
    }

    /// <summary>
    /// Runs f after d on a host timer. Go's timer runs on the Timekeeper's
    /// pausable clock, so it does not fire while the kernel is paused.
    /// </summary>
    public Gvx.Tcpip.ITimer AfterFunc(Gvx.Time.Duration d, Action f) => new StdTimer(d, f);
}

public sealed partial class Timekeeper
{
    // Whether SetClocks ran, and the times saved by the checkpoint.
    internal bool ClocksSet => _clocks is not null;

    internal long SavedMonotonic => _saveMonotonic;

    internal long SavedRealtime => _saveRealtime;

    /// <summary>The Timekeeper as a netstack clock (Go: the Timekeeper's tcpip.Clock methods).</summary>
    public IClock TcpipClock() => TimekeeperTcpipClock.Of(this);
}
