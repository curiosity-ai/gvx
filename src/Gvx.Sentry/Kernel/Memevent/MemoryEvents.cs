// Port of pkg/sentry/kernel/memevent/memory_events.go: periodic memory usage
// events on the event channel. Go runs a goroutine with a time.Ticker; the
// port runs a dedicated thread that waits on its stop signal for one period.

using Gvx.Errors;
using Gvx.Metric;
using Gvx.Sync;
using Google.Protobuf;
using EventchannelPkg = Gvx.Eventchannel.Eventchannel;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemoryUsageEvent = Gvx.Sentry.Kernel.Memevent.Proto.MemoryUsageEvent;

namespace Gvx.Sentry.Kernel.Memevent;

/// <summary>Emits memory usage events at a fixed period (Go: MemoryEvents).</summary>
public sealed class MemoryEvents
{
    internal sealed class Metrics(MetricSet set)
    {
        public readonly Uint64Metric TotalTicks = Counter(set, "/memory_events/ticks", "Total number of memory event periods that have elapsed since startup.");
        public readonly Uint64Metric TotalEvents = Counter(set, "/memory_events/events", "Total number of memory events emitted.");

        private static Uint64Metric Counter(MetricSet set, string name, string description)
        {
            var md = new Uint64Metadata { Cumulative = true, Description = description };
            if (set.NewUint64Metric(name, md, out Uint64Metric? m) is { } err)
            {
                throw new InvalidOperationException($"Unable to create metric {GoText.Quote(name)}: {err.Message}");
            }
            return m!;
        }
    }

    private static readonly Lazy<Metrics> s_metrics = new(() => new Metrics(MetricSet.Default));

    /// <summary>Registers the metrics now, as Go's package init does.</summary>
    public static void Register() => _ = s_metrics.Value;

    private readonly KernelT _k;

    // How often to emit an event, in nanoseconds; 0 disables events.
    private readonly long _period;

    private readonly Notification _stop = new();
    private volatile bool _stopped;
    private Thread? _thread;
    private readonly Metrics _metrics;
    private readonly Action<IMessage> _emit;

    /// <summary>Returns a stopped emitter for k with period in nanoseconds (Go: New).</summary>
    public MemoryEvents(KernelT k, long period)
        : this(k, period, s_metrics.Value, static m => EventchannelPkg.Emit(m))
    {
    }

    internal MemoryEvents(KernelT k, long period, Metrics metrics, Action<IMessage> emit)
    {
        _k = k;
        _period = period;
        _metrics = metrics;
        _emit = emit;
    }

    /// <summary>Stops the emitter and waits for its thread (Go: Stop).</summary>
    public void Stop()
    {
        _stopped = true;
        _stop.Notify();
        _thread?.Join();
    }

    /// <summary>Starts emitting: one event now and one per period. A zero period does nothing (Go: Start).</summary>
    public void Start()
    {
        if (_period == 0)
        {
            return;
        }
        _thread = new Thread(Run) { IsBackground = true, Name = "memevent" };
        _thread.Start();
    }

    private void Run()
    {
        // Emit the first event immediately on startup.
        _metrics.TotalTicks.Increment();
        Emit();
        int ms = (int)Math.Clamp((_period + 999_999) / 1_000_000, 1, int.MaxValue);
        while (true)
        {
            if (_stop.Receive(ms) || _stopped)
            {
                return;
            }
            _metrics.TotalTicks.Increment();
            Emit();
        }
    }

    // Go: emit.
    internal void Emit()
    {
        var mf = _k.MemoryFile()!;
        var err = mf.TotalUsage(out ulong totalPlatform);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"Failed to fetch memory usage for memory events: {err.Message()}");
            return;
        }
        var (snapshot, _) = mf.Accounting().Copy();
        ulong total = totalPlatform + snapshot.Mapped;
        _metrics.TotalEvents.Increment();
        _emit(new MemoryUsageEvent { Mapped = snapshot.Mapped, Total = total });
    }
}
