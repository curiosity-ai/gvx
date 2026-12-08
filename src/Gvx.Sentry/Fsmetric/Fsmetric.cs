// Port of pkg/sentry/fsmetric/fsmetric.go: filesystem metrics shared by the
// filesystem implementations.

using Gvx.Metric;
using Units = Gvx.Metric.Proto.MetricMetadata.Types.Units;

namespace Gvx.Sentry;

/// <summary>
/// Filesystem metrics (Go package fsmetric). Go registers them at package
/// init; the port registers them in <see cref="MetricSet.Default"/> on first
/// use, or when <see cref="Register"/> runs.
/// </summary>
public static class Fsmetric
{
    /// <summary>Whether to record file read wait times. The sentry may set it at boot.</summary>
    public static bool RecordWaitTime;

    /// <summary>The fsmetric metrics, created in one metric set.</summary>
    internal sealed class Metrics(MetricSet set)
    {
        public readonly Uint64Metric Opens = Counter(set, "/fs/opens", "Number of file opens.");
        public readonly Uint64Metric Reads = Counter(set, "/fs/reads", "Number of file reads.");
        public readonly Uint64Metric ReadWait = Counter(set, "/fs/read_wait", "Time waiting on file reads, in nanoseconds.", Units.Nanoseconds);

        public readonly Uint64Metric GoferOpens9P = Counter(set, "/gofer/opens_9p", "Number of times a file was opened from a gofer and did not have a host file descriptor.");
        public readonly Uint64Metric GoferOpensHost = Counter(set, "/gofer/opens_host", "Number of times a file was opened from a gofer and did have a host file descriptor.");
        public readonly Uint64Metric GoferOpensByConnecting = Counter(set, "/gofer/opens_by_connecting", "Number of times a socket was opened via open syscall that is silently translated to connect");
        public readonly Uint64Metric GoferReads9P = Counter(set, "/gofer/reads_9p", "Number of 9P file reads from a gofer.");
        public readonly Uint64Metric GoferReadWait9P = Counter(set, "/gofer/read_wait_9p", "Time waiting on 9P file reads from a gofer, in nanoseconds.", Units.Nanoseconds);
        public readonly Uint64Metric GoferReadsHost = Counter(set, "/gofer/reads_host", "Number of host file reads from a gofer.");
        public readonly Uint64Metric GoferReadWaitHost = Counter(set, "/gofer/read_wait_host", "Time waiting on host file reads from a gofer, in nanoseconds.", Units.Nanoseconds);

        public readonly Uint64Metric TmpfsOpensRO = Counter(set, "/in_memory_file/opens_ro", "Number of times an in-memory file was opened in read-only mode.");
        public readonly Uint64Metric TmpfsOpensW = Counter(set, "/in_memory_file/opens_w", "Number of times an in-memory file was opened in write mode.");
        public readonly Uint64Metric TmpfsReads = Counter(set, "/in_memory_file/reads", "Number of in-memory file reads.");
        public readonly Uint64Metric TmpfsReadWait = Counter(set, "/in_memory_file/read_wait", "Time waiting on in-memory file reads, in nanoseconds.", Units.Nanoseconds);

        private static Uint64Metric Counter(MetricSet set, string name, string description, Units unit = Units.None)
        {
            var md = new Uint64Metadata { Cumulative = true, Description = description, Unit = unit };
            if (set.NewUint64Metric(name, md, out Uint64Metric? m) is { } err)
            {
                throw new InvalidOperationException($"Unable to create metric {GoText.Quote(name)}: {err.Message}");
            }
            return m!;
        }
    }

    private static readonly Lazy<Metrics> s_metrics = new(() => new Metrics(MetricSet.Default));

    /// <summary>Registers the metrics now, as Go's package init does. Call it before metric initialization.</summary>
    public static void Register() => _ = s_metrics.Value;

    public static Uint64Metric Opens => s_metrics.Value.Opens;

    public static Uint64Metric Reads => s_metrics.Value.Reads;

    public static Uint64Metric ReadWait => s_metrics.Value.ReadWait;

    public static Uint64Metric GoferOpens9P => s_metrics.Value.GoferOpens9P;

    public static Uint64Metric GoferOpensHost => s_metrics.Value.GoferOpensHost;

    public static Uint64Metric GoferOpensByConnecting => s_metrics.Value.GoferOpensByConnecting;

    public static Uint64Metric GoferReads9P => s_metrics.Value.GoferReads9P;

    public static Uint64Metric GoferReadWait9P => s_metrics.Value.GoferReadWait9P;

    public static Uint64Metric GoferReadsHost => s_metrics.Value.GoferReadsHost;

    public static Uint64Metric GoferReadWaitHost => s_metrics.Value.GoferReadWaitHost;

    public static Uint64Metric TmpfsOpensRO => s_metrics.Value.TmpfsOpensRO;

    public static Uint64Metric TmpfsOpensW => s_metrics.Value.TmpfsOpensW;

    public static Uint64Metric TmpfsReads => s_metrics.Value.TmpfsReads;

    public static Uint64Metric TmpfsReadWait => s_metrics.Value.TmpfsReadWait;

    /// <summary>
    /// The start time of a file read, as monotonic nanoseconds, or 0 (Go's
    /// zero time.Time) when wait times are not recorded.
    /// </summary>
    public static long StartReadWait() => RecordWaitTime ? Metric.Metric.CheapNowNano() : 0;

    /// <summary>Adds the time since start to m when wait times are recorded.</summary>
    public static void FinishReadWait(Uint64Metric m, long start)
    {
        if (!RecordWaitTime)
        {
            return;
        }
        m.IncrementBy((ulong)(Metric.Metric.CheapNowNano() - start));
    }
}
