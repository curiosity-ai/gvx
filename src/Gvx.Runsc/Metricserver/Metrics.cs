// Port of runsc/metricserver/metricserver_metrics.go: the metrics that the
// metric server generates about the sandboxes and about itself.

using PromMetric = Gvx.Prometheus.Metric;
using PromPkg = Gvx.Prometheus.Prometheus;
using PromType = Gvx.Prometheus.MetricType;

namespace Gvx.Runsc.Metricserver;

/// <summary>A metric that the metric server generates (Go: Metric).</summary>
public sealed class Metric
{
    /// <summary>The Prometheus metric.</summary>
    public PromMetric Prom { get; init; } = null!;

    /// <summary>Whether the metric is exported per sandbox rather than for the server itself.</summary>
    public bool PerSandbox { get; init; }
}

/// <summary>The metric server's metrics (Go: the package-level Metric variables).</summary>
public static class Metrics
{
    private static Metric G(string name, string help, bool perSandbox, PromType type = PromType.Gauge) =>
        new() { Prom = new PromMetric { Name = name, Type = type, Help = help }, PerSandbox = perSandbox };

    public static readonly Metric SandboxPresenceMetric = G("sandbox_presence", "Boolean metric set to 1 for each known sandbox.", true);
    public static readonly Metric SandboxRunningMetric = G("sandbox_running", "Boolean metric set to 1 for each running sandbox.", true);
    public static readonly Metric SandboxCheckpointedMetric = G("sandbox_checkpointed", "Boolean metric set to 1 for each checkpointed sandbox.", true);
    public static readonly Metric SandboxRestoredMetric = G("sandbox_restored", "Boolean metric set to 1 for each restored sandbox.", true);
    public static readonly Metric SandboxCPUTimeSavedMSMetric = G("sandbox_cpu_time_saved_milliseconds", "CPU time saved for each restored sandbox (in milliseconds).", true);
    public static readonly Metric SandboxWallTimeSavedMSMetric = G("sandbox_wall_time_saved_milliseconds", "Wall time saved for each restored sandbox (in milliseconds).", true);
    public static readonly Metric SandboxMetadataMetric = G("sandbox_metadata", "Key-value pairs about per-sandbox metadata.", true);
    public static readonly Metric SandboxCapabilitiesMetric = G("sandbox_capabilities", "Linux capabilities added within containers of the sandbox.", true);

    /// <summary>The label of SandboxCapabilitiesMetric that names the capability.</summary>
    public const string SandboxCapabilitiesMetricLabel = "capability";

    public static readonly Metric SpecMetadataMetric = G("spec_metadata", "Key-value pairs about OCI spec metadata.", true);
    public static readonly Metric SandboxCreationMetric = G("sandbox_creation_time_seconds", "When the sandbox was created, as a unix timestamp in seconds.", true);
    public static readonly Metric MetricServerPresenceMetric = G("metric_server_presence", "Boolean metric always set to 1 for the metric server process.", false);
    public static readonly Metric NumRunningSandboxesMetric = G("num_sandboxes_running", "Number of sandboxes running at present.", false);
    public static readonly Metric NumCannotExportSandboxesMetric = G("num_sandboxes_broken_metrics", "Number of sandboxes from which we cannot export metrics.", false);
    public static readonly Metric NumTotalSandboxesMetric = G("num_sandboxes_total", "Counter of sandboxes that have ever been started.", false, PromType.Counter);
    public static readonly Metric NumCheckpointedSandboxesMetric = G("num_sandboxes_checkpointed", "Counter of sandboxes that have been checkpointed.", false, PromType.Counter);
    public static readonly Metric NumRestoredSandboxesMetric = G("num_sandboxes_restored", "Counter of sandboxes that have been restored.", false, PromType.Counter);
    public static readonly Metric ProcessStartTimeSeconds = new() { Prom = PromPkg.ProcessStartTimeSeconds, PerSandbox = false };

    /// <summary>Every metric that the metric server generates (Go: Metrics).</summary>
    public static readonly Metric[] All =
    [
        SandboxPresenceMetric,
        SandboxRunningMetric,
        SandboxMetadataMetric,
        SandboxCheckpointedMetric,
        SandboxRestoredMetric,
        SandboxCPUTimeSavedMSMetric,
        SandboxWallTimeSavedMSMetric,
        SandboxCapabilitiesMetric,
        SpecMetadataMetric,
        SandboxCreationMetric,
        MetricServerPresenceMetric,
        NumRunningSandboxesMetric,
        NumCannotExportSandboxesMetric,
        NumTotalSandboxesMetric,
        NumCheckpointedSandboxesMetric,
        NumRestoredSandboxesMetric,
        ProcessStartTimeSeconds,
    ];
}
