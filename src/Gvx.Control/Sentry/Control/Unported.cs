// Ports of pkg/sentry/control/metrics.go, and the handler surface of
// cgroups.go, fs.go, pprof.go, and state.go. GetRegisteredMetrics is
// ported. The others need subsystems the port lacks (the cgroup registry,
// tar and mount support, the Go profiler, the kernel save, the conversion
// of metric snapshots to Prometheus snapshots); they throw
// NotSupportedException with the missing piece named.

using Gvx.Sentry.Control.Controlapi;
using Gvx.Urpc;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MetricPkg = Gvx.Metric.Metric;

namespace Gvx.Sentry.Control;

/// <summary>Metrics-related control functions (Go: Metrics).</summary>
public sealed class Metrics
{
    /// <summary>The metric registration data, for checking exported metrics (Go: GetRegisteredMetrics).</summary>
    public void GetRegisteredMetrics(GetRegisteredMetricsOpts _, MetricsRegistrationResponse output)
    {
        if (MetricPkg.GetMetricRegistration(out var registration) is { } err)
        {
            throw new InvalidOperationException(err.Message);
        }
        output.RegisteredMetrics = registration;
    }

    /// <summary>Exports a metric snapshot (Go: Export). Not ported: metric snapshots do not convert to Prometheus snapshots yet.</summary>
    public void Export(MetricsExportOpts opts, MetricsExportData output)
    {
        // Go compiles the filter first, so a bad expression fails the same way.
        _ = opts.FilterFunc();
        throw Unported("Metrics.Export", "the metric to Prometheus snapshot conversion");
    }

    internal static NotSupportedException Unported(string handler, string missing) =>
        new($"control: {handler} is not ported (needs {missing})");
}

/// <summary>The options of Metrics.GetRegisteredMetrics (Go: GetRegisteredMetricsOpts).</summary>
public sealed class GetRegisteredMetricsOpts;

/// <summary>Cgroup control file access (Go: Cgroups). Not ported: it needs the cgroup registry.</summary>
public sealed class Cgroups
{
    public KernelT Kernel { get; set; } = null!;

    public void ReadControlFiles(CgroupsReadArgs args, CgroupsResults output) =>
        throw Metrics.Unported("Cgroups.ReadControlFiles", "the cgroup registry");

    public void WriteControlFiles(CgroupsWriteArgs args, CgroupsResults output) =>
        throw Metrics.Unported("Cgroups.WriteControlFiles", "the cgroup registry");
}

/// <summary>The options of Fs.Cat (Go: CatOpts).</summary>
public sealed class CatOpts : Gvx.Urpc.FilePayload
{
    [System.Text.Json.Serialization.JsonPropertyName("files")]
    public string[]? FilePaths { get; set; }
}

/// <summary>File system control functions (Go: Fs). Not ported: it needs tar, the container mount namespaces, and mount option parsing.</summary>
public sealed class Fs
{
    public KernelT Kernel { get; set; } = null!;

    public void TarRootfsUpperLayer(TarRootfsUpperLayerOpts o, Empty _) =>
        throw Metrics.Unported("Fs.TarRootfsUpperLayer", "the rootfs upper layer tar writer");

    public void Cat(CatOpts o, Empty _) => throw Metrics.Unported("Fs.Cat", "the container mount namespaces");
}

/// <summary>Profiling control functions (Go: Profile). Not ported: the Go runtime profilers have no .NET equivalent here.</summary>
public sealed class Profile : IStopper
{
    public KernelT Kernel { get; set; } = null!;

    /// <summary>Go: NewProfile.</summary>
    public static Profile NewProfile(KernelT k) => new() { Kernel = k };

    /// <summary>Stops profiling; nothing runs here.</summary>
    public void Stop()
    {
    }

    public void CPU(CPUProfileOpts o, Empty _) => throw Metrics.Unported("Profile.CPU", "a CPU profiler");

    public void Heap(HeapProfileOpts o, Empty _) => throw Metrics.Unported("Profile.Heap", "a heap profiler");

    public void Goroutine(GoroutineProfileOpts o, Empty _) => throw Metrics.Unported("Profile.Goroutine", "a goroutine profiler");

    public void Block(BlockProfileOpts o, Empty _) => throw Metrics.Unported("Profile.Block", "a block profiler");

    public void Mutex(MutexProfileOpts o, Empty _) => throw Metrics.Unported("Profile.Mutex", "a mutex profiler");

    public void Trace(TraceProfileOpts o, Empty _) => throw Metrics.Unported("Profile.Trace", "an execution tracer");
}

/// <summary>The modes of the save/restore binary (Go: SaveRestoreExecMode).</summary>
public static class SaveRestoreExecMode
{
    public const string Save = "save";
    public const string Restore = "restore";
    public const string Resume = "resume";

    /// <summary>Go: saveRestoreExecEnvVar.</summary>
    internal const string EnvVar = "GVISOR_SAVE_RESTORE_AUTO_EXEC_MODE";
}

/// <summary>The save and restore control functions of state.go. Not ported: they need the kernel save.</summary>
public static class StateControl
{
    /// <summary>Returned when an RPC's file payload does not hold exactly one file (Go: ErrInvalidFiles).</summary>
    public const string ErrInvalidFiles = "exactly one file must be provided";

    /// <summary>Go: Save.</summary>
    public static void Save(KernelT k, Watchdog? w, State.SaveOpts saveOpts, SaveRestoreExecOpts? execOpts) =>
        throw Metrics.Unported("state Save", "kernel.SaveTo and the save/restore exec hooks");

    /// <summary>Go: ConvertToStateSaveOpts.</summary>
    public static State.SaveOpts ConvertToStateSaveOpts(SaveOpts o) =>
        throw Metrics.Unported("ConvertToStateSaveOpts", "checkpoint file and gofer page writers");
}
