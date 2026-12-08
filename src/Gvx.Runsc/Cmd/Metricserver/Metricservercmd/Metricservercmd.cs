// Port of runsc/cmd/metricserver/metricservercmd: the flags of the
// "metric-server" command, shared by runsc and the metric server binary.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using OciSpec = Gvx.Specs.Spec;

namespace Gvx.Runsc.Cmd.Metricserver.Metricservercmd;

/// <summary>The "metric-server" command without Execute (Go: metricservercmd.Cmd).</summary>
public abstract class Cmd : ISubCommand
{
    /// <summary>The prefix of every exported metric name.</summary>
    public StringValue ExporterPrefix { get; } = new();

    /// <summary>Where the server writes its own PID once it listens.</summary>
    public StringValue PIDFile { get; } = new();

    /// <summary>Whether to expose the profiling endpoints.</summary>
    public BoolValue ExposeProfileEndpoints { get; } = new();

    /// <summary>Whether to keep running when --root is missing or unreadable.</summary>
    public BoolValue AllowUnknownRoot { get; } = new();

    public string Name() => "metric-server";

    public string Synopsis() => "implements Prometheus metrics HTTP endpoint";

    public string Usage() => "-root=<root dir> -metric-server=<addr> metric-server [-exporter-prefix=<runsc_>]\n";

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public void SetFlags(FlagSet f)
    {
        f.StringVar(ExporterPrefix, "exporter-prefix", "runsc_", "Prefix for all metric names, following Prometheus exporter convention");
        f.StringVar(PIDFile, "pid-file", "", "If set, write the metric server's own PID to this file after binding to the --metric-server address. The parent directory of this file must already exist.");
        f.BoolVar(ExposeProfileEndpoints, "allow-profiling", false, "If true, expose /runsc-metrics/profile-cpu and /runsc-metrics/profile-heap to get profiling data about the metric server");
        f.BoolVar(AllowUnknownRoot, "allow-unknown-root", false, "if set, the metric server will keep running regardless of the existence of --root or the metric server's ability to access it.");
    }

    public abstract ExitStatus Execute(FlagSet f, params object?[] args);
}
