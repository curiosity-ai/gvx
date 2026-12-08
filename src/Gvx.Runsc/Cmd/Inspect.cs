// Port of runsc/cmd/ps.go, events.go, usage.go, read.go, read_control.go,
// write_control.go, and metric_export.go: commands that inspect a running
// sandbox through its control server.

using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Control.Controlapi;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "ps" command (Go: cmd.PS).</summary>
public sealed class PS : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _format = new();

    public string Name() => "ps";

    public string Synopsis() => "ps displays the processes running inside a container";

    public string Usage() => "<container-id> [ps options]";

    public void SetFlags(FlagSet f) => f.StringVar(_format, "format", "table", "output format. Select one of: table or json (default: table)");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });
        Process[]? pList = null;
        try
        {
            pList = c.Processes();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"getting processes for container: {e.Message}");
        }
        GoProcess.Stdout.Write(FormatProcesses(_format.Value, pList) + "\n");
        return ExitStatus.ExitSuccess;
    }

    /// <summary>Formats a process list as ps prints it, or exits for an unknown format.</summary>
    internal static string FormatProcesses(string format, Process[]? pList)
    {
        switch (format)
        {
            case "table":
                return Controlapi.ProcessListToTable(pList);
            case "json":
                return Controlapi.PrintPIDsJSON(pList);
            default:
                RunscUtil.Fatalf($"unsupported format: {format}");
                return "";
        }
    }
}

/// <summary>Implements the "events" command (Go: cmd.Events).</summary>
public sealed class Events : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly IntValue _intervalSec = new();
    private readonly BoolValue _stats = new();

    public string Name() => "events";

    public string Synopsis() => "display container events such as OOM notifications, cpu, memory, and IO usage statistics";

    public string Usage() => """
        <container-id>

        Where "<container-id>" is the name for the instance of the container.

        The events command displays information about the container. By default the
        information is displayed once every 5 seconds.

        OPTIONS:

        """;

    public void SetFlags(FlagSet f)
    {
        f.IntVar(_intervalSec, "interval", 5, "set the stats collection interval, in seconds");
        f.BoolVar(_stats, "stats", false, "display the container's stats then exit");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        long durNs = _intervalSec.Value * 1_000_000_000;
        for (bool first = true; ; first = false)
        {
            if (!first && durNs > 0)
            {
                Thread.Sleep(TimeSpan.FromTicks(durNs / 100));
            }
            EventOut ev;
            try
            {
                ev = c.Event();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Error getting events for container: {e.Message}");
                if (_stats.Value)
                {
                    return ExitStatus.ExitFailure;
                }
                continue;
            }
            var dst = new Gvx.Urpc.GoJsonBuffer(1024);
            Gvx.Urpc.Urpc.WriteValue(dst, ev.Event, SentryapiJson.Default.Event);
            GoProcess.Stdout.Write(System.Text.Encoding.UTF8.GetString(dst.WrittenSpan) + "\n");
            if (_stats.Value)
            {
                return ExitStatus.ExitSuccess;
            }
        }
    }
}

/// <summary>Implements the "usage" command (Go: cmd.Usage).</summary>
public sealed class Usage : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly BoolValue _full = new();
    private readonly BoolValue _fd = new();

    public string Name() => "usage";

    public string Synopsis() => "Usage shows application memory usage across various categories in bytes.";

    string ICommand.Usage() => "usage [flags] <container id> - print memory usages to standard output.\n";

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_full, "full", false, "enumerate all usage by categories");
        f.BoolVar(_fd, "fd", false, "retrieves a subset of usage through the established usage FD");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer cont = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });
        if (_fd.Value)
        {
            MemoryUsageRecord m = null!;
            try
            {
                m = cont.Sandbox!.UsageFD();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"usagefd failed: {e.Message}");
            }
            using (m)
            {
                (ulong mapped, ulong unknown, ulong total) = (0, 0, 0);
                try
                {
                    (mapped, unknown, total) = m.Fetch();
                }
                catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
                {
                    RunscUtil.Fatalf($"Fetch memory usage failed: {e.Message}");
                }
                RunscUtil.Infof($"Mapped {mapped}, Unknown {unknown}, Total {total}\n");
            }
        }
        else
        {
            MemoryUsage m = null!;
            try
            {
                m = cont.Sandbox!.Usage(_full.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"usage failed: {e.Message}");
            }
            // Go: json.Encoder with SetIndent("", "  ").
            string json = $"{{\n  \"Unknown\": {m.Unknown},\n  \"System\": {m.System},\n  \"Anonymous\": {m.Anonymous},\n  \"PageCache\": {m.PageCache},\n  \"Mapped\": {m.Mapped},\n  \"Tmpfs\": {m.Tmpfs},\n  \"Ramdiskfs\": {m.Ramdiskfs},\n  \"Total\": {m.Total}\n}}\n";
            byte[] b = System.Text.Encoding.UTF8.GetBytes(json);
            new Writer().Write(b, 0, b.Length);
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "read" command (Go: cmd.Read).</summary>
public sealed class Read : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly Int64Value _offset = new();
    private readonly Int64Value _size = new();

    public string Name() => "read";

    public string Synopsis() => "read a file of the sandbox given the path";

    public string Usage() => """
        read [flags] <container-id> <path> - read a file of the sandbox given the path

        Where "<container-id>" is the name for the instance of the container, and
        "<path>" is the path to the file in the sandbox to read. Size and offset can be specified via the --size and --offset flags.

        EXAMPLE:
               # runsc read --size 4096 --offset 0 <container-id> /etc/passwd
               # runsc read <container-id> /etc/passwd

        """;

    public void SetFlags(FlagSet f)
    {
        f.Int64Var(_offset, "offset", 0, "byte offset in the file to read from");
        f.Int64Var(_size, "size", 0, "maximum size to read (0 means unlimited)");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 2)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true }, "Failed to load container");
        try
        {
            using FileStream stdout = GoFile.Stdio(1);
            c.Sandbox!.ReadFile(c.ID, f.Arg(1), _offset.Value, _size.Value, stdout);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoProcess.Stderr.Write($"ERROR: {e.Message}\n");
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "read-control" command (Go: cmd.ReadControl).</summary>
public sealed class ReadControl : ISubCommand
{
    private readonly ContainerLoader _loader = new();

    public string Name() => "read-control";

    public string Synopsis() => "read a cgroups control value inside the container";

    public string Usage() => """
        read-control <container-id> <controller> <cgroup-path> <control-value-name>

        Where "<container-id>" is the name for the instance of the container,
        "<controller>" is the name of an active cgroup controller (used for cgroup v1
        hierarchies; ignored for cgroup v2 unified hierarchy), <cgroup-path> is the path
        to the cgroup to read and <control-value-name> is the name of the control file
        to read.

        EXAMPLE:
               # cgroup v1:
               # runsc read-control <container-id> cpuacct / cpuacct.usage
               # cgroup v2:
               # runsc read-control <container-id> memory / memory.current
               # runsc read-control <container-id> cpu / cpu.stat

        """;

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 4)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });
        string output;
        try
        {
            output = c.Sandbox!.CgroupsReadControlFile(new CgroupControlFile { Controller = f.Arg(1), Path = f.Arg(2), Name = f.Arg(3) });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoProcess.Stdout.Write($"ERROR: {e.Message}\n");
            return ExitStatus.ExitFailure;
        }
        GoProcess.Stdout.Write(output + "\n");
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "write-control" command (Go: cmd.WriteControl).</summary>
public sealed class WriteControl : ISubCommand
{
    private readonly ContainerLoader _loader = new();

    public string Name() => "write-control";

    public string Synopsis() => "write a cgroups control value inside the container";

    public string Usage() => """
        write-control <container-id> <controller> <cgroup-path> <control-value-name> <data-to-write>

        Where "<container-id>" is the name for the instance of the container,
        "<controller>" is the name of an active cgroup controller (used for cgroup v1
        hierarchies; ignored for cgroup v2 unified hierarchy), <cgroup-path> is the path
        to the cgroup to write and <control-value-name> is the name of the control file
        to write.

        EXAMPLE:
               # cgroup v1:
               # runsc write-control <container-id> memory / memory.limit_in_bytes 536870912
               # cgroup v2:
               # runsc write-control <container-id> memory /subcgroup memory.max 524288000
               # runsc write-control <container-id> memory /subcgroup memory.max max

        """;

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 5)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });
        try
        {
            c.Sandbox!.CgroupsWriteControlFile(new CgroupControlFile { Controller = f.Arg(1), Path = f.Arg(2), Name = f.Arg(3) }, f.Arg(4));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            GoProcess.Stdout.Write($"ERROR: {e.Message}\n");
            return ExitStatus.ExitFailure;
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "export-metrics" command (Go: cmd.MetricExport).</summary>
public sealed class MetricExport : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _exporterPrefix = new();
    private readonly StringValue _sandboxMetricsFilter = new();

    public string Name() => "export-metrics";

    public string Synopsis() => "export metric data for the sandbox";

    public string Usage() => "export-metrics [-exporter-prefix=<runsc_>] <container id> - prints sandbox metric data in Prometheus metric format\n";

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_exporterPrefix, "exporter-prefix", "runsc_", "Prefix for all metric names, following Prometheus exporter convention");
        f.StringVar(_sandboxMetricsFilter, "sandbox-metrics-filter", "", "If set, filter exported metrics using the specified regular expression. This filtering is applied before adding --exporter-prefix.");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer cont = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        Dictionary<string, string> prometheusLabels = Gvx.Runsc.Metricserver.Containermetrics.Containermetrics.SandboxPrometheusLabels(cont);
        Gvx.Prometheus.Snapshot? snapshot = null;
        try
        {
            snapshot = cont.Sandbox!.ExportMetrics(new MetricsExportOpts { OnlyMetrics = _sandboxMetricsFilter.Value });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"ExportMetrics failed: {e.Message}");
        }
        string commentHeader = $"Command-line export for sandbox {cont.Sandbox!.ID}";
        if (_sandboxMetricsFilter.Value.Length != 0)
        {
            commentHeader = $"{commentHeader} (filtered using regular expression: {GoText.Quote(_sandboxMetricsFilter.Value)})";
        }
        using FileStream stdout = GoFile.Stdio(1);
        var snapshots = new Dictionary<Gvx.Prometheus.Snapshot, Gvx.Prometheus.SnapshotExportOptions>
        {
            [snapshot!] = new Gvx.Prometheus.SnapshotExportOptions { ExporterPrefix = _exporterPrefix.Value, ExtraLabels = prometheusLabels },
        };
        if (Gvx.Prometheus.Prometheus.Write(stdout, new Gvx.Prometheus.ExportOptions { CommentHeader = commentHeader }, snapshots, out long written) is { } werr)
        {
            RunscUtil.Fatalf($"Cannot write metrics to stdout: {werr.Message}");
        }
        RunscUtil.Infof($"Wrote {written} bytes of Prometheus metric data to stdout");
        return ExitStatus.ExitSuccess;
    }
}
