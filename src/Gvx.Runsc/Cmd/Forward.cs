// Port of runsc/cmd/forward.go and metric_server.go: commands that runsc
// forwards to a sidecar binary.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Gvisorbinaries;
using Gvx.Runsc.Subcommands;
using SidecarBinary = Gvx.Runsc.Gvisorbinaries.Binary;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

public static partial class CmdFuncs
{
    /// <summary>
    /// The top-level arguments of the running command line (Go:
    /// flag.CommandLine.Args()), set by the CLI before it runs a command.
    /// </summary>
    public static string[] CommandLineArgs
    {
        get => s_commandLineArgs.Value ?? [];
        set => s_commandLineArgs.Value = value;
    }

    private static readonly AsyncLocal<string[]?> s_commandLineArgs = new();

    /// <summary>Replaces this process with the Sentry binary, as invoked (Go: execSentry).</summary>
    internal static ExitStatus ExecSentry()
    {
        SidecarBinary sentry = GvisorbinariesPkg.GvisorSentry;
        string err;
        try
        {
            sentry.Exec(new Options { Argv = [.. GoProcess.Args], Envv = GoOs.Environ() });
            err = "<nil>";
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            err = e.Message;
        }
        return RunscUtil.Errorf($"Failed to run {GoText.Quote(string.Join(' ', CommandLineArgs))} in sidecar {GoText.Quote(sentry.Name)}: {err}");
    }
}

/// <summary>Forwards "metric-metadata" to the Sentry binary (Go: cmd.MetricMetadata).</summary>
public sealed class MetricMetadata : Sentry.Forwardcmd.MetricMetadata
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) => CmdFuncs.ExecSentry();
}

/// <summary>Forwards "nvproxy" to the Sentry binary (Go: cmd.Nvproxy).</summary>
public sealed class NvproxyForward : Nvproxy.Nvproxy
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) => CmdFuncs.ExecSentry();
}

/// <summary>Forwards "statefile" to the Sentry binary unless it reads only metadata (Go: cmd.Statefile).</summary>
public sealed class Statefile : Sentry.Forwardcmd.Statefile
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) =>
        MetadataOnly() || f.NArg() != 1 ? base.Execute(f, args) : CmdFuncs.ExecSentry();
}

/// <summary>Forwards "symbolize" to the Sentry binary (Go: cmd.Symbolize).</summary>
public sealed class Symbolize : Sentry.Forwardcmd.Symbolize
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) => CmdFuncs.ExecSentry();
}

/// <summary>Forwards the "syscalls" help topic to the Sentry binary (Go: cmd.Syscalls).</summary>
public sealed class Syscalls : Sentry.Forwardcmd.Syscalls
{
    public override ExitStatus Execute(FlagSet f, params object?[] args) => CmdFuncs.ExecSentry();
}

/// <summary>Runs the metric server sidecar (Go: cmd.MetricServer).</summary>
public sealed class MetricServer : Metricserver.Metricservercmd.Cmd
{
    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        string err;
        try
        {
            GvisorbinariesPkg.MetricServer.Exec(new Options { Argv = [.. GoProcess.Args], Envv = GoOs.Environ() });
            err = "<nil>";
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            err = e.Message;
        }
        RunscUtil.Fatalf($"metric server: {err}");
        return ExitStatus.ExitFailure;
    }
}
