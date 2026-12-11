// Port of runsc/cmd/metricserver/metricserver_main.go: the runsc-metric-server
// binary, which implements the "runsc metric-server" subcommand.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;
using MetricServerT = Gvx.Runsc.Metricserver.Server;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd.Metricserver;

/// <summary>The "metric-server" command of the metric server binary (Go: cmd).</summary>
public sealed class MetricServerCmd(FlagSet commandLine) : Metricservercmd.Cmd
{
    /// <summary>Called with the server before it runs, for tests that stop it in process.</summary>
    internal Action<MetricServerT>? OnServer { get; set; }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        Config conf = null!;
        try
        {
            conf = Config.NewFromFlags(commandLine);
        }
        catch (Exception e) when (e is RunscException or ConfigException)
        {
            RunscUtil.Fatalf(e.Message);
        }
        if (conf.MetricServer.Length == 0 || conf.RootDir.Length == 0)
        {
            commandLine.Usage?.Invoke();
            return ExitStatus.ExitUsageError;
        }
        var server = new MetricServerT
        {
            Config = conf,
            PIDFile = PIDFile.Value,
            ExporterPrefix = ExporterPrefix.Value,
            ExposeProfileEndpoints = ExposeProfileEndpoints.Value,
            AllowUnknownRoot = AllowUnknownRoot.Value,
        };
        OnServer?.Invoke(server);
        try
        {
            server.Run();
        }
        catch (RunscException e)
        {
            return RunscUtil.Errorf(e.Message);
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>The entry point of runsc-metric-server.</summary>
public static class MetricserverMain
{
    /// <summary>Runs the binary with Go's os.Args and returns its exit code (Go: main).</summary>
    public static int Main(string[] osArgs, Action<MetricServerT>? onServer = null)
    {
        GoProcess.Args = osArgs;
        var commandLine = new FlagSet(osArgs[0], ErrorHandling.ExitOnError);
        var cdr = new Commander(commandLine, GoPath.Base(osArgs[0]));
        cdr.Register(new MetricServerCmd(commandLine) { OnServer = onServer }, "metrics");
        Config.RegisterFlags(commandLine);
        commandLine.Parse(osArgs[1..]);
        GvisorbinariesPkg.VerifyMatchingRelease(GvisorbinariesPkg.MetricServer);
        ExitStatus code = cdr.Execute();
        if (code == ExitStatus.ExitSuccess)
        {
            return 0;
        }
        Log.Warningf($"Failure to execute command, err: {(int)code}");
        return 128;
    }
}
