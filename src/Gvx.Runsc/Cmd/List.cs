// Port of runsc/cmd/list.go: the "list" command.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "list" command (Go: cmd.List).</summary>
public sealed class List : ISubCommand
{
    // How long list waits to check whether containers stopped (Go: listCheckTimeout).
    private static readonly TimeSpan s_listCheckTimeout = TimeSpan.FromSeconds(5);

    private readonly BoolValue _quiet = new();
    private readonly StringValue _format = new();
    private readonly BoolValue _sandbox = new();

    public string Name() => "list";

    public string Synopsis() => "list containers started by runsc with the given root";

    public string Usage() => "list [flags]\n";

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_quiet, "quiet", false, "only list container ids");
        f.StringVar(_format, "format", "text", "output format: 'text' (default) or 'json'");
        f.BoolVar(_sandbox, "sandbox", false, "limit output to sandboxes only");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        try
        {
            Run(conf.RootDir, GoProcess.Stdout);
        }
        catch (RunscException e)
        {
            RunscUtil.Fatalf(e.Message);
        }
        return ExitStatus.ExitSuccess;
    }

    private void Run(string rootDir, TextWriter output)
    {
        List<FullID> ids = _sandbox.Value ? RunscContainer.ListSandboxes(rootDir) : RunscContainer.List(rootDir);
        if (_quiet.Value)
        {
            var sb = new System.Text.StringBuilder();
            foreach (FullID id in ids)
            {
                sb.Append(id.ContainerID).Append('\n');
            }
            output.Write(sb.ToString());
            return;
        }

        // Load the containers in parallel; a container whose check does not
        // finish in time is reported with its saved status.
        var results = new Task<RunscContainer>[ids.Count];
        for (int i = 0; i < ids.Count; i++)
        {
            FullID id = ids[i];
            results[i] = Task.Run(() => RunscContainer.Load(rootDir, id, new LoadOpts { Exact = true, ReadOnly = true }));
        }
        DateTime deadline = DateTime.UtcNow + s_listCheckTimeout;
        var containers = new List<RunscContainer>();
        for (int i = 0; i < ids.Count; i++)
        {
            FullID id = ids[i];
            RunscContainer? c = null;
            Exception? err = null;
            try
            {
                TimeSpan left = deadline - DateTime.UtcNow;
                if (results[i].Wait(left < TimeSpan.Zero ? TimeSpan.Zero : left))
                {
                    c = results[i].Result;
                }
                else
                {
                    Log.Warningf($"Timed out checking whether container {GoText.Quote(id.ContainerID)} stopped, reporting its saved status");
                    c = RunscContainer.Load(rootDir, id, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true });
                }
            }
            catch (AggregateException e) when (e.InnerException is not null)
            {
                err = e.InnerException;
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                err = e;
            }
            if (err is not null)
            {
                Log.Warningf($"Skipping container {id.QuotedV()}: {err.Message}");
                continue;
            }
            containers.Add(c!);
        }

        switch (_format.Value)
        {
            case "text":
            {
                var w = new TabWriter(12, 3, (byte)' ');
                w.Write("ID\tPID\tSTATUS\tBUNDLE\tCREATED\tOWNER\n");
                foreach (RunscContainer c in containers)
                {
                    w.Write($"{c.ID}\t{c.SandboxPid()}\t{c.Status}\t{c.BundleDir}\t{c.CreatedAt.FormatRfc3339Nano()}\t{c.Owner}\n");
                }
                output.Write(w.Flush());
                break;
            }
            case "json":
            {
                List<SpecState>? states = null;
                foreach (RunscContainer c in containers)
                {
                    (states ??= []).Add(c.State());
                }
                output.Write(System.Text.Encoding.UTF8.GetString(SpecJson.MarshalList(states)) + "\n");
                break;
            }
            default:
                throw new RunscException($"unknown list format {GoText.Quote(_format.Value)}");
        }
    }
}
