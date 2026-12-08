// Port of runsc/cmd/trace: the "trace" command and its create, delete,
// list, metadata, and procfs subcommands.

using System.Text;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Seccheck;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SeccheckPkg = Gvx.Sentry.Seccheck.Seccheck;

namespace Gvx.Runsc.Cmd.Trace;

/// <summary>Implements the "trace" command (Go: trace.Trace).</summary>
public sealed class Trace : ISubCommand
{
    public string Name() => "trace";

    public string Synopsis() => "manages trace sessions for a given sandbox";

    public string Usage()
    {
        var buf = new StringWriter(new StringBuilder("Usage: trace <flags> <subcommand> <subcommand args>\n\n"));
        Commander cdr = CreateCommander(new FlagSet("", ErrorHandling.ContinueOnError));
        cdr.VisitGroups(grp => cdr.ExplainGroup(buf, grp));
        return buf.ToString();
    }

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        SeccheckPkg.Initialize();
        return CreateCommander(f).Execute(args);
    }

    private static Commander CreateCommander(FlagSet f)
    {
        var cdr = new Commander(f, "trace");
        cdr.Register(cdr.HelpCommand(), "");
        cdr.Register(cdr.FlagsCommand(), "");
        cdr.Register(new CreateCmd(), "");
        cdr.Register(new DeleteCmd(), "");
        cdr.Register(new ListCmd(), "");
        cdr.Register(new MetadataCmd(), "");
        cdr.Register(new ProcfsCmd(), "");
        return cdr;
    }

    // Loads the root container of a sandbox, or exits (the shared prologue).
    private static RunscContainer LoadSandbox(Config conf, string id)
    {
        try
        {
            return RunscContainer.Load(conf.RootDir, new FullID { ContainerID = id }, new LoadOpts { SkipCheck = true, ReadOnly = true, RootContainer = true });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"loading sandbox: {e.Message}");
            throw;
        }
    }

    private sealed class CreateCmd : ICommand
    {
        private readonly StringValue _config = new();
        private readonly BoolValue _force = new();

        public string Name() => "create";

        public string Synopsis() => "create a trace session";

        public string Usage() => "create [flags] <sandbox id> - create a trace session\n";

        public void SetFlags(FlagSet f)
        {
            f.StringVar(_config, "config", "", "path to the JSON file that describes the session being created");
            f.BoolVar(_force, "force", false, "deletes a conflicting session, if one exists");
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 1)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            if (_config.Value.Length == 0)
            {
                f.Usage!();
                return RunscUtil.Errorf("missing path to configuration file, please set --config=[path]");
            }
            throw CmdFuncs.Unported("trace session config decoding and Sandbox.CreateTraceSession (runsc/sandbox/sandbox.go)");
        }
    }

    private sealed class DeleteCmd : ICommand
    {
        private readonly StringValue _sessionName = new();

        public string Name() => "delete";

        public string Synopsis() => "delete a trace session";

        public string Usage() => "delete [flags] <sandbox id> - delete a trace session\n";

        public void SetFlags(FlagSet f) => f.StringVar(_sessionName, "name", "", "name of session to be deleted");

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 1)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            if (_sessionName.Value.Length == 0)
            {
                f.Usage!();
                return RunscUtil.Errorf("missing session name, please set --name");
            }
            LoadSandbox((Config)args[0]!, f.Arg(0));
            throw CmdFuncs.Unported("Sandbox.DeleteTraceSession (runsc/sandbox/sandbox.go)");
        }
    }

    private sealed class ListCmd : ICommand
    {
        public string Name() => "list";

        public string Synopsis() => "list all trace sessions";

        public string Usage() => "list - list all trace sessions\n";

        public void SetFlags(FlagSet f)
        {
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 1)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            LoadSandbox((Config)args[0]!, f.Arg(0));
            throw CmdFuncs.Unported("Sandbox.ListTraceSessions (runsc/sandbox/sandbox.go)");
        }
    }

    private sealed class MetadataCmd : ICommand
    {
        public string Name() => "metadata";

        public string Synopsis() => "list all trace points configuration information";

        public string Usage() => "metadata - list all trace points configuration information\n";

        public void SetFlags(FlagSet f)
        {
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            GoProcess.Stdout.Write(Metadata());
            return ExitStatus.ExitSuccess;
        }

        /// <summary>
        /// The points sorted by name, then the sinks. Go lists the sinks in
        /// map order; the port sorts them by name, one of Go's outcomes.
        /// </summary>
        internal static string Metadata()
        {
            var sb = new StringBuilder();
            var points = SeccheckPkg.Points.Values.ToList();
            points.Sort((a, b) => string.CompareOrdinal(a.Name, b.Name));
            sb.Append($"POINTS ({SeccheckPkg.Points.Count})\n");
            foreach (PointDesc pt in points)
            {
                string opt = string.Join('|', (pt.OptionalFields ?? []).Select(x => x.Name));
                string ctx = string.Join('|', (pt.ContextFields ?? []).Select(x => x.Name));
                sb.Append($"Name: {pt.Name}, optional fields: [{opt}], context fields: [{ctx}]\n");
            }
            sb.Append($"\nSINKS ({SeccheckPkg.Sinks.Count})\n");
            foreach (string name in SeccheckPkg.Sinks.Keys.Order(StringComparer.Ordinal))
            {
                sb.Append($"Name: {name}\n");
            }
            return sb.ToString();
        }
    }

    private sealed class ProcfsCmd : ICommand
    {
        public string Name() => "procfs";

        public string Synopsis() => "dump procfs state for sandbox";

        public string Usage() => "procfs <sandbox id> - get procfs dump for a trace session\n";

        public void SetFlags(FlagSet f)
        {
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 1)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            LoadSandbox((Config)args[0]!, f.Arg(0));
            throw CmdFuncs.Unported("Sandbox.ProcfsDump (runsc/sandbox/sandbox.go)");
        }
    }
}
