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
            SessionConfig sessionConfig;
            try
            {
                sessionConfig = DecodeTraceConfig(_config.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"loading config file: {e.Message}");
            }
            RunscContainer c = LoadSandbox((Config)args[0]!, f.Arg(0));
            try
            {
                c.Sandbox!.CreateTraceSession(sessionConfig, _force.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"creating session: {e.Message}");
            }
            GoProcess.Stdout.Write($"Trace session {GoText.Quote(sessionConfig.Name)} created.\n");
            return ExitStatus.ExitSuccess;
        }

        /// <summary>
        /// Decodes the file as a SessionConfig, or else as an InitConfig and
        /// returns its trace session (Go: decodeTraceConfig). Go retries with
        /// the same json.Decoder after seeking the file, so the retry reads
        /// what follows the first JSON value, or repeats a syntax error.
        /// </summary>
        internal static SessionConfig DecodeTraceConfig(string path)
        {
            byte[] data = GoOs.ReadFile(path);
            Gvx.Errors.GoError? err = SessionConfig.Decode(data, out SessionConfig config);
            if (err is null)
            {
                // Success, we're done.
                return config;
            }
            Log.Debugf($"Config file is not a seccheck.SessionConfig, try with sentryapi.InitConfig instead: {err.Message}");
            if (!err.Message.StartsWith("json: unknown field", StringComparison.Ordinal) &&
                !err.Message.StartsWith("json: cannot unmarshal", StringComparison.Ordinal))
            {
                // The decoder keeps a syntax error and returns it again.
                throw new RunscException($"invalid configuration file: {err.Message}");
            }
            // The first value was consumed; decode what follows it.
            var r = new System.Text.Json.Utf8JsonReader(data);
            r.Read();
            r.Skip();
            ReadOnlySpan<byte> rest = data.AsSpan((int)r.BytesConsumed);
            if (rest.Trim(" \t\r\n"u8).IsEmpty)
            {
                throw new RunscException("invalid configuration file: EOF");
            }
            try
            {
                return Gvx.Runsc.Boot.Sentryapi.Sentryapi.ReadInitConfig(rest).TraceSession;
            }
            catch (InvalidOperationException e)
            {
                throw new RunscException($"invalid configuration file: {e.Message}", e);
            }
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
            RunscContainer c = LoadSandbox((Config)args[0]!, f.Arg(0));
            try
            {
                c.Sandbox!.DeleteTraceSession(_sessionName.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"deleting session: {e.Message}");
            }
            GoProcess.Stdout.Write($"Trace session {GoText.Quote(_sessionName.Value)} deleted.\n");
            return ExitStatus.ExitSuccess;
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
            RunscContainer c = LoadSandbox((Config)args[0]!, f.Arg(0));
            SessionConfig[]? sessions = null;
            try
            {
                sessions = c.Sandbox!.ListTraceSessions();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"listing sessions: {e.Message}");
            }
            var sb = new StringBuilder();
            sb.Append($"SESSIONS ({sessions?.Length ?? 0})\n");
            foreach (SessionConfig session in sessions ?? [])
            {
                sb.Append($"{GoText.Quote(session.Name)}\n");
                foreach (SinkConfig sink in session.Sinks ?? [])
                {
                    sb.Append($"\tSink: {GoText.Quote(sink.Name)}, dropped: {sink.Status.DroppedCount}\n");
                }
            }
            GoProcess.Stdout.Write(sb.ToString());
            return ExitStatus.ExitSuccess;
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
            RunscContainer c = LoadSandbox((Config)args[0]!, f.Arg(0));
            Gvx.Runsc.Boot.Procfs.ProcessProcfsDump[]? dump = null;
            try
            {
                dump = c.Sandbox!.ProcfsDump();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"procfs dump: {e.Message}");
            }
            var sb = new StringBuilder("PROCFS DUMP\n");
            foreach (Gvx.Runsc.Boot.Procfs.ProcessProcfsDump procDump in dump ?? [])
            {
                sb.Append('\n').Append(procDump.ToJson()).Append('\n');
            }
            GoProcess.Stdout.Write(sb.ToString());
            return ExitStatus.ExitSuccess;
        }
    }
}
