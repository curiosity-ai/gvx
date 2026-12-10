// Port of runsc/cli/cli.go and help.go: the entry point of runsc binaries,
// which parses the top-level flags, builds the config, sets up logging, and
// runs the subcommand. Go keeps the flags and the commander in package
// globals; the port builds them per run, so a run can happen in-process.

using System.Globalization;
using System.Text;
using Gvx.Runsc.Cmd;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Gvisorbinaries;
using Gvx.Runsc.Specutils;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using Gvx.Time;
using OciSpec = Gvx.Specs.Spec;
using SidecarBinary = Gvx.Runsc.Gvisorbinaries.Binary;
using AutoplatformPkg = Gvx.Runsc.Autoplatform.Autoplatform;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using StarttimePkg = Gvx.Runsc.Starttime.Starttime;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cli;

/// <summary>Package-level functions of runsc/cli.</summary>
public static class Cli
{
    // A flag that prints the version. Docker uses it, so it stays (Go: versionFlagName).
    private const string VersionFlagName = "version";

    /// <summary>
    /// Runs the binary as the command line in osArgs says and exits with
    /// the subcommand's status (Go: Run). sidecar is the calling sidecar
    /// binary, or null for runsc. commands maps each top-level command to
    /// its group; helpTopics are extra "help" topics.
    /// </summary>
    public static void Run(SidecarBinary? sidecar, IReadOnlyList<(ISubCommand Cmd, string Group)> commands, IReadOnlyList<ICommand> helpTopics, string[] osArgs)
    {
        GoProcess.Args = osArgs;
        GoTime startTime = StarttimePkg.Get();

        // Go: flag.CommandLine and subcommands.DefaultCommander, with the
        // debugging flags that runsc/cli registers at init.
        var commandLine = new FlagSet(osArgs[0], ErrorHandling.ExitOnError);
        var cdr = new Commander(commandLine, GoPath.Base(osArgs[0]));
        IntValue logFD = commandLine.Int("log-fd", -1, "file descriptor to log to.  If set, the 'log' flag is ignored.");
        IntValue debugLogFD = commandLine.Int("debug-log-fd", -1, "file descriptor to write debug logs to.  If set, the 'debug-log-dir' flag is ignored.");
        IntValue panicLogFD = commandLine.Int("panic-log-fd", -1, "file descriptor to write Go's runtime messages.");
        IntValue coverageFD = commandLine.Int("coverage-fd", -1, "file descriptor to write Go coverage output.");

        BoolValue flagHelp = commandLine.Bool("help", false, "show information about runsc subcommands and exit");
        commandLine.BoolVar(flagHelp, "h", false, "equivalent to the 'help' flag");
        var help = new Help(cdr);
        cdr.Register(help, "");
        cdr.Register(cdr.FlagsCommand(), "");
        foreach ((ISubCommand cmd, string group) in commands)
        {
            cdr.Register(new HelpCommandWrapper(cmd), group);
        }
        foreach (ICommand cmd in helpTopics)
        {
            help.Register(cmd);
        }
        Config.RegisterFlags(commandLine);
        Gvx.Runsc.Gofer.Net.RunscHttpProxy.RegisterFlags(commandLine);
        if (commandLine.Lookup(VersionFlagName) is null)
        {
            commandLine.Bool(VersionFlagName, false, "show version and exit.");
        }
        commandLine.Parse(osArgs[1..]);
        CmdFuncs.CommandLineArgs = commandLine.Args();

        if (flagHelp.Value)
        {
            help.PrintTopLevelHelp();
            GoProcess.Exit(0);
        }
        if ((bool)Flag.Get(commandLine.Lookup(VersionFlagName)!.Value)!)
        {
            GoProcess.Stdout.Write($"runsc version {Version.Version.Get()}\n");
            GoProcess.Stdout.Write($"spec: {SU.Version}\n");
            GoProcess.Exit(0);
        }

        // Buffer the logs of initialization until the real target is known.
        var bufEmitter = new BufferedEmitter();
        Log.SetTarget(bufEmitter);

        Config.WarnOnDeprecatedFlagUsage(commandLine, GoProcess.Stderr);

        Config conf = null!;
        try
        {
            conf = Config.NewFromFlags(commandLine);
            Gvx.Runsc.Gofer.Net.RunscHttpProxy.Configure(conf);
        }
        catch (Exception e) when (e is RunscException or ConfigException)
        {
            RunscUtil.Fatalf(e.Message);
        }

        Stream? errorLogger = null;
        if (logFD.Value > -1)
        {
            errorLogger = GoFile.NewFile((int)logFD.Value, "error log file");
        }
        else if (conf.LogFilename.Length != 0)
        {
            try
            {
                errorLogger = GoOs.OpenLogFile(conf.LogFilename, Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_APPEND, new LogFileOpts());
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"error opening log file {GoText.Quote(conf.LogFilename)}: {e.Message}");
            }
        }
        RunscUtil.ErrorLogger = errorLogger;

        // Fetch the container ID and spec for the subcommand, if possible.
        string subCmdName = commandLine.Arg(0);
        ISubCommand? subCmd = null;
        FlagSet? subCmdFlags = null;
        string cid = "";
        OciSpec? spec = null;
        foreach ((ISubCommand cmd, string _) in commands)
        {
            if (cmd.Name() == subCmdName)
            {
                subCmd = cmd;
                break;
            }
        }
        if (subCmd is not null)
        {
            subCmdFlags = new FlagSet(subCmdName, ErrorHandling.ContinueOnError);
            ISubCommand raw = subCmd;
            subCmdFlags.Usage = () => cdr.ExplainCommand(cdr.Error, raw);
            subCmd.SetFlags(subCmdFlags);
            if (subCmdFlags.Parse(commandLine.Args()[1..]) is { } perr)
            {
                RunscUtil.Fatalf($"failed to parse flags for {GoText.Quote(subCmdName)}: {perr.Message}");
            }
            try
            {
                (cid, spec) = subCmd.FetchSpec(conf, subCmdFlags);
            }
            catch (Exception e) when (e is RunscException or IOException or ConfigException)
            {
                RunscUtil.Fatalf($"FetchSpec failed: {e.Message}");
            }
            if (spec is not null)
            {
                try
                {
                    SU.FixConfig(conf, spec);
                }
                catch (Exception e) when (e is RunscException or ConfigException)
                {
                    RunscUtil.Fatalf($"Failed to apply OCI spec annotations to runsc config: {e.Message}");
                }
            }
        }

        // Replace --platform=auto with a concrete platform.
        try
        {
            AutoplatformPkg.Resolve(conf, spec);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf(e.Message);
        }

        var lfOpts = new LogFileOpts
        {
            SandboxID = "<unknown>",
            CID = "<unknown>",
            Command = subCmdName,
            Timestamp = DateTimeOffset.FromUnixTimeMilliseconds(startTime.UnixNano() / 1_000_000).LocalDateTime,
        };
        if (spec is not null)
        {
            lfOpts.Test = SU.TestName(conf, spec);
            lfOpts.CID = cid;
            if (SU.IsRootContainer(spec))
            {
                lfOpts.SandboxID = cid;
            }
            else
            {
                SU.SandboxID(spec, out string sid);
                lfOpts.SandboxID = sid;
            }
        }

        Gvx.Refs.Refs.SetLeakMode(conf.ReferenceLeak);
        if (conf.Debug && SU.IsDebugCommand(conf, subCmdName))
        {
            Log.SetLevel(LogLevel.Debug);
        }

        var emitters = new List<IEmitter>();
        if (debugLogFD.Value > -1)
        {
            emitters.Add(NewEmitter(conf.DebugLogFormat, GoFile.NewFile((int)debugLogFD.Value, "debug log file")));
        }
        else if (conf.DebugLog.Length != 0 && SU.IsDebugCommand(conf, subCmdName))
        {
            FileStream? f = null;
            try
            {
                f = SU.OpenDebugLogFile(conf.DebugLog, lfOpts);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"error opening debug log file in {GoText.Quote(conf.DebugLog)}: {e.Message}");
            }
            emitters.Add(NewEmitter(conf.DebugLogFormat, f!));
        }
        else
        {
            // Stderr is reserved for the application.
            emitters.Add(new DiscardEmitter());
        }

        if (panicLogFD.Value > -1 || debugLogFD.Value > -1)
        {
            long fd = panicLogFD.Value >= 0 ? panicLogFD.Value : debugLogFD.Value;
            if (subCmd is not IInternalCommand)
            {
                RunscUtil.Fatalf($"flags --debug-log-fd and --panic-log-fd should only be passed to internal commands, but was passed to {GoText.Quote(subCmdName)}");
            }
            // The boot and gofer processes own their stdio; send panics to the log.
            int r = fd == 2 ? -(int)Gvx.Errors.Errno.EINVAL : Gvx.Interop.Posix.Dup2((int)fd, 2);
            if (r < 0)
            {
                RunscUtil.Fatalf($"error dup'ing fd {fd} to stderr: {Gvx.Errors.LinuxErr.HostMessage(Gvx.Host.HostErrno.FromResult(r))}");
            }
        }
        else if (conf.AlsoLogToStderr)
        {
            emitters.Add(NewEmitter(conf.DebugLogFormat, new TextWriterStream(GoProcess.Stderr)));
        }
        if (UserLogEmitter(conf, subCmdName, osArgs) is { } ul)
        {
            emitters.Add(ul);
        }
        Log.SetTarget(emitters.Count == 1 ? emitters[0] : new MultiEmitter([.. emitters]));
        bufEmitter.Drain(Log.Current.Emitter);

        const string delimString = "**************** gVisor ****************";
        Log.Infof($"{delimString}");
        Log.Infof($"Version {Version.Version.Get()}, {Environment.Version}, {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}, {Environment.ProcessorCount} CPUs, linux, PID {Environment.ProcessId}");
        Log.Infof($"Args: [{string.Join(' ', osArgs)}]");
        conf.Log();
        Log.Infof($"{delimString}");
        GvisorbinariesPkg.ReleaseEnforcementPolicy = conf.SidecarReleaseEnforcementPolicy;
        GvisorbinariesPkg.VerifyMatchingRelease(sidecar);

        if (coverageFD.Value >= 0)
        {
            Coverage.EnableReport(GoFile.NewFile((int)coverageFD.Value, "coverage file"));
        }
        if (conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            Log.Warningf($"Block the TERM signal. This is only safe in tests!");
            System.Runtime.InteropServices.PosixSignalRegistration.Create(System.Runtime.InteropServices.PosixSignal.SIGTERM, c => c.Cancel = true);
        }

        var ws = new WaitStatusRef();
        ExitStatus subCmdCode = subCmd is not null ? subCmd.Execute(subCmdFlags!, conf, ws) : cdr.Execute(conf, ws);
        Gvx.Refs.Refs.DoLeakCheck();
        _ = Coverage.Report();
        if (subCmdCode == ExitStatus.ExitSuccess)
        {
            Log.Infof($"Exiting with status: {ws.Value.Value}");
            if (ws.Value.Signaled())
            {
                GoProcess.Exit((int)(128 + ws.Value.Signal()));
            }
            GoProcess.Exit((int)ws.Value.ExitStatus());
        }
        Log.Warningf($"Failure to execute command, err: {(long)subCmdCode}");
        GoProcess.Exit(128);
    }

    private static IEmitter NewEmitter(string format, Stream logFile)
    {
        switch (format)
        {
            case "text":
                return new GoogleEmitter(new LogWriter(logFile));
            case "json":
                return new JsonEmitter(new LogWriter(logFile));
            case "json-k8s":
                return new K8sJsonEmitter(new LogWriter(logFile));
        }
        RunscUtil.Fatalf($"invalid log format {GoText.Quote(format)}, must be 'text', 'json', or 'json-k8s'");
        throw new InvalidOperationException("unreachable");
    }

    // Adds the boot command's user log when --debug-to-user-log is set (Go: userLogEmitter).
    private static IEmitter? UserLogEmitter(Config conf, string subcommand, string[] osArgs)
    {
        if (subcommand != "boot" || !conf.DebugToUserLog)
        {
            return null;
        }
        const string userLogFDFlagPrefix = "--user-log-fd=";
        GoFile? userLog = null;
        foreach (string arg in osArgs.Skip(1))
        {
            if (!arg.StartsWith(userLogFDFlagPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            if (userLog is not null)
            {
                RunscUtil.Fatalf($"duplicate {GoText.Quote(userLogFDFlagPrefix)} flag");
            }
            if (!GoText.TryAtoi(arg[userLogFDFlagPrefix.Length..], out long fd, out string? err))
            {
                RunscUtil.Fatalf($"invalid user log FD flag {GoText.Quote(arg)}: {err}");
            }
            userLog = GoFile.NewFile((int)fd, "user log file");
        }
        return userLog is null ? null : new K8sJsonEmitter(new LogWriter(userLog));
    }

    // Drops logs without formatting them (Go: discardEmitter).
    private sealed class DiscardEmitter : IEmitter
    {
        public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
        {
        }
    }

    // Holds log messages until the logging target is set up (Go: bufferedEmitter).
    private sealed class BufferedEmitter : IEmitter
    {
        private readonly Lock _mu = new();
        private List<(LogLevel Level, DateTimeOffset Timestamp, string Message, string? File, int Line)> _buffer = [];

        public void Emit(LogLevel level, DateTimeOffset timestamp, string message, string? file, int line)
        {
            lock (_mu)
            {
                _buffer.Add((level, timestamp, message, file, line));
            }
        }

        public void Drain(IEmitter emitter)
        {
            lock (_mu)
            {
                foreach (var l in _buffer)
                {
                    emitter.Emit(l.Level, l.Timestamp, l.Message, l.File, l.Line);
                }
                _buffer = [];
            }
        }
    }

    // A write-only stream over a TextWriter, for log emitters on os.Stderr.
    private sealed class TextWriterStream(TextWriter w) : Stream
    {
        public override bool CanRead => false;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => w.Flush();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => w.Write(Encoding.UTF8.GetString(buffer, offset, count));

        public override void Write(ReadOnlySpan<byte> buffer) => w.Write(Encoding.UTF8.GetString(buffer));
    }
}

/// <summary>
/// The "help" command: help for the commander's commands and for extra
/// help topics (Go: cli.Help).
/// </summary>
public sealed class Help(Commander cdr) : ICommand
{
    private readonly List<ICommand> _commands = [];

    public string Name() => "help";

    public string Synopsis() => "Print help documentation.";

    public string Usage() => "help [<subcommand>]:\n\tWith an argument, prints detailed information on the use of\n\tthe specified topic or subcommand. With no argument, print a list of\n\tall commands and a brief description of each.\n";

    public void SetFlags(FlagSet f)
    {
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() == 0)
        {
            PrintTopLevelHelp();
            return ExitStatus.ExitSuccess;
        }
        bool found = false;
        cdr.VisitCommands((g, cmd) =>
        {
            if (f.Arg(0) == cmd.Name())
            {
                cdr.ExplainCommand(cdr.Output, cmd);
                found = true;
            }
        });
        if (found)
        {
            return ExitStatus.ExitSuccess;
        }
        foreach (ICommand cmd in _commands)
        {
            if (f.Arg(0) == cmd.Name())
            {
                var fs = new FlagSet(f.Arg(0), ErrorHandling.ContinueOnError);
                fs.Usage = () => cdr.ExplainCommand(cdr.Error, cmd);
                cmd.SetFlags(fs);
                if (fs.Parse(f.Args()[1..]) is not null)
                {
                    return ExitStatus.ExitUsageError;
                }
                return cmd.Execute(f, args);
            }
        }
        cdr.Error.Write($"Subcommand {f.Arg(0)} not understood\n");
        f.Usage!();
        return ExitStatus.ExitUsageError;
    }

    /// <summary>Prints the top-level help: usage, the command groups, and the help topics.</summary>
    public void PrintTopLevelHelp()
    {
        TextWriter o = cdr.Output;
        o.Write($"Usage: {cdr.Name()} <flags> <subcommand> <subcommand args>\n\n");
        o.Write($"runsc is the gVisor container runtime.\n\nFunctionality is provided by subcommands. For help with a specific subcommand,\nuse \"{cdr.Name()} {Name()} <subcommand>\".\n\n");
        cdr.VisitGroups(g => cdr.ExplainGroup(o, g));
        var sb = new StringBuilder();
        sb.Append($"Additional help topics (Use \"{cdr.Name()} {Name()} <topic>\" to see help on the topic):\n");
        foreach (ICommand cmd in _commands)
        {
            sb.Append('\t').Append(Commander.PadRight(cmd.Name(), 15)).Append("  ").Append(cmd.Synopsis()).Append('\n');
        }
        sb.Append($"\nUse \"{cdr.Name()} flags\" for a list of top-level flags\n");
        o.Write(sb.ToString());
    }

    /// <summary>Registers a help topic.</summary>
    public void Register(ICommand cmd) => _commands.Add(cmd);
}

/// <summary>Adds -h and -help flags to a command (Go: helpCommandWrapper).</summary>
internal sealed class HelpCommandWrapper(ICommand wrapped) : ICommand
{
    private readonly BoolValue _help = new();

    public string Name() => wrapped.Name();

    public string Synopsis() => wrapped.Synopsis();

    public string Usage() => wrapped.Usage();

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_help, "help", false, "show this message and exit");
        f.BoolVar(_help, "h", false, "equivalent to the 'help' flag");
        wrapped.SetFlags(f);
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (_help.Value)
        {
            f.Usage!();
            return ExitStatus.ExitSuccess;
        }
        return wrapped.Execute(f, args);
    }
}

/// <summary>The runsc binary's command set (Go: runsc/cli/maincli).</summary>
public static class Maincli
{
    private const string UserGroup = "";
    private const string HelperGroup = "helpers";
    private const string DebugGroup = "debug";
    private const string MetricGroup = "metrics";
    private const string InternalGroup = "internal use only";

    /// <summary>Runs runsc with the full command line (program name first) and exits (Go: Main).</summary>
    public static void Main(string[] osArgs)
    {
        Gvx.Host.HostRandom.Install();
        // Go installs the safecopy signal handlers in init, before any filter.
        Gvx.Interop.SafecopyHost.EnsureInstalled();
        osArgs = Cmd.Alias.AliasFuncs.HandleAlias(osArgs);
        (List<(ISubCommand, string)> cmds, List<ICommand> helpCmds) = Commands();
        Cli.Run(null, cmds, helpCmds, osArgs);
    }

    /// <summary>The top-level commands with their groups, and the help topics (Go: commands).</summary>
    public static (List<(ISubCommand Cmd, string Group)> Commands, List<ICommand> HelpTopics) Commands()
    {
        var cmds = new List<(ISubCommand, string)>
        {
            (new Checkpoint(), UserGroup),
            (new Create(), UserGroup),
            (new Delete(), UserGroup),
            (new Events(), UserGroup),
            (new Exec(), UserGroup),
            (new Kill(), UserGroup),
            (new List(), UserGroup),
            (new PS(), UserGroup),
            (new Pause(), UserGroup),
            (new Restore(), UserGroup),
            (new Resume(), UserGroup),
            (new Gvx.Runsc.Cmd.Run(), UserGroup),
            (new SpecCommand(), UserGroup),
            (new Start(), UserGroup),
            (new Cmd.State(), UserGroup),
            (new Update(), UserGroup),
            (new Wait(), UserGroup),
            (new Do(), UserGroup),
            (new FSCheckpoint(), UserGroup),
            (new PortForward(), UserGroup),
            (new Read(), UserGroup),
            (new SandboxExec(), UserGroup),
            (new Tar(), UserGroup),
            (new Install(), HelperGroup),
            (new Gvx.Runsc.Cmd.Mitigate(), HelperGroup),
            (new Uninstall(), HelperGroup),
            (new NvproxyForward(), HelperGroup),
            (new Cmd.Trace.Trace(), HelperGroup),
            (new CPUFeatures(), HelperGroup),
            (new Cmd.Features(), HelperGroup),
            (new Debug(), DebugGroup),
            (new Cmd.Profile.Profile(), DebugGroup),
            (new Statefile(), DebugGroup),
            (new Symbolize(), DebugGroup),
            (new Usage(), DebugGroup),
            (new ReadControl(), DebugGroup),
            (new WriteControl(), DebugGroup),
            (new MetricMetadata(), MetricGroup),
            (new MetricExport(), MetricGroup),
            (new MetricServer(), MetricGroup),
            (new Cmd.Gofer(), InternalGroup),
        };
        cmds.AddRange(Cmd.Alias.AliasFuncs.Commands());
        var helpCmds = new List<ICommand> { new Platforms(), new Syscalls() };
        return (cmds, helpCmds);
    }
}

/// <summary>The Sentry binary's command set (Go: runsc/cli/sentrycli).</summary>
public static class Sentrycli
{
    /// <summary>Runs a Sentry binary with the full command line and exits (Go: Main).</summary>
    public static void Main(SidecarBinary sentry, string[] osArgs)
    {
        Gvx.Host.HostRandom.Install();
        // Go installs the safecopy signal handlers in init, before any filter.
        Gvx.Interop.SafecopyHost.EnsureInstalled();
        const string internalGroup = "internal use only";
        var cmds = new List<(ISubCommand, string)>
        {
            (new Cmd.Sentry.Sentrycmd.Boot(), internalGroup),
            (new Cmd.Sentry.Forwardcmd.MetricMetadata(), internalGroup),
            (new Cmd.Sentry.Forwardcmd.Statefile(), internalGroup),
            (new Cmd.Sentry.Forwardcmd.Symbolize(), internalGroup),
            (new Cmd.Nvproxy.Nvproxy { SupportedDrivers = Cmd.Sentry.Sentrycmd.SentrycmdFuncs.NvproxySupportedDrivers }, internalGroup),
        };
        Cli.Run(sentry, cmds, [new Cmd.Sentry.Sentrycmd.Syscalls()], osArgs);
    }
}

/// <summary>The netgofer binary's command set (Go: runsc/cmd/netgofer/main.go).</summary>
public static class Netgofercli
{
    /// <summary>Runs the netgofer binary with the full command line and exits.</summary>
    public static void Main(string[] osArgs) =>
        Cli.Run(Gvisorbinaries.Gvisorbinaries.Netgofer, [(new Gofer.Net.Netgofer(), "")], [], osArgs);
}
