// Port of pkg/rungvx/main.go and plugin.go: the command registry, the
// dispatcher, and the usage text. Go's command files register themselves in
// init functions; the port lists their Register methods in BuildCommands.

using System.Runtime.InteropServices;
using System.Text;
using Gvx.Oci;
using Gvx.Runsc;
using Gvx.Sdk;

namespace Gvx.Rungvx;

/// <summary>
/// CLIPlugin integrates an optional compile-time extension into rungvx flag
/// parsing, sandbox configuration, and version output.
/// </summary>
public interface ICLIPlugin
{
    /// <summary>The stable lowercase identifier of the extension.</summary>
    string Name();

    /// <summary>A deterministic capability summary for `rungvx version -V`.</summary>
    string BuildSummary();

    /// <summary>Adds extension flags to the run and restore flag sets.</summary>
    void RegisterFlags(FlagSet fs);

    /// <summary>Validates parsed flags and appends enabled extensions; throws with the error text.</summary>
    void ApplyConfig(Gvx.Sdk.Config cfg);
}

/// <summary>A top-level subcommand contributed by a plugin (Go: PluginCommand).</summary>
public sealed class PluginCommand
{
    public string Name = "";
    public List<string>? Aliases;
    public string Summary = "";
    public List<string>? Usage;
    public Func<CancellationToken, string[], Stream?, Stream, Stream, int>? Run;
}

/// <summary>CommandPlugin: a plugin that contributes subcommands.</summary>
public interface ICommandPlugin
{
    List<PluginCommand> Commands();
}

/// <summary>cliIO: the standard streams and plugins of one invocation.</summary>
internal sealed class CliIO(Stream? stdin, Stream stdout, Stream stderr, List<ICLIPlugin> plugins)
{
    public Stream? Stdin { get; } = stdin;

    public Stream Stdout { get; } = stdout;

    public Stream Stderr { get; } = stderr;

    public List<ICLIPlugin> Plugins { get; } = plugins;
}

/// <summary>One subcommand (Go: command).</summary>
internal sealed record Command(string Name, string[] Aliases, string Summary, string[] Usage, Func<CancellationToken, string[], CliIO, int> Run);

/// <summary>Package rungvx: the standalone CLI runner for gvx.</summary>
public static partial class Rungvx
{
    private static Dictionary<string, Command>? s_commands;

    private static Dictionary<string, Command> Commands => s_commands ??= BuildCommands();

    private static Dictionary<string, Command> BuildCommands()
    {
        var m = new Dictionary<string, Command>();
        void Register(Command c)
        {
            if (!m.TryAdd(c.Name, c))
            {
                throw new InvalidOperationException("rungvx: duplicate command " + c.Name);
            }
            foreach (string alias in c.Aliases)
            {
                if (!m.TryAdd(alias, c))
                {
                    throw new InvalidOperationException("rungvx: duplicate command " + alias);
                }
            }
        }
        foreach (Command c in AllCommands())
        {
            Register(c);
        }
        return m;
    }

    private static IEnumerable<Command> AllCommands()
    {
        yield return CheckpointCommand();
        yield return CompletionCommand();
        foreach (Command c in CpCommands())
        {
            yield return c;
        }
        yield return ExecCommand();
        yield return ImageGroupCommand();
        yield return ImagesCommand();
        yield return InspectCommand();
        yield return LicenseCommand();
        yield return LoadCommand();
        foreach (Command c in LoginCommands())
        {
            yield return c;
        }
        yield return MountCommand();
        yield return NetPolicyCommand();
        foreach (Command c in OpsCommands())
        {
            yield return c;
        }
        foreach (Command c in PauseCommands())
        {
            yield return c;
        }
        foreach (Command c in PortCommands())
        {
            yield return c;
        }
        yield return PullCommand();
        yield return PushCommand();
        yield return RestoreCommand();
        yield return RmiCommand();
        yield return RunCommand();
        yield return SaveCommand();
        yield return StubCommand();
        foreach (Command c in SystemCommands())
        {
            yield return c;
        }
        yield return TagCommand();
        yield return TuneCommand();
        yield return UnixForwardCommand();
        yield return UpdateCommand();
        yield return VersionCommand();
        yield return VolumeCommand();
    }

    /// <summary>Main runs the rungvx CLI with no compile-time plugins.</summary>
    public static int Main(string[] args) => MainWithPlugins(args);

    /// <summary>MainWithPlugins runs the CLI with the given compile-time plugins.</summary>
    public static int MainWithPlugins(string[] args, params ICLIPlugin?[] plugins)
    {
        using var cts = new CancellationTokenSource();
        using PosixSignalRegistration sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, ctx =>
        {
            ctx.Cancel = true;
            cts.Cancel();
        });
        using PosixSignalRegistration sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, ctx =>
        {
            ctx.Cancel = true;
            cts.Cancel();
        });
        Stream stdin = Console.OpenStandardInput();
        Stream stdout = Console.OpenStandardOutput();
        Stream stderr = Console.OpenStandardError();
        s_stdin = stdin;
        s_stdout = stdout;
        return ExecuteCliWithPlugins(cts.Token, args, stdin, stdout, stderr, [.. plugins]);
    }

    // The process standard streams, for the terminal checks that Go makes on *os.File.
    private static Stream? s_stdin;
    private static Stream? s_stdout;

    /// <summary>Whether s is the standard input and that input is a terminal (Go: oci.IsTerminal on os.Stdin).</summary>
    internal static bool IsTerminalStdin(Stream? s) => s is not null && ReferenceEquals(s, s_stdin) && Terminal.IsTerminal(Terminal.StdStream.Stdin);

    /// <summary>Whether s is the standard output and that output is a terminal.</summary>
    internal static bool IsTerminalStdout(Stream? s) => s is not null && ReferenceEquals(s, s_stdout) && Terminal.IsTerminal(Terminal.StdStream.Stdout);

    internal static int ExecuteCli(CancellationToken ctx, string[] args, Stream? stdin, Stream stdout, Stream stderr) =>
        ExecuteCliWithPlugins(ctx, args, stdin, stdout, stderr, []);

    internal static int ExecuteCliWithPlugins(CancellationToken ctx, string[] args, Stream? stdin, Stream stdout, Stream stderr, ICLIPlugin?[] plugins)
    {
        var filtered = new List<ICLIPlugin>(plugins.Length);
        foreach (ICLIPlugin? p in plugins)
        {
            if (p is not null)
            {
                filtered.Add(p);
            }
        }
        if (args.Length == 0)
        {
            PrintUsageWithPlugins(stderr, filtered);
            return 2;
        }
        var streams = new CliIO(stdin, stdout, stderr, filtered);
        string subcmd = args[0];
        string[] rest = args[1..];
        if (subcmd == UnixForwardHelperSubcmd)
        {
            return RunUnixForwardHelper(ctx, rest, stdin, stdout);
        }
        switch (subcmd)
        {
            case "-h" or "--help" or "help":
                PrintUsageWithPlugins(stdout, filtered);
                return 0;
            case "-version" or "--version":
                return Commands["version"].Run(ctx, rest, streams);
            case "-V":
                return Commands["version"].Run(ctx, ["-V", .. rest], streams);
        }
        if (Commands.TryGetValue(subcmd, out Command? c))
        {
            return c.Run(ctx, rest, streams);
        }
        if (FindPluginCommand(filtered, subcmd) is { } pc)
        {
            return pc.Run!(ctx, rest, stdin, stdout, stderr);
        }
        if (subcmd.StartsWith('-'))
        {
            return Commands["run"].Run(ctx, args, streams);
        }
        Fprintf(stderr, $"rungvx: unknown subcommand {GoText.Quote(subcmd)}\n");
        PrintUsageWithPlugins(stderr, filtered);
        return 2;
    }

    private static PluginCommand? FindPluginCommand(List<ICLIPlugin> plugins, string name)
    {
        foreach (ICLIPlugin p in plugins)
        {
            if (p is not ICommandPlugin cp)
            {
                continue;
            }
            foreach (PluginCommand pc in cp.Commands())
            {
                if (pc.Name == name || (pc.Aliases?.Contains(name) ?? false))
                {
                    return pc;
                }
            }
        }
        return null;
    }

    internal static void PrintUsage(Stream w) => PrintUsageWithPlugins(w, []);

    internal static void PrintUsageWithPlugins(Stream w, List<ICLIPlugin> plugins)
    {
        var sb = new StringBuilder("Usage:\n");
        var merged = new Dictionary<string, (string Summary, IReadOnlyList<string> Usage)>();
        var names = new List<string>();
        foreach ((string name, Command c) in Commands)
        {
            if (name == c.Name)
            {
                merged[name] = (c.Summary, c.Usage);
                names.Add(name);
            }
        }
        foreach (ICLIPlugin p in plugins)
        {
            if (p is not ICommandPlugin cp)
            {
                continue;
            }
            foreach (PluginCommand pc in cp.Commands())
            {
                if (pc.Name.Length == 0 || merged.ContainsKey(pc.Name))
                {
                    continue;
                }
                merged[pc.Name] = (pc.Summary, (IReadOnlyList<string>?)pc.Usage ?? []);
                names.Add(pc.Name);
            }
        }
        names.Sort(string.CompareOrdinal);
        foreach (string name in names)
        {
            (string summary, IReadOnlyList<string> usage) = merged[name];
            foreach (string line in usage)
            {
                sb.Append("  ").Append(line).Append('\n');
            }
            foreach (string line in summary.Split('\n'))
            {
                if (line.Length != 0)
                {
                    sb.Append("      ").Append(line).Append('\n');
                }
            }
        }
        Fprintf(w, sb.ToString());
    }

    // ------------------------------------------------------------ output

    /// <summary>Writes text as UTF-8 (Go: fmt.Fprint to an io.Writer). Write errors are ignored, as Go's callers do.</summary>
    internal static void Fprintf(Stream? w, string text)
    {
        if (w is null)
        {
            return;
        }
        try
        {
            w.Write(Encoding.UTF8.GetBytes(text));
        }
        catch (IOException)
        {
        }
    }

    /// <summary>fmt.Fprintln of one string.</summary>
    internal static void Fprintln(Stream? w, string text) => Fprintf(w, text + "\n");

    /// <summary>A TextWriter over a stream, for the flag package's output.</summary>
    internal static TextWriter TextOut(Stream s) => new StreamWriter(s, new UTF8Encoding(false), 1024, leaveOpen: true) { AutoFlush = true };

    /// <summary>The text Go prints for an error with %v.</summary>
    internal static string ErrText(Exception e) => e.Message;

    /// <summary>
    /// Removes the HTML escapes of an encoding/json output (json.Encoder with
    /// SetEscapeHTML(false)): the escapes of less-than, greater-than, and ampersand inside strings.
    /// </summary>
    internal static string JsonNoHtmlEscape(ReadOnlySpan<byte> json)
    {
        var sb = new StringBuilder(json.Length);
        string s = Encoding.UTF8.GetString(json);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c == '\\' && i + 1 < s.Length)
            {
                if (s[i + 1] == 'u' && i + 6 <= s.Length)
                {
                    string hex = s.Substring(i + 2, 4);
                    if (hex is "003c" or "003e" or "0026")
                    {
                        sb.Append(hex switch { "003c" => '<', "003e" => '>', _ => '&' });
                        i += 5;
                        continue;
                    }
                }
                sb.Append(c).Append(s[i + 1]);
                i++;
                continue;
            }
            sb.Append(c);
        }
        return sb.ToString();
    }
}
