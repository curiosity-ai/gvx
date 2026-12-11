// Port of github.com/google/subcommands (v1.0.2-0.20190508160503-636abe8753b8),
// the subcommand dispatcher runsc uses: commands, groups, help, flags, and
// the exit statuses. Flags come from the runsc flag port.

using System.Text;

namespace Gvx.Runsc.Subcommands;

/// <summary>A Posix exit status a subcommand returns (Go: subcommands.ExitStatus).</summary>
public enum ExitStatus : long
{
    ExitSuccess = 0,
    ExitFailure = 1,
    ExitUsageError = 2,
}

/// <summary>A single command (Go: subcommands.Command).</summary>
public interface ICommand
{
    /// <summary>The name of the command.</summary>
    string Name();

    /// <summary>A short string (less than one line) describing the command.</summary>
    string Synopsis();

    /// <summary>A long string explaining the command and giving usage information.</summary>
    string Usage();

    /// <summary>Adds the flags for this command to f.</summary>
    void SetFlags(FlagSet f);

    /// <summary>Runs the command. args are the extra values the caller passes through.</summary>
    ExitStatus Execute(FlagSet f, params object?[] args);
}

/// <summary>A set of commands about a common topic (Go: subcommands.CommandGroup).</summary>
public sealed class CommandGroup
{
    internal CommandGroup(string name, ICommand cmd)
    {
        GroupName = name;
        Commands.Add(cmd);
    }

    internal string GroupName { get; }

    internal List<ICommand> Commands { get; } = [];

    /// <summary>The group name.</summary>
    public string Name() => GroupName;
}

/// <summary>A set of commands (Go: subcommands.Commander).</summary>
public sealed class Commander
{
    private readonly List<CommandGroup> _commands = [];
    private readonly FlagSet? _topFlags;
    private readonly List<string> _important = [];
    private readonly string _name;

    /// <summary>
    /// Creates a commander with the given top-level flags and command name,
    /// and sets the usage function of the flags (Go: NewCommander).
    /// </summary>
    public Commander(FlagSet? topLevelFlags, string name)
    {
        _topFlags = topLevelFlags;
        _name = name;
        Explain = ExplainDefault;
        ExplainGroup = ExplainGroupDefault;
        ExplainCommand = ExplainCommandDefault;
        if (topLevelFlags is not null)
        {
            topLevelFlags.Usage = () => Explain(Error);
        }
    }

    /// <summary>Prints a top-level usage explanation.</summary>
    public Action<TextWriter> Explain { get; set; }

    /// <summary>Prints a command group's usage explanation.</summary>
    public Action<TextWriter, CommandGroup> ExplainGroup { get; set; }

    /// <summary>Prints a command usage explanation.</summary>
    public Action<TextWriter, ICommand> ExplainCommand { get; set; }

    private TextWriter? _output;
    private TextWriter? _error;

    /// <summary>Where the commander writes its output (default: os.Stdout).</summary>
    public TextWriter Output
    {
        get => _output ?? GoProcess.Stdout;
        set => _output = value;
    }

    /// <summary>Where the commander writes its errors (default: os.Stderr).</summary>
    public TextWriter Error
    {
        get => _error ?? GoProcess.Stderr;
        set => _error = value;
    }

    /// <summary>The commander's name.</summary>
    public string Name() => _name;

    /// <summary>Adds a command to group, creating the group on first use.</summary>
    public void Register(ICommand cmd, string group)
    {
        foreach (CommandGroup g in _commands)
        {
            if (g.GroupName == group)
            {
                g.Commands.Add(cmd);
                return;
            }
        }
        _commands.Add(new CommandGroup(group, cmd));
    }

    /// <summary>Marks a top-level flag as important.</summary>
    public void ImportantFlag(string name) => _important.Add(name);

    /// <summary>Visits each group in lexicographical order.</summary>
    public void VisitGroups(Action<CommandGroup> fn)
    {
        SortGroups();
        foreach (CommandGroup g in _commands)
        {
            fn(g);
        }
    }

    /// <summary>Visits each command in registered order, grouped by group name in lexicographical order.</summary>
    public void VisitCommands(Action<CommandGroup, ICommand> fn)
    {
        VisitGroups(g =>
        {
            foreach (ICommand cmd in g.Commands)
            {
                fn(g, cmd);
            }
        });
    }

    /// <summary>Visits the important top-level flags in lexicographical order.</summary>
    public void VisitAllImportant(Action<Flag> fn)
    {
        _important.Sort(StringComparer.Ordinal);
        foreach (string name in _important)
        {
            Flag f = _topFlags?.Lookup(name) ?? throw new InvalidOperationException($"Important flag ({name}) is not defined");
            fn(f);
        }
    }

    /// <summary>Visits the top-level flags in lexicographical order.</summary>
    public void VisitAll(Action<Flag> fn) => _topFlags?.VisitAll(fn);

    /// <summary>
    /// Finds the subcommand named by the first top-level argument and runs
    /// it. On a usage error, prints the usage and returns ExitUsageError.
    /// </summary>
    public ExitStatus Execute(params object?[] args)
    {
        FlagSet top = _topFlags!;
        if (top.NArg() < 1)
        {
            top.Usage!();
            return ExitStatus.ExitUsageError;
        }
        string name = top.Arg(0);
        foreach (CommandGroup group in _commands)
        {
            foreach (ICommand cmd in group.Commands)
            {
                if (name != cmd.Name())
                {
                    continue;
                }
                var f = new FlagSet(name, ErrorHandling.ContinueOnError);
                f.Usage = () => ExplainCommand(Error, cmd);
                cmd.SetFlags(f);
                if (f.Parse(top.Args()[1..]) is not null)
                {
                    return ExitStatus.ExitUsageError;
                }
                return cmd.Execute(f, args);
            }
        }
        top.Usage!();
        return ExitStatus.ExitUsageError;
    }

    // Go sorts with sort.Sort; group names are unique, so any sort agrees.
    private void SortGroups() => _commands.Sort((a, b) => string.CompareOrdinal(a.GroupName, b.GroupName));

    private void ExplainDefault(TextWriter w)
    {
        var b = new StringBuilder();
        b.Append("Usage: ").Append(_name).Append(" <flags> <subcommand> <subcommand args>\n\n");
        w.Write(b.ToString());
        SortGroups();
        foreach (CommandGroup group in _commands)
        {
            ExplainGroup(w, group);
        }
        if (_topFlags is null)
        {
            w.Write("\nNo top level flags.\n");
            return;
        }
        _important.Sort(StringComparer.Ordinal);
        if (_important.Count == 0)
        {
            w.Write($"\nUse \"{_name} flags\" for a list of top-level flags\n");
            return;
        }
        w.Write($"\nTop-level flags (use \"{_name} flags\" for a full list):\n");
        foreach (string name in _important)
        {
            Flag f = _topFlags.Lookup(name) ?? throw new InvalidOperationException($"Important flag ({name}) is not defined");
            w.Write($"  -{f.Name}={f.DefValue}: {f.Usage}\n");
        }
    }

    private static void ExplainGroupDefault(TextWriter w, CommandGroup group)
    {
        if (group.Commands.Count == 0)
        {
            return;
        }
        var b = new StringBuilder();
        b.Append(group.GroupName.Length == 0 ? "Subcommands:\n" : $"Subcommands for {group.GroupName}:\n");
        // Command names are unique in a group, so any sort agrees with Go's.
        group.Commands.Sort((x, y) => string.CompareOrdinal(x.Name(), y.Name()));
        var aliases = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (ICommand cmd in group.Commands)
        {
            if (cmd is Aliaser alias)
            {
                string root = Dealias(alias).Name();
                if (!aliases.TryGetValue(root, out List<string>? l))
                {
                    aliases[root] = l = [];
                }
                l.Add(alias.Name());
            }
        }
        foreach (ICommand cmd in group.Commands)
        {
            if (cmd is Aliaser)
            {
                continue;
            }
            string name = cmd.Name();
            var names = new List<string> { name };
            if (aliases.TryGetValue(name, out List<string>? a))
            {
                names.AddRange(a);
            }
            b.Append('\t').Append(PadRight(string.Join(", ", names), 15)).Append("  ").Append(cmd.Synopsis()).Append('\n');
        }
        b.Append('\n');
        w.Write(b.ToString());
    }

    /// <summary>Go's %-Ns: pads s with spaces to n runes.</summary>
    internal static string PadRight(string s, int n)
    {
        int c = GoText.RuneCount(s);
        return c >= n ? s : s + new string(' ', n - c);
    }

    private static void ExplainCommandDefault(TextWriter w, ICommand cmd)
    {
        w.Write(cmd.Usage());
        var subflags = new FlagSet(cmd.Name(), ErrorHandling.PanicOnError);
        subflags.SetOutput(w);
        cmd.SetFlags(subflags);
        subflags.PrintDefaults();
    }

    /// <summary>A command implementing "help" for this commander (Go: HelpCommand).</summary>
    public ICommand HelpCommand() => new Helper(this);

    /// <summary>A command implementing "flags" for this commander (Go: FlagsCommand).</summary>
    public ICommand FlagsCommand() => new Flagger(this);

    /// <summary>A command implementing "commands" for this commander (Go: CommandsCommand).</summary>
    public ICommand CommandsCommand() => new Lister(this);

    /// <summary>Returns a command that runs cmd under another name (Go: Alias).</summary>
    public static ICommand Alias(string alias, ICommand cmd) => new Aliaser(alias, cmd);

    private static ICommand Dealias(ICommand cmd) => cmd is Aliaser a ? Dealias(a.Command) : cmd;

    private sealed class Helper(Commander h) : ICommand
    {
        public string Name() => "help";

        public string Synopsis() => "describe subcommands and their syntax";

        public void SetFlags(FlagSet f)
        {
        }

        public string Usage() => "help [<subcommand>]:\n\tWith an argument, prints detailed information on the use of\n\tthe specified subcommand. With no argument, print a list of\n\tall commands and a brief description of each.\n";

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            switch (f.NArg())
            {
                case 0:
                    h.Explain(h.Output);
                    return ExitStatus.ExitSuccess;
                case 1:
                    foreach (CommandGroup group in h._commands)
                    {
                        foreach (ICommand cmd in group.Commands)
                        {
                            if (f.Arg(0) != cmd.Name())
                            {
                                continue;
                            }
                            h.ExplainCommand(h.Output, cmd);
                            return ExitStatus.ExitSuccess;
                        }
                    }
                    h.Error.Write($"Subcommand {f.Arg(0)} not understood\n");
                    break;
            }
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
    }

    private sealed class Flagger(Commander flg) : ICommand
    {
        public string Name() => "flags";

        public string Synopsis() => "describe all known top-level flags";

        public void SetFlags(FlagSet f)
        {
        }

        public string Usage() => "flags [<subcommand>]:\n\tWith an argument, print all flags of <subcommand>. Else,\n\tprint a description of all known top-level flags.  (The basic\n\thelp information only discusses the most generally important\n\ttop-level flags.)\n";

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() > 1)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            if (f.NArg() == 0)
            {
                if (flg._topFlags is null)
                {
                    flg.Output.Write("No top-level flags are defined.\n");
                }
                else
                {
                    flg._topFlags.PrintDefaults();
                }
                return ExitStatus.ExitSuccess;
            }
            foreach (CommandGroup group in flg._commands)
            {
                foreach (ICommand cmd in group.Commands)
                {
                    if (f.Arg(0) != cmd.Name())
                    {
                        continue;
                    }
                    var subflags = new FlagSet(cmd.Name(), ErrorHandling.PanicOnError);
                    subflags.SetOutput(flg.Output);
                    cmd.SetFlags(subflags);
                    subflags.PrintDefaults();
                    return ExitStatus.ExitSuccess;
                }
            }
            flg.Error.Write($"Subcommand {f.Arg(0)} not understood\n");
            return ExitStatus.ExitFailure;
        }
    }

    private sealed class Lister(Commander l) : ICommand
    {
        public string Name() => "commands";

        public string Synopsis() => "list all command names";

        public void SetFlags(FlagSet f)
        {
        }

        public string Usage() => "commands:\n\tPrint a list of all commands.\n";

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 0)
            {
                f.Usage!();
                return ExitStatus.ExitUsageError;
            }
            foreach (CommandGroup group in l._commands)
            {
                foreach (ICommand cmd in group.Commands)
                {
                    l.Output.Write(cmd.Name() + "\n");
                }
            }
            return ExitStatus.ExitSuccess;
        }
    }

    private sealed class Aliaser(string alias, ICommand cmd) : ICommand
    {
        public ICommand Command { get; } = cmd;

        public string Name() => alias;

        public string Synopsis() => Command.Synopsis();

        public string Usage() => Command.Usage();

        public void SetFlags(FlagSet f) => Command.SetFlags(f);

        public ExitStatus Execute(FlagSet f, params object?[] args) => Command.Execute(f, args);
    }
}
