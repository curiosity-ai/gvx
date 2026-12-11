// Twin of oracle/bench_runsccmd_test.go: a runsc command line dispatch
// through the subcommands port, and a command's help text.

using BenchmarkDotNet.Attributes;
using Gvx.Runsc;
using Gvx.Runsc.Subcommands;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class RunsccmdBench
{
    private static readonly string[] s_args = ["--root=/run/x", "--debug", "noop", "-v=abc", "-n", "3", "arg"];

    private Commander _explainCdr = null!;
    private NoopCommand _explainCmd = null!;

    // A subcommand with two flags that does nothing.
    private sealed class NoopCommand : ICommand
    {
        private readonly StringValue _value = new();
        private readonly IntValue _count = new();

        public string Name() => "noop";

        public string Synopsis() => "does nothing";

        public string Usage() => "noop [flags] <arg>\n";

        public void SetFlags(FlagSet f)
        {
            f.StringVar(_value, "v", "", "a value");
            f.IntVar(_count, "n", 0, "a count");
        }

        public ExitStatus Execute(FlagSet f, params object?[] args) =>
            f.NArg() != 1 || _count.Value != 3 ? ExitStatus.ExitUsageError : ExitStatus.ExitSuccess;
    }

    [GlobalSetup]
    public void Setup()
    {
        _explainCdr = new Commander(new FlagSet("runsc", ErrorHandling.ContinueOnError), "runsc");
        _explainCdr.Register(_explainCdr.HelpCommand(), "");
        _explainCdr.Register(_explainCdr.FlagsCommand(), "");
        _explainCdr.Register(new NoopCommand(), "");
        _explainCmd = new NoopCommand();
        if (Dispatch() != ExitStatus.ExitSuccess)
        {
            throw new InvalidOperationException("Runsccmd setup failed");
        }
    }

    [Benchmark(Description = "Runsccmd/Dispatch")]
    public ExitStatus Dispatch()
    {
        var top = new FlagSet("runsc", ErrorHandling.ContinueOnError);
        top.SetOutput(TextWriter.Null);
        top.String("root", "", "root directory");
        top.Bool("debug", false, "debug");
        var cdr = new Commander(top, "runsc");
        cdr.Register(cdr.HelpCommand(), "");
        cdr.Register(cdr.FlagsCommand(), "");
        cdr.Register(new NoopCommand(), "");
        if (top.Parse(s_args) is { } err)
        {
            throw err;
        }
        return cdr.Execute();
    }

    [Benchmark(Description = "Runsccmd/Explain")]
    public void Explain() => _explainCdr.ExplainCommand(TextWriter.Null, _explainCmd);
}
