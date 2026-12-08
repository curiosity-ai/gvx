package main

// Go side of the runsc command dispatch comparison. The C# twins live in
// bench/Gvx.Benchmarks/RunsccmdBench.cs under the same names.

import (
	"context"
	"flag"
	"io"
	"testing"

	"github.com/google/subcommands"
)

// runsccmdBenchCmd is a subcommand with two flags that does nothing.
type runsccmdBenchCmd struct {
	value string
	count int
}

func (*runsccmdBenchCmd) Name() string     { return "noop" }
func (*runsccmdBenchCmd) Synopsis() string { return "does nothing" }
func (*runsccmdBenchCmd) Usage() string    { return "noop [flags] <arg>\n" }
func (c *runsccmdBenchCmd) SetFlags(f *flag.FlagSet) {
	f.StringVar(&c.value, "v", "", "a value")
	f.IntVar(&c.count, "n", 0, "a count")
}
func (c *runsccmdBenchCmd) Execute(_ context.Context, f *flag.FlagSet, _ ...any) subcommands.ExitStatus {
	if f.NArg() != 1 || c.count != 3 {
		return subcommands.ExitUsageError
	}
	return subcommands.ExitSuccess
}

// BenchmarkRunsccmd measures a command line dispatch (top-level flags, then
// the subcommand's flags and Execute) and the help text of a command group.
func BenchmarkRunsccmd(b *testing.B) {
	args := []string{"--root=/run/x", "--debug", "noop", "-v=abc", "-n", "3", "arg"}
	b.Run("Dispatch", func(b *testing.B) {
		ctx := context.Background()
		for b.Loop() {
			top := flag.NewFlagSet("runsc", flag.ContinueOnError)
			top.SetOutput(io.Discard)
			top.String("root", "", "root directory")
			top.Bool("debug", false, "debug")
			cdr := subcommands.NewCommander(top, "runsc")
			cdr.Register(cdr.HelpCommand(), "")
			cdr.Register(cdr.FlagsCommand(), "")
			cdr.Register(&runsccmdBenchCmd{}, "")
			if err := top.Parse(args); err != nil {
				b.Fatal(err)
			}
			if st := cdr.Execute(ctx); st != subcommands.ExitSuccess {
				b.Fatal(st)
			}
		}
	})
	b.Run("Explain", func(b *testing.B) {
		top := flag.NewFlagSet("runsc", flag.ContinueOnError)
		cdr := subcommands.NewCommander(top, "runsc")
		cdr.Register(cdr.HelpCommand(), "")
		cdr.Register(cdr.FlagsCommand(), "")
		cdr.Register(&runsccmdBenchCmd{}, "")
		cmd := &runsccmdBenchCmd{}
		for b.Loop() {
			cdr.ExplainCommand(io.Discard, cmd)
		}
	})
}
