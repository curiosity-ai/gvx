// Port of runsc/cmd/profile: the "profile" command and its block, cpu,
// goroutine, heap, mutex, and trace subcommands.

using System.Text;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd.Profile;

/// <summary>Implements the "profile" command (Go: profile.Profile).</summary>
public sealed class Profile : ISubCommand
{
    public string Name() => "profile";

    public string Synopsis() => "collects runtime profiling data from a running sandbox";

    public string Usage()
    {
        var buf = new StringWriter(new StringBuilder("Usage: profile <flags> <subcommand> <subcommand args>\n\n")) { NewLine = "\n" };
        Commander cdr = CreateCommander(new FlagSet("", ErrorHandling.ContinueOnError));
        cdr.VisitGroups(grp => cdr.ExplainGroup(buf, grp));
        return buf.ToString();
    }

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ("", null);

    public ExitStatus Execute(FlagSet f, params object?[] args) => CreateCommander(f).Execute(args);

    private static Commander CreateCommander(FlagSet f)
    {
        var cdr = new Commander(f, "profile");
        cdr.Register(cdr.HelpCommand(), "");
        cdr.Register(cdr.FlagsCommand(), "");
        cdr.Register(new Collector("block", "collects a goroutine blocking profile of a running sandbox", "block [flags] <container id> - collects a block profile of the sandbox\n", Timing.Duration, "block profile", "Collecting block profile", "Block profile", "block profiling failed"), "");
        cdr.Register(new Collector("cpu", "collects a CPU profile of a running sandbox", "cpu [flags] <container id> - collects a CPU profile of the sandbox\n", Timing.Duration, "CPU profile", "Collecting CPU profile", "CPU profile", "CPU profiling failed"), "");
        cdr.Register(new Collector("goroutine", "dumps the current stack traces of all running goroutines in a sandbox", "goroutine [flags] <container id> - collects a goroutine profile of the sandbox\n", Timing.None, "goroutine profile", "Collecting goroutine profile", "Goroutine profile", "goroutine profiling failed"), "");
        cdr.Register(new Collector("heap", "collects a heap profile of a running sandbox", "heap [flags] <container id> - collects a heap profile of the sandbox\n", Timing.Delay, "heap profile", "Collecting heap profile", "Heap profile", "heap profiling failed"), "");
        cdr.Register(new Collector("mutex", "collects a mutex contention profile of a running sandbox", "mutex [flags] <container id> - collects a mutex profile of the sandbox\n", Timing.Duration, "mutex profile", "Collecting mutex profile", "Mutex profile", "mutex profiling failed"), "");
        cdr.Register(new Collector("trace", "collects an execution trace of a running sandbox", "trace [flags] <container id> - collects an execution trace of the sandbox\n", Timing.Duration, "execution trace", "Collecting execution trace", "Execution trace", "execution trace profiling failed", "trace profile"), "");
        return cdr;
    }

    private enum Timing
    {
        None,
        Duration,
        Delay,
    }

    // One profile subcommand (Go: block, cpu, goroutine, heap, mutex, trace).
    private sealed class Collector(string name, string synopsis, string usage, Timing timing, string what, string collecting, string written, string failed, string? outputWhat = null) : ICommand
    {
        private readonly DurationValue _time = new();
        private readonly StringValue _output = new();

        public string Name() => name;

        public string Synopsis() => synopsis;

        public string Usage() => usage;

        public void SetFlags(FlagSet f)
        {
            switch (timing)
            {
                case Timing.Duration:
                    f.DurationVar(_time, "duration", 30_000_000_000, $"amount of time to collect the {what}");
                    break;
                case Timing.Delay:
                    f.DurationVar(_time, "delay", 0, $"amount of time to delay before collecting the {what}");
                    break;
            }
            f.StringVar(_output, "output", "", $"path to write {outputWhat ?? what} output (default: stdout)");
        }

        public ExitStatus Execute(FlagSet f, params object?[] args)
        {
            if (f.NArg() != 1)
            {
                f.Usage?.Invoke();
                return ExitStatus.ExitUsageError;
            }
            string id = f.Arg(0);
            var conf = (Config)args[0]!;
            RunscContainer cont = null!;
            try
            {
                cont = RunscContainer.Load(conf.RootDir, new FullID { ContainerID = id }, new LoadOpts { SkipCheck = true, ReadOnly = true, RootContainer = true });
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"loading sandbox: {e.Message}");
            }
            try
            {
                cont.CheckSandboxRunning();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"container {e.Message}");
            }
            FileStream output = GoFile.Stdio(1);
            if (_output.Value.Length != 0)
            {
                try
                {
                    output = GoOs.OpenFile(_output.Value, Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC, 0x1a4);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    RunscUtil.Fatalf($"failed to open output file: {e.Message}");
                }
            }
            using (output)
            {
                string dur = timing == Timing.Duration ? $" ({new Time.Duration(_time.Value)})" : "";
                Gvx.Runsc.Sandbox.Sandbox sb = cont.Sandbox!;
                RunscUtil.Infof($"{collecting} for sandbox {GoText.Quote(sb.ID)}{dur}...");
                try
                {
                    switch (name)
                    {
                        case "block":
                            sb.BlockProfile(output, _time.Value);
                            break;
                        case "cpu":
                            sb.CPUProfile(output, _time.Value);
                            break;
                        case "goroutine":
                            sb.GoroutineProfile(output);
                            break;
                        case "heap":
                            sb.HeapProfile(output, _time.Value);
                            break;
                        case "mutex":
                            sb.MutexProfile(output, _time.Value);
                            break;
                        default:
                            sb.Trace(output, _time.Value);
                            break;
                    }
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    RunscUtil.Fatalf($"{failed}: {e.Message}");
                }
            }
            if (_output.Value.Length != 0)
            {
                RunscUtil.Infof($"{written} written to {_output.Value}");
            }
            return ExitStatus.ExitSuccess;
        }
    }
}
