// Port of runsc/cmd/state.go, pause.go, and resume.go: commands that go
// through runsc/client.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using OciSpec = Gvx.Specs.Spec;
using RunscClient = Gvx.Runsc.Client.Client;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "state" command (Go: cmd.State).</summary>
public sealed class State : ISubCommand
{
    public string Name() => "state";

    public string Synopsis() => "get the state of a container";

    public string Usage() => "state [flags] <container id> - get the state of a container\n";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ClientCommands.FetchSpec(conf, f);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        string id = f.Arg(0);
        SpecState? state = null;
        try
        {
            state = RunscClient.New(conf).State(id);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"loading container: {e.Message}");
        }
        Log.Debugf($"Returning state for container {GoText.Quote(id)}");
        GoProcess.Stdout.Write(System.Text.Encoding.UTF8.GetString(SpecJson.MarshalIndent(state, "", "  ")) + "\n");
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "pause" command (Go: cmd.Pause).</summary>
public sealed class Pause : ISubCommand
{
    public string Name() => "pause";

    public string Synopsis() => "pause suspends all processes in a container";

    public string Usage() => "pause <container id> - pause process in instance of container.\n";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ClientCommands.FetchSpec(conf, f);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        try
        {
            RunscClient.New(conf).Pause(f.Arg(0));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"pause failed: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "resume" command (Go: cmd.Resume).</summary>
public sealed class Resume : ISubCommand
{
    public string Name() => "resume";

    public string Synopsis() => "Resume unpauses a paused container";

    public string Usage() => "resume <container id> - resume a paused container.\n";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => ClientCommands.FetchSpec(conf, f);

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        try
        {
            RunscClient.New(conf).Resume(f.Arg(0));
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"resume failed: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }
}

internal static class ClientCommands
{
    // The FetchSpec of state, pause, and resume.
    public static (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        if (f.NArg() < 1)
        {
            f.Usage!();
            throw new RunscException("a container-id is required");
        }
        string id = f.Arg(0);
        OciSpec? spec = RunscClient.New(conf).Spec(id);
        return (id, spec);
    }
}
