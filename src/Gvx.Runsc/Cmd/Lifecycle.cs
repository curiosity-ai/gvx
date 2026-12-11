// Port of runsc/cmd/create.go, run.go, start.go, delete.go, kill.go, and
// wait.go: the OCI container lifecycle commands.

using System.Globalization;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Specs;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd;

/// <summary>Image paths joined by commas (Go: imagePaths).</summary>
public sealed class ImagePaths : List<string>, Flag.IGetter
{
    public string String() => string.Join(',', this);

    public object? Get() => this;

    public Exception? Set(string value)
    {
        AddRange(value.Split(','));
        return null;
    }
}

/// <summary>A Go unix.WaitStatus with the syscall package's accessors.</summary>
public readonly record struct GoWaitStatus(uint Value)
{
    /// <summary>Reports whether the process exited normally.</summary>
    public bool Exited() => (Value & 0x7f) == 0;

    /// <summary>Reports whether a signal ended the process.</summary>
    public bool Signaled() => (Value & 0x7f) != 0x7f && (Value & 0x7f) != 0;

    /// <summary>The exit status, or -1 if the process did not exit.</summary>
    public long ExitStatus() => Exited() ? (Value >> 8) & 0xff : -1;

    /// <summary>The terminating signal, or -1 if no signal ended the process.</summary>
    public long Signal() => Signaled() ? Value & 0x7f : -1;
}

/// <summary>A wait status the command stores for its caller (Go: *unix.WaitStatus argument).</summary>
public sealed class WaitStatusRef
{
    public GoWaitStatus Value;
}

/// <summary>Implements the "create" command (Go: cmd.Create).</summary>
public class Create : ISubCommand
{
    private protected readonly StringValue _bundleDir = new();
    private protected readonly StringValue _pidFile = new();
    private protected readonly StringValue _consoleSocket = new();
    private protected readonly FDMappings _passFDs = new();
    private protected readonly StringValue _userLog = new();
    private protected readonly ImagePaths _fsRestoreImagePaths = new();
    private protected readonly BoolValue _fsRestoreDirect = new();
    private protected readonly BoolValue _noRootContainer = new();
    private protected OciSpec? _spec;

    public virtual string Name() => "create";

    public virtual string Synopsis() => "create a secure container";

    public virtual string Usage() => "create [flags] <container id> - create a secure container\n";

    public virtual void SetFlags(FlagSet f)
    {
        f.Var(_passFDs, "pass-fd", "file descriptor passed to the container in M:N format, where M is the host and N is the guest descriptor (can be supplied multiple times)");
        f.StringVar(_bundleDir, "bundle", "", "path to the root of the bundle directory, defaults to the current directory");
        f.StringVar(_consoleSocket, "console-socket", "", "path to an AF_UNIX socket which will receive a file descriptor referencing the master end of the console's pseudoterminal");
        f.StringVar(_pidFile, "pid-file", "", "filename that the container pid will be written to");
        f.StringVar(_userLog, "user-log", "", "filename to send user-visible logs to. Empty means no logging.");
        f.Var(_fsRestoreImagePaths, "fs-restore-image-path", "path to filesystem checkpoint (<dir> or <dir>/<prefix>) to restore (can be repeated; combining bundles from different checkpoints is only supported for create/run, not restore)");
        f.BoolVar(_fsRestoreDirect, "fs-restore-direct", false, "open files in fs-restore-image-path with O_DIRECT");
        f.BoolVar(_noRootContainer, "no-root-container", false, "create a sandbox with no root container; the bundle spec describes only the sandbox and containers are added later as subcontainers");
    }

    /// <summary>Wraps the passed host descriptors in files keyed by guest descriptor (Go: passFiles).</summary>
    private protected Dictionary<int, FileStream> PassFiles()
    {
        var files = new Dictionary<int, FileStream>();
        var hostFiles = new Dictionary<long, GoFile>();
        foreach (Gvx.Runsc.Boot.Sentryapi.FDMapping mapping in _passFDs)
        {
            if (!hostFiles.TryGetValue(mapping.Host, out GoFile? file))
            {
                file = GoFile.NewFile((int)mapping.Host, "");
                hostFiles[mapping.Host] = file;
            }
            files[(int)mapping.Guest] = file;
        }
        return files;
    }

    /// <summary>Closes the files PassFiles opened, each host descriptor once (Go: the closeFiles of passFiles).</summary>
    private protected static void CloseFiles(Dictionary<int, FileStream> files)
    {
        foreach (FileStream file in files.Values.Distinct())
        {
            file.Dispose();
        }
    }

    public virtual (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        if (f.NArg() < 1)
        {
            throw new RunscException("a container id is required");
        }
        string cid = f.Arg(0);
        if (_spec is not null)
        {
            return (cid, _spec);
        }
        if (_bundleDir.Value.Length == 0)
        {
            _bundleDir.Value = CmdFuncs.GetwdOrDie();
        }
        try
        {
            _spec = SU.ReadSpec(_bundleDir.Value, new Specutils.SpecOpts { Conf = conf, NoRootContainer = _noRootContainer.Value });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"reading spec: {e.Message}", e);
        }
        return (cid, _spec);
    }

    public virtual ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        if (conf.Rootless)
        {
            return RunscUtil.Errorf($"Rootless mode not supported with {GoText.Quote(Name())}");
        }
        string id;
        OciSpec spec;
        try
        {
            (id, OciSpec? fetched) = FetchSpec(conf, f);
            spec = fetched!;
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"FetchSpec: {e.Message}");
        }
        Dictionary<int, FileStream> files = PassFiles();
        try
        {
            // Create the container. A new sandbox will be created for the
            // container unless the metadata specifies that it should be run in
            // an existing container.
            var contArgs = new Gvx.Runsc.Container.Args
            {
                ID = id,
                Spec = spec,
                BundleDir = _bundleDir.Value,
                ConsoleSocket = _consoleSocket.Value,
                PIDFile = _pidFile.Value,
                UserLog = _userLog.Value,
                PassFiles = files,
                FSRestoreImagePaths = [.. _fsRestoreImagePaths],
                FSRestoreDirect = _fsRestoreDirect.Value,
                NoRootContainer = _noRootContainer.Value,
            };
            RunscContainer.New(conf, contArgs);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"creating container: {e.Message}");
        }
        finally
        {
            CloseFiles(files);
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "run" command (Go: cmd.Run, which embeds Create).</summary>
public sealed class Run : Create
{
    private readonly BoolValue _detach = new();
    private readonly IntValue _execFD = new();
    private OciSpec? _runSpec;

    public override string Name() => "run";

    public override string Synopsis() => "create and run a secure container";

    public override string Usage() => "run [flags] <container id> - create and run a secure container.\n";

    public override void SetFlags(FlagSet f)
    {
        f.BoolVar(_detach, "detach", false, "detach from the container's process");
        f.IntVar(_execFD, "exec-fd", -1, "host file descriptor used for program execution");
        base.SetFlags(f);
    }

    public override (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        if (f.NArg() < 1)
        {
            f.Usage!();
            throw new RunscException("a container id is required");
        }
        string id = f.Arg(0);
        if (_runSpec is not null)
        {
            return (id, _runSpec);
        }
        if (_bundleDir.Value.Length == 0)
        {
            _bundleDir.Value = CmdFuncs.GetwdOrDie();
        }
        try
        {
            _runSpec = SU.ReadSpec(_bundleDir.Value, new Specutils.SpecOpts { Conf = conf, NoRootContainer = _noRootContainer.Value });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"reading spec: {e.Message}", e);
        }
        return (id, _runSpec);
    }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        if (conf.Rootless)
        {
            if (conf.Network == NetworkType.Sandbox)
            {
                return RunscUtil.Errorf("sandbox network isn't supported with --rootless, use --network=none or --network=host");
            }
            try
            {
                SU.MaybeRunAsRoot();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"Error executing inside namespace: {e.Message}");
            }
            // Execution will continue here if no more capabilities are needed...
        }
        var waitStatus = (WaitStatusRef)args[1]!;
        string id;
        OciSpec spec;
        try
        {
            (id, OciSpec? fetched) = FetchSpec(conf, f);
            spec = fetched!;
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"FetchSpec: {e.Message}");
        }
        SU.LogSpecDebug(spec, conf.OCISeccomp);
        if (!_noRootContainer.Value)
        {
            try
            {
                CmdFuncs.ValidateProcessSpec(spec.Process!);
            }
            catch (RunscException e)
            {
                return RunscUtil.Errorf($"invalid process spec: {e.Message}");
            }
        }
        Dictionary<int, FileStream> fdMap = PassFiles();
        FileStream? execFile = _execFD.Value >= 0 ? GoFile.NewFile((int)_execFD.Value, "exec-fd") : null;
        uint ws;
        try
        {
            var runArgs = new Gvx.Runsc.Container.Args
            {
                ID = id,
                Spec = spec,
                BundleDir = _bundleDir.Value,
                ConsoleSocket = _consoleSocket.Value,
                PIDFile = _pidFile.Value,
                UserLog = _userLog.Value,
                Attached = !_detach.Value,
                PassFiles = fdMap,
                ExecFile = execFile,
                FSRestoreImagePaths = [.. _fsRestoreImagePaths],
                FSRestoreDirect = _fsRestoreDirect.Value,
                NoRootContainer = _noRootContainer.Value,
            };
            ws = RunscContainer.Run(conf, runArgs);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"running container: {e.Message}");
        }
        finally
        {
            // Close the executable descriptor after passing it to the sandbox.
            if (execFile is not null)
            {
                try
                {
                    execFile.Dispose();
                }
                catch (IOException)
                {
                    Log.Debugf($"Failed to close exec FD");
                }
            }
            CloseFiles(fdMap);
        }
        waitStatus.Value = new GoWaitStatus(ws);
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "start" command (Go: cmd.Start).</summary>
public sealed class Start : ISubCommand
{
    private readonly ContainerLoader _loader = new();

    public string Name() => "start";

    public string Synopsis() => "start a secure container";

    public string Usage() => "start <container id> - start a secure container.\n";

    public void SetFlags(FlagSet f)
    {
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts());

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts());
        try
        {
            c.Start(conf);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"starting container: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "delete" command (Go: cmd.Delete).</summary>
public sealed class Delete : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly BoolValue _force = new();

    public string Name() => "delete";

    public string Synopsis() => "delete resources held by a container";

    public string Usage() => "delete [flags] <container ids>\n";

    public void SetFlags(FlagSet f) => f.BoolVar(_force, "force", false, "terminate container if running");

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        RunscContainer c;
        try
        {
            c = _loader.LoadContainer(conf, f, new LoadOpts());
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (CmdFuncs.IsNotExist(e) && _force.Value)
            {
                return ("", null);
            }
            throw new RunscException($"loading container: {e.Message}", e);
        }
        return (c.ID, c.Spec);
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() == 0)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        try
        {
            Run(f, conf);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf(e.Message);
        }
        return ExitStatus.ExitSuccess;
    }

    private void Run(FlagSet f, Config conf)
    {
        string[] ids = f.Args();
        for (int i = 0; i < ids.Length; i++)
        {
            string id = ids[i];
            RunscContainer c;
            try
            {
                c = i == 0
                    ? _loader.LoadContainer(conf, f, new LoadOpts())
                    : RunscContainer.Load(conf.RootDir, new FullID { ContainerID = id }, new LoadOpts());
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                if (CmdFuncs.IsNotExist(e) && _force.Value)
                {
                    Log.Warningf($"couldn't find container {GoText.Quote(id)}: {e.Message}");
                    continue;
                }
                throw new RunscException($"loading container {GoText.Quote(id)}: {e.Message}", e);
            }
            if (!_force.Value && c.Status != Status.Created && c.Status != Status.Stopped)
            {
                RequireForce(conf, c);
            }
            try
            {
                c.Destroy();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                throw new RunscException($"destroying container: {e.Message}", e);
            }
        }
    }

    // Allows deleting a running root container of a sandbox without a root
    // container, when all its other containers have stopped (Go: requireForce).
    private static void RequireForce(Config conf, RunscContainer c)
    {
        if (c.Sandbox is null || !c.Sandbox.NoRootContainer || !c.Sandbox.IsRootContainer(c.ID))
        {
            throw new RunscException("cannot delete container that is not stopped without --force flag");
        }
        List<RunscContainer> containers;
        try
        {
            containers = RunscContainer.LoadSandbox(conf.RootDir, c.Sandbox.ID, new LoadOpts { ReadOnly = true });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"loading containers of sandbox {GoText.Quote(c.Sandbox.ID)}: {e.Message}", e);
        }
        foreach (RunscContainer sc in containers)
        {
            if (sc.ID == c.ID)
            {
                continue;
            }
            if (sc.Status == Status.Running)
            {
                try
                {
                    sc.CheckStopped();
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    throw new RunscException($"checking status of container {GoText.Quote(sc.ID)}: {e.Message}", e);
                }
            }
            if (sc.Status is Status.Running or Status.Paused)
            {
                throw new RunscException($"cannot delete sandbox {GoText.Quote(c.Sandbox.ID)} while container {GoText.Quote(sc.ID)} is running without --force flag");
            }
        }
    }
}

/// <summary>Implements the "kill" command (Go: cmd.Kill).</summary>
public sealed class Kill : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly BoolValue _all = new();
    private readonly IntValue _pid = new();
    private readonly IntValue _pgid = new();

    public string Name() => "kill";

    public string Synopsis() => "sends a signal to the container";

    public string Usage() => "kill <container id> [signal]\n";

    public void SetFlags(FlagSet f)
    {
        f.BoolVar(_all, "all", false, "send the specified signal to all processes inside the container");
        f.IntVar(_pid, "pid", 0, "send the specified signal to a specific process. pid is relative to the root PID namespace");
        f.IntVar(_pgid, "pgid", 0, "send the specified signal to all processes in the given process group. pgid is relative to the root PID namespace");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts());

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() == 0 || f.NArg() > 2)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        int modes = (_all.Value ? 1 : 0) + (_pid.Value != 0 ? 1 : 0) + (_pgid.Value != 0 ? 1 : 0);
        if (modes > 1)
        {
            RunscUtil.Fatalf("it is invalid to specify more than one of --all, --pid, and --pgid");
        }
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts());
        string signal = f.Arg(1);
        if (signal.Length == 0)
        {
            signal = "TERM";
        }
        int sig = 0;
        try
        {
            sig = ParseSignal(signal);
        }
        catch (RunscException e)
        {
            RunscUtil.Fatalf(e.Message);
        }
        try
        {
            if (_pid.Value != 0)
            {
                c.SignalProcess(sig, (int)_pid.Value);
            }
            else if (_pgid.Value != 0)
            {
                c.SignalProcessGroup(sig, (int)_pgid.Value);
            }
            else
            {
                c.SignalContainer(sig, _all.Value);
            }
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (_pid.Value != 0)
            {
                RunscUtil.Fatalf($"failed to signal pid {_pid.Value}: {e.Message}");
            }
            else if (_pgid.Value != 0)
            {
                RunscUtil.Fatalf($"failed to signal process group {_pgid.Value}: {e.Message}");
            }
            RunscUtil.Fatalf(e.Message);
        }
        return ExitStatus.ExitSuccess;
    }

    // The signals kill accepts by name (Go: signalMap).
    internal static readonly IReadOnlyDictionary<string, int> SignalMap = new Dictionary<string, int>(StringComparer.Ordinal)
    {
        ["ABRT"] = 6, ["ALRM"] = 14, ["BUS"] = 7, ["CHLD"] = 17, ["CLD"] = 17, ["CONT"] = 18, ["FPE"] = 8,
        ["HUP"] = 1, ["ILL"] = 4, ["INT"] = 2, ["IO"] = 29, ["IOT"] = 6, ["KILL"] = 9, ["PIPE"] = 13,
        ["POLL"] = 29, ["PROF"] = 27, ["PWR"] = 30, ["QUIT"] = 3, ["SEGV"] = 11, ["STKFLT"] = 16,
        ["STOP"] = 19, ["SYS"] = 31, ["TERM"] = 15, ["TRAP"] = 5, ["TSTP"] = 20, ["TTIN"] = 21,
        ["TTOU"] = 22, ["URG"] = 23, ["USR1"] = 10, ["USR2"] = 12, ["VTALRM"] = 26, ["WINCH"] = 28,
        ["XCPU"] = 24, ["XFSZ"] = 25,
    };

    /// <summary>Parses a signal number or name, with or without "SIG" (Go: parseSignal).</summary>
    internal static int ParseSignal(string s)
    {
        if (GoText.TryAtoi(s, out long n, out _))
        {
            foreach (int msig in SignalMap.Values)
            {
                if (n == msig)
                {
                    return msig;
                }
            }
            throw new RunscException($"unknown signal {GoText.Quote(s)}");
        }
        string name = s.ToUpperInvariant();
        if (name.StartsWith("SIG", StringComparison.Ordinal))
        {
            name = name[3..];
        }
        if (SignalMap.TryGetValue(name, out int sig))
        {
            return sig;
        }
        throw new RunscException($"unknown signal {GoText.Quote(s)}");
    }
}

/// <summary>Implements the "wait" command (Go: cmd.Wait).</summary>
public sealed class Wait : ISubCommand
{
    private const long UnsetPID = -1;

    private readonly ContainerLoader _loader = new();
    private readonly IntValue _rootPID = new();
    private readonly IntValue _pid = new();
    private readonly BoolValue _checkpoint = new();
    private readonly BoolValue _restore = new();
    private readonly BoolValue _fsCheckpoint = new();
    private readonly BoolValue _fsRestore = new();

    public string Name() => "wait";

    public string Synopsis() => "wait on a process inside a container";

    public string Usage() => "wait [flags] <container id>\n";

    public void SetFlags(FlagSet f)
    {
        f.IntVar(_rootPID, "rootpid", UnsetPID, "select a PID in the sandbox root PID namespace to wait on instead of the container's root process");
        f.IntVar(_pid, "pid", UnsetPID, "select a PID in the container's PID namespace to wait on instead of the container's root process");
        f.BoolVar(_checkpoint, "checkpoint", false, "wait for the next checkpoint to complete");
        f.BoolVar(_restore, "restore", false, "wait for the restore to complete");
        f.BoolVar(_fsCheckpoint, "fscheckpoint", false, "wait for the next filesystem checkpoint to complete");
        f.BoolVar(_fsRestore, "fsrestore", false, "wait for the filesystem restore to complete");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) => CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        if (_rootPID.Value != UnsetPID && _pid.Value != UnsetPID)
        {
            RunscUtil.Fatalf("only one of -pid and -rootPid can be set");
        }
        if ((_checkpoint.Value ? 1 : 0) + (_restore.Value ? 1 : 0) + (_fsCheckpoint.Value ? 1 : 0) + (_fsRestore.Value ? 1 : 0) > 1)
        {
            RunscUtil.Fatalf("at most one of -checkpoint, -restore, -fscheckpoint, -fsrestore may be set");
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        bool pidSet = _rootPID.Value != UnsetPID || _pid.Value != UnsetPID;
        if (_checkpoint.Value || _restore.Value || _fsCheckpoint.Value || _fsRestore.Value)
        {
            string what = _checkpoint.Value ? "checkpoint" : _restore.Value ? "restore" : _fsCheckpoint.Value ? "filesystem checkpoint" : "filesystem restore";
            if (pidSet)
            {
                Log.Warningf($"waiting for {what} to complete, ignoring -pid and -rootpid");
            }
            try
            {
                if (_checkpoint.Value)
                {
                    c.WaitCheckpoint();
                }
                else if (_restore.Value)
                {
                    c.WaitRestore();
                }
                else if (_fsCheckpoint.Value)
                {
                    c.WaitFSCheckpoint();
                }
                else
                {
                    c.WaitFSRestore();
                }
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"waiting for {what} to complete: {e.Message}");
            }
            return ExitStatus.ExitSuccess;
        }

        uint ws = 0;
        try
        {
            if (_rootPID.Value == UnsetPID && _pid.Value == UnsetPID)
            {
                ws = c.Wait();
            }
            else if (_rootPID.Value != UnsetPID)
            {
                ws = c.WaitRootPID((int)_rootPID.Value);
            }
            else
            {
                ws = c.WaitPID((int)_pid.Value);
            }
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            if (_rootPID.Value == UnsetPID && _pid.Value == UnsetPID)
            {
                RunscUtil.Fatalf($"waiting on container {GoText.Quote(c.ID)}: {e.Message}");
            }
            else if (_rootPID.Value != UnsetPID)
            {
                RunscUtil.Fatalf($"waiting on PID in root PID namespace {_rootPID.Value} in container {GoText.Quote(c.ID)}: {e.Message}");
            }
            RunscUtil.Fatalf($"waiting on PID {_pid.Value} in container {GoText.Quote(c.ID)}: {e.Message}");
        }
        var sb = new System.Text.StringBuilder("{\"id\":");
        GoText.AppendJsonString(sb, c.ID);
        sb.Append(",\"exitStatus\":").Append(ExitStatusOf(new GoWaitStatus(ws)).ToString(CultureInfo.InvariantCulture)).Append("}\n");
        GoProcess.Stdout.Write(sb.ToString());
        return ExitStatus.ExitSuccess;
    }

    /// <summary>The shell's exit status for ws: 128+signal for a signal (Go: exitStatus).</summary>
    internal static long ExitStatusOf(GoWaitStatus ws) => ws.Signaled() ? 128 + ws.Signal() : ws.ExitStatus();
}

public static partial class CmdFuncs
{
    /// <summary>The FetchSpec of commands that load their container: returns its ID and spec.</summary>
    internal static (string Id, OciSpec? Spec) FetchLoaded(ContainerLoader loader, Config conf, FlagSet f, LoadOpts opts)
    {
        RunscContainer c;
        try
        {
            c = loader.LoadContainer(conf, f, opts);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"loading container: {e.Message}", e);
        }
        return (c.ID, c.Spec);
    }

    /// <summary>Loads the container or exits with "loading container: err".</summary>
    internal static RunscContainer LoadOrDie(ContainerLoader loader, Config conf, FlagSet f, LoadOpts opts, string prefix = "loading container")
    {
        try
        {
            return loader.LoadContainer(conf, f, opts);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"{prefix}: {e.Message}");
            throw;
        }
    }

    /// <summary>Checks the fields of a process spec that exec and run need (Go: validateProcessSpec).</summary>
    internal static void ValidateProcessSpec(Process p)
    {
        if (p.Cwd.Length == 0)
        {
            throw new RunscException("cwd must not be empty");
        }
        if (!GoPath.IsAbs(p.Cwd))
        {
            throw new RunscException($"cwd {GoText.Quote(p.Cwd)} must be an absolute path");
        }
        if (p.Args is not { Count: > 0 })
        {
            throw new RunscException("args must not be empty");
        }
    }
}
