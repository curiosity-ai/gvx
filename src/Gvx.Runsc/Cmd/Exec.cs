// Port of runsc/cmd/exec.go: the "exec" command.

using System.Globalization;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Specs;
using SpecProcess = Gvx.Specs.Process;
using OciSpec = Gvx.Specs.Spec;
using RunscConsole = Gvx.Runsc.Console.Console;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Cmd;

/// <summary>A repeatable string flag printed as a Go %q slice (Go: stringSlice).</summary>
public sealed class StringSlice : List<string>, Flag.IGetter, Flag.IZeroString
{
    public string String() => "[" + string.Join(' ', this.Select(GoText.Quote)) + "]";

    public object? Get() => this;

    public Exception? Set(string s)
    {
        Add(s);
        return null;
    }

    public string ZeroString() => "[]";
}

/// <summary>A "uid[:gid]" flag (Go: user).</summary>
public sealed class ExecUser : Flag.IGetter, Flag.IZeroString
{
    public KUID Kuid;
    public bool KuidSet;
    public KGID Kgid;
    public bool KgidSet;

    public string String() => $"{Kuid.Value}:{Kgid.Value}";

    public object? Get() => this;

    public Exception? Set(string s)
    {
        string[] parts = s.Split(':', 2);
        if (!GoText.TryParseUint(parts[0], 10, 32, out ulong kuid, out string? err))
        {
            return new RunscException($"parsing UID {GoText.Quote(parts[0])}: {err}");
        }
        Kuid = new KUID((uint)kuid);
        KuidSet = true;
        if (parts.Length > 1)
        {
            if (!GoText.TryParseUint(parts[1], 10, 32, out ulong kgid, out err))
            {
                return new RunscException($"parsing GID {GoText.Quote(parts[1])}: {err}");
            }
            Kgid = new KGID((uint)kgid);
            KgidSet = true;
        }
        return null;
    }

    public string ZeroString() => "0:0";
}

/// <summary>Implements the "exec" command (Go: cmd.Exec).</summary>
public sealed class Exec : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _cwd = new();
    private readonly StringSlice _env = new();
    private readonly ExecUser _user = new();
    private readonly StringSlice _extraKGIDs = new();
    private readonly StringSlice _caps = new();
    private readonly BoolValue _detach = new();
    private readonly StringValue _processPath = new();
    private readonly StringValue _pidFile = new();
    private readonly StringValue _internalPidFile = new();
    private readonly StringValue _consoleSocket = new();
    private readonly FDMappings _passFDs = new();
    private readonly IntValue _execFD = new();
    private readonly StringValue _execPath = new();
    private readonly BoolValue _newPIDNS = new();

    public string Name() => "exec";

    public string Synopsis() => "execute new process inside the container";

    public string Usage() => """
        exec [command options] <container-id> <command> [command options] || --process process.json <container-id>


        Where "<container-id>" is the name for the instance of the container and
        "<command>" is the command to be executed in the container.
        "<command>" can't be empty unless a "-process" flag provided.

        EXAMPLE:
        If the container is configured to run /bin/ps the following will
        output a list of processes running in the container:

               # runsc exec <container-id> ps

        OPTIONS:

        """;

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_cwd, "cwd", "", "current working directory");
        f.Var(_env, "env", "set environment variables (e.g. '-env PATH=/bin -env TERM=xterm')");
        f.Var(_user, "user", "UID (format: <uid>[:<gid>])");
        f.Var(_extraKGIDs, "additional-gids", "additional gids");
        f.Var(_caps, "cap", "add a capability to the bounding set for the process");
        f.BoolVar(_detach, "detach", false, "detach from the container's process");
        f.StringVar(_processPath, "process", "", "path to the process.json");
        f.StringVar(_pidFile, "pid-file", "", "filename that the container pid will be written to");
        f.StringVar(_internalPidFile, "internal-pid-file", "", "filename that the container-internal pid will be written to");
        f.StringVar(_consoleSocket, "console-socket", "", "path to an AF_UNIX socket which will receive a file descriptor referencing the master end of the console's pseudoterminal");
        f.Var(_passFDs, "pass-fd", "file descriptor passed to the container in M:N format, where M is the host and N is the guest descriptor (can be supplied multiple times)");
        f.IntVar(_execFD, "exec-fd", -1, "host file descriptor used for program execution");
        f.StringVar(_execPath, "exec-path", "", "path of the program to execute; if unset, it is resolved from argv[0]. Mutually exclusive with --exec-fd");
        f.BoolVar(_newPIDNS, "new-pidns", false, "run the process as PID 1 of a new PID namespace; when it exits, all processes left in that namespace are killed");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        var conf = (Config)args[0]!;
        var waitStatus = (WaitStatusRef)args[1]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true }, "loading container failed");
        if (c.Spec!.Process is null)
        {
            RunscUtil.Fatalf($"cannot exec in {GoText.Quote(c.ID)}: it is a sandbox booted without a root container; exec into its containers by their own IDs instead");
        }
        ExecArgs e = null!;
        try
        {
            e = ParseArgs(f, c.Spec.Process!, conf.EnableRaw);
        }
        catch (RunscException ex)
        {
            RunscUtil.Fatalf($"parsing process spec: {ex.Message}");
        }
        e.NewPIDNamespace = _newPIDNS.Value;

        // Create the file descriptor map for the process in the container.
        var fdMap = new Dictionary<long, FileStream>
        {
            [0] = GoFile.Stdio(0),
            [1] = GoFile.Stdio(1),
            [2] = GoFile.Stdio(2),
        };
        // Add custom file descriptors to the map.
        foreach (Gvx.Runsc.Boot.Sentryapi.FDMapping mapping in _passFDs)
        {
            fdMap[mapping.Guest] = GoFile.NewFile((int)mapping.Host, "");
        }
        FileStream? execFile = _execFD.Value >= 0 ? GoFile.NewFile((int)_execFD.Value, "exec-fd") : null;
        try
        {
            FilePayload payload = Controlapi.NewFilePayload(
                fdMap.ToDictionary(kv => kv.Key, kv => kv.Value.SafeFileHandle),
                execFile?.SafeFileHandle);
            e.Files = payload.Files;
            e.GuestFDs = payload.GuestFDs;

            // containerd expects an actual process to represent the container
            // being executed. If detach was specified, starts a child in
            // non-detach mode, write the child's PID to the pid file. So when
            // the container returns, the child process will also return and
            // signal containerd.
            if (_detach.Value)
            {
                return ExecChildAndWait(waitStatus);
            }
            return ExecAndWait(conf, c, e, waitStatus);
        }
        finally
        {
            // Close the underlying file descriptors after we have passed them.
            foreach (FileStream file in fdMap.Values)
            {
                int fd = GoFile.FdOf(file);
                try
                {
                    file.Dispose();
                }
                catch (IOException)
                {
                    Log.Debugf($"Failed to close FD {fd}");
                }
            }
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
        }
    }

    // Starts the process in the container and waits for it (Go: Exec.exec).
    private ExitStatus ExecAndWait(Config conf, RunscContainer c, ExecArgs e, WaitStatusRef waitStatus)
    {
        // Start the new process and get its pid.
        int pid;
        try
        {
            pid = c.Execute(conf, e);
        }
        catch (Exception ex) when (ex is RunscException or IOException)
        {
            return RunscUtil.Errorf($"executing processes for container: {ex.Message}");
        }
        Action? stopForwarding = null;
        try
        {
            if (e.StdioIsPty)
            {
                // Forward signals sent to this process to the foreground
                // process in the sandbox.
                stopForwarding = c.ForwardSignals(pid, fgProcess: true);
            }
            // Write the sandbox-internal pid if required.
            if (_internalPidFile.Value.Length != 0)
            {
                try
                {
                    CmdFuncs.WritePidFile(_internalPidFile.Value, pid);
                }
                catch (Exception ex) when (ex is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"writing internal pid file: {ex.Message}");
                }
            }
            // Generate the pid file after the internal pid file is generated,
            // so that users can safely assume that the internal pid file is
            // ready after `runsc exec -d` returns.
            if (_pidFile.Value.Length != 0)
            {
                try
                {
                    CmdFuncs.WritePidFile(_pidFile.Value, Environment.ProcessId);
                }
                catch (Exception ex) when (ex is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"writing pid file: {ex.Message}");
                }
            }
            // Wait for the process to exit.
            uint ws;
            try
            {
                ws = c.WaitPID(pid);
            }
            catch (Exception ex) when (ex is RunscException or IOException)
            {
                return RunscUtil.Errorf($"waiting on pid {pid}: {ex.Message}");
            }
            waitStatus.Value = new GoWaitStatus(ws);
            return ExitStatus.ExitSuccess;
        }
        finally
        {
            stopForwarding?.Invoke();
        }
    }

    // Runs "runsc exec" again without --detach in a child process and waits
    // for it to write its pid file (Go: execChildAndWait).
    private ExitStatus ExecChildAndWait(WaitStatusRef waitStatus)
    {
        var args = new List<string>();
        string pidFileArg = "";
        string pidFile = _pidFile.Value;
        string? tmpDir = null;
        try
        {
            if (pidFile.Length == 0)
            {
                tmpDir = Directory.CreateTempSubdirectory("exec-pid-").FullName;
                pidFile = GoPath.Join(tmpDir, "pid");
                pidFileArg = "--pid-file=" + pidFile;
            }
            string[] osArgs = GoProcess.Args;
            foreach (string a in osArgs.Skip(1))
            {
                if (!a.Contains("detach", StringComparison.Ordinal))
                {
                    if (a == Name() && pidFileArg.Length != 0)
                    {
                        args.Add(a);
                        args.Add(pidFileArg);
                    }
                    else
                    {
                        args.Add(a);
                    }
                }
            }
            ExecCmd cmd = ExecCmd.Command(SU.ExePath, args);
            cmd.Args[0] = "runsc-exec";
            cmd.Stdin = GoFile.Stdio(0);
            cmd.Stdout = GoFile.Stdio(1);
            cmd.Stderr = GoFile.Stdio(2);
            FileStream? tty = null;
            if (_consoleSocket.Value.Length != 0)
            {
                try
                {
                    tty = RunscConsole.NewWithSocket(_consoleSocket.Value);
                }
                catch (Exception ex) when (ex is RunscException or IOException)
                {
                    RunscUtil.Fatalf($"setting up console with socket {GoText.Quote(_consoleSocket.Value)}: {ex.Message}");
                }
                cmd.Stdin = tty;
                cmd.Stdout = tty;
                cmd.Stderr = tty;
                cmd.SysProcAttr = new SysProcAttr { Setsid = true, Setctty = true, Ctty = 0 };
            }
            using (tty)
            {
                try
                {
                    cmd.Start();
                }
                catch (Exception ex) when (ex is RunscException or IOException)
                {
                    RunscUtil.Fatalf($"failure to start child exec process, err: {ex.Message}");
                }
                Log.Infof($"Started child (PID: {cmd.Pid}) to exec and wait: {SU.ExePath} [{string.Join(' ', args)}]");
                bool Ready()
                {
                    try
                    {
                        string pidb = File.ReadAllText(pidFile);
                        return GoText.TryAtoi(pidb, out long pid, out _) && pid == cmd.Pid;
                    }
                    catch (FileNotFoundException)
                    {
                        return false;
                    }
                    catch (DirectoryNotFoundException)
                    {
                        return false;
                    }
                }
                try
                {
                    SU.WaitForReady(cmd.Pid, 10_000_000_000, Ready);
                }
                catch (Exception ex) when (ex is RunscException or IOException)
                {
                    Log.Warningf($"Unexpected error waiting for PID file, err: {ex.Message}");
                    return ExitStatus.ExitFailure;
                }
            }
            waitStatus.Value = default;
            return ExitStatus.ExitSuccess;
        }
        finally
        {
            if (tmpDir is not null)
            {
                Directory.Delete(tmpDir, recursive: true);
            }
        }
    }

    private ExecArgs ParseArgs(FlagSet f, SpecProcess p, bool enableRaw)
    {
        if (_execPath.Value.Length != 0 && _execFD.Value >= 0)
        {
            throw new RunscException("--exec-path and --exec-fd are mutually exclusive");
        }
        if (_processPath.Value.Length == 0)
        {
            if (f.NArg() < 2)
            {
                f.Usage!();
                throw new RunscException("both a container-id and command are required");
            }
            return ArgsFromCLI(p, f.Args()[1..], enableRaw);
        }
        if (_execPath.Value.Length != 0)
        {
            throw new RunscException("--exec-path cannot be used with --process, the process file already contains the program to execute");
        }
        if (f.NArg() != 1)
        {
            f.Usage!();
            throw new RunscException("only the container-id is required");
        }
        return ArgsFromProcessFile(p, enableRaw);
    }

    private ExecArgs ArgsFromCLI(SpecProcess p, string[] argv, bool enableRaw)
    {
        var extraKGIDs = new List<KGID>();
        foreach (uint kgid in p.User.AdditionalGids ?? [])
        {
            extraKGIDs.Add(new KGID(kgid));
        }
        foreach (string s in _extraKGIDs)
        {
            if (!GoText.TryParseUint(s, 10, 32, out ulong kgid, out string? err))
            {
                throw new RunscException($"parsing GID {GoText.Quote(s)}: {err}");
            }
            extraKGIDs.Add(new KGID((uint)kgid));
        }
        TaskCapabilities caps;
        try
        {
            caps = Capabilities(p, _caps, enableRaw);
        }
        catch (RunscException e)
        {
            throw new RunscException($"capabilities error: {e.Message}", e);
        }
        string cwd = _cwd.Value.Length != 0 ? _cwd.Value : p.Cwd;
        string[] envv = [.. p.Env ?? [], .. _env];
        return new ExecArgs
        {
            Filename = _execPath.Value,
            Argv = argv,
            Envv = envv,
            WorkingDirectory = cwd,
            KUID = _user.KuidSet ? _user.Kuid : new KUID(p.User.UID),
            KGID = _user.KgidSet ? _user.Kgid : new KGID(p.User.GID),
            ExtraKGIDs = [.. extraKGIDs],
            Capabilities = caps,
            StdioIsPty = _consoleSocket.Value.Length != 0 || RunscConsole.StdioIsPty(),
            NoNewPrivileges = p.NoNewPrivileges,
            SupportTTYs = true,
        };
    }

    private ExecArgs ArgsFromProcessFile(SpecProcess specProc, bool enableRaw)
    {
        byte[] data;
        try
        {
            data = GoOs.ReadFile(_processPath.Value);
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            throw new RunscException($"error opening process file: {_processPath.Value}, {e.Message}", e);
        }
        var p = new SpecProcess();
        if (SpecJson.Unmarshal(data, p) is { } err)
        {
            throw new RunscException($"error parsing process file: {_processPath.Value}, {err}");
        }
        try
        {
            CmdFuncs.ValidateProcessSpec(p);
        }
        catch (RunscException)
        {
            // Go wraps a nil error here.
            throw new RunscException("invalid process spec: %!w(<nil>)");
        }
        return ArgsFromProcess(specProc, p, enableRaw);
    }

    /// <summary>Builds exec arguments from a process spec (Go: argsFromProcess).</summary>
    internal static ExecArgs ArgsFromProcess(SpecProcess specProc, SpecProcess p, bool enableRaw)
    {
        LinuxCapabilities? procCaps = p.Capabilities ?? specProc.Capabilities;
        TaskCapabilities caps;
        try
        {
            caps = SU.Capabilities(enableRaw, procCaps);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error creating capabilities: {e.Message}", e);
        }
        return new ExecArgs
        {
            Argv = p.Args?.ToArray(),
            Envv = p.Env?.ToArray(),
            WorkingDirectory = p.Cwd,
            KUID = new KUID(p.User.UID),
            KGID = new KGID(p.User.GID),
            ExtraKGIDs = [.. (p.User.AdditionalGids ?? []).Select(g => new KGID(g))],
            Capabilities = caps,
            StdioIsPty = p.Terminal,
            NoNewPrivileges = p.NoNewPrivileges,
            SupportTTYs = true,
        };
    }

    /// <summary>The process capabilities plus cs in the bounding, effective, and permitted sets (Go: capabilities).</summary>
    internal static TaskCapabilities Capabilities(SpecProcess p, IEnumerable<string> cs, bool enableRaw)
    {
        LinuxCapabilities src = p.Capabilities ?? new LinuxCapabilities();
        var specCaps = new LinuxCapabilities
        {
            Bounding = src.Bounding is null ? null : [.. src.Bounding],
            Effective = src.Effective is null ? null : [.. src.Effective],
            Inheritable = src.Inheritable is null ? null : [.. src.Inheritable],
            Permitted = src.Permitted is null ? null : [.. src.Permitted],
            Ambient = src.Ambient is null ? null : [.. src.Ambient],
        };
        foreach (string cap in cs)
        {
            (specCaps.Bounding ??= []).Add(cap);
            (specCaps.Effective ??= []).Add(cap);
            (specCaps.Permitted ??= []).Add(cap);
            if (specCaps.Inheritable is not null)
            {
                (specCaps.Ambient ??= []).Add(cap);
            }
        }
        return SU.Capabilities(enableRaw, specCaps);
    }

    internal static string FormatGid(ulong g) => g.ToString(CultureInfo.InvariantCulture);
}
