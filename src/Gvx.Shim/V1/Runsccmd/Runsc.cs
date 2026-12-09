// Port of pkg/shim/v1/runsccmd/runsc.go, utils.go, and pdeathsig.go.
//
// Errors are exceptions that carry Go's error text. Go's runsc commands run
// through exec.Cmd; here they run through GoRunc.ExecCommand. Go starts a
// command with a parent-death signal on a goroutine locked to its thread
// (startOnLockedThread); ExecCmd.Start forks such a command on a thread that
// lives until the child exits (PdeathsigThread), so LogMonitor.Start only
// forwards. Runsc.Config is walked in insertion order, which is one of the
// orders Go's map iteration can produce.

using System.Text;
using System.Threading.Channels;
using Gvx.Errors;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using Gvx.Shim.GoRunc;
using Gvx.Specs;

namespace Gvx.Shim.V1.Runsccmd;

/// <summary>Logs each command and forwards to another monitor (Go: LogMonitor).</summary>
public sealed class LogMonitor(IProcessMonitor next) : IProcessMonitor
{
    public IProcessMonitor Next { get; set; } = next;

    public ChannelReader<Exit> Start(ExecCommand cmd)
    {
        Log.Debugf($"Executing: [{string.Join(' ', cmd.Args)}]");
        return Next.Start(cmd);
    }

    public long Wait(ExecCommand cmd, ChannelReader<Exit> ec)
    {
        long status = Next.Wait(cmd, ec);
        Log.Debugf($"Command exit code: {status}, err: <nil>");
        return status;
    }
}

/// <summary>Options of Runsc.Create and Runsc.Run (Go: CreateOpts).</summary>
public sealed class CreateOpts
{
    public IIO? IO;
    public IConsoleSocket? ConsoleSocket;

    /// <summary>Where the pid file is created.</summary>
    public string PidFile = "";

    /// <summary>Where the runsc user log is written.</summary>
    public string UserLog = "";

    /// <summary>Where the filesystem snapshot is stored.</summary>
    public string FSRestoreImagePath = "";

    /// <summary>Direct I/O for the filesystem restore.</summary>
    public bool FSRestoreDirect;

    internal List<string> Args()
    {
        var o = new List<string>();
        if (PidFile.Length != 0)
        {
            o.AddRange(["--pid-file", Runsccmd.Abs(PidFile)]);
        }
        if (ConsoleSocket is not null)
        {
            o.AddRange(["--console-socket", ConsoleSocket.Path()]);
        }
        if (UserLog.Length != 0)
        {
            o.AddRange(["--user-log", UserLog]);
        }
        if (FSRestoreImagePath.Length != 0)
        {
            o.AddRange(["--fs-restore-image-path", FSRestoreImagePath]);
        }
        if (FSRestoreDirect)
        {
            o.Add("--fs-restore-direct");
        }
        return o;
    }
}

/// <summary>Options of Runsc.Restore (Go: RestoreOpts).</summary>
public sealed class RestoreOpts
{
    public string ImagePath = "";
    public bool Detach;
    public bool Direct;
    public bool Background;

    internal List<string> Args()
    {
        var o = new List<string>();
        if (ImagePath.Length != 0)
        {
            o.Add($"--image-path={ImagePath}");
        }
        if (Detach)
        {
            o.Add("--detach");
        }
        if (Direct)
        {
            o.Add("--direct-io=on");
        }
        if (Background)
        {
            o.Add("--background");
        }
        return o;
    }
}

/// <summary>Options of Runsc.Checkpoint and FSCheckpoint (Go: CheckpointOpts).</summary>
public sealed class CheckpointOpts
{
    public string ImagePath = "";
    public bool LeaveRunning;
    public bool Direct;
    public string Compression = "";
    public bool ExcludeCommittedZeroPages;
    public string SaveRestoreExecArgv = "";
    public string SaveRestoreExecTimeout = "";
    public string CudaCheckpointPath = "";
    public bool CudaCheckpointSequential;
    public string WorkPath = "";
    public string FSPath = "";

    internal List<string> CheckpointArgs()
    {
        var o = new List<string>();
        if (ImagePath.Length != 0)
        {
            o.Add($"--image-path={ImagePath}");
        }
        if (LeaveRunning)
        {
            o.Add("--leave-running");
        }
        if (Direct)
        {
            o.Add("--direct");
        }
        if (Compression.Length != 0)
        {
            o.Add($"--compression={Compression}");
        }
        if (ExcludeCommittedZeroPages)
        {
            o.Add("--exclude-committed-zero-pages");
        }
        if (SaveRestoreExecArgv.Length != 0)
        {
            o.Add($"--save-restore-exec-argv={SaveRestoreExecArgv}");
        }
        if (SaveRestoreExecTimeout.Length != 0)
        {
            o.Add($"--save-restore-exec-timeout={SaveRestoreExecTimeout}");
        }
        if (CudaCheckpointPath.Length != 0)
        {
            o.Add($"--cuda-checkpoint-path={CudaCheckpointPath}");
        }
        if (CudaCheckpointSequential)
        {
            o.Add("--cuda-checkpoint-sequential");
        }
        if (WorkPath.Length != 0)
        {
            o.Add($"--work-path={WorkPath}");
        }
        return o;
    }

    internal List<string> FSCheckpointArgs()
    {
        var o = new List<string>();
        if (ImagePath.Length != 0)
        {
            o.Add($"--image-path={ImagePath}");
        }
        if (LeaveRunning)
        {
            o.Add("--leave-running");
        }
        if (Direct)
        {
            o.Add("--direct");
        }
        if (FSPath.Length != 0)
        {
            o.Add($"--path={FSPath}");
        }
        return o;
    }
}

/// <summary>Options of Runsc.WaitWithOptions (Go: WaitOpts).</summary>
public sealed class WaitOpts
{
    public bool Checkpoint;
    public bool Restore;
    public bool FSCheckpoint;
    public bool FSRestore;
    public long PID;
    public long RootPID;

    internal List<string> Args()
    {
        var o = new List<string>();
        if (Checkpoint)
        {
            o.Add("--checkpoint");
        }
        if (Restore)
        {
            o.Add("--restore");
        }
        if (FSCheckpoint)
        {
            o.Add("--fscheckpoint");
        }
        if (FSRestore)
        {
            o.Add("--fsrestore");
        }
        if (PID > 0)
        {
            o.AddRange(["--pid", PID.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        }
        if (RootPID > 0)
        {
            o.AddRange(["--rootpid", RootPID.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
        }
        return o;
    }
}

/// <summary>Options of Runsc.Exec (Go: ExecOpts).</summary>
public sealed class ExecOpts
{
    public IIO? IO;
    public string PidFile = "";
    public string InternalPidFile = "";
    public IConsoleSocket? ConsoleSocket;
    public bool Detach;

    internal List<string> Args()
    {
        var o = new List<string>();
        if (ConsoleSocket is not null)
        {
            o.AddRange(["--console-socket", ConsoleSocket.Path()]);
        }
        if (Detach)
        {
            o.Add("--detach");
        }
        if (PidFile.Length != 0)
        {
            o.AddRange(["--pid-file", Runsccmd.Abs(PidFile)]);
        }
        if (InternalPidFile.Length != 0)
        {
            o.AddRange(["--internal-pid-file", Runsccmd.Abs(InternalPidFile)]);
        }
        return o;
    }
}

/// <summary>Options of Runsc.Delete (Go: DeleteOpts).</summary>
public sealed class DeleteOpts
{
    public bool Force;
}

/// <summary>Options of Runsc.Kill (Go: KillOpts).</summary>
public sealed class KillOpts
{
    public bool All;
    public long Pid;
}

// Go: waitResult.
[GoName("runsccmd.waitResult")]
internal sealed class WaitResult : GoStruct
{
    [Json("id")] public string ID = "";
    [Json("exitStatus"), GoType("int")] public long ExitStatus;
}

/// <summary>Package-level members of runsccmd.</summary>
public static class Runsccmd
{
    /// <summary>The default runsc command (Go: DefaultCommand).</summary>
    public const string DefaultCommand = "runsc";

    /// <summary>The monitor that starts every command (Go: Monitor).</summary>
    public static IProcessMonitor Monitor { get; set; } = new LogMonitor(DefaultMonitor.Instance);

    /// <summary>
    /// How long a command's pipes stay open after it dies, so Wait cannot
    /// stay blocked on descriptors a grandchild inherited (Go: waitDelay).
    /// </summary>
    internal static long WaitDelay { get; set; } = 5_000_000_000;

    /// <summary>Replaces XDG_RUNTIME_DIR for Exec's process file in tests.</summary>
    internal static string? RuntimeDirForTest { get; set; }

    /// <summary>
    /// The shim log path: %ID% becomes id, and a path that ends in '/' gets
    /// the default name runsc-shim-&lt;ID&gt;.log (Go: FormatShimLogPath).
    /// </summary>
    public static string FormatShimLogPath(string path, string id)
    {
        if (!path.EndsWith('/'))
        {
            return path.Replace("%ID%", id, StringComparison.Ordinal);
        }
        // Build path + "runsc-shim-<id>.log" in scratch space, then replace
        // in that text, so only the result is allocated.
        int n = path.Length + 15 + id.Length;
        char[]? rented = n > 512 ? System.Buffers.ArrayPool<char>.Shared.Rent(n) : null;
        Span<char> joined = rented is null ? stackalloc char[512] : rented;
        joined = joined[..n];
        path.CopyTo(joined);
        "runsc-shim-".CopyTo(joined[path.Length..]);
        id.CopyTo(joined[(path.Length + 11)..]);
        ".log".CopyTo(joined[(path.Length + 11 + id.Length)..]);
        string r = Replace(joined, "%ID%", id);
        if (rented is not null)
        {
            System.Buffers.ArrayPool<char>.Shared.Return(rented);
        }
        return r;
    }

    // Go: strings.ReplaceAll over a span, allocating only the result.
    private static string Replace(ReadOnlySpan<char> s, string old, string new_)
    {
        int count = 0;
        for (int i = s.IndexOf(old, StringComparison.Ordinal); i >= 0;)
        {
            count++;
            int next = s[(i + old.Length)..].IndexOf(old, StringComparison.Ordinal);
            i = next < 0 ? -1 : i + old.Length + next;
        }
        if (count == 0)
        {
            return new string(s);
        }
        int n = s.Length + (count * (new_.Length - old.Length));
        char[]? rented = n > 512 ? System.Buffers.ArrayPool<char>.Shared.Rent(n) : null;
        Span<char> dst = rented is null ? stackalloc char[512] : rented;
        int at = 0;
        while (true)
        {
            int i = s.IndexOf(old, StringComparison.Ordinal);
            if (i < 0)
            {
                s.CopyTo(dst[at..]);
                at += s.Length;
                break;
            }
            s[..i].CopyTo(dst[at..]);
            at += i;
            new_.CopyTo(dst[at..]);
            at += new_.Length;
            s = s[(i + old.Length)..];
        }
        string r = new(dst[..at]);
        if (rented is not null)
        {
            System.Buffers.ArrayPool<char>.Shared.Return(rented);
        }
        return r;
    }

    // Go: filepath.Abs.
    internal static string Abs(string p) =>
        p.StartsWith('/') ? GoPath.Clean(p) : GoPath.Join(Environment.CurrentDirectory, p);
}

/// <summary>The client of the runsc command line (Go: Runsc).</summary>
public sealed class Runsc
{
    static Runsc() => Runc.RegisterTypes();

    /// <summary>A shallow copy, as Go's struct assignment makes (cp := *r).</summary>
    public Runsc Clone() => (Runsc)MemberwiseClone();

    public string Command = "";
    public int PdeathSignal;
    public bool Setpgid;
    public string Root = "";
    public string Log = "";
    public string LogFormat = "";
    public string PanicLog = "";
    public Dictionary<string, string>? Config;
    public bool Debug;
    public string DebugLog = "";
    public long? DebugLogFD;

    /// <summary>Lists the containers under Root (Go: List).</summary>
    public List<Container>? List(CancellationToken ctx)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "list", "--format=json"));
        Check(SpecJson.UnmarshalList(data, out List<Container>? l));
        return l;
    }

    /// <summary>The state of container id (Go: State).</summary>
    public Container State(CancellationToken ctx, string id)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "state", id));
        var c = new Container();
        Check(SpecJson.Unmarshal(data, c));
        return c;
    }

    /// <summary>Creates a container (Go: Create).</summary>
    public void Create(CancellationToken ctx, string id, string bundle, CreateOpts? opts)
    {
        var args = new List<string> { "create", "--bundle", bundle };
        if (opts is not null)
        {
            args.AddRange(opts.Args());
        }
        args.Add(id);
        ExecCommand cmd = NewCommand(ctx, [.. args]);
        opts?.IO?.Set(cmd);
        RunStreams(cmd, opts?.IO, combinedPrefix: "");
    }

    /// <summary>Pauses a running container (Go: Pause).</summary>
    public void Pause(CancellationToken ctx, string id) => Combined(NewCommand(ctx, "pause", id), "unable to pause: ");

    /// <summary>Resumes a paused container (Go: Resume).</summary>
    public void Resume(CancellationToken ctx, string id) => Combined(NewCommand(ctx, "resume", id), "unable to resume: ");

    /// <summary>Updates the container's resources; runsc reads them from stdin (Go: Update).</summary>
    public void Update(CancellationToken ctx, string id, LinuxResources? resources)
    {
        byte[] json = SpecJson.Marshal(resources);
        var buf = new MemoryStream(json.Length + 1);
        buf.Write(json);
        buf.WriteByte((byte)'\n');
        buf.Position = 0;
        ExecCommand cmd = NewCommand(ctx, "update", "--resources=-", id);
        cmd.Stdin = buf;
        RunOrError(cmd);
    }

    /// <summary>Starts a created container (Go: Start).</summary>
    public void Start(CancellationToken ctx, string id, IIO? cio) => StartCmd(cio, NewCommand(ctx, "start", id));

    private static void StartCmd(IIO? cio, ExecCommand cmd)
    {
        cio?.Set(cmd);
        RunStreams(cmd, cio, combinedPrefix: "");
    }

    /// <summary>Restores a container (Go: Restore).</summary>
    public void Restore(CancellationToken ctx, string id, IIO? cio, RestoreOpts? opts)
    {
        var args = new List<string> { "restore" };
        if (opts is not null)
        {
            args.AddRange(opts.Args());
        }
        args.Add(id);
        StartCmd(cio, NewCommand(ctx, [.. args]));
    }

    /// <summary>Checkpoints a container (Go: Checkpoint).</summary>
    public void Checkpoint(CancellationToken ctx, string id, CheckpointOpts? opts)
    {
        var args = new List<string> { "checkpoint" };
        if (opts is not null)
        {
            args.AddRange(opts.CheckpointArgs());
        }
        args.Add(id);
        Combined(NewCommand(ctx, [.. args]), "unable to checkpoint: ");
    }

    /// <summary>Checkpoints a container's file system (Go: FSCheckpoint).</summary>
    public void FSCheckpoint(CancellationToken ctx, string id, CheckpointOpts? opts)
    {
        var args = new List<string> { "fscheckpoint" };
        if (opts is not null)
        {
            args.AddRange(opts.FSCheckpointArgs());
        }
        args.Add(id);
        Combined(NewCommand(ctx, [.. args]), "unable to fscheckpoint: ");
    }

    /// <summary>Waits for a container and returns its exit status (Go: Wait).</summary>
    public long Wait(CancellationToken ctx, string id)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "wait", id));
        var res = new WaitResult();
        Check(SpecJson.Unmarshal(data, res));
        return res.ExitStatus;
    }

    /// <summary>
    /// Waits with options; a checkpoint or restore wait returns 0 without
    /// reading the output (Go: WaitWithOptions).
    /// </summary>
    public long WaitWithOptions(CancellationToken ctx, string id, WaitOpts? opts)
    {
        var args = new List<string> { "wait" };
        bool custom = false;
        if (opts is not null)
        {
            args.AddRange(opts.Args());
            custom = opts.Checkpoint || opts.Restore || opts.FSCheckpoint || opts.FSRestore;
        }
        args.Add(id);
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, [.. args]));
        if (custom)
        {
            return 0;
        }
        var res = new WaitResult();
        Check(SpecJson.Unmarshal(data, res));
        return res.ExitStatus;
    }

    /// <summary>Runs another process in the container from a full OCI process spec (Go: Exec).</summary>
    public void Exec(CancellationToken ctx, string id, Process spec, ExecOpts? opts)
    {
        string name;
        using (GoFile f = CreateTemp(Runsccmd.RuntimeDirForTest ?? Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") ?? "", "runsc-process"))
        {
            name = f.Name;
            byte[] json = SpecJson.Marshal(spec);
            try
            {
                f.Write(json);
                f.WriteByte((byte)'\n');
            }
            catch
            {
                f.Dispose();
                TryRemove(name);
                throw;
            }
        }
        try
        {
            var args = new List<string> { "exec", "--process", name };
            if (opts is not null)
            {
                args.AddRange(opts.Args());
            }
            args.Add(id);
            ExecCommand cmd = NewCommand(ctx, [.. args]);
            opts?.IO?.Set(cmd);
            RunStreams(cmd, opts?.IO, combinedPrefix: "");
        }
        finally
        {
            TryRemove(name);
        }
    }

    /// <summary>Runs create, start, and delete, and returns the exit status (Go: Run).</summary>
    public long Run(CancellationToken ctx, string id, string bundle, CreateOpts? opts)
    {
        var args = new List<string> { "run", "--bundle", bundle };
        if (opts is not null)
        {
            args.AddRange(opts.Args());
        }
        args.Add(id);
        ExecCommand cmd = NewCommand(ctx, [.. args]);
        opts?.IO?.Set(cmd);
        ChannelReader<Exit> ec;
        try
        {
            ec = Runsccmd.Monitor.Start(cmd);
        }
        catch (RunscException e)
        {
            throw new RunsccmdStatusException(-1, e.Message, e);
        }
        return Runsccmd.Monitor.Wait(cmd, ec);
    }

    /// <summary>Deletes the container (Go: Delete).</summary>
    public void Delete(CancellationToken ctx, string id, DeleteOpts? opts)
    {
        var args = new List<string> { "delete" };
        if (opts is not null && opts.Force)
        {
            args.Add("--force");
        }
        args.Add(id);
        RunOrError(NewCommand(ctx, [.. args]));
    }

    /// <summary>Sends sig to the container (Go: Kill).</summary>
    public void Kill(CancellationToken ctx, string id, long sig, KillOpts? opts)
    {
        var args = new List<string> { "kill" };
        if (opts is not null)
        {
            if (opts.All)
            {
                args.Add("--all");
            }
            if (opts.Pid != 0)
            {
                args.AddRange(["--pid", opts.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
            }
        }
        args.Add(id);
        args.Add(sig.ToString(System.Globalization.CultureInfo.InvariantCulture));
        RunOrError(NewCommand(ctx, [.. args]));
    }

    /// <summary>The container's CPU, memory, and I/O statistics (Go: Stats).</summary>
    public Stats Stats(CancellationToken ctx, string id)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "events", "--stats", id));
        var e = new Event();
        string? err = SpecJson.Unmarshal(data, e);
        if (err is not null)
        {
            Gvx.Log.Debugf($"Parsing events error: {err}");
            throw new RunscException(err);
        }
        if (e.Type != "stats")
        {
            throw new RunscException($"unexpected event type {GoText.Quote(e.Type)}, wanted \"stats\"");
        }
        return e.Stats ?? throw new RunscException("\"runsc events -stat\" succeeded but no stat was provided");
    }

    /// <summary>
    /// Streams the container's events (Go: Events). The channel closes at the
    /// end of the output. A decode error becomes an event of type "error";
    /// as in Go, the decoder then repeats it until the channel fills.
    /// </summary>
    public ChannelReader<Event> Events(CancellationToken ctx, string id, long interval)
    {
        // Go: int(interval.Seconds()).
        long secs = (long)((double)(interval / 1_000_000_000) + ((double)(interval % 1_000_000_000) / 1e9));
        ExecCommand cmd = NewCommand(ctx, "events", $"--interval={secs}s", id);
        Stream rd = cmd.StdoutPipe();
        ChannelReader<Exit> ec;
        try
        {
            ec = Runsccmd.Monitor.Start(cmd);
        }
        catch
        {
            rd.Dispose();
            throw;
        }
        var c = Channel.CreateBounded<Event>(128);
        _ = Task.Run(async () =>
        {
            try
            {
                var dec = new StreamDecoder(rd);
                while (true)
                {
                    var e = new Event();
                    string? err = await dec.Decode(e).ConfigureAwait(false);
                    if (err == "EOF")
                    {
                        return;
                    }
                    if (err is not null)
                    {
                        e = new Event { Type = "error", Err = err };
                    }
                    await c.Writer.WriteAsync(e).ConfigureAwait(false);
                }
            }
            finally
            {
                c.Writer.Complete();
                rd.Dispose();
                Runsccmd.Monitor.Wait(cmd, ec);
            }
        }, CancellationToken.None);
        return c.Reader;
    }

    /// <summary>The pids of the container's processes (Go: Ps).</summary>
    public List<long>? Ps(CancellationToken ctx, string id)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "ps", "--format", "json", id));
        Check(UnmarshalInts(data, out List<long>? pids));
        return pids;
    }

    /// <summary>The container's processes as a ps table (Go: Top).</summary>
    public TopResults Top(CancellationToken ctx, string id)
    {
        (byte[] data, _) = OutputOrThrow(NewCommand(ctx, "ps", "--format", "table", id));
        return Runc.ParsePSOutput(data);
    }

    private List<string> GlobalArgs()
    {
        var args = new List<string>();
        if (Root.Length != 0)
        {
            args.Add($"--root={Root}");
        }
        if (Log.Length != 0)
        {
            args.Add($"--log={Log}");
        }
        if (LogFormat.Length != 0)
        {
            args.Add($"--log-format={LogFormat}");
        }
        if (PanicLog.Length != 0)
        {
            args.Add($"--panic-log={PanicLog}");
        }
        if (Config is not null)
        {
            foreach ((string k, string v) in Config)
            {
                args.Add($"--{k}={v}");
            }
        }
        if (Debug)
        {
            args.Add("--debug");
        }
        if (DebugLog.Length != 0)
        {
            args.Add($"--debug-log={DebugLog}");
        }
        if (DebugLogFD is { } fd)
        {
            args.Add($"--debug-log-fd={fd}");
        }
        return args;
    }

    // Go: command.
    private ExecCommand NewCommand(CancellationToken ctx, params string[] args)
    {
        string command = Command.Length == 0 ? Runsccmd.DefaultCommand : Command;
        ExecCommand cmd = ExecCommand.CommandContext(ctx, command, [.. GlobalArgs(), .. args]);
        cmd.WaitDelay = Runsccmd.WaitDelay;
        cmd.SysProcAttr = new SysProcAttr { Setpgid = Setpgid };
        if (PdeathSignal != 0)
        {
            cmd.SysProcAttr.Pdeathsig = PdeathSignal;
        }
        return cmd;
    }

    // Go: the pattern that Create, start, and Exec share. Without streams the
    // command runs with combined output; otherwise it runs with the IO's
    // streams, closing the IO's child ends after start.
    private static void RunStreams(ExecCommand cmd, IIO? cio, string combinedPrefix)
    {
        if (cmd.Stdout is null && cmd.Stderr is null)
        {
            Combined(cmd, combinedPrefix);
            return;
        }
        ChannelReader<Exit> ec = Runsccmd.Monitor.Start(cmd);
        if (cio is IStartCloser c)
        {
            c.CloseAfterStart();
        }
        long status = Runsccmd.Monitor.Wait(cmd, ec);
        if (status != 0)
        {
            throw new RunscException($"{cmd.Args[0]} did not terminate successfully");
        }
    }

    // Go: runOrError.
    private static void RunOrError(ExecCommand cmd)
    {
        if (cmd.Stdout is not null || cmd.Stderr is not null)
        {
            ChannelReader<Exit> ec = Runsccmd.Monitor.Start(cmd);
            long status = Runsccmd.Monitor.Wait(cmd, ec);
            if (status != 0)
            {
                throw new RunscException($"{cmd.Args[0]} did not terminate successfully");
            }
            return;
        }
        Combined(cmd, "");
    }

    // cmdOutput(cmd, true), with failures as "<prefix><err>: <output>".
    private static void Combined(ExecCommand cmd, string prefix)
    {
        (byte[] out_, _, string? err) = CmdOutput(cmd, combined: true);
        if (err is not null)
        {
            throw new RunscException($"{prefix}{err}: {Encoding.UTF8.GetString(out_)}");
        }
    }

    // cmdOutput(cmd, false), with failures as "<err>: <stderr>".
    private static (byte[] Stdout, byte[]? Stderr) OutputOrThrow(ExecCommand cmd)
    {
        (byte[] out_, byte[]? stderr, string? err) = CmdOutput(cmd, combined: false);
        if (err is not null)
        {
            throw new RunscException($"{err}: {Encoding.UTF8.GetString(stderr ?? [])}");
        }
        return (out_, stderr);
    }

    // Go: cmdOutput. Returns the outputs and the error text, if any.
    private static (byte[] Stdout, byte[]? Stderr, string? Err) CmdOutput(ExecCommand cmd, bool combined)
    {
        var stdout = new MemoryStream();
        cmd.Stdout = stdout;
        cmd.Stderr = stdout;
        MemoryStream? stderr = null;
        if (!combined)
        {
            stderr = new MemoryStream();
            cmd.Stderr = stderr;
        }
        ChannelReader<Exit> ec;
        try
        {
            ec = Runsccmd.Monitor.Start(cmd);
        }
        catch (RunscException e)
        {
            return ([], null, e.Message);
        }
        long status = Runsccmd.Monitor.Wait(cmd, ec);
        string? err = status != 0 ? $"{GoText.Quote(cmd.Args[0])} did not terminate successfully" : null;
        return (stdout.ToArray(), stderr?.ToArray(), err);
    }

    private static void Check(string? err)
    {
        if (err is not null)
        {
            throw new RunscException(err);
        }
    }

    // json.Unmarshal into a []int.
    private static string? UnmarshalInts(ReadOnlySpan<byte> data, out List<long>? l)
    {
        l = null;
        string? err = GoJsonSyntax.Validate(data);
        if (err is not null)
        {
            return err;
        }
        int pos = GoJsonSyntax.SkipSpace(data, 0);
        if (data[pos] == 'n')
        {
            return null;
        }
        if (data[pos] != '[')
        {
            return $"json: cannot unmarshal {GoJsonSyntax.KindOf(data[pos])} into Go value of type []int";
        }
        l = [];
        string? first = null;
        pos = GoJsonSyntax.SkipSpace(data, pos + 1);
        while (data[pos] != ']')
        {
            int end = GoJsonSyntax.SkipValue(data, pos);
            ReadOnlySpan<byte> v = data[pos..end];
            long n = 0;
            if (v[0] is (byte)'-' or (>= (byte)'0' and <= (byte)'9'))
            {
                if (!GoText.TryParseInt(v, 10, out n))
                {
                    first ??= $"json: cannot unmarshal number {Encoding.ASCII.GetString(v)} into Go value of type int";
                }
            }
            else if (v[0] != 'n')
            {
                first ??= $"json: cannot unmarshal {GoJsonSyntax.KindOf(v[0])} into Go value of type int";
            }
            l.Add(n);
            pos = GoJsonSyntax.SkipSpace(data, end);
            if (data[pos] == ',')
            {
                pos = GoJsonSyntax.SkipSpace(data, pos + 1);
            }
        }
        return first;
    }

    // Go: os.CreateTemp(dir, pattern) for a pattern without '*'.
    private static GoFile CreateTemp(string dir, string pattern)
    {
        if (dir.Length == 0)
        {
            dir = Environment.GetEnvironmentVariable("TMPDIR") is { Length: > 0 } t ? t : "/tmp";
        }
        for (int tries = 0; ; tries++)
        {
            string name = GoPath.Join(dir, pattern + ((uint)Random.Shared.Next() ^ ((uint)Random.Shared.Next() << 1)).ToString(System.Globalization.CultureInfo.InvariantCulture));
            try
            {
                return GoOs.OpenFile(name, 0x2 | 0x40 | 0x80 | 0x80000 /* O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC */, 0x180 /* 0600 */);
            }
            catch (RunscException e) when (GoOs.IsExist(e) && tries < 10000)
            {
            }
        }
    }

    private static void TryRemove(string name)
    {
        try
        {
            File.Delete(name);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

/// <summary>A failure of Runsc.Run, with the status Go returns beside its error (-1).</summary>
public sealed class RunsccmdStatusException(long status, string message, Exception? inner = null) : RunscException(message, inner)
{
    public long Status { get; } = status;
}

// A json.Decoder over a stream: Decode reads the next value. As in Go, a
// syntax error is sticky.
internal sealed class StreamDecoder(Stream src)
{
    private byte[] _buf = new byte[4096];
    private int _start;
    private int _end;
    private bool _eof;
    private string? _err;
    private string? _readErr;

    public async Task<string?> Decode(GoStruct target)
    {
        if (_err is not null)
        {
            return _err;
        }
        while (true)
        {
            ReadOnlySpan<byte> b = _buf.AsSpan(_start, _end - _start);
            int s = GoJsonSyntax.SkipSpace(b, 0);
            if (s < b.Length)
            {
                string? err = GoJsonSyntax.Validate(b[s..], allowTrailing: true, out int n);
                if (err is null)
                {
                    // A number at the end of the buffer may continue.
                    if (!(_eof || s + n < b.Length || b[s] is (byte)'{' or (byte)'[' or (byte)'"'))
                    {
                        if (_readErr is null)
                        {
                            await Fill().ConfigureAwait(false);
                            continue;
                        }
                    }
                    string? derr = SpecJson.DecodeStrictLoose(b.Slice(s, n), target);
                    _start += s + n;
                    return derr;
                }
                if (err != GoJsonSyntax.UnexpectedEnd)
                {
                    return _err = err;
                }
            }
            if (_eof)
            {
                return _err = s < b.Length ? "unexpected EOF" : "EOF";
            }
            if (_readErr is not null)
            {
                return _err = _readErr;
            }
            await Fill().ConfigureAwait(false);
        }
    }

    private async Task Fill()
    {
        if (_start > 0)
        {
            Array.Copy(_buf, _start, _buf, 0, _end - _start);
            _end -= _start;
            _start = 0;
        }
        if (_end == _buf.Length)
        {
            Array.Resize(ref _buf, _buf.Length * 2);
        }
        int n;
        try
        {
            n = await src.ReadAsync(_buf.AsMemory(_end)).ConfigureAwait(false);
        }
        catch (ObjectDisposedException)
        {
            // The monitor's Wait closed the pipe (Go: os.ErrClosed).
            _readErr = $"read {(src as FileStream)?.Name ?? "|0"}: file already closed";
            return;
        }
        catch (IOException e)
        {
            _readErr = $"read {(src as FileStream)?.Name ?? "|0"}: {e.Message}";
            return;
        }
        if (n == 0)
        {
            _eof = true;
        }
        _end += n;
    }
}
