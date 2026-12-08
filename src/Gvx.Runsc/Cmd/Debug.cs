// Port of runsc/cmd/debug.go: the "debug" command.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Control.Controlapi;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;

namespace Gvx.Runsc.Cmd;

/// <summary>Implements the "debug" command (Go: cmd.Debug).</summary>
public sealed class Debug : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly IntValue _pid = new();
    private readonly BoolValue _stacks = new();
    private readonly IntValue _signal = new();
    private readonly StringValue _profileBlock = new();
    private readonly StringValue _profileCPU = new();
    private readonly StringValue _profileHeap = new();
    private readonly StringValue _profileMutex = new();
    private readonly StringValue _trace = new();
    private readonly StringValue _strace = new();
    private readonly StringValue _logLevel = new();
    private readonly StringValue _logPackets = new();
    private readonly DurationValue _delay = new();
    private readonly DurationValue _duration = new();
    private readonly BoolValue _ps = new();
    private readonly StringValue _mount = new();
    private readonly StringValue _drainDcache = new();

    public string Name() => "debug";

    public string Synopsis() => "shows a variety of debug information";

    public string Usage() => "debug [flags] <container id>\n";

    public void SetFlags(FlagSet f)
    {
        f.IntVar(_pid, "pid", 0, "sandbox process ID. Container ID is not necessary if this is set");
        f.BoolVar(_stacks, "stacks", false, "if true, dumps all sandbox stacks to the log");
        f.StringVar(_profileBlock, "profile-block", "", "writes block profile to the given file.");
        f.StringVar(_profileCPU, "profile-cpu", "", "writes CPU profile to the given file.");
        f.StringVar(_profileHeap, "profile-heap", "", "writes heap profile to the given file.");
        f.StringVar(_profileMutex, "profile-mutex", "", "writes mutex profile to the given file.");
        f.DurationVar(_delay, "delay", 0, "amount of time to delay for collecting heap and goroutine profiles.");
        f.DurationVar(_duration, "duration", 60_000_000_000, "amount of time to wait for CPU and trace profiles.");
        f.StringVar(_trace, "trace", "", "writes an execution trace to the given file.");
        f.IntVar(_signal, "signal", -1, "sends signal to the sandbox");
        f.StringVar(_strace, "strace", "", "A comma separated list of syscalls to trace. \"all\" enables all traces, \"off\" disables all.");
        f.StringVar(_logLevel, "log-level", "", "The log level to set: warning (0), info (1), or debug (2).");
        f.StringVar(_logPackets, "log-packets", "", "A boolean value to enable or disable packet logging: true or false.");
        f.BoolVar(_ps, "ps", false, "lists processes");
        f.StringVar(_mount, "mount", "", "Mount a filesystem (-mount fstype:source:destination).");
        f.StringVar(_drainDcache, "drain-dcache", "", "Drain unused dentries for the filesystem containing this absolute container path.");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        RunscContainer c;
        try
        {
            c = LoadContainer(conf, f);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"loading container: {e.Message}", e);
        }
        return (c.ID, c.Spec);
    }

    private RunscContainer LoadContainer(Config conf, FlagSet f)
    {
        if (_loader.CachedContainer is { } cached)
        {
            return cached;
        }
        if (_pid.Value == 0)
        {
            if (f.NArg() != 1)
            {
                f.Usage!();
                throw new RunscException("container ID should be provided when -pid is not set");
            }
            return _loader.LoadContainer(conf, f, new LoadOpts { SkipCheck = true, ReadOnly = true });
        }
        if (f.NArg() != 0)
        {
            f.Usage!();
            throw new RunscException("container ID should not be provided when -pid is set");
        }
        List<FullID> ids;
        try
        {
            ids = RunscContainer.ListSandboxes(conf.RootDir);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"listing containers: {e.Message}", e);
        }
        foreach (FullID id in ids)
        {
            RunscContainer candidate;
            try
            {
                candidate = RunscContainer.Load(conf.RootDir, id, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true });
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Skipping container {id.QuotedV()}: {e.Message}");
                continue;
            }
            if (candidate.SandboxPid() == _pid.Value)
            {
                _loader.CachedContainer = candidate;
                return candidate;
            }
        }
        throw new RunscException($"container with PID {_pid.Value} not found");
    }

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        var conf = (Config)args[0]!;
        if (conf.ProfileBlock.Length != 0 || conf.ProfileCPU.Length != 0 || conf.ProfileHeap.Length != 0 || conf.ProfileMutex.Length != 0)
        {
            return RunscUtil.Errorf("global -profile-{block,cpu,heap,mutex} flags have no effect on runsc debug. Pass runsc debug -profile-{block,cpu,heap,mutex} instead");
        }
        if (conf.TraceFile.Length != 0)
        {
            return RunscUtil.Errorf("global -trace flag has no effect on runsc debug. Pass runsc debug -trace instead");
        }
        RunscContainer c;
        try
        {
            c = LoadContainer(conf, f);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"loading container: {e.Message}");
        }
        try
        {
            c.CheckSandboxRunning();
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"container {e.Message}");
        }
        RunscUtil.Infof($"Found sandbox {GoText.Quote(c.Sandbox!.ID)}, PID: {c.Sandbox.Getpid()}");

        if (_signal.Value > 0)
        {
            long pid = c.Sandbox.Getpid();
            RunscUtil.Infof($"Sending signal {_signal.Value} to process: {pid}");
            if (Gvx.Interop.Posix.Kill((int)pid, (int)_signal.Value) < 0)
            {
                return RunscUtil.Errorf($"failed to send signal {_signal.Value} to process {pid}");
            }
        }
        if (_stacks.Value)
        {
            RunscUtil.Infof("Retrieving sandbox stacks");
            string stacks;
            try
            {
                stacks = c.Sandbox.Stacks();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"retrieving stacks: {e.Message}");
            }
            RunscUtil.Infof($"     *** Stack dump ***\n{stacks}");
        }
        if (_strace.Value.Length != 0 || _logLevel.Value.Length != 0 || _logPackets.Value.Length != 0)
        {
            var la = new LoggingArgs();
            switch (_strace.Value.ToLowerInvariant())
            {
                case "":
                    break;
                case "off":
                    RunscUtil.Infof("Disabling strace");
                    la.SetStrace = true;
                    break;
                case "all":
                    RunscUtil.Infof("Enabling all straces");
                    la.SetStrace = true;
                    la.EnableStrace = true;
                    break;
                default:
                    RunscUtil.Infof($"Enabling strace for syscalls: {_strace.Value}");
                    la.SetStrace = true;
                    la.EnableStrace = true;
                    la.StraceAllowlist = _strace.Value.Split(',');
                    break;
            }
            if (_logLevel.Value.Length != 0)
            {
                la.SetLevel = true;
                switch (_logLevel.Value.ToLowerInvariant())
                {
                    case "warning" or "0":
                        la.Level = LogLevel.Warning;
                        break;
                    case "info" or "1":
                        la.Level = LogLevel.Info;
                        break;
                    case "debug" or "2":
                        la.Level = LogLevel.Debug;
                        break;
                    default:
                        return RunscUtil.Errorf($"invalid log level {GoText.Quote(_logLevel.Value)}");
                }
                RunscUtil.Infof($"Setting log level {Log.LevelString(la.Level)}");
            }
            if (_logPackets.Value.Length != 0)
            {
                la.SetLogPackets = true;
                if (!GoText.TryParseBool(_logPackets.Value, out bool lp, out _))
                {
                    return RunscUtil.Errorf($"invalid value for log_packets {GoText.Quote(_logPackets.Value)}");
                }
                la.LogPackets = lp;
                RunscUtil.Infof(lp ? "Enabling packet logging" : "Disabling packet logging");
            }
            try
            {
                c.Sandbox.ChangeLogging(la);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf(e.Message);
            }
            RunscUtil.Infof("Logging options changed");
        }
        if (_ps.Value)
        {
            RunscUtil.Infof("Retrieving process list");
            Process[]? pList = null;
            try
            {
                pList = c.Processes();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf($"getting processes for container: {e.Message}");
            }
            RunscUtil.Infof(Controlapi.ProcessListToJSON(pList));
        }
        if (_mount.Value.Length != 0)
        {
            string[] opts = _mount.Value.Split(':');
            if (opts.Length != 3)
            {
                RunscUtil.Fatalf($"Mount failed: invalid option: {_mount.Value}");
            }
            try
            {
                c.Sandbox.Mount(c.ID, opts[0], opts[1], opts[2]);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                RunscUtil.Fatalf(e.Message);
            }
        }
        if (_drainDcache.Value.Length != 0)
        {
            try
            {
                c.Sandbox.DrainDentryCache(c.ID, _drainDcache.Value);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"draining dentry cache: {e.Message}");
            }
        }
        return CollectProfiles(c);
    }

    // One profile to collect: its output, the call that writes it, and its name in errors.
    private sealed record ProfileJob(GoFile File, Action<GoFile> Collect, string What)
    {
        public Exception? Err;
    }

    // Opens the profile outputs, collects the profiles in parallel, and
    // reports the errors (the end of Go's Debug.Execute).
    private ExitStatus CollectProfiles(RunscContainer c)
    {
        Gvx.Runsc.Sandbox.Sandbox sb = c.Sandbox!;
        var jobs = new List<ProfileJob>();
        try
        {
            (string Path, string Open, string What, Action<GoFile> Collect)[] specs =
            [
                (_profileBlock.Value, "blocking", "block", f => sb.BlockProfile(f, _duration.Value)),
                (_profileCPU.Value, "cpu", "cpu", f => sb.CPUProfile(f, _duration.Value)),
                (_profileHeap.Value, "heap", "heap", f => sb.HeapProfile(f, _delay.Value)),
                (_profileMutex.Value, "mutex", "mutex", f => sb.MutexProfile(f, _duration.Value)),
                (_trace.Value, "trace", "trace", f => sb.Trace(f, _duration.Value)),
            ];
            foreach ((string path, string open, string what, Action<GoFile> collect) in specs)
            {
                if (path.Length == 0)
                {
                    continue;
                }
                try
                {
                    jobs.Add(new ProfileJob(GoOs.OpenFile(path, Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_TRUNC, 0x1a4), collect, what));
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"error opening {open} profile output: {e.Message}");
                }
            }
            if (jobs.Count == 0)
            {
                return ExitStatus.ExitSuccess;
            }

            // Collect profiles.
            var threads = new List<Thread>();
            foreach (ProfileJob job in jobs)
            {
                var t = new Thread(() =>
                {
                    try
                    {
                        job.Collect(job.File);
                    }
                    catch (Exception e) when (e is RunscException or IOException)
                    {
                        job.Err = e;
                    }
                })
                { IsBackground = true };
                t.Start();
                threads.Add(t);
            }
            using var ready = new ManualResetEventSlim(false);
            new Thread(() =>
            {
                foreach (Thread t in threads)
                {
                    t.Join();
                }
                ready.Set();
            })
            { IsBackground = true }.Start();

            // Before sleeping, allow us to catch signals and try to exit
            // gracefully before just exiting. If we can't wait for the
            // collectors, then we will not be able to read the errors below
            // safely.
            using var signals = new SemaphoreSlim(0);
            Action stop = Gvx.Sighandling.Sighandling.StartSignalForwarding(sig =>
            {
                if (sig is 15 /* SIGTERM */ or 2 /* SIGINT */)
                {
                    signals.Release();
                }
            });
            try
            {
                if (WaitHandle.WaitAny([ready.WaitHandle, signals.AvailableWaitHandle]) == 1)
                {
                    signals.Wait();
                    RunscUtil.Infof("caught signal, waiting at most one more second.");
                    int which = WaitHandle.WaitAny([ready.WaitHandle, signals.AvailableWaitHandle], TimeSpan.FromSeconds(1));
                    if (which == 1)
                    {
                        RunscUtil.Infof("caught second signal, exiting immediately.");
                        GoProcess.Exit(1); // Not finished.
                    }
                    else if (which == WaitHandle.WaitTimeout)
                    {
                        RunscUtil.Infof("timeout, exiting.");
                        GoProcess.Exit(1); // Not finished.
                    }
                }
            }
            finally
            {
                stop();
            }

            // Collect all errors.
            int errorCount = 0;
            foreach (ProfileJob job in jobs)
            {
                if (job.Err is { } err)
                {
                    errorCount++;
                    RunscUtil.Infof($"error collecting {job.What} profile: {err.Message}");
                    Gvx.Interop.Posix.Unlinkat(Gvx.Abi.Linux.AT_FDCWD, GoOs.CString(job.File.Name), 0);
                }
            }
            return errorCount > 0 ? ExitStatus.ExitFailure : ExitStatus.ExitSuccess;
        }
        finally
        {
            foreach (ProfileJob job in jobs)
            {
                job.File.Dispose();
            }
        }
    }
}
