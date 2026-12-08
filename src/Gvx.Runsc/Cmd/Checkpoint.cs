// Port of runsc/cmd/checkpoint.go, restore.go, fscheckpoint.go, and
// update.go.

using Gvx.Runsc.Cmd.Util;
using Gvx.Runsc.Container;
using Gvx.Runsc.Sandbox;
using Gvx.Runsc.Subcommands;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using Gvx.State.Statefile;
using FscheckpointPkg = Gvx.Sentry.Fscheckpoint.Fscheckpoint;
using OciSpec = Gvx.Specs.Spec;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscUtil = Gvx.Runsc.Cmd.Util.Util;
using StatefilePkg = Gvx.State.Statefile.Statefile;

namespace Gvx.Runsc.Cmd;

/// <summary>The checkpoint compression flag (Go: CheckpointCompression).</summary>
public sealed class CheckpointCompression : Flag.IGetter, Flag.IZeroString
{
    public CompressionLevel Value;

    public Exception? Set(string v)
    {
        try
        {
            Value = StatefilePkg.CompressionLevelFromString(v);
        }
        catch (StatefileException)
        {
            return new RunscException($"invalid checkpoint compression type {GoText.Quote(v)}");
        }
        return null;
    }

    public object? Get() => Value;

    public string String() => Value.Value ?? "";

    public string ZeroString() => "";
}

/// <summary>A state engine flag that may be unset (Go: optionalStateEnginePolicy).</summary>
public sealed class OptionalStateEnginePolicy : Flag.IGetter, Flag.IZeroString
{
    private StateEnginePolicy _value;

    public bool IsSet { get; private set; }

    public string String() => IsSet ? _value.String() : "";

    public Exception? Set(string v)
    {
        if (ConfigText.Set(v, ref _value) is { } err)
        {
            return new ConfigException(err);
        }
        IsSet = true;
        return null;
    }

    public object? Get() => IsSet ? _value : null;

    /// <summary>The value, or null if unset (Go: ptr).</summary>
    public StateEnginePolicy? Ptr() => IsSet ? _value : null;

    public string ZeroString() => "";
}

/// <summary>Repeatable filesystem checkpoint targets (Go: pathVar).</summary>
public sealed class PathVar : Flag.IGetter, Flag.IZeroString
{
    /// <summary>The targets set so far.</summary>
    public List<string> Targets { get; private set; } = [];

    /// <summary>The prefix of targets without one.</summary>
    public string DefaultPrefix { get; set; } = "";

    public string String() => string.Join(", ", Targets);

    public Exception? Set(string value)
    {
        if (GoText.TrimSpace(value).Length == 0)
        {
            return new RunscException($"empty path: {GoText.Quote(value)}");
        }
        List<string> combined = [.. Targets, value];
        try
        {
            FscheckpointPkg.ParseBundlesWithDefaultPrefix(combined, DefaultPrefix);
        }
        catch (FormatException e)
        {
            return new RunscException(e.Message, e);
        }
        Targets = combined;
        return null;
    }

    public object? Get() => Targets;

    public string ZeroString() => "";
}

/// <summary>Implements the "checkpoint" command (Go: cmd.Checkpoint).</summary>
public sealed class Checkpoint : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _imagePath = new();
    private readonly BoolValue _leaveRunning = new();
    private readonly CheckpointCompression _compression = new();
    private readonly BoolValue _excludeCommittedZeroPages = new();
    private readonly StringValue _cudaCheckpointPath = new();
    private readonly BoolValue _cudaCheckpointSequential = new();
    private readonly StringValue _saveRestoreExecArgv = new();
    private readonly DurationValue _saveRestoreExecTimeout = new();
    private readonly PathVar _splitFSCheckpointPaths = new();
    private readonly OptionalStateEnginePolicy _stateEngine = new();
    private readonly BoolValue _direct = new();

    public string Name() => "checkpoint";

    public string Synopsis() => "checkpoint current state of container (experimental)";

    public string Usage() => "checkpoint [flags] <container id> - save current state of container.\n";

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_imagePath, "image-path", "", "directory path to saved container image");
        f.BoolVar(_leaveRunning, "leave-running", false, "restart the container after checkpointing");
        _compression.Value = CompressionLevel.Default;
        f.Var(_compression, "compression", "compress checkpoint image on disk. Values: none|flate-best-speed.");
        f.BoolVar(_excludeCommittedZeroPages, "exclude-committed-zero-pages", true, "exclude committed zero-filled pages from checkpoint");
        f.BoolVar(_direct, "direct", false, "use O_DIRECT for writing checkpoint pages file");
        f.StringVar(_cudaCheckpointPath, "cuda-checkpoint-path", "", "path to the cuda-checkpoint binary in the container");
        f.BoolVar(_cudaCheckpointSequential, "cuda-checkpoint-sequential", false, "run cuda-checkpoint sequentially in the container");
        f.StringVar(_saveRestoreExecArgv, "save-restore-exec-argv", "", "argv (split by spaces) for a save/restore binary that's automatically executed in the sandbox before saving and after restoring. If the execution fails, the save/restore process will fail.");
        f.DurationVar(_saveRestoreExecTimeout, "save-restore-exec-timeout", SaveOpts.DefaultSaveRestoreExecTimeout, "timeout for the binary pointed to by save-restore-exec-argv.");
        _splitFSCheckpointPaths.DefaultPrefix = Gvx.Sentry.State.CheckpointFiles.FSCheckpointDir;
        f.Var(_splitFSCheckpointPaths, "fs-checkpoint-paths", "[<prefix>=][<container>:]<path> target to include in the filesystem checkpoint (can be repeated). <prefix> defaults to \"fs\". The files are written to --image-path as <prefix>_*, or into a <prefix>/ subdirectory if <prefix> ends with \"/\". Paths containing \"=\" require an explicit prefix. For capturing all of tmpfs, the path should be \"all-tmpfs\".");
        f.Var(_stateEngine, "state-engine", "override the sandbox's boot-time state serialization engine for this checkpoint. Values: wire|graph.");
        f.StringVar(new StringValue(), "work-path", "", "ignored");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer cont = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        if (_imagePath.Value.Length == 0)
        {
            RunscUtil.Fatalf("image-path flag must be provided");
        }
        try
        {
            GoOs.MkdirAll(_imagePath.Value, 0x1ed);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"making directories at path provided: {e.Message}");
        }
        var opts = new CheckpointOpts
        {
            Compression = _compression.Value,
            Resume = _leaveRunning.Value,
            Direct = _direct.Value,
            ExcludeCommittedZeroPages = _excludeCommittedZeroPages.Value,
            CudaCheckpointPath = _cudaCheckpointPath.Value,
            CudaCheckpointSequential = _cudaCheckpointSequential.Value,
            SaveRestoreExecArgv = _saveRestoreExecArgv.Value,
            SaveRestoreExecTimeout = _saveRestoreExecTimeout.Value,
            SaveRestoreExecContainerID = cont.ID,
            SplitFSCheckpointPaths = _splitFSCheckpointPaths.Targets,
            StateEngine = _stateEngine.Ptr(),
        };
        try
        {
            cont.Checkpoint(conf, _imagePath.Value, opts);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"checkpoint failed: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "restore" command (Go: cmd.Restore, which embeds Create).</summary>
public sealed class Restore : Create
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _imagePath = new();
    private readonly BoolValue _detach = new();
    private readonly BoolValue _direct = new();
    private readonly DirectIOValue _directIO = new();
    private readonly BoolValue _background = new();

    public override string Name() => "restore";

    public override string Synopsis() => "restore a saved state of container (experimental)";

    public override string Usage() => "restore [flags] <container id> - restore saved state of container.\n";

    public override void SetFlags(FlagSet f)
    {
        base.SetFlags(f);
        f.StringVar(_imagePath, "image-path", "", "directory path to saved container image");
        f.BoolVar(_detach, "detach", false, "detach from the container's process");
        f.BoolVar(_direct, "direct", false, "deprecated, use --direct-io=on");
        f.Var(_directIO, "direct-io", "use O_DIRECT for reading checkpoint pages file. Values: auto|on|off (default auto). auto enables it for GPU restores if the filesystem supports it.");
        f.BoolVar(_background, "background", true, "allow image loading to continue after restore exits (requires uncompressed checkpoint)");
        f.BoolVar(new BoolValue(), "no-subreaper", false, "ignored");
        f.StringVar(new StringValue(), "work-path", "", "ignored");
    }

    public override (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f)
    {
        if (f.NArg() != 1)
        {
            throw new RunscException("a container id is required");
        }
        string id = f.Arg(0);
        if (_spec is not null)
        {
            return (id, _spec);
        }
        try
        {
            RunscContainer c = _loader.LoadContainer(conf, f, new LoadOpts());
            return (c.ID, c.Spec);
        }
        catch (GoNotExistException)
        {
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"loading container: {e.Message}", e);
        }
        return base.FetchSpec(conf, f);
    }

    public override ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        string id = f.Arg(0);
        var conf = (Config)args[0]!;
        if (conf.Rootless)
        {
            return RunscUtil.Errorf($"Rootless mode not supported with {GoText.Quote(Name())}");
        }
        string bundleDir = _bundleDir.Value;
        if (bundleDir.Length == 0)
        {
            bundleDir = CmdFuncs.GetwdOrDie();
        }
        if (_imagePath.Value.Length == 0)
        {
            return RunscUtil.Errorf("image-path flag must be provided");
        }
        if (_direct.Value && _directIO.Value == DirectIO.Auto)
        {
            _directIO.Value = DirectIO.On;
        }
        var waitStatus = (WaitStatusRef)args[1]!;
        var runArgs = new Gvx.Runsc.Container.Args
        {
            ID = id,
            Spec = null!,
            BundleDir = bundleDir,
            ConsoleSocket = _consoleSocket.Value,
            PIDFile = _pidFile.Value,
            UserLog = _userLog.Value,
            Attached = !_detach.Value,
            FSRestoreImagePaths = [.. _fsRestoreImagePaths],
            FSRestoreDirect = _fsRestoreDirect.Value || _directIO.Value == DirectIO.On,
            CheckpointDirPath = _imagePath.Value,
            NoRootContainer = _noRootContainer.Value,
        };

        Log.Debugf($"Restore container, cid: {id}, rootDir: {GoText.Quote(conf.RootDir)}");
        RunscContainer? c = null;
        Exception? loadErr = null;
        try
        {
            c = _loader.LoadContainer(conf, f, new LoadOpts());
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            loadErr = e;
        }
        Dictionary<int, FileStream>? files = null;
        bool destroyOnError = false;
        try
        {
            if (loadErr is not null)
            {
                if (loadErr is not GoNotExistException)
                {
                    return RunscUtil.Errorf($"loading container: {loadErr.Message}");
                }
                Log.Warningf($"Container not found, creating new one, cid: {id}, spec from: {bundleDir}");

                // Read the spec from the bundle directory.
                if (_spec is null)
                {
                    try
                    {
                        _spec = Specutils.Specutils.ReadSpec(bundleDir, new Specutils.SpecOpts { Conf = conf, NoRootContainer = _noRootContainer.Value });
                    }
                    catch (Exception e) when (e is RunscException or IOException)
                    {
                        return RunscUtil.Errorf($"reading spec: {e.Message}");
                    }
                }
                runArgs.Spec = _spec;
                Specutils.Specutils.LogSpecDebug(runArgs.Spec, conf.OCISeccomp);
                files = PassFiles();
                runArgs.PassFiles = files;
                try
                {
                    c = RunscContainer.New(conf, runArgs);
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    return RunscUtil.Errorf($"creating container: {e.Message}");
                }
                // Clean up partially created container if an error occurs.
                // Any errors returned by Destroy() itself are ignored.
                destroyOnError = true;
            }
            else
            {
                if (_passFDs.Count != 0)
                {
                    return RunscUtil.Errorf("pass-fd must be supplied when creating the container, not when restoring an existing container");
                }
                runArgs.Spec = c!.Spec!;
            }

            Log.Debugf($"Restore: {_imagePath.Value}");
            try
            {
                c!.Restore(conf, _imagePath.Value, _directIO.Value, _background.Value, networkArgs: null);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                return RunscUtil.Errorf($"restoring container: {e.Message}");
            }

            // If we allocate a terminal, forward signals to the sandbox
            // process. Otherwise, Ctrl+C will terminate this process and its
            // children, including the terminal.
            Action? stopForwarding = null;
            if (c.Spec!.Process is { Terminal: true })
            {
                stopForwarding = c.ForwardSignals(0, fgProcess: true);
            }
            try
            {
                uint ws = 0;
                if (runArgs.Attached)
                {
                    try
                    {
                        ws = c.Wait();
                    }
                    catch (Exception e) when (e is RunscException or IOException)
                    {
                        return RunscUtil.Errorf($"running container: {e.Message}");
                    }
                }
                waitStatus.Value = new GoWaitStatus(ws);
            }
            finally
            {
                stopForwarding?.Invoke();
            }
            destroyOnError = false;
            return ExitStatus.ExitSuccess;
        }
        finally
        {
            if (destroyOnError)
            {
                try
                {
                    c!.Destroy();
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                }
            }
            if (files is not null)
            {
                CloseFiles(files);
            }
        }
    }
}

/// <summary>Implements the "fscheckpoint" command (Go: cmd.FSCheckpoint).</summary>
public sealed class FSCheckpoint : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _imagePath = new();
    private readonly BoolValue _leaveRunning = new();
    private readonly BoolValue _direct = new();
    private readonly PathVar _paths = new();

    public string Name() => "fscheckpoint";

    public string Synopsis() => "checkpoint container filesystems (experimental)";

    public string Usage() => "fscheckpoint [flags] <container id>:\n\tSaves sandbox filesystem checkpoint to -image-path directory. Restore checkpoints using \"runsc create -fs-restore-image-path=<path>\".\n";

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_imagePath, "image-path", "", "directory path to saved filesystem checkpoint");
        f.BoolVar(_leaveRunning, "leave-running", false, "if true, resume containers after checkpointing; if false, containers exit with status 0 after checkpointing");
        f.BoolVar(_direct, "direct", false, "use O_DIRECT for writing checkpoint files");
        f.Var(_paths, "path", "path inside the container to save to the checkpoint (can be repeated). Format: [<prefix>=][<container_id>:]<path>. Without <prefix>, the files are written unprefixed; otherwise as <prefix>_*, or into a <prefix>/ subdirectory if <prefix> ends with \"/\". Paths containing \"=\" require an explicit prefix. The special path value \"all-tmpfs\" saves all tmpfs mounts from the OCI spec that are disk-backed. Defaults to \"/\" if not specified.");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts { ReadOnly = true });

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer cont = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts { ReadOnly = true });
        if (_imagePath.Value.Length == 0)
        {
            RunscUtil.Fatalf("image-path flag must be provided");
        }
        try
        {
            GoOs.MkdirAll(_imagePath.Value, 0x1ed);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"making directories at path provided: {e.Message}");
        }
        List<string> paths = _paths.Targets;
        if (paths.Count == 0)
        {
            paths = ["/"];
        }
        try
        {
            cont.FSSave(conf, _imagePath.Value, new FSSaveOpts
            {
                Direct = _direct.Value,
                ExitAfterSaving = !_leaveRunning.Value,
                Paths = paths,
            });
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            RunscUtil.Fatalf($"filesystem checkpoint saving failed: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }
}

/// <summary>Implements the "update" command (Go: cmd.Update).</summary>
public sealed class Update : ISubCommand
{
    private readonly ContainerLoader _loader = new();
    private readonly StringValue _resources = new();
    private readonly IntValue _blkioWeight = new();
    private readonly StringValue _cpuBurst = new();
    private readonly StringValue _cpuIdle = new();
    private readonly StringValue _cpuPeriod = new();
    private readonly StringValue _cpuQuota = new();
    private readonly StringValue _cpuRtPeriod = new();
    private readonly StringValue _cpuRtRuntime = new();
    private readonly StringValue _cpuShares = new();
    private readonly StringValue _cpusetCpus = new();
    private readonly StringValue _cpusetMems = new();
    private readonly StringValue _memory = new();
    private readonly StringValue _memoryReservation = new();
    private readonly StringValue _memorySwap = new();
    private readonly Int64Value _pidsLimit = new();
    private readonly StringValue _l3CacheSchema = new();
    private readonly StringValue _memBwSchema = new();

    public string Name() => "update";

    public string Synopsis() => "update container resource constraints";

    public string Usage() => "update [flags] <container id> - update container resource constraints\n";

    public void SetFlags(FlagSet f)
    {
        f.StringVar(_resources, "resources", "", """
            path to the file containing the resources to update or '-' to read from the standard input.

            The default value means resources will be read from the remaining flags.

            The accepted format is as follows (unchanged values can be omitted):

            {
              "memory": {
                "limit": 0,
                "reservation": 0,
                "swap": 0,
                "checkBeforeUpdate": true
              },
              "cpu": {
                "shares": 0,
                "quota": 0,
                "burst": 0,
                "period": 0,
                "realtimeRuntime": 0,
                "realtimePeriod": 0,
                "cpus": "",
                "mems": "",
                "idle": 0
              },
              "blockIO": {
                "weight": 0
              }
            }

            Note: if data is to be read from a file or the standard input, all
            other options are ignored.

            """);
        f.IntVar(_blkioWeight, "blkio-weight", 0, "Specifies per cgroup weight, range is from 10 to 1000");
        f.StringVar(_cpuBurst, "cpu-burst", "", "CPU CFS hardcap burst limit (in usecs). Allowed accumulated cpu time additionally for burst a given period");
        f.StringVar(_cpuIdle, "cpu-idle", "", "set cgroup SCHED_IDLE or not, 0: default behavior, 1: SCHED_IDLE");
        f.StringVar(_cpuPeriod, "cpu-period", "", "CPU CFS period to be used for hardcapping (in usecs). 0 to use system default");
        f.StringVar(_cpuQuota, "cpu-quota", "", "CPU CFS hardcap limit (in usecs). Allowed cpu time in a given period");
        f.StringVar(_cpuRtPeriod, "cpu-rt-period", "", "CPU realtime period to be used for hardcapping (in usecs). 0 to use system default");
        f.StringVar(_cpuRtRuntime, "cpu-rt-runtime", "", "CPU realtime hardcap limit (in usecs). Allowed cpu time in a given period");
        f.StringVar(_cpuShares, "cpu-share", "", "CPU shares (relative weight vs. other containers)");
        f.StringVar(_cpusetCpus, "cpuset-cpus", "", "CPU(s) to use");
        f.StringVar(_cpusetMems, "cpuset-mems", "", "Memory node(s) to use");
        f.StringVar(_memory, "memory", "", "Memory limit (in bytes)");
        f.StringVar(_memoryReservation, "memory-reservation", "", "Memory reservation or soft_limit (in bytes)");
        f.StringVar(_memorySwap, "memory-swap", "", "Total memory usage (memory + swap); set '-1' to enable unlimited swap");
        f.Int64Var(_pidsLimit, "pids-limit", 0, "Maximum number of pids allowed in the container");
        f.StringVar(_l3CacheSchema, "l3-cache-schema", "", "The string of Intel RDT/CAT L3 cache schema");
        f.StringVar(_memBwSchema, "mem-bw-schema", "", "The string of Intel RDT/MBA memory bandwidth schema");
    }

    public (string Id, OciSpec? Spec) FetchSpec(Config conf, FlagSet f) =>
        CmdFuncs.FetchLoaded(_loader, conf, f, new LoadOpts());

    public ExitStatus Execute(FlagSet f, params object?[] args)
    {
        if (f.NArg() != 1)
        {
            f.Usage!();
            return ExitStatus.ExitUsageError;
        }
        var conf = (Config)args[0]!;
        RunscContainer c = CmdFuncs.LoadOrDie(_loader, conf, f, new LoadOpts(), "loading container");
        LinuxResources r;
        try
        {
            r = Resources();
        }
        catch (UpdateException e)
        {
            return RunscUtil.Errorf(e.Message);
        }
        LinuxResources? prev = c.Spec!.Linux!.Resources;
        MergePrevious(r, prev!);
        try
        {
            c.Update(conf, r);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return RunscUtil.Errorf($"setting resources: {e.Message}");
        }
        return ExitStatus.ExitSuccess;
    }

    private sealed class UpdateException(string message) : Exception(message);

    /// <summary>The resources from --resources or from the other flags.</summary>
    internal LinuxResources Resources()
    {
        var r = new LinuxResources
        {
            Memory = new LinuxMemory { CheckBeforeUpdate = false },
            CPU = new LinuxCPU(),
            BlockIO = new LinuxBlockIO(),
        };
        string input = _resources.Value;
        if (input.Length != 0)
        {
            byte[] data;
            try
            {
                data = input == "-" ? ReadAll(GoProcess.Stdin) : File.ReadAllBytes(input);
            }
            catch (IOException e)
            {
                throw new UpdateException($"opening {GoText.Quote(input)}: {e.Message}");
            }
            if (SpecJson.Unmarshal(data, r) is { } err)
            {
                throw new UpdateException($"decoding {GoText.Quote(input)}: {err}");
            }
            return r;
        }
        if (_l3CacheSchema.Value.Length != 0 || _memBwSchema.Value.Length != 0)
        {
            throw new UpdateException("Intel RDT support is not yet implemented");
        }
        if (_blkioWeight.Value != 0)
        {
            r.BlockIO.Weight = (ushort)_blkioWeight.Value;
        }
        r.CPU.Cpus = _cpusetCpus.Value;
        r.CPU.Mems = _cpusetMems.Value;
        r.CPU.Burst = ParseU(_cpuBurst.Value) ?? r.CPU.Burst;
        r.CPU.Period = ParseU(_cpuPeriod.Value) ?? r.CPU.Period;
        r.CPU.RealtimePeriod = ParseU(_cpuRtPeriod.Value) ?? r.CPU.RealtimePeriod;
        r.CPU.Shares = ParseU(_cpuShares.Value) ?? r.CPU.Shares;
        r.CPU.Idle = ParseI(_cpuIdle.Value) ?? r.CPU.Idle;
        r.CPU.Quota = ParseI(_cpuQuota.Value) ?? r.CPU.Quota;
        r.CPU.RealtimeRuntime = ParseI(_cpuRtRuntime.Value) ?? r.CPU.RealtimeRuntime;
        r.Memory.Limit = ParseI(_memory.Value) ?? r.Memory.Limit;
        r.Memory.Reservation = ParseI(_memoryReservation.Value) ?? r.Memory.Reservation;
        r.Memory.Swap = ParseI(_memorySwap.Value) ?? r.Memory.Swap;
        if (_pidsLimit.Value > 0)
        {
            r.Pids = new LinuxPids { Limit = _pidsLimit.Value };
        }
        return r;
    }

    private static byte[] ReadAll(Stream s)
    {
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    }

    private static ulong? ParseU(string s)
    {
        if (s.Length == 0)
        {
            return null;
        }
        if (!GoText.TryParseUint(s, 10, 64, out ulong v, out string? err))
        {
            throw new UpdateException($"invalid value for {s}: {err}");
        }
        return v;
    }

    private static long? ParseI(string s)
    {
        if (s.Length == 0)
        {
            return null;
        }
        long v;
        try
        {
            v = GoText.ParseInt(s, 10);
        }
        catch (GoNumError e)
        {
            throw new UpdateException($"invalid value for {s}: {e.Message}");
        }
        return v;
    }

    /// <summary>Keeps the previous value of every limit r leaves unset.</summary>
    internal static void MergePrevious(LinuxResources r, LinuxResources prev)
    {
        if (prev.CPU is { } pc)
        {
            r.CPU!.Burst ??= pc.Burst;
            r.CPU.Idle ??= pc.Idle;
            r.CPU.Period ??= pc.Period;
            r.CPU.Quota ??= pc.Quota;
            r.CPU.RealtimePeriod ??= pc.RealtimePeriod;
            r.CPU.RealtimeRuntime ??= pc.RealtimeRuntime;
            r.CPU.Shares ??= pc.Shares;
        }
        if (prev.Memory is { } pm)
        {
            r.Memory!.Limit ??= pm.Limit;
            r.Memory.Reservation ??= pm.Reservation;
            r.Memory.Swap ??= pm.Swap;
        }
        if (prev.BlockIO is { } pb)
        {
            r.BlockIO!.Weight ??= pb.Weight;
        }
    }
}
