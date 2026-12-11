// Port of pkg/shim/v1/runsc/container.go.

using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using Gvx.Containerd;
using Gvx.Containerd.Runtime.Task.V3.Proto;
using Gvx.Errors;
using Gvx.Internal.Gvxshim;
using Gvx.Runsc;
using Gvx.Shim.GoRunc;
using Gvx.Shim.V1.Extension;
using Gvx.Shim.V1.Proc;
using Gvx.Shim.V1.Runsccmd;
using V1Stats = Gvx.Containerd.Cgroups.Cgroup1.Stats.Proto;
using V2Stats = Gvx.Containerd.Cgroups.Cgroup2.Stats.Proto;
using RuntimeOptions = Gvx.Shim.V1.Runtimeoptions.Options;
using ProtoMount = Gvx.Containerd.Types.Proto.Mount;

namespace Gvx.Shim.V1.Runsc;

/// <summary>The configuration of a new container (Go: ContainerConfig).</summary>
public sealed class ContainerConfig
{
    public string ID = "";
    public string Bundle = "";
    public IReadOnlyList<ProtoMount>? Rootfs;
    public Any? Options;
    public bool Terminal;
    public string Stdin = "";
    public string Stdout = "";
    public string Stderr = "";
    public string FSRestoreImagePath = "";
    public bool FSRestoreDirect;
}

/// <summary>A container and its processes (Go: Container).</summary>
public sealed class Container
{
    private readonly Lock _mu = new();
    private readonly Init? _task;
    private readonly Dictionary<string, IProcess> _processes = new(StringComparer.Ordinal);
    private readonly CGMode _cgroup;

    private Container(string id, string bundle, Init task, CGMode cgroup)
    {
        ID = id;
        Bundle = bundle;
        _task = task;
        _cgroup = cgroup;
    }

    /// <summary>The container id.</summary>
    public string ID { get; }

    /// <summary>The bundle path.</summary>
    public string Bundle { get; }

    /// <summary>The runtime options type url the shim accepts.</summary>
    internal const string RuntimeOptionsTypeUrl = RuntimeOptions.ProtoName;

    /// <summary>
    /// Creates the container: reads the options, saves the state, mounts the
    /// rootfs, and creates the init process (Go: NewContainer).
    /// </summary>
    public static Container New(ShimContext ctx, IPlatform? platform, ContainerConfig conf)
    {
        string ns;
        try
        {
            ns = Namespaces.NamespaceRequired(ctx);
        }
        catch (RunscException e)
        {
            throw Errdefs.Wrap("create namespace", e);
        }
        var opts = new Options();
        if (conf.Options is not null)
        {
            RuntimeOptions runtimeOptions = UnmarshalRuntimeOptions(conf.Options);
            string path = runtimeOptions.ConfigPath.ToString();
            if (path.Length != 0)
            {
                try
                {
                    Options.DecodeFile(path, opts);
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap($"decode config file {GoText.Quote(path)}", e);
                }
            }
        }
        if (opts.LogLevel.Length != 0)
        {
            ShimLogging.SetLevel(opts.LogLevel);
        }
        if (opts.LogPath.Length != 0)
        {
            string logPath = Runsccmd.Runsccmd.FormatShimLogPath(opts.LogPath, conf.ID);
            try
            {
                GoOs.MkdirAll(GoPath.Dir(logPath), 0x1FF /* 0777 */);
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap("failed to create log dir", e);
            }
            try
            {
                ShimLogging.AddFile(logPath);
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap("failed to create log file", e);
            }
            Gvx.Log.Debugf($"Create runsc container");
            Gvx.Log.Debugf($"***************************");
            Gvx.Log.Debugf($"Args: [{string.Join(' ', Environment.GetCommandLineArgs())}]");
            Gvx.Log.Debugf($"PID: {Environment.ProcessId}");
            Gvx.Log.Debugf($"ID: {conf.ID}");
            Gvx.Log.Debugf($"Options: {opts.PlusV()}");
            Gvx.Log.Debugf($"Bundle: {conf.Bundle}");
            Gvx.Log.Debugf($"Terminal: {(conf.Terminal ? "true" : "false")}");
            Gvx.Log.Debugf($"stdin: {conf.Stdin}");
            Gvx.Log.Debugf($"stdout: {conf.Stdout}");
            Gvx.Log.Debugf($"stderr: {conf.Stderr}");
            Gvx.Log.Debugf($"***************************");
        }

        // Save state before any action so that Cleanup can undo them.
        var st = new State { Rootfs = GoPath.Join(conf.Bundle, "rootfs"), Options = opts };
        st.Save(conf.Bundle);
        try
        {
            GoOs.Mkdir(st.Rootfs, 0x1C9 /* 0711 */);
        }
        catch (Exception e) when (Init.IsErr(e) && !GoOs.IsExist(e))
        {
            throw;
        }

        var mounts = new List<Proc.Mount>();
        foreach (ProtoMount m in conf.Rootfs ?? [])
        {
            mounts.Add(new Proc.Mount(m.Type, m.Source, m.Target, [.. m.Options]));
        }
        bool success = false;
        try
        {
            foreach (Proc.Mount rm in mounts)
            {
                var m = new MountSpec(rm.Type, rm.Source, "", rm.Options);
                try
                {
                    m.Mount(st.Rootfs);
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    throw Errdefs.Wrap($"failed to mount rootfs component {m}", e);
                }
            }
            var config = new CreateConfig
            {
                ID = conf.ID,
                Bundle = conf.Bundle,
                Runtime = opts.BinaryName,
                Rootfs = mounts,
                Terminal = conf.Terminal,
                Stdin = conf.Stdin,
                Stdout = conf.Stdout,
                Stderr = conf.Stderr,
                FSRestoreImagePath = conf.FSRestoreImagePath,
                FSRestoreDirect = conf.FSRestoreDirect,
            };
            Init process = RunscService.NewInit(GoPath.Join(conf.Bundle, "work"), ns, platform, config, opts, st.Rootfs);
            process.Create(ctx, config);
            CGMode cgroupMode = opts.RunscConfig?.GetValueOrDefault("systemd-cgroup") == "true" ? CGMode.Unified : CGMode.Legacy;
            success = true;
            return new Container(conf.ID, conf.Bundle, process, cgroupMode);
        }
        finally
        {
            if (!success)
            {
                try
                {
                    Gvx.Containerd.Mount.UnmountAll(st.Rootfs, 0);
                }
                catch (Exception e) when (Init.IsErr(e))
                {
                    Gvx.Log.Warningf($"failed to cleanup rootfs mount: {e.Message}");
                }
            }
        }
    }

    // Go: typeurl.UnmarshalTo(conf.Options, &runtimeoptions.Options{}).
    private static RuntimeOptions UnmarshalRuntimeOptions(Any a)
    {
        if (a.TypeUrl != RuntimeOptionsTypeUrl)
        {
            throw Errdefs.Wrap("unmarshal runtime options", Errdefs.Wrap($"type with url {a.TypeUrl}", Errdefs.ErrNotFound));
        }
        var o = new RuntimeOptions();
        GoError? err = o.Unmarshal(a.Value.Span);
        if (err is not null)
        {
            throw new RunscException($"unmarshal runtime options: {err.Message}");
        }
        return o;
    }

    /// <summary>Go: Pid.</summary>
    public long Pid()
    {
        lock (_mu)
        {
            return _task!.Pid;
        }
    }

    /// <summary>The exec'd processes and the init process (Go: All).</summary>
    public List<IProcess> All()
    {
        lock (_mu)
        {
            var o = new List<IProcess>(_processes.Count + 1);
            o.AddRange(_processes.Values);
            if (_task is not null)
            {
                o.Add(_task);
            }
            return o;
        }
    }

    /// <summary>Go: ExecdProcesses.</summary>
    public List<IProcess> ExecdProcesses()
    {
        lock (_mu)
        {
            return [.. _processes.Values];
        }
    }

    /// <summary>The init process for "", else the exec'd process (Go: Process). Throws errdefs errors.</summary>
    public IProcess Process(string id)
    {
        lock (_mu)
        {
            if (id.Length == 0)
            {
                return _task ?? throw Errdefs.Wrap("container must be created", Errdefs.ErrFailedPrecondition);
            }
            return _processes.TryGetValue(id, out IProcess? p) ? p : throw Errdefs.Wrap($"process does not exist {id}", Errdefs.ErrNotFound);
        }
    }

    /// <summary>Go: Process, returning null instead of an error.</summary>
    internal IProcess? TryProcess(string id)
    {
        try
        {
            return Process(id);
        }
        catch (RunscException)
        {
            return null;
        }
    }

    private void ProcessAdd(IProcess p)
    {
        lock (_mu)
        {
            _processes[p.ID] = p;
        }
    }

    private void ProcessRemove(string id)
    {
        lock (_mu)
        {
            _processes.Remove(id);
        }
    }

    internal Init Task => _task!;

    /// <summary>Go: Start.</summary>
    public IProcess Start(ShimContext ctx, StartRequest r)
    {
        IProcess p = Process(r.ExecId);
        p.Start(ctx);
        return p;
    }

    /// <summary>Go: Delete.</summary>
    public IProcess Delete(ShimContext ctx, DeleteRequest r)
    {
        IProcess p = Process(r.ExecId);
        p.Delete(ctx);
        if (r.ExecId.Length != 0)
        {
            ProcessRemove(r.ExecId);
        }
        return p;
    }

    /// <summary>Go: Exec.</summary>
    public IProcess Exec(ShimContext ctx, ExecProcessRequest r)
    {
        if (_task is null)
        {
            throw new RunscException("container must be created");
        }
        IProcess p = _task.Exec(ctx, Bundle, new ExecConfig
        {
            ID = r.ExecId,
            Terminal = r.Terminal,
            Stdin = r.Stdin,
            Stdout = r.Stdout,
            Stderr = r.Stderr,
            Spec = r.Spec,
        });
        ProcessAdd(p);
        return p;
    }

    /// <summary>Go: ResizePty.</summary>
    public void ResizePty(ShimContext ctx, ResizePtyRequest r)
    {
        IProcess p = Process(r.ExecId);
        p.Resize(new WinSize((ushort)r.Height, (ushort)r.Width, 0, 0));
    }

    /// <summary>Go: Pause.</summary>
    public void Pause(ShimContext ctx, PauseRequest r)
    {
        if (_task is null)
        {
            Gvx.Log.Debugf($"Pause error, id: {r.Id}: container not created");
            throw new RunscException("container must be created");
        }
        _task.RuntimeCall(ctx, (c, rt) => rt.Pause(c.Token, r.Id));
    }

    /// <summary>Go: Resume.</summary>
    public void Resume(ShimContext ctx, ResumeRequest r)
    {
        if (_task is null)
        {
            Gvx.Log.Debugf($"Resume error, id: {r.Id}: container not created");
            throw new RunscException("container must be created");
        }
        _task.RuntimeCall(ctx, (c, rt) => rt.Resume(c.Token, r.Id));
    }

    /// <summary>Go: Kill.</summary>
    public void Kill(ShimContext ctx, KillRequest r)
    {
        IProcess p;
        try
        {
            p = Process(r.ExecId);
        }
        catch (RunscException e)
        {
            Gvx.Log.Debugf($"Kill failed: {e.Message}");
            throw;
        }
        p.Kill(ctx, r.Signal, r.All);
    }

    /// <summary>Go: CloseIO.</summary>
    public void CloseIO(ShimContext ctx, CloseIORequest r)
    {
        IProcess p = Process(r.ExecId);
        if (p.Stdin is { } stdin)
        {
            try
            {
                stdin.Dispose();
            }
            catch (Exception e) when (Init.IsErr(e))
            {
                throw Errdefs.Wrap("close stdin", e);
            }
        }
    }

    /// <summary>Go: Update.</summary>
    public void Update(ShimContext ctx, UpdateTaskRequest r)
    {
        if (r.Resources is null)
        {
            throw Errdefs.Wrap("resources are required", Errdefs.ErrInvalidArgument);
        }
        ((Init)Process("")).Update(ctx, r.Resources);
    }

    /// <summary>Go: Restore.</summary>
    public IProcess Restore(ShimContext ctx, RestoreRequest r)
    {
        IProcess p = Process(r.Start.ExecId);
        p.Restore(ctx, r.Conf);
        return p;
    }

    /// <summary>Go: CheckpointSandbox.</summary>
    public void CheckpointSandbox(ShimContext ctx, CheckpointOpts opts) => ((Init)Process("")).CheckpointSandbox(ctx, opts);

    /// <summary>The container's metrics in its cgroup version (Go: Stats).</summary>
    public StatsResponse Stats(ShimContext ctx)
    {
        IProcess p;
        try
        {
            p = Process("");
        }
        catch (RunscException e)
        {
            throw Errgrpc.ToGRPC(e);
        }
        Stats stats;
        try
        {
            stats = ((Init)p).Stats(ctx, ID);
        }
        catch (Exception e) when (Init.IsErr(e))
        {
            Gvx.Log.Debugf($"Stats error, id: {ID}: {e.Message}");
            throw;
        }
        return _cgroup switch
        {
            CGMode.Legacy => new StatsResponse { Stats = ToAny(V1(stats)) },
            CGMode.Unified => new StatsResponse { Stats = ToAny(V2(stats)) },
            _ => throw Errdefs.ErrInvalidArgument,
        };
    }

    // Go: typeurl.MarshalAnyToProto for a proto message: the full name as
    // the type URL.
    internal static Any ToAny(IMessage m) => new() { TypeUrl = m.Descriptor.FullName, Value = m.ToByteString() };

    // Go: getV1Stats.
    internal static V1Stats.Metrics V1(Stats s)
    {
        static V1Stats.MemoryEntry Entry(MemoryEntry e) => new() { Limit = e.Limit, Usage = e.Usage, Max = e.Max, Failcnt = e.Failcnt };
        var usage = new V1Stats.CPUUsage { Total = s.Cpu.Usage.Total, Kernel = s.Cpu.Usage.Kernel, User = s.Cpu.Usage.User };
        if (s.Cpu.Usage.Percpu is { } percpu)
        {
            usage.PerCpu.AddRange(percpu);
        }
        return new V1Stats.Metrics
        {
            Cpu = new V1Stats.CPUStat
            {
                Usage = usage,
                Throttling = new V1Stats.Throttle
                {
                    Periods = s.Cpu.Throttling.Periods,
                    ThrottledPeriods = s.Cpu.Throttling.ThrottledPeriods,
                    ThrottledTime = s.Cpu.Throttling.ThrottledTime,
                },
            },
            Memory = new V1Stats.MemoryStat
            {
                Cache = s.Memory.Cache,
                Usage = Entry(s.Memory.Usage),
                Swap = Entry(s.Memory.Swap),
                Kernel = Entry(s.Memory.Kernel),
                KernelTcp = Entry(s.Memory.KernelTCP),
            },
            Pids = new V1Stats.PidsStat { Current = s.Pids.Current, Limit = s.Pids.Limit },
        };
    }

    // Go: getV2Stats. cgroup v2 reports microseconds.
    internal static V2Stats.Metrics V2(Stats s) => new()
    {
        Cpu = new V2Stats.CPUStat
        {
            UsageUsec = s.Cpu.Usage.Total / 1000,
            UserUsec = s.Cpu.Usage.User / 1000,
            SystemUsec = s.Cpu.Usage.Kernel / 1000,
            NrPeriods = s.Cpu.Throttling.Periods,
            NrThrottled = s.Cpu.Throttling.ThrottledPeriods,
            ThrottledUsec = s.Cpu.Throttling.ThrottledTime / 1000,
        },
        Memory = new V2Stats.MemoryStat
        {
            Usage = s.Memory.Usage.Usage,
            UsageLimit = s.Memory.Usage.Limit,
            SwapUsage = s.Memory.Swap.Usage,
            SwapLimit = s.Memory.Swap.Limit,
            Slab = s.Memory.Kernel.Usage,
            File = s.Memory.Cache,
        },
        Pids = new V2Stats.PidsStat { Current = s.Pids.Current, Limit = s.Pids.Limit },
    };
}
