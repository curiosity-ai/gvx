// Port of the container lifecycle and inspection calls of
// runsc/sandbox/sandbox.go: CreateSubcontainer, StartRoot,
// StartSubcontainer, RestoreSubcontainer, Execute, PortForward, the trace
// session calls, ProcfsDump, Usage, UsageFD, ExportMetrics, the profiling
// calls, Mount, TarRootfsUpperLayer, ReadFile, and GetNetworkConfig.

using System.Text.Json.Serialization.Metadata;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Runsc.Boot.Procfs;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Cgroup;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Sentry.Seccheck;
using Gvx.Specs;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using ControlApi = Gvx.Control.Api;
using MetricProto = Gvx.Metric.Proto;
using Platformdesc = Gvx.Sentry.Platform.Platformdesc;
using SU = Gvx.Runsc.Specutils.Specutils;
using UrpcClient = Gvx.Urpc.Client;

namespace Gvx.Runsc.Sandbox;

public sealed partial class Sandbox
{
    /// <summary>Creates a container inside the sandbox.</summary>
    public void CreateSubcontainer(Config conf, string cid, FileStream? tty)
    {
        Log.Debugf($"Create sub-container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}, PID: {Pid.Load()}");
        FileStream[] files = tty is null ? [] : [tty];
        ConfigureStdios(conf, files);
        var args = new CreateArgs { CID = cid, Files = tty is null ? null : Handles(files) };
        try
        {
            CallNoResult(Sentryapi.ContMgrCreateSubcontainer, args, SentryapiJson.Default.CreateArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"creating sub-container {GoText.Quote(cid)}: {e.Message}", e);
        }
    }

    /// <summary>Whether the spec's sysctls disable IPv6 (Go: getDisableIPv6).</summary>
    internal static bool GetDisableIPv6(Spec spec)
    {
        if (spec.Linux?.Sysctl is not { } sysctl || !sysctl.TryGetValue("net.ipv6.conf.all.disable_ipv6", out string? val))
        {
            return false;
        }
        if (!GoText.TryAtoi(val, out long valInt, out string? err))
        {
            throw new RunscException($"getting net.ipv6.conf.all.disable_ipv6={val}: {err}");
        }
        return valInt != 0;
    }

    /// <summary>Starts the root container process inside the sandbox.</summary>
    public void StartRoot(Config conf, Spec spec)
    {
        Func<MetricProto.MetricRegistration?> waitRegisteredMetrics = FetchRegisteredMetrics();
        HandleHostSettings(conf);
        long pid = Pid.Load();
        Log.Debugf($"Start root sandbox {GoText.Quote(ID)}, PID: {pid}");
        UrpcClient conn = SandboxConnect();
        try
        {
            bool disableIPv6 = GetDisableIPv6(spec);
            try
            {
                SetupNetwork(conn, pid, spec, conf, disableIPv6, false);
            }
            catch (RunscException e)
            {
                throw new RunscException($"setting up network: {e.Message}", e);
            }
            MetricProto.MetricRegistration? registeredMetrics = waitRegisteredMetrics();
            try
            {
                ConnCall<string, Empty?>(conn, Sentryapi.ContMgrRootContainerStart, ID, null, SentryapiJson.Default.String, SentryapiJson.Default.Empty!);
            }
            catch (RunscException e)
            {
                StopNetgofer();
                throw new RunscException($"starting root container: {e.Message}", e);
            }
            RegisteredMetrics = registeredMetrics;
            if (Creating)
            {
                Log.Infof($"[Lifecycle CPU] Keeping the creation CPU limit until the first container of sandbox {GoText.Quote(ID)} starts");
                return;
            }
            ApplyAppCPULimit(CpuPhase.Creation);
        }
        finally
        {
            conn.Close();
        }
    }

    private static void HandleHostSettings(Config conf)
    {
        try
        {
            Hostsettings.Hostsettings.Handle(conf);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            throw new RunscException($"host settings: {e.Message} (use --host-settings=ignore to bypass)", e);
        }
    }

    /// <summary>
    /// Starts a sub-container inside the sandbox. Returns whether the restored
    /// kernel started (a sub-container started in a restoring sandbox is
    /// restored instead).
    /// </summary>
    public bool StartSubcontainer(Spec spec, Config conf, string cid, IReadOnlyList<FileStream> stdios, IReadOnlyList<FileStream> goferFiles, IReadOnlyList<FileStream> goferFilestores, FileStream? devIOFile, IReadOnlyList<Specutils.GoferMountConf>? goferConfs)
    {
        Log.Debugf($"Start sub-container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}, PID: {Pid.Load()}");
        ConfigureStdios(conf, [.. stdios]);
        FixPidns(spec);

        GoFile? rootfsUpperTarFile = null;
        string path = SU.RootfsTarUpperPath(spec);
        if (path.Length != 0)
        {
            try
            {
                rootfsUpperTarFile = GoOs.OpenFile(path, RootfsUpperTarFlags(path), 0x1a4 /* 0644 */);
            }
            catch (GoPathError e)
            {
                throw new RunscException($"opening rootfs upper tar file: {e.Message}", e);
            }
        }
        try
        {
            // The payload holds, in order: the stdios (absent with a TTY),
            // the gofer filestore files, the dev gofer file, the rootfs
            // upper layer tar file, and the gofer files.
            var payload = new List<FileStream>(stdios);
            payload.AddRange(goferFilestores);
            if (devIOFile is not null)
            {
                payload.Add(devIOFile);
            }
            if (rootfsUpperTarFile is not null)
            {
                payload.Add(rootfsUpperTarFile);
            }
            payload.AddRange(goferFiles);
            var args = new StartArgs
            {
                Spec = spec,
                Conf = conf,
                CID = cid,
                NumGoferFilestoreFDs = goferFilestores.Count,
                IsDevIoFilePresent = devIOFile is not null,
                GoferMountConfs = goferConfs is null ? null : [.. goferConfs],
                IsRootfsUpperTarFilePresent = rootfsUpperTarFile is not null,
                Files = Handles(payload),
            };
            RestoreReply reply = new();
            try
            {
                Call(Sentryapi.ContMgrStartSubcontainer, args, ref reply, SentryapiJson.Default.StartArgs, SentryapiJson.Default.RestoreReply);
            }
            catch (RunscException e)
            {
                throw new RunscException($"starting sub-container {"[" + string.Join(' ', spec.Process?.Args ?? []) + "]"}: {e.Message}", e);
            }
            return reply.KernelStarted;
        }
        finally
        {
            rootfsUpperTarFile?.Dispose();
        }
    }

    /// <summary>Sends the restore call for a sub-container. Returns whether the restored kernel started.</summary>
    public bool RestoreSubcontainer(Spec spec, Config conf, string cid, IReadOnlyList<FileStream> stdios, IReadOnlyList<FileStream> goferFiles, IReadOnlyList<FileStream> goferFilestoreFiles, FileStream? devIOFile, IReadOnlyList<Specutils.GoferMountConf>? goferMountConf)
    {
        Log.Debugf($"Restore sub-container {GoText.Quote(cid)} in sandbox {GoText.Quote(ID)}, PID: {Pid.Load()}");
        ConfigureStdios(conf, [.. stdios]);
        FixPidns(spec);
        var payload = new List<FileStream>(stdios);
        payload.AddRange(goferFilestoreFiles);
        if (devIOFile is not null)
        {
            payload.Add(devIOFile);
        }
        payload.AddRange(goferFiles);
        var args = new StartArgs
        {
            Spec = spec,
            Conf = conf,
            CID = cid,
            NumGoferFilestoreFDs = goferFilestoreFiles.Count,
            IsDevIoFilePresent = devIOFile is not null,
            GoferMountConfs = goferMountConf is null ? null : [.. goferMountConf],
            Files = Handles(payload),
        };
        RestoreReply reply = new();
        try
        {
            Call(Sentryapi.ContMgrRestoreSubcontainer, args, ref reply, SentryapiJson.Default.StartArgs, SentryapiJson.Default.RestoreReply);
        }
        catch (RunscException e)
        {
            throw new RunscException($"starting sub-container {"[" + string.Join(' ', spec.Process?.Args ?? []) + "]"}: {e.Message}", e);
        }
        return reply.KernelStarted;
    }

    /// <summary>Creates a trace session.</summary>
    public void CreateTraceSession(SessionConfig config, bool force)
    {
        Log.Debugf($"Creating trace session in sandbox {GoText.Quote(ID)}");
        if (Seccheck.SetupSinks(config.Sinks, out List<ISinkEndpoint?>? sinkFiles) is { } err)
        {
            throw new RunscException(err.Message);
        }
        try
        {
            var arg = new CreateTraceSessionArgs { Config = config, Force = force };
            // urpc cannot send nil files, so send only the endpoints that
            // exist, with the index of the sink of each one.
            List<SafeFileHandle>? files = null;
            List<long>? indexes = null;
            for (int i = 0; i < (sinkFiles?.Count ?? 0); i++)
            {
                if (sinkFiles![i] is { } f)
                {
                    (files ??= []).Add(SinkHandle(f));
                    (indexes ??= []).Add(i);
                }
            }
            arg.Files = files?.ToArray();
            arg.SinkIndexes = indexes?.ToArray();
            try
            {
                CallNoResult(Sentryapi.ContMgrCreateTraceSession, arg, SentryapiJson.Default.CreateTraceSessionArgs);
            }
            catch (RunscException e)
            {
                throw new RunscException($"creating trace session: {e.Message}", e);
            }
        }
        finally
        {
            foreach (ISinkEndpoint? f in sinkFiles ?? [])
            {
                f?.Dispose();
            }
        }
    }

    // The descriptor of a sink endpoint, which the endpoint keeps owning.
    private static SafeFileHandle SinkHandle(ISinkEndpoint f) => f switch
    {
        Gvx.Sentry.Seccheck.Sinks.Remote.UnixSeqpacketEndpoint u => new SafeFileHandle(u.Socket.Handle, ownsHandle: false),
        _ => throw new RunscException($"sink endpoint {f.GetType().Name} has no host descriptor"),
    };

    /// <summary>Deletes a trace session.</summary>
    public void DeleteTraceSession(string name)
    {
        Log.Debugf($"Deleting trace session {GoText.Quote(name)} in sandbox {GoText.Quote(ID)}");
        try
        {
            CallNoResult(Sentryapi.ContMgrDeleteTraceSession, name, SentryapiJson.Default.String);
        }
        catch (RunscException e)
        {
            throw new RunscException($"deleting trace session: {e.Message}", e);
        }
    }

    /// <summary>Lists the trace sessions.</summary>
    public SessionConfig[]? ListTraceSessions()
    {
        Log.Debugf($"Listing trace sessions in sandbox {GoText.Quote(ID)}");
        System.Text.Json.JsonElement raw = default;
        try
        {
            Call<Empty?, System.Text.Json.JsonElement>(Sentryapi.ContMgrListTraceSessions, null, ref raw, SentryapiJson.Default.Empty!, SandboxRpcJson.Default.JsonElement);
        }
        catch (RunscException e)
        {
            throw new RunscException($"listing trace session: {e.Message}", e);
        }
        SessionConfig[]? sessions = null;
        if (raw.ValueKind == System.Text.Json.JsonValueKind.Array)
        {
            var list = new List<SessionConfig>();
            foreach (System.Text.Json.JsonElement el in raw.EnumerateArray())
            {
                if (SessionConfig.DecodeLenient(System.Text.Encoding.UTF8.GetBytes(el.GetRawText()), out SessionConfig c) is { } err)
                {
                    throw new RunscException($"listing trace session: {err.Message}");
                }
                list.Add(c);
            }
            sessions = [.. list];
        }
        return sessions;
    }

    /// <summary>Collects a procfs dump of the sandbox's processes.</summary>
    public ProcessProcfsDump[]? ProcfsDump()
    {
        Log.Debugf($"Procfs dump {GoText.Quote(ID)}");
        System.Text.Json.JsonElement raw = default;
        try
        {
            Call<Empty?, System.Text.Json.JsonElement>(Sentryapi.ContMgrProcfsDump, null, ref raw, SentryapiJson.Default.Empty!, SandboxRpcJson.Default.JsonElement);
        }
        catch (RunscException e)
        {
            throw new RunscException($"getting sandbox {GoText.Quote(ID)} stacks: {e.Message}", e);
        }
        ProcessProcfsDump[]? dump = ProcessProcfsDump.ArrayFromJson(raw);
        return dump;
    }

    /// <summary>The sandbox process's cgroup.</summary>
    public ICgroup NewCGroup() => Cgroup.Cgroup.NewFromPid(Pid.Load(), false);

    /// <summary>Runs a command in a container and returns the new process's PID.</summary>
    public int Execute(Config conf, ExecArgs args)
    {
        Log.Debugf($"Executing new process in container {GoText.Quote(args.ContainerID)} in sandbox {GoText.Quote(ID)}");
        // Stdios are the files at guest FDs 0 to 2. Others keep their owner.
        var stdios = new List<(SafeFileHandle, string)>();
        for (int i = 0; i < (args.GuestFDs?.Length ?? 0); i++)
        {
            if (args.GuestFDs![i] > 2 || i >= (args.Files?.Length ?? 0))
            {
                continue;
            }
            SafeFileHandle h = args.Files![i];
            stdios.Add((h, FdName(h)));
        }
        ChownStdios(conf, stdios);

        // Like --pass-fd at start, exec passes the caller's files (stdio,
        // --pass-fd, --exec-fd) as they are, even directories.
        UrpcClient conn = SandboxConnect(checkFiles: false);
        try
        {
            int pid = 0;
            ConnCall(conn, Sentryapi.ContMgrExecuteAsync, args, ref pid, ControlapiJson.Default.ExecArgs, ControlapiJson.Default.Int32);
            return pid;
        }
        catch (RunscException e)
        {
            throw new RunscException($"executing command {GoText.Quote(args.ToString())} in sandbox: {e.Message}", e);
        }
        finally
        {
            conn.Close();
        }
    }

    // The name Go's os.File would carry is lost with SafeFileHandle; use the
    // descriptor's /proc link target instead (see docs/port/divergences.md).
    private static string FdName(SafeFileHandle h)
    {
        try
        {
            return GoOs.Readlink("/proc/self/fd/" + (int)h.DangerousGetHandle());
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return "/proc/self/fd/" + (int)h.DangerousGetHandle();
        }
    }

    /// <summary>Starts port forwarding to the sandbox.</summary>
    public void PortForward(PortForwardOpts opts)
    {
        Log.Debugf($"Requesting port forward for container {GoText.Quote(opts.ContainerID)} in sandbox {GoText.Quote(ID)}: {{ContainerID:{opts.ContainerID} Port:{opts.Port}}}");
        UrpcClient conn = SandboxConnect();
        try
        {
            ConnCall<PortForwardOpts, Empty?>(conn, Sentryapi.ContMgrPortForward, opts, null, SentryapiJson.Default.PortForwardOpts, SentryapiJson.Default.Empty!);
        }
        catch (RunscException e)
        {
            throw new RunscException($"port forwarding to sandbox: {e.Message}", e);
        }
        finally
        {
            conn.Close();
        }
    }

    /// <summary>Collects memory usage.</summary>
    public MemoryUsage Usage(bool full)
    {
        Log.Debugf($"Usage sandbox {GoText.Quote(ID)}");
        MemoryUsage m = new();
        try
        {
            Call(Sentryapi.UsageCollect, new MemoryUsageOpts { Full = full }, ref m, ControlapiJson.Default.MemoryUsageOpts, ControlapiJson.Default.MemoryUsage);
        }
        catch (RunscException e)
        {
            throw new RunscException($"collecting usage: {e.Message}", e);
        }
        return m;
    }

    /// <summary>Gets the real-time memory usage files.</summary>
    public MemoryUsageRecord UsageFD()
    {
        Log.Debugf($"Usage sandbox {GoText.Quote(ID)}");
        MemoryUsageFile m = new();
        try
        {
            Call(Sentryapi.UsageUsageFD, new MemoryUsageFileOpts { Version = 1 }, ref m, ControlapiJson.Default.MemoryUsageFileOpts, ControlapiJson.Default.MemoryUsageFile);
        }
        catch (RunscException e)
        {
            throw new RunscException($"collecting usage FD: {e.Message}", e);
        }
        if (m.Files is not { Length: 2 })
        {
            m.Close();
            throw new RunscException("wants exactly two fds");
        }
        try
        {
            return MemoryUsageRecord.NewMemoryUsageRecord(m.Files[0], m.Files[1]);
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException(e.Message, e);
        }
    }

    /// <summary>
    /// Starts fetching the metrics registered in the sandbox, if it exports
    /// metrics. Call it before untrusted code runs in the sandbox.
    /// </summary>
    private Func<MetricProto.MetricRegistration?> FetchRegisteredMetrics()
    {
        if (MetricServerAddress.Length == 0)
        {
            return static () => null;
        }
        Log.Debugf($"Getting metric registration information from sandbox {GoText.Quote(ID)}");
        var task = Task.Factory.StartNew(() =>
        {
            MetricsRegistrationResponse r = new();
            Call<Empty?, MetricsRegistrationResponse>(Sentryapi.MetricsGetRegistered, null, ref r, SentryapiJson.Default.Empty!, ControlapiJson.Default.MetricsRegistrationResponse);
            return r;
        }, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        return () =>
        {
            try
            {
                return task.GetAwaiter().GetResult().RegisteredMetrics;
            }
            catch (RunscException e)
            {
                throw new RunscException($"cannot get registered metrics: {e.Message}", e);
            }
        };
    }

    /// <summary>A snapshot of the sandbox's metric values in Prometheus form.</summary>
    public Gvx.Prometheus.Snapshot? ExportMetrics(MetricsExportOpts opts)
    {
        Log.Debugf($"Metrics export sandbox {GoText.Quote(ID)}");
        // Update the time saved metrics of a restored sandbox once.
        if (Restored)
        {
            (long cpu, long wall) = TimeSaved();
            if (cpu == 0 && wall == 0)
            {
                Savings savings = new();
                try
                {
                    Call<Empty?, Savings>(Sentryapi.ContMgrGetSavings, null, ref savings, SentryapiJson.Default.Empty!, SentryapiJson.Default.Savings);
                    // Publish only if a concurrent export has not already done so.
                    lock (_savingsMu)
                    {
                        if (_cpuTimeSaved == 0 && _wallTimeSaved == 0)
                        {
                            _cpuTimeSaved = savings.CPUTimeSaved;
                            _wallTimeSaved = savings.WallTimeSaved;
                        }
                    }
                }
                catch (RunscException)
                {
                    Log.Warningf($"Failed to get time saved metrics");
                }
            }
        }
        MetricsExportData data = new();
        Call(Sentryapi.MetricsExport, opts, ref data, ControlapiJson.Default.MetricsExportOpts, ControlapiJson.Default.MetricsExportData);
        // The sandbox is not trusted: check that it respected the options.
        try
        {
            opts.Verify(data);
        }
        catch (InvalidOperationException e)
        {
            throw new RunscException(e.Message, e);
        }
        return data.Snapshot;
    }

    /// <summary>Writes a heap profile to f after delay nanoseconds.</summary>
    public void HeapProfile(FileStream f, long delay)
    {
        if (delay > 0)
        {
            Log.Infof($"Delaying heap profile collection for {new Gvx.Time.Duration(delay)}");
        }
        Log.Debugf($"Heap profile {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileHeap, new HeapProfileOpts { Files = Handles([f]), Delay = delay }, ControlapiJson.Default.HeapProfileOpts);
    }

    /// <summary>Writes a goroutine stack dump to f.</summary>
    public void GoroutineProfile(FileStream f)
    {
        Log.Debugf($"Goroutine profile {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileGoroutine, new GoroutineProfileOpts { Files = Handles([f]) }, ControlapiJson.Default.GoroutineProfileOpts);
    }

    /// <summary>Collects a CPU profile for duration nanoseconds.</summary>
    public void CPUProfile(FileStream f, long duration)
    {
        Log.Debugf($"CPU profile {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileCPU, new CPUProfileOpts { Files = Handles([f]), Duration = duration }, ControlapiJson.Default.CPUProfileOpts);
    }

    /// <summary>Writes a block profile to f.</summary>
    public void BlockProfile(FileStream f, long duration)
    {
        Log.Debugf($"Block profile {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileBlock, new BlockProfileOpts { Files = Handles([f]), Duration = duration }, ControlapiJson.Default.BlockProfileOpts);
    }

    /// <summary>Writes a mutex profile to f.</summary>
    public void MutexProfile(FileStream f, long duration)
    {
        Log.Debugf($"Mutex profile {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileMutex, new MutexProfileOpts { Files = Handles([f]), Duration = duration }, ControlapiJson.Default.MutexProfileOpts);
    }

    /// <summary>Collects an execution trace.</summary>
    public void Trace(FileStream f, long duration)
    {
        Log.Debugf($"Trace {GoText.Quote(ID)}");
        CallNoResult(Sentryapi.ProfileTrace, new TraceProfileOpts { Files = Handles([f]), Duration = duration }, ControlapiJson.Default.TraceProfileOpts);
    }

    /// <summary>Mounts a file system in a container.</summary>
    public void Mount(string cid, string fstype, string src, string dest)
    {
        var files = new List<FileStream>();
        switch (fstype)
        {
            case "erofs":
                try
                {
                    files.Add(GoOs.OpenFile(src, Gvx.Abi.Linux.O_RDONLY, 0));
                }
                catch (GoPathError e)
                {
                    throw new RunscException($"opening {src}: {e.Message}", e);
                }
                break;
            default:
                throw new RunscException($"unsupported filesystem type: {fstype}");
        }
        try
        {
            var args = new MountArgs { ContainerID = cid, Source = src, Destination = dest, FsType = fstype, Files = Handles(files) };
            CallNoResult(Sentryapi.ContMgrMount, args, SentryapiJson.Default.MountArgs);
        }
        finally
        {
            // Go leaves the image file to its finalizer.
            foreach (FileStream f in files)
            {
                f.Dispose();
            }
        }
    }

    /// <summary>Writes the rootfs upper layer of a container as a tar file to outFD.</summary>
    public void TarRootfsUpperLayer(string containerID, FileStream outFD)
    {
        Log.Debugf($"TarRootfsUpperLayer, sandbox: {GoText.Quote(ID)}, container: {GoText.Quote(containerID)}");
        var opts = new TarRootfsUpperLayerOpts { ContainerID = containerID, Files = Handles([outFD]) };
        try
        {
            CallNoResult(Sentryapi.FsTarRootfsUpperLayer, opts, ControlapiJson.Default.TarRootfsUpperLayerOpts);
        }
        catch (RunscException e)
        {
            throw new RunscException($"serializing rootfs upper layer to tar: {e.Message}", e);
        }
    }

    /// <summary>
    /// Reads up to size bytes at offset of a file of a container (the root
    /// container if containerID is empty) into outFD.
    /// </summary>
    public void ReadFile(string containerID, string path, long offset, long size, FileStream outFD)
    {
        Log.Debugf($"ReadFile, sandbox: {GoText.Quote(ID)}, container: {GoText.Quote(containerID)}, path: {GoText.Quote(path)}, offset: {offset}, size: {size}");
        var opts = new ControlApi.ReadOpts { ContainerID = containerID, Path = path, Offset = offset, Size = size, Files = Handles([outFD]) };
        try
        {
            CallNoResult(Sentryapi.FsRead, opts, ControlApi.ApiJson.Default.ReadOpts);
        }
        catch (RunscException e)
        {
            throw new RunscException($"reading file {GoText.Quote(path)}: {e.Message}", e);
        }
    }

    /// <summary>The network links and routes applied when the root container was created.</summary>
    public CreateLinksAndRoutesArgs GetNetworkConfig()
    {
        Log.Debugf($"GetNetworkConfig, sandbox: {GoText.Quote(ID)}");
        CreateLinksAndRoutesArgs networkArgs = new();
        try
        {
            Call<Empty?, CreateLinksAndRoutesArgs>(Sentryapi.ContMgrGetNetworkConfig, null, ref networkArgs, SentryapiJson.Default.Empty!, SentryapiJson.Default.CreateLinksAndRoutesArgs);
        }
        catch (RunscException e)
        {
            throw new RunscException($"error getting network config (CID: {GoText.Quote(ID)}): {e.Message}", e);
        }
        return networkArgs;
    }

    /// <summary>
    /// Changes the owner of stdios so the sandbox process can use them,
    /// unless the configuration skips it.
    /// </summary>
    private void ChownStdios(Config conf, IReadOnlyList<(SafeFileHandle File, string Name)> stdios)
    {
        if (conf.Rootless || conf.TestOnlyAllowRunAsCurrentUserWithoutChroot)
        {
            // Changing ownership needs CAP_CHOWN.
            return;
        }
        if (UID < 0 || GID < 0)
        {
            throw new InvalidOperationException($"sandbox UID/GID is not set: {UID}/{GID}");
        }
        foreach ((SafeFileHandle file, string name) in stdios)
        {
            Log.Debugf($"Changing {GoText.Quote(name)} ownership to {UID}/{GID}");
            int r = Posix.Fchown((int)file.DangerousGetHandle(), (uint)UID, (uint)GID);
            if (r < 0)
            {
                Errno e = Gvx.Host.HostErrno.FromResult(r);
                if (e is Errno.EINVAL or Errno.EPERM or Errno.EROFS)
                {
                    Log.Warningf($"can't change an owner of {name}: chown {name}: {e.HostMessage()}");
                    continue;
                }
                throw new GoPathError("chown", name, e);
            }
        }
    }

    /// <summary>
    /// Removes the PID namespace from the spec when it is the sandbox
    /// process's, so the container joins the sandbox root namespace.
    /// </summary>
    private void FixPidns(Spec spec)
    {
        if (!SU.GetNS(SpecsGo.PIDNamespace, spec, out LinuxNamespace pidns))
        {
            return;
        }
        if (pidns.Path != $"/proc/{Pid.Load()}/ns/pid")
        {
            return;
        }
        List<LinuxNamespace> nss = spec.Linux!.Namespaces!;
        for (int i = 0; i < nss.Count; i++)
        {
            if (nss[i].Type == SpecsGo.PIDNamespace)
            {
                Log.Infof($"Fixing PID namespace in spec from {GoText.Quote(pidns.Path)} to make the container join the sandbox root namespace");
                nss.RemoveAt(i);
                return;
            }
        }
        throw new InvalidOperationException("unreachable");
    }

    /// <summary>Opens the device file of a platform, or returns null if it needs none.</summary>
    internal static Gvx.Fd.FD? DeviceFileForPlatform(string name, string devicePath)
    {
        Platformdesc.Desc p;
        try
        {
            p = Platformdesc.Platformdesc.Lookup(name);
        }
        catch (Exception e) when (e is InvalidOperationException or KeyNotFoundException)
        {
            throw new RunscException(e.Message, e);
        }
        try
        {
            return p.OpenDevice(devicePath);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new RunscException($"opening device file for platform {GoText.Quote(name)}: {e.Message}", e);
        }
    }

    /// <summary>
    /// The NVIDIA driver ABI version nvproxy uses, or "latest", which the
    /// sentry resolves to the newest supported ABI.
    /// </summary>
    public static string NVProxyDriverVersion(Config conf)
    {
        switch (conf.NVProxyDriverVersion)
        {
            case "":
                if (!Gvx.Sentry.Devices.Nvproxy.Nvconf.Nvconf.TryHostDriverVersion(out string version, out string error))
                {
                    throw new RunscException(error);
                }
                return version;
            case "latest":
                return conf.NVProxyDriverVersion;
            default:
                try
                {
                    return Gvx.Sentry.Devices.Nvproxy.Nvconf.Nvconf.DriverVersionFrom(conf.NVProxyDriverVersion).ToString();
                }
                catch (FormatException e)
                {
                    throw new RunscException(e.Message, e);
                }
        }
    }

    /// <summary>The error for a sandbox that exited before a container started in it.</summary>
    public static RunscException ExitedBeforeStartError(Config conf)
    {
        const string msg = "the sandbox exited before the container started (see the sandbox logs)";
        return CheckBinaryPermissions(conf) is { } permsErr ? new RunscException($"{msg}: {permsErr}") : new RunscException(msg);
    }

    // Calls method on an open connection, wrapping urpc failures.
    private static void ConnCall<TArg, TResult>(UrpcClient conn, string method, TArg arg, ref TResult result, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo)
    {
        try
        {
            conn.Call(method, arg, ref result, argInfo, resultInfo);
        }
        catch (UrpcException e)
        {
            throw new RunscException(e.Message, e);
        }
    }

    private static void ConnCall<TArg, TResult>(UrpcClient conn, string method, TArg arg, TResult result, JsonTypeInfo<TArg> argInfo, JsonTypeInfo<TResult> resultInfo) =>
        ConnCall(conn, method, arg, ref result, argInfo, resultInfo);

    /// <summary>The handles of files to send; the files keep owning them.</summary>
    internal static SafeFileHandle[]? Handles(IReadOnlyList<FileStream> files)
    {
        if (files.Count == 0)
        {
            return null;
        }
        var hs = new SafeFileHandle[files.Count];
        for (int i = 0; i < hs.Length; i++)
        {
            hs[i] = new SafeFileHandle(GoFile.FdOf(files[i]), ownsHandle: false);
        }
        return hs;
    }
}

/// <summary>Contracts for the sandbox calls whose results no other context covers.</summary>
[System.Text.Json.Serialization.JsonSourceGenerationOptions(IncludeFields = true, PropertyNameCaseInsensitive = true)]
[System.Text.Json.Serialization.JsonSerializable(typeof(System.Text.Json.JsonElement))]
internal sealed partial class SandboxRpcJson : System.Text.Json.Serialization.JsonSerializerContext;
