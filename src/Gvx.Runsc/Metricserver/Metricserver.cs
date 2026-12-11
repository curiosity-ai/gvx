// Port of runsc/metricserver/metricserver.go, metricserver_http.go,
// metricserver_lifecycle.go, and metricserver_profile.go: the metric server,
// an HTTP server that exports the metrics of every sandbox under a runtime
// root directory that asked for it, in Prometheus format.

using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Time;
using Gvx.Prometheus;
using Gvx.Runsc.Container;
using Gvx.Sentry.Control.Controlapi;
using CapabilityT = Gvx.Abi.Capability;
using LinuxAbi = Gvx.Abi.Linux;
using PromPkg = Gvx.Prometheus.Prometheus;
using RunscContainer = Gvx.Runsc.Container.Container;
using RunscSandbox = Gvx.Runsc.Sandbox.Sandbox;
using CM = Gvx.Runsc.Metricserver.Containermetrics.Containermetrics;
using ContainerStatus = Gvx.Runsc.Container.Status;

namespace Gvx.Runsc.Metricserver;

/// <summary>A sandbox whose metrics the server exports (Go: servedSandbox).</summary>
internal sealed class ServedSandbox
{
    internal readonly FullID RootContainerID;
    private readonly MetricServer _server;
    private readonly System.Threading.Lock _mu = new();
    private RunscSandbox? _sandbox;
    private Verifier? _verifier;

    // Set by Load with the sandbox, immutable after.
    internal Dictionary<string, string> ExtraLabels;
    internal GoTime CreatedAt;
    internal CapabilityT[] Capabilities = [];
    internal Dictionary<string, string> SpecMetadataLabels = [];

    internal ServedSandbox(MetricServer server, FullID id, Dictionary<string, string> extraLabels)
    {
        _server = server;
        RootContainerID = id;
        ExtraLabels = extraLabels;
    }

    /// <summary>
    /// Loads the sandbox and its metric verifier. An exception means the
    /// sandbox should be dropped from the server (Go: load).
    /// </summary>
    internal (RunscSandbox Sandbox, Verifier? Verifier) Load()
    {
        lock (_mu)
        {
            bool justLoaded = _sandbox is null;
            if (justLoaded)
            {
                List<RunscContainer> allContainers;
                try
                {
                    allContainers = RunscContainer.LoadSandbox(_server.RootDir, RootContainerID.SandboxID, new LoadOpts { ReadOnly = true });
                }
                catch (Exception e) when (e is RunscException or IOException)
                {
                    throw new RunscException($"cannot load sandbox {GoText.Quote(RootContainerID.SandboxID)}: {e.Message}", e);
                }
                RunscContainer? rootContainer = null;
                foreach (RunscContainer cont in allContainers)
                {
                    if (cont.IsSandboxRoot())
                    {
                        if (rootContainer is not null)
                        {
                            throw new RunscException($"multiple root contains found for sandbox ID {GoText.Quote(RootContainerID.SandboxID)}: {cont.ID} and {rootContainer.ID}");
                        }
                        rootContainer = cont;
                    }
                }
                if (rootContainer is null)
                {
                    throw new RunscException($"no root container found for sandbox ID {GoText.Quote(RootContainerID.SandboxID)}");
                }
                string sandboxMetricAddr = rootContainer.Sandbox!.MetricServerAddress.Replace("%RUNTIME_ROOT%", _server.RootDir, StringComparison.Ordinal);
                if (sandboxMetricAddr.Length == 0)
                {
                    throw new RunscException("sandbox did not request instrumentation");
                }
                if (sandboxMetricAddr != _server.Address)
                {
                    throw new RunscException($"sandbox requested instrumentation by a metric server running at a different address (sandbox wants {GoText.Quote(sandboxMetricAddr)}, this metric server serves {GoText.Quote(_server.Address)})");
                }
                // Labels from the state file; empty labels are not stored.
                Dictionary<string, string> authoritativeLabels = CM.SandboxPrometheusLabels(rootContainer);
                var extra = new Dictionary<string, string>(authoritativeLabels.Count, StringComparer.Ordinal);
                foreach (string label in (ReadOnlySpan<string>)[PromPkg.SandboxIDLabel, PromPkg.IterationIDLabel, PromPkg.PodNameLabel, PromPkg.NamespaceLabel])
                {
                    if (authoritativeLabels.TryGetValue(label, out string? v) && v.Length != 0)
                    {
                        extra[label] = v;
                    }
                }
                ExtraLabels = extra;
                // The union of the capability sets of the containers.
                var capSet = new List<CapabilityT>();
                foreach (CapabilityT cap in LinuxAbi.AllCapabilities())
                {
                    string name = cap.ToString();
                    if (allContainers.Any(c => c.HasCapabilityInAnySet(name)))
                    {
                        capSet.Add(cap);
                    }
                }
                Capabilities = [.. capSet];
                SpecMetadataLabels = CM.ComputeSpecMetadata(allContainers);
                _sandbox = rootContainer.Sandbox;
                CreatedAt = rootContainer.CreatedAt;
            }
            if (_verifier is null)
            {
                Gvx.Metric.Proto.MetricRegistration? registeredMetrics = _sandbox!.RegisteredMetrics;
                if (registeredMetrics is null && !justLoaded)
                {
                    // The sandbox may have started since it was loaded.
                    RunscContainer rootContainer;
                    try
                    {
                        rootContainer = RunscContainer.Load(_server.RootDir, RootContainerID, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true });
                    }
                    catch (Exception e) when (e is RunscException or IOException)
                    {
                        throw new RunscException($"cannot load root container of sandbox {GoText.Quote(RootContainerID.SandboxID)}: {e.Message}", e);
                    }
                    registeredMetrics = rootContainer.Sandbox!.RegisteredMetrics;
                }
                if (registeredMetrics is not null)
                {
                    GoError? err = Verifier.Create(registeredMetrics, out Verifier? verifier);
                    if (err is not null)
                    {
                        throw new RunscException(err.Message);
                    }
                    _verifier = verifier;
                }
            }
            return (_sandbox!, _verifier);
        }
    }

    /// <summary>Go: cleanup. The port's verifier holds nothing to release.</summary>
    internal void Cleanup()
    {
    }
}

/// <summary>The metric server state (Go: metricServer).</summary>
internal sealed class MetricServer
{
    // The longest an export may take, and the least time each sandbox gets.
    private const long MetricsExportTimeoutNs = 30 * Gvx.Time.Duration.SecondNs;
    private const long MetricsExportPerSandboxTimeoutNs = 8 * Gvx.Time.Duration.SecondNs;
    private const int ExportParallelGoroutines = 8;
    private const long HttpTimeoutNs = Gvx.Time.Duration.MinuteNs;
    private const long VerifyLoopIntervalNs = 20 * Gvx.Time.Duration.SecondNs;

    internal string RootDir = "";
    internal string Address = "";
    internal long Pid;
    internal bool AllowUnknownRoot;
    internal bool ExposeProfileEndpoints;
    internal string ExporterPrefix = "";
    internal GoTime StartTime;
    internal readonly GoHttpServer Srv = new();

    private uint _lastMetricsWrittenSize;
    private readonly System.Collections.Concurrent.ConcurrentBag<ReusableWriter> _promWriterPool = [];
    private readonly System.Threading.Lock _mu = new();
    internal string PidFile = "";
    internal string UdsPath = "";
    private readonly Dictionary<string, ServedSandbox> _sandboxes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, StateFileStat> _lastStateFileStat = new(StringComparer.Ordinal);
    private string _lastValidMetricFilter = "";
    private string _lastValidCapabilityFilterStr = "";
    private Regex? _lastValidCapabilityFilterReg;
    private long _numSandboxes;
    private bool _shuttingDown;
    internal readonly ManualResetEventSlim ShutdownDone = new();
    internal readonly System.Threading.Channels.Channel<int> ShutdownCh = System.Threading.Channels.Channel.CreateBounded<int>(1);

    private static string Key(FullID id) => id.SandboxID + "/" + id.ContainerID;

    // Go: refreshSandboxesLocked.
    internal void RefreshSandboxesLocked()
    {
        if (_shuttingDown)
        {
            return;
        }
        List<FullID> sandboxIDs;
        try
        {
            sandboxIDs = RunscContainer.ListSandboxes(RootDir);
        }
        catch (Exception e) when (e is RunscException or IOException or UnauthorizedAccessException)
        {
            if (!AllowUnknownRoot)
            {
                Log.Warningf($"Cannot list containers in root directory {RootDir}, it has likely gone away: {e.Message}.");
            }
            return;
        }
        var listed = new HashSet<string>(sandboxIDs.Select(Key), StringComparer.Ordinal);
        foreach ((string key, ServedSandbox sandbox) in _sandboxes.ToArray())
        {
            string sandboxID = sandbox.RootContainerID.V();
            if (!listed.Contains(key))
            {
                Log.Warningf($"Sandbox {sandboxID} no longer exists but did not explicitly unregister. Removing it.");
                sandbox.Cleanup();
                _sandboxes.Remove(key);
                continue;
            }
            RunscSandbox sand;
            try
            {
                (sand, _) = sandbox.Load();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Sandbox {sandboxID} cannot be loaded, deleting it: {e.Message}");
                sandbox.Cleanup();
                _sandboxes.Remove(key);
                continue;
            }
            try
            {
                if (!sand.IsRunning())
                {
                    Log.Infof($"Sandbox {sandboxID} is no longer running, deleting it: <nil>");
                    sandbox.Cleanup();
                    _sandboxes.Remove(key);
                }
            }
            catch (RunscException e)
            {
                Log.Infof($"Failed to check if sandbox {sandboxID} is running: {e.Message}");
            }
        }
        var newSandboxIDs = new List<FullID>();
        foreach (FullID sid in sandboxIDs)
        {
            if (!_sandboxes.ContainsKey(Key(sid)))
            {
                newSandboxIDs.Add(sid);
            }
        }
        var newKeys = new HashSet<string>(newSandboxIDs.Select(Key), StringComparer.Ordinal);
        foreach (string k in _lastStateFileStat.Keys.ToArray())
        {
            if (!newKeys.Contains(k))
            {
                _lastStateFileStat.Remove(k);
            }
        }
        foreach (FullID sid in newSandboxIDs)
        {
            string key = Key(sid);
            var stateFile = new StateFile { RootDir = RootDir, ID = sid };
            Errno se = stateFile.Stat(out StateFileStat stat);
            if (se != Errno.NOERRNO)
            {
                Log.Warningf($"Failed to stat() container state file for sandbox {sid.QuotedV()}: stat {stateFile.StatePath()}: {se.HostMessage()}");
                continue;
            }
            if (_lastStateFileStat.TryGetValue(key, out StateFileStat existing))
            {
                // Unchanged since the last look, which did not pick it up.
                if (existing == stat)
                {
                    continue;
                }
                Log.Infof($"State file for sandbox {sid.QuotedV()} has changed since we last looked at it; will try to reload it.");
                _lastStateFileStat.Remove(key);
            }
            RunscContainer cont;
            try
            {
                cont = RunscContainer.Load(RootDir, sid, new LoadOpts { Exact = true, SkipCheck = true, ReadOnly = true, RootContainer = true });
            }
            catch (Exception e) when (GoOs.IsNotExist(e))
            {
                // Deleted since it was listed.
                continue;
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Cannot load state file for sandbox {sid.QuotedV()}: {e.Message}");
                continue;
            }
            // Avoids log spam for sandboxes that did not ask for instrumentation.
            string sandboxMetricAddr = cont.Sandbox!.MetricServerAddress.Replace("%RUNTIME_ROOT%", RootDir, StringComparison.Ordinal);
            if (sandboxMetricAddr != Address)
            {
                _lastStateFileStat[key] = stat;
                continue;
            }
            // A leftover state file of a sandbox that was killed or failed to boot.
            if (cont.Status is ContainerStatus.Created or ContainerStatus.Running)
            {
                string? why = null;
                try
                {
                    if (!cont.Sandbox.IsRunning())
                    {
                        why = "<nil>";
                    }
                }
                catch (RunscException e)
                {
                    why = e.Message;
                }
                if (why is not null)
                {
                    Log.Warningf($"Sandbox {sid.QuotedV()} has state file in state {cont.Status}, yet it isn't actually running ({why}). Ignoring it.");
                    _lastStateFileStat[key] = stat;
                    continue;
                }
            }
            _numSandboxes++;
            var served = new ServedSandbox(this, sid, new Dictionary<string, string>(StringComparer.Ordinal) { [PromPkg.SandboxIDLabel] = sid.SandboxID });
            try
            {
                served.Load();
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                Log.Warningf($"Sandbox {sid.QuotedV()} cannot be loaded, ignoring it: {e.Message}");
                _lastStateFileStat[key] = stat;
                served.Cleanup();
                continue;
            }
            _sandboxes[key] = served;
            Log.Infof($"Registered new sandbox found in root directory: {sid.QuotedV()}");
        }
    }

    // Go: sandboxLoadResult.
    private sealed record LoadResult(ServedSandbox Served, RunscSandbox? Sandbox, Verifier? Verifier, string? Err);

    // Go: loadSandboxesLocked. Loads every sandbox in parallel.
    private List<LoadResult> LoadSandboxesLocked()
    {
        RefreshSandboxesLocked();
        ServedSandbox[] all = [.. _sandboxes.Values];
        var results = new LoadResult[all.Length];
        Parallel.For(0, all.Length, new ParallelOptions { MaxDegreeOfParallelism = ExportParallelGoroutines }, i =>
        {
            try
            {
                (RunscSandbox s, Verifier? v) = all[i].Load();
                results[i] = new LoadResult(all[i], s, v, null);
            }
            catch (Exception e) when (e is RunscException or IOException)
            {
                results[i] = new LoadResult(all[i], null, null, e.Message);
            }
        });
        return [.. results];
    }

    // Go: sandboxMetricsResult.
    private sealed record MetricsResult(LoadResult Load, bool IsRunning, string? IsRunningErr, bool IsCheckpointed, bool IsRestored, long CpuTimeSavedMS, long WallTimeSavedMS, Snapshot? Snapshot, string? Err);

    // Go: querySandboxMetrics. A null verifier means the sandbox has not started.
    private static Snapshot QuerySandboxMetrics(CancellationToken ct, RunscSandbox sand, Verifier? verifier, string metricsFilter)
    {
        if (verifier is null)
        {
            return Snapshot.NewSnapshot();
        }
        Task<Snapshot?> export = Task.Factory.StartNew(() => sand.ExportMetrics(new MetricsExportOpts { OnlyMetrics = metricsFilter }), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            export.Wait(ct);
        }
        catch (OperationCanceledException)
        {
            throw new RunscException("context deadline exceeded");
        }
        catch (AggregateException e) when (e.InnerException is RunscException or InvalidOperationException or IOException)
        {
            throw new RunscException(e.InnerException.Message, e.InnerException);
        }
        Snapshot snapshot = export.Result!;
        if (verifier.Verify(snapshot) is { } verr)
        {
            throw new RunscException(verr.Message);
        }
        return snapshot;
    }

    // Go: queryMultiSandboxMetrics. Queries in parallel, in random order.
    private static void QueryMultiSandboxMetrics(CancellationToken ct, long deadlineTicks, List<LoadResult> loaded, string metricsFilter, Action<MetricsResult> processSandbox)
    {
        int numSandboxes = loaded.Count;
        long requestTimeLeftNs = (deadlineTicks - DateTime.UtcNow.Ticks) * 100;
        long perSandboxNs = numSandboxes != 0 ? requestTimeLeftNs / numSandboxes : requestTimeLeftNs;
        if (perSandboxNs < MetricsExportPerSandboxTimeoutNs)
        {
            perSandboxNs = MetricsExportPerSandboxTimeoutNs;
        }
        // A sandbox that stalls must not starve the others, so the order
        // changes on every export.
        int[] perm = [.. Enumerable.Range(0, numSandboxes)];
        Random.Shared.Shuffle(perm);
        Parallel.ForEach(perm, new ParallelOptions { MaxDegreeOfParallelism = ExportParallelGoroutines }, i =>
        {
            LoadResult s = loaded[i];
            bool isRunning = false;
            string? isRunningErr = null;
            bool isCheckpointed = false;
            bool isRestored = false;
            long cpuMS = 0;
            long wallMS = 0;
            Snapshot? snapshot = null;
            string? err = s.Err;
            if (err is null)
            {
                using var queryCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                queryCts.CancelAfter(TimeSpan.FromTicks(perSandboxNs / 100));
                try
                {
                    snapshot = QuerySandboxMetrics(queryCts.Token, s.Sandbox!, s.Verifier, metricsFilter);
                }
                catch (RunscException e)
                {
                    err = e.Message;
                }
                try
                {
                    isRunning = s.Sandbox!.IsRunning();
                }
                catch (RunscException e)
                {
                    isRunningErr = e.Message;
                    err ??= $"checking if sandbox is running: {e.Message}";
                }
                isCheckpointed = s.Sandbox!.Checkpointed;
                isRestored = s.Sandbox.Restored;
                (long cpu, long wall) = s.Sandbox.TimeSaved();
                cpuMS = cpu / Gvx.Time.Duration.MillisecondNs;
                wallMS = wall / Gvx.Time.Duration.MillisecondNs;
            }
            processSandbox(new MetricsResult(s, isRunning, isRunningErr, isCheckpointed, isRestored, cpuMS, wallMS, snapshot, err));
        });
    }

    private static Data WithLabels(Data d, Dictionary<string, string> extra) => d.SetExternalLabels(extra);

    // Go: serveMetrics.
    internal HttpResult ServeMetrics(GoHttpResponseWriter w, GoHttpRequest req)
    {
        long deadlineTicks = DateTime.UtcNow.Ticks + MetricsExportTimeoutNs / 100;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(req.Aborted);
        cts.CancelAfter(TimeSpan.FromTicks(MetricsExportTimeoutNs / 100));
        string metricsFilter = req.QueryGet("runsc-sandbox-metrics-filter");
        Regex? capabilityFilterReg = null;
        string capabilityFilterStr = req.QueryGet("runsc-capability-filter");
        List<LoadResult> loaded;
        long numSandboxesTotal;
        lock (_mu)
        {
            if (metricsFilter.Length != 0 && metricsFilter != _lastValidMetricFilter)
            {
                if (CompileRegexp(metricsFilter) is null)
                {
                    return new HttpResult(400, "provided metric filter is not a valid regular expression");
                }
                _lastValidMetricFilter = metricsFilter;
            }
            if (capabilityFilterStr.Length != 0)
            {
                if (capabilityFilterStr != _lastValidCapabilityFilterStr)
                {
                    Regex? reg = CompileRegexp(capabilityFilterStr);
                    if (reg is null)
                    {
                        return new HttpResult(400, "provided capability filter is not a valid regular expression");
                    }
                    _lastValidCapabilityFilterStr = capabilityFilterStr;
                    _lastValidCapabilityFilterReg = reg;
                    capabilityFilterReg = reg;
                }
                else
                {
                    capabilityFilterReg = _lastValidCapabilityFilterReg;
                }
            }
            loaded = LoadSandboxesLocked();
            numSandboxesTotal = _numSandboxes;
        }

        var metricsMu = new System.Threading.Lock();
        long numRunning = 0, numCannotExport = 0, numCheckpointed = 0, numRestored = 0;
        Snapshot selfMetrics = Snapshot.NewSnapshot();
        var snapshots = new List<(Snapshot Snapshot, SnapshotExportOptions Options)>();
        QueryMultiSandboxMetrics(cts.Token, deadlineTicks, loaded, metricsFilter, r =>
        {
            lock (metricsMu)
            {
                Dictionary<string, string> extra = r.Load.Served.ExtraLabels;
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxPresenceMetric.Prom, null, 1), extra));
                long running = 0, checkpointed = 0, restored = 0, cpuMS = 0, wallMS = 0;
                if (r.IsRunning)
                {
                    running = 1;
                    numRunning++;
                }
                if (r.IsCheckpointed)
                {
                    checkpointed = 1;
                    numCheckpointed++;
                }
                if (r.IsRestored)
                {
                    restored = 1;
                    numRestored++;
                    cpuMS = r.CpuTimeSavedMS;
                    wallMS = r.WallTimeSavedMS;
                }
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxRunningMetric.Prom, null, running), extra));
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxCheckpointedMetric.Prom, null, checkpointed), extra));
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxRestoredMetric.Prom, null, restored), extra));
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxCPUTimeSavedMSMetric.Prom, null, cpuMS), extra));
                selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxWallTimeSavedMSMetric.Prom, null, wallMS), extra));
                if (r.Err is null)
                {
                    selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxMetadataMetric.Prom, r.Load.Sandbox!.MetricMetadata, 1), extra));
                    foreach (CapabilityT cap in r.Load.Served.Capabilities)
                    {
                        if (capabilityFilterReg is not null && !capabilityFilterReg.IsMatch(cap.ToString()) && !capabilityFilterReg.IsMatch(cap.TrimmedString()))
                        {
                            continue;
                        }
                        selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SandboxCapabilitiesMetric.Prom, new Dictionary<string, string>(StringComparer.Ordinal)
                        {
                            [Metrics.SandboxCapabilitiesMetricLabel] = cap.TrimmedString(),
                        }, 1), extra));
                    }
                    selfMetrics.Add(WithLabels(Data.LabeledIntData(Metrics.SpecMetadataMetric.Prom, r.Load.Served.SpecMetadataLabels, 1), extra));
                    GoTime createdAt = r.Load.Served.CreatedAt;
                    double created = createdAt.Unix() + (createdAt.Nanosecond() / 1e9);
                    selfMetrics.Add(WithLabels(Data.LabeledFloatData(Metrics.SandboxCreationMetric.Prom, null, created), extra));
                }
                else
                {
                    // A stopped sandbox exports nothing, which is not an error.
                    if (r.IsRunning || r.IsRunningErr is not null)
                    {
                        numCannotExport++;
                        Log.Warningf($"Could not export metrics from sandbox {r.Load.Served.RootContainerID.SandboxID}: {r.Err}");
                    }
                    return;
                }
                snapshots.Add((r.Snapshot!, new SnapshotExportOptions { ExporterPrefix = ExporterPrefix, ExtraLabels = extra }));
            }
        });

        var snapshotsToOptions = new Dictionary<Snapshot, SnapshotExportOptions>(loaded.Count + 2)
        {
            [selfMetrics] = new SnapshotExportOptions { ExporterPrefix = ExporterPrefix + PromPkg.MetaMetricPrefix },
        };
        Snapshot processMetrics = Snapshot.NewSnapshot();
        processMetrics.Add(Data.NewFloatData(PromPkg.ProcessStartTimeSeconds, StartTime.Unix() + (StartTime.Nanosecond() / 1e9)));
        // These metrics are written without a prefix.
        snapshotsToOptions[processMetrics] = default;
        foreach ((Snapshot s, SnapshotExportOptions o) in snapshots)
        {
            snapshotsToOptions[s] = o;
        }
        selfMetrics.Add(Data.NewIntData(Metrics.MetricServerPresenceMetric.Prom, 1));
        selfMetrics.Add(Data.NewIntData(Metrics.NumRunningSandboxesMetric.Prom, numRunning));
        selfMetrics.Add(Data.NewIntData(Metrics.NumCannotExportSandboxesMetric.Prom, numCannotExport));
        selfMetrics.Add(Data.NewIntData(Metrics.NumTotalSandboxesMetric.Prom, numSandboxesTotal));
        selfMetrics.Add(Data.NewIntData(Metrics.NumCheckpointedSandboxesMetric.Prom, numCheckpointed));
        selfMetrics.Add(Data.NewIntData(Metrics.NumRestoredSandboxesMetric.Prom, numRestored));

        uint lastSize = Volatile.Read(ref _lastMetricsWrittenSize);
        var metricsWritten = new Dictionary<string, bool>((int)lastSize, StringComparer.Ordinal);
        string commentHeader = $"Data for runsc metric server exporting data for sandboxes in root directory {RootDir}";
        if (metricsFilter.Length != 0)
        {
            commentHeader = $"{commentHeader} (filtered using regular expression: {GoText.Quote(metricsFilter)})";
        }
        if (!_promWriterPool.TryTake(out ReusableWriter? promWriter))
        {
            promWriter = new ReusableWriter();
        }
        var stream = new ResponseStream(w);
        GoError? err = promWriter.Write(stream, new ExportOptions { CommentHeader = commentHeader, MetricsWritten = metricsWritten }, snapshotsToOptions, out long written);
        _promWriterPool.Add(promWriter);
        if (err is not null)
        {
            // A started response already sent 200; the client went away.
            return written == 0 ? new HttpResult(503, err.Message) : HttpResult.OK;
        }
        if (lastSize < metricsWritten.Count)
        {
            Interlocked.CompareExchange(ref _lastMetricsWrittenSize, (uint)metricsWritten.Count, lastSize);
        }
        return HttpResult.OK;
    }

    // Go: regexp.Compile, for the RE2 syntax that .NET reads the same way.
    private static Regex? CompileRegexp(string expr)
    {
        try
        {
            return new Regex(expr.Replace("(?P<", "(?<", StringComparison.Ordinal), RegexOptions.CultureInvariant);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    // Go: serveIndex.
    internal HttpResult ServeIndex(GoHttpResponseWriter w, GoHttpRequest req)
    {
        if (req.Path != "/")
        {
            if (req.Path.StartsWith("/metrics?", StringComparison.Ordinal))
            {
                // Prometheus escapes "?" in a metrics_path, so query
                // parameters arrive in the path: undo that.
                req.RawQuery = req.Path["/metrics?".Length..];
                req.Path = "/metrics";
                return ServeMetrics(w, req);
            }
            return new HttpResult(404, "path not found");
        }
        w.WriteString("<html><head><title>runsc metrics</title></head><body>");
        w.WriteString("<p>You have reached the runsc metrics server page!</p>");
        w.WriteString("<p>To see actual metric data, head over to <a href=\"/metrics\">/metrics</a>.</p>");
        w.WriteString("</body></html>");
        return HttpResult.OK;
    }

    // Go: serveHealthCheck.
    internal HttpResult ServeHealthCheck(GoHttpResponseWriter w, GoHttpRequest req)
    {
        lock (_mu)
        {
            if (_shuttingDown)
            {
                return new HttpResult(503, "server is shutting down");
            }
            if (req.ParseForm(out Dictionary<string, List<string>> form) is { } err)
            {
                return new HttpResult(400, err.Message);
            }
            string rootDir = form.TryGetValue("root", out List<string>? v) ? v[0] : "";
            if (rootDir != RootDir)
            {
                return new HttpResult(400, $"this metric server is configured to serve root directory: {RootDir}");
            }
            w.WriteHeader(200);
            w.WriteString("runsc-metrics:OK");
            return HttpResult.OK;
        }
    }

    // Go: servePID.
    internal HttpResult ServePID(GoHttpResponseWriter w, GoHttpRequest req)
    {
        lock (_mu)
        {
            if (_shuttingDown)
            {
                return new HttpResult(503, "server is shutting down");
            }
            w.WriteString(Pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
            return HttpResult.OK;
        }
    }

    // Go: profileCPU and profileHeap. The port has no pprof profiles.
    internal HttpResult ServeProfile(GoHttpResponseWriter w, GoHttpRequest req)
    {
        lock (_mu)
        {
            if (_shuttingDown)
            {
                return new HttpResult(503, "server is shutting down already");
            }
        }
        return new HttpResult(501, "Go pprof profiles are not available in this port");
    }

    /// <summary>Wraps a handler with request logging and error replies (Go: logRequest).</summary>
    internal static Action<GoHttpResponseWriter, GoHttpRequest> LogRequest(Func<GoHttpResponseWriter, GoHttpRequest, HttpResult> f) => (w, req) =>
    {
        Log.Infof($"Request: {req.Method} {req.Path}");
        try
        {
            HttpResult result = f(w, req);
            if (result.Err is not null)
            {
                GoHttp.Error(w, result.Err, result.Code);
                Log.Warningf($"Request: {req.Method} {req.Path}: Failed with HTTP code {result.Code}: {result.Err}");
            }
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            Log.Warningf($"Request: {req.Method} {req.Path}: Panic:\n{e.Message}");
        }
        // Collect after every request to keep memory use flat, as Go does.
        GC.Collect();
    };

    // Go: verify, run by the background loop.
    private void Verify(CancellationToken ct)
    {
        try
        {
            RunscContainer.ListSandboxes(RootDir);
        }
        catch (Exception e) when (e is RunscException or IOException or UnauthorizedAccessException)
        {
            if (!AllowUnknownRoot)
            {
                Log.Warningf($"Cannot list sandboxes in root directory {RootDir}, it has likely gone away: {e.Message}. Server shutting down.");
                Shutdown(ct);
            }
            return;
        }
        lock (_mu)
        {
            RefreshSandboxesLocked();
        }
    }

    // Go: startVerifyLoop.
    internal void StartVerifyLoop(CancellationToken ct)
    {
        var t = new Thread(() =>
        {
            long next = DateTime.UtcNow.Ticks + VerifyLoopIntervalNs / 100;
            while (!ct.IsCancellationRequested)
            {
                if (ShutdownCh.Reader.TryRead(out _))
                {
                    Log.Infof($"Received interrupt signal, shutting down server.");
                    Shutdown(ct);
                    return;
                }
                if (DateTime.UtcNow.Ticks >= next)
                {
                    next += VerifyLoopIntervalNs / 100;
                    Verify(ct);
                    continue;
                }
                try
                {
                    ShutdownCh.Reader.WaitToReadAsync(ct).AsTask().Wait(TimeSpan.FromTicks(Math.Max(0, next - DateTime.UtcNow.Ticks)), ct);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        })
        { IsBackground = true, Name = "metricserver-verify" };
        t.Start();
    }

    /// <summary>os.Remove of a file.</summary>
    internal static Errno Remove(string path)
    {
        int r = Gvx.Interop.Posix.UnlinkPath(GoOs.CString(path));
        return r < 0 ? Gvx.Host.HostErrno.FromResult(r) : Errno.NOERRNO;
    }

    // Go: shutdown.
    internal void Shutdown(CancellationToken ct)
    {
        lock (_mu)
        {
            if (_shuttingDown)
            {
                return;
            }
            Log.Infof($"Server shutting down.");
            _shuttingDown = true;
            if (UdsPath.Length != 0)
            {
                if (Remove(UdsPath) is var e && e != Errno.NOERRNO)
                {
                    Log.Warningf($"Cannot remove UDS at {UdsPath}: remove {UdsPath}: {e.HostMessage()}");
                }
                else
                {
                    UdsPath = "";
                }
            }
            if (PidFile.Length != 0)
            {
                if (Remove(PidFile) is var e && e != Errno.NOERRNO)
                {
                    Log.Warningf($"Cannot remove PID file at {PidFile}: remove {PidFile}: {e.HostMessage()}");
                }
                else
                {
                    PidFile = "";
                }
            }
        }
        try
        {
            Srv.Shutdown(ct);
        }
        finally
        {
            ShutdownDone.Set();
        }
    }
}

/// <summary>A handler's outcome (Go: httpResult).</summary>
internal readonly record struct HttpResult(int Code, string? Err)
{
    public static readonly HttpResult OK = new(200, null);
}

/// <summary>A write-only stream over a response writer (Go: httpResponseWriter as an io.StringWriter).</summary>
internal sealed class ResponseStream(GoHttpResponseWriter w) : Stream
{
    public override bool CanRead => false;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override void Flush()
    {
    }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));

    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (w.Write(buffer) is { } err)
        {
            throw new IOException(err.Message);
        }
    }
}

/// <summary>The options of a metric server; Run runs it (Go: Server).</summary>
public sealed class Server
{
    /// <summary>The runsc configuration.</summary>
    public Config Config { get; set; } = null!;

    /// <summary>The prefix of every metric name, following Prometheus exporter convention.</summary>
    public string ExporterPrefix { get; set; } = "";

    /// <summary>If set, the server writes its PID here once it listens.</summary>
    public string PIDFile { get; set; } = "";

    /// <summary>Whether to expose the profiling endpoints.</summary>
    public bool ExposeProfileEndpoints { get; set; }

    /// <summary>Whether to keep running when the root directory is missing or unreadable.</summary>
    public bool AllowUnknownRoot { get; set; }

    /// <summary>Delivers a shutdown signal, as SIGTERM does (for tests that run the server in process).</summary>
    internal Action? Signal { get; private set; }

    /// <summary>
    /// Runs the metric server until a SIGINT, SIGTERM, or SIGQUIT shuts it
    /// down. Throws RunscException on failure (Go: Run).
    /// </summary>
    public void Run(CancellationToken outer = default)
    {
        using var ctx = CancellationTokenSource.CreateLinkedTokenSource(outer);
        try
        {
            RunIn(ctx);
        }
        finally
        {
            ctx.Cancel();
        }
    }

    private void RunIn(CancellationTokenSource ctx)
    {
        var m = new MetricServer
        {
            ExporterPrefix = ExporterPrefix,
            PidFile = PIDFile,
            ExposeProfileEndpoints = ExposeProfileEndpoints,
            AllowUnknownRoot = AllowUnknownRoot,
        };
        Config conf = Config;
        if (conf.MetricServer.Length == 0)
        {
            throw new RunscException("config does not specify the metric server address (--metric-server)");
        }
        try
        {
            RunscContainer.ListSandboxes(conf.RootDir);
        }
        catch (Exception e) when (e is RunscException or IOException or UnauthorizedAccessException)
        {
            if (!m.AllowUnknownRoot)
            {
                throw new RunscException($"invalid root directory {GoText.Quote(conf.RootDir)}: tried to list sandboxes within it and got: {e.Message}", e);
            }
            Log.Infof($"Root directory {GoText.Quote(conf.RootDir)}: tried to list sandboxes within it and got: {e.Message}. Continuing anyway, as this is expected with --allow-unknown-root.");
        }
        // Listing uses a glob, which hides permission errors: read the
        // directory too.
        if (ReadDirError(conf.RootDir) is { } rdErr)
        {
            if (!m.AllowUnknownRoot)
            {
                throw new RunscException($"invalid root directory {GoText.Quote(conf.RootDir)}: tried to list all entries within it and got: {rdErr}");
            }
            Log.Infof($"Root directory {GoText.Quote(conf.RootDir)}: tried to list all entries within it and got: {rdErr}. Continuing anyway, as this is expected with --allow-unknown-root.");
        }
        m.StartTime = GoTime.Now();
        m.RootDir = conf.RootDir;
        if (conf.MetricServer.Contains("%RUNTIME_ROOT%", StringComparison.Ordinal))
        {
            string newAddr = conf.MetricServer.Replace("%RUNTIME_ROOT%", m.RootDir, StringComparison.Ordinal);
            Log.Infof($"Metric server address replaced %RUNTIME_ROOT%: {GoText.Quote(conf.MetricServer)} -> {GoText.Quote(newAddr)}");
            conf.MetricServer = newAddr;
        }
        m.Address = conf.MetricServer;
        m.Pid = Environment.ProcessId;
        Signal = () => m.ShutdownCh.Writer.TryWrite(0);
        using PosixSignalRegistration sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, OnSignal);
        using PosixSignalRegistration sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, OnSignal);
        using PosixSignalRegistration sigquit = PosixSignalRegistration.Create(PosixSignal.SIGQUIT, OnSignal);

        bool removeUds = false;
        bool removePidFile = false;
        try
        {
            if (conf.MetricServer.StartsWith('/'))
            {
                if (m.Srv.Listen("unix", conf.MetricServer) is { } lerr)
                {
                    throw new RunscException($"cannot listen on unix domain socket {GoText.Quote(conf.MetricServer)}: {lerr.Message}");
                }
                if (GoOs.TryStat(conf.MetricServer, out _) is var se && se != Errno.NOERRNO)
                {
                    throw new RunscException($"cannot stat our own unix domain socket {GoText.Quote(conf.MetricServer)}: stat {conf.MetricServer}: {se.HostMessage()}");
                }
                // bind(2) fails on an existing path, so the socket is always ours.
                Log.Infof($"Bound on socket file {conf.MetricServer} which we own. As such, this socket file will be deleted on server shutdown.");
                m.UdsPath = conf.MetricServer;
                removeUds = true;
                Gvx.Interop.Posix.ChmodPath(GoOs.CString(m.UdsPath), 0x1FF /* 0777 */);
            }
            else
            {
                if (conf.MetricServer.StartsWith(':'))
                {
                    Log.Warningf($"Binding on all interfaces. This will allow anyone to list all containers on your machine!");
                }
                if (m.Srv.Listen("tcp", conf.MetricServer) is { } lerr)
                {
                    throw new RunscException($"cannot listen on TCP address {GoText.Quote(conf.MetricServer)}: {lerr.Message}");
                }
            }
            m.Srv.HandleFunc("/runsc-metrics/healthcheck", MetricServer.LogRequest(m.ServeHealthCheck));
            m.Srv.HandleFunc("/runsc-metrics/pid", MetricServer.LogRequest(m.ServePID));
            if (m.ExposeProfileEndpoints)
            {
                Log.Warningf($"Profiling HTTP endpoints are exposed; this should only be used for development!");
                m.Srv.HandleFunc("/runsc-metrics/profile-cpu", MetricServer.LogRequest(m.ServeProfile));
                m.Srv.HandleFunc("/runsc-metrics/profile-heap", MetricServer.LogRequest(m.ServeProfile));
            }
            m.Srv.HandleFunc("/metrics", MetricServer.LogRequest(m.ServeMetrics));
            m.Srv.HandleFunc("/", MetricServer.LogRequest(m.ServeIndex));
            m.Srv.ReadTimeoutNs = Gvx.Time.Duration.MinuteNs;
            m.Srv.WriteTimeoutNs = Gvx.Time.Duration.MinuteNs;
            if (m.PidFile.Length != 0)
            {
                try
                {
                    File.WriteAllText(m.PidFile, m.Pid.ToString(System.Globalization.CultureInfo.InvariantCulture));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    throw new RunscException($"cannot write PID to file {GoText.Quote(m.PidFile)}: {e.Message}", e);
                }
                removePidFile = true;
                Log.Infof($"Wrote PID {m.Pid} to file {m.PidFile}.");
            }
            string pidFile = m.PidFile;
            m.StartVerifyLoop(ctx.Token);
            GC.Collect();
            Log.Infof($"Server serving on {conf.MetricServer} for root directory {conf.RootDir}.");
            GoError serveErr = m.Srv.Serve();
            Log.Infof($"Server has stopped accepting requests.");
            if (ReferenceEquals(serveErr, GoHttp.ErrServerClosed))
            {
                // Serve returns before Shutdown finishes waiting for handlers.
                m.ShutdownDone.Wait();
                return;
            }
            throw new RunscException($"cannot serve on address {conf.MetricServer}: {serveErr.Message}");
        }
        finally
        {
            Signal = null;
            if (removePidFile)
            {
                MetricServer.Remove(PIDFile);
            }
            if (removeUds)
            {
                MetricServer.Remove(conf.MetricServer);
            }
        }

        void OnSignal(PosixSignalContext c)
        {
            c.Cancel = true;
            m.ShutdownCh.Writer.TryWrite(0);
        }
    }

    private static string? ReadDirError(string dir)
    {
        try
        {
            _ = Directory.GetFileSystemEntries(dir);
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return $"open {dir}: no such file or directory";
        }
        catch (UnauthorizedAccessException)
        {
            return $"open {dir}: permission denied";
        }
        catch (IOException e)
        {
            return $"open {dir}: {e.Message}";
        }
    }
}
