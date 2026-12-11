// Port of pkg/gvx/control_ops.go: system.ping, sandbox.inspect,
// sandbox.stats, proc.list, proc.signal, kernel.log, sandbox.events, and
// debug.log_level.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Vfs;
using Gvx.Waiter;
using GvxStream = Gvx.GvxControl.Stream;
using KernelLogRecordT = Gvx.Sentry.Kernel.KernelLogRecord;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using Linux = Gvx.Abi.Linux;
using NetStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    private const long NsPerMs = 1_000_000;

    // Go: handlePing.
    private void HandlePing(GvxStream stream)
    {
        Gvx.Time.GoTime started;
        string name;
        lock (_mu)
        {
            started = _startedAt;
            name = _cfg.Name.Length == 0 ? "gvx-default" : _cfg.Name;
        }
        stream.Reply(new PingResponse
        {
            Version = ControlProtocol.ProtocolVersion,
            SandboxID = name,
            State = SandboxStateString(),
            UptimeNanos = Gvx.Time.GoTime.Now().Sub(started),
            Capabilities = ControlCapabilities(),
        });
    }

    // Go: handleInspect.
    private void HandleInspect(GvxStream stream)
    {
        KernelT? k;
        MemoryFile? mf;
        NetStack? st;
        Config cfg;
        Gvx.Time.GoTime started;
        SecurityPosture posture;
        bool lockdownApplied;
        lock (_mu)
        {
            k = _activeKernel;
            mf = _runMemFile;
            st = _netStack;
            cfg = _cfg;
            started = _startedAt;
            posture = SecurityPosture();
            lockdownApplied = _lockdown.Applied;
        }

        ulong memUsed = 0;
        if (mf is not null)
        {
            mf.FlushCommitScan();
            _ = mf.UpdateUsage(null);
            memUsed = mf.Accounting().Total();
        }

        string eth0IP = "";
        uint eth0MTU = 0;
        if (st is not null && st.NICInfo().TryGetValue((Gvx.Tcpip.NICID)Gvx.Netbackend.Netbackend.Eth0NICID, out var info))
        {
            eth0MTU = info.MTU;
            foreach (var pa in info.ProtocolAddresses)
            {
                if (pa.AddressWithPrefix.Address.Len() == 4)
                {
                    eth0IP = pa.AddressWithPrefix.Address.ToString();
                    break;
                }
            }
        }

        long pidCount = 0;
        if (k is not null)
        {
            pidCount = k.TaskSet()!.Root.ThreadGroups().Count;
        }

        string arch = cfg.Architecture;
        if (arch.Length == 0)
        {
            arch = HostFiles.Goarch;
        }

        string autoPublishAddr = cfg.AutoPublishAddr;
        if (autoPublishAddr.Length == 0 && cfg.AutoPublishPorts)
        {
            autoPublishAddr = "127.0.0.1";
        }

        stream.Reply(new InspectResponse
        {
            ID = cfg.Name.Length == 0 ? "gvx-default" : cfg.Name,
            Name = cfg.Name,
            State = SandboxStateString(),
            Platform = posture.Platform,
            Architecture = arch,
            SyscallIsolation = posture.SyscallIsolation,
            LockdownApplied = lockdownApplied,
            NetworkMode = cfg.NetworkMode,
            Eth0IP = eth0IP,
            Eth0MTU = eth0MTU,
            Resources = SnapshotResources(k),
            MemoryUsedBytes = memUsed,
            Ports = ListPortRuleInfos(),
            DynamicBindAddrs = cfg.DynamicPortAddrs is null ? null : [.. cfg.DynamicPortAddrs],
            AutoPublishAddr = autoPublishAddr,
            Mounts = ListMountInfos(),
            ActiveExecSessions = ActiveExecCount(),
            PIDCount = pidCount,
            Capabilities = ControlCapabilities(),
            Extensions = CollectExtensions(stats: false),
            StartedAt = started.UTC(),
            UptimeNanos = Gvx.Time.GoTime.Now().Sub(started),
        });
    }

    // Go: sampleStats.
    private StatsSample SampleStats(KernelT? k)
    {
        MemoryFile? mf;
        NetStack? st;
        lock (_mu)
        {
            mf = _runMemFile;
            st = _netStack;
        }

        var sample = new StatsSample { Timestamp = Gvx.Time.GoTime.Now().UTC() };
        if (k is not null)
        {
            var cpuStats = k.CPUStats();
            CPUBandwidthStats bwStats = k.SandboxCPUBandwidthStats();
            sample.CPU = new CPUStatsSample
            {
                UserNanos = cpuStats.UserTime,
                SystemNanos = cpuStats.SysTime,
                Periods = bwStats.Periods,
                Throttled = bwStats.Throttled,
                ThrottledNanos = bwStats.ThrottledTime,
            };
            (long curPids, long maxPids) = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.RootPidsLimit(k);
            sample.PIDs = curPids > 0 ? curPids : k.TaskSet()!.Root.ThreadGroups().Count;
            sample.PIDsLimit = maxPids;

            foreach (Gvx.Sentry.Blockdev.Device dev in Gvx.Sentry.Blockdev.Blockdev.Of(k.VFS()).Devices())
            {
                if (dev.Stats is null)
                {
                    continue;
                }
                var snap = dev.Stats.Snapshot();
                (sample.BlockIO ??= []).Add(new BlockStatsSample
                {
                    Disk = dev.Name,
                    ReadOps = snap.ReadsCompleted,
                    WriteOps = snap.WritesCompleted,
                    ReadSectors = snap.SectorsRead,
                    WriteSectors = snap.SectorsWritten,
                });
            }
        }

        if (mf is not null)
        {
            mf.FlushCommitScan();
            _ = mf.UpdateUsage(null);
            (var memStats, ulong total) = mf.Accounting().Copy();
            sample.Memory = new MemoryStatsSample
            {
                TotalBytes = total,
                AnonBytes = memStats.Anonymous,
                FileBytes = memStats.PageCache + memStats.Mapped,
                TmpfsBytes = memStats.Tmpfs,
                LimitBytes = Volatile.Read(ref _liveMemoryLimit),
            };
        }

        if (st is not null)
        {
            var nics = st.NICInfo();
            var ids = nics.Keys.ToList();
            ids.Sort((a, b) => ((int)a).CompareTo((int)b));
            foreach (var id in ids)
            {
                var info = nics[id];
                (sample.Network ??= []).Add(new NetStatsSample
                {
                    Interface = info.Name,
                    RxBytes = info.Stats.Rx.Bytes.Value(),
                    TxBytes = info.Stats.Tx.Bytes.Value(),
                    RxPackets = info.Stats.Rx.Packets.Value(),
                    TxPackets = info.Stats.Tx.Packets.Value(),
                });
            }
        }
        sample.Extensions = CollectExtensions(stats: true);
        return sample;
    }

    // Go: handleStats.
    private void HandleStats(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        StatsRequest req = DecodeParams<StatsRequest>(raw);
        (KernelT k, _) = ActiveKernelChecked(ctx);
        if (!req.Stream)
        {
            stream.Reply(SampleStats(k));
            return;
        }
        long interval = 1_000_000_000;
        if (req.IntervalMS > 0)
        {
            interval = Math.Max(req.IntervalMS * NsPerMs, 100 * NsPerMs);
        }
        stream.SendResponse(SampleStats(k));
        long next = Environment.TickCount64 + (interval / NsPerMs);
        while (true)
        {
            long wait = Math.Max(next - Environment.TickCount64, 0);
            if (WaitRunDoneOrCtx(ctx, wait))
            {
                TryCloseEvents(stream);
                return;
            }
            next += interval / NsPerMs;
            try
            {
                stream.SendEvent(ctx, "stats", SampleStats(k));
            }
            catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
            {
                return;
            }
        }
    }

    // Waits up to timeoutMs. Returns true when ctx ends or the run is done.
    private bool WaitRunDoneOrCtx(CancellationToken ctx, long timeoutMs)
    {
        try
        {
            return _runDone.Task.Wait((int)Math.Min(timeoutMs, int.MaxValue), ctx) || ctx.IsCancellationRequested;
        }
        catch (OperationCanceledException)
        {
            return true;
        }
    }

    private static void TryCloseEvents(GvxStream stream)
    {
        try
        {
            stream.CloseEvents();
        }
        catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException)
        {
        }
    }

    // Go: handleProcList.
    private void HandleProcList(CancellationToken ctx, GvxStream stream)
    {
        (KernelT k, _) = ActiveKernelChecked(ctx);
        IContext sctx = k.SupervisorContext();
        (VirtualDentry root, MountNamespace mntns) = GuestRootChecked(sctx, k);
        try
        {
            IContext sctxWithRoot = WithGuestVFS(sctx, root, mntns);
            Credentials rootCreds = Credentials.NewRootCredentials(k.RootUserNamespace()!);
            VirtualFilesystem vfsObj = k.VFS();

            PIDNamespace pidns = k.TaskSet()!.Root;
            List<ThreadGroup> tgs = pidns.ThreadGroups();
            var procs = new List<ProcessInfo>(tgs.Count);
            foreach (ThreadGroup tg in tgs)
            {
                ThreadID pid = pidns.IDOfThreadGroup(tg);
                if (pid.Value <= 0)
                {
                    continue;
                }
                KTask? leader = tg.Leader();
                if (leader is null)
                {
                    continue;
                }
                int ppid = 0;
                if (leader.Parent() is { } parent)
                {
                    ppid = pidns.IDOfThreadGroup(parent.ThreadGroup()).Value;
                }
                int pgid = 0, sid = 0;
                if (tg.ProcessGroup() is { } pg)
                {
                    pgid = pidns.IDOfProcessGroup(pg).Value;
                    if (pg.Session() is { } sess)
                    {
                        sid = pidns.IDOfSession(sess).Value;
                    }
                }
                Credentials? creds = leader.Credentials();
                uint uid = 0, gid = 0;
                if (creds is not null)
                {
                    uid = creds.EffectiveKUID.Value;
                    gid = creds.EffectiveKGID.Value;
                }
                MemoryManager? tmm = null;
                leader.WithMuLocked(t => tmm = t.MemoryManager());
                ulong rss = tmm?.ResidentSetSize() ?? 0;
                var cpuStats = tg.CPUStats();
                List<string>? cmdline = null;
                byte[]? rawCmd = null;
                try
                {
                    rawCmd = GvxSdk.ReadGuestFile(sctxWithRoot, vfsObj, rootCreds, root, $"/proc/{pid.Value}/cmdline", 4096);
                }
                catch (GvxException)
                {
                }
                if (rawCmd is { Length: > 0 })
                {
                    int end = rawCmd.Length;
                    while (end > 0 && rawCmd[end - 1] == 0)
                    {
                        end--;
                    }
                    cmdline = [];
                    int start = 0;
                    for (int i = 0; i <= end; i++)
                    {
                        if (i == end || rawCmd[i] == 0)
                        {
                            cmdline.Add(Encoding.UTF8.GetString(rawCmd, start, i - start));
                            start = i + 1;
                        }
                    }
                }
                procs.Add(new ProcessInfo
                {
                    PID = pid.Value,
                    PPID = ppid,
                    PGID = pgid,
                    SID = sid,
                    UID = uid,
                    GID = gid,
                    State = leader.StateStatus(),
                    Threads = tg.Count(),
                    CPUNanos = cpuStats.UserTime + cpuStats.SysTime,
                    RSSBytes = rss,
                    Comm = leader.Name(),
                    Cmdline = cmdline,
                });
            }
            // slices.SortFunc is not stable, but PIDs are distinct.
            procs.Sort((a, b) => a.PID.CompareTo(b.PID));
            stream.Reply(new ProcListResponse { Processes = procs });
        }
        finally
        {
            root.DecRef(sctx);
            mntns.DecRef(sctx);
        }
    }

    // Go: handleProcSignal.
    private void HandleProcSignal(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        ProcSignalRequest req = DecodeParams<ProcSignalRequest>(raw);
        string sigName = req.Signal.Length == 0 ? "SIGKILL" : req.Signal;
        if (!GvxSdk.TryParseLinuxSignal(sigName, out long sig, out string? perr))
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, perr!);
        }
        (KernelT k, ThreadGroup initTG) = ActiveKernelChecked(ctx);

        if (req.All)
        {
            if (sig == Linux.SIGKILL)
            {
                UnpauseForShutdown(k, ActiveWatchdog());
            }
            PIDNamespace pidns = k.TaskSet()!.Root;
            long count = 0;
            foreach (ThreadGroup tg in pidns.ThreadGroups())
            {
                if (k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)sig }) == Errno.NOERRNO)
                {
                    count++;
                }
            }
            EmitEvent("proc", "signal", new Dictionary<string, string> { ["signal"] = sigName, ["all"] = "true", ["count"] = GvxSdk.Itoa(count) });
            stream.Reply(new Dictionary<string, object?> { ["signal"] = sigName, ["signaled"] = (double)count });
            return;
        }

        ThreadGroup targetTG = initTG;
        int targetPID = req.PID == 0 ? 1 : req.PID;
        if (targetPID != 1)
        {
            KTask t = k.TaskSet()!.Root.TaskWithID(new ThreadID(targetPID))
                ?? throw ControlErrors.New(ErrorCode.NotFound, $"guest PID {targetPID} not found");
            targetTG = t.ThreadGroup();
        }
        else if (sig == Linux.SIGKILL)
        {
            UnpauseForShutdown(k, ActiveWatchdog());
        }

        Errno err = k.SendExternalSignalThreadGroup(targetTG, new SignalInfo { Signo = (int)sig });
        if (err != Errno.NOERRNO)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"send {sigName} to pid {targetPID}: {err.Message()}");
        }
        EmitEvent("proc", "signal", new Dictionary<string, string> { ["signal"] = sigName, ["pid"] = GvxSdk.Itoa(targetPID) });
        stream.Reply(new Dictionary<string, object?> { ["signal"] = sigName, ["pid"] = (double)targetPID });
    }

    private Gvx.Sentry.Watchdog? ActiveWatchdog()
    {
        lock (_mu)
        {
            return _activeWatchdog;
        }
    }

    // Go: toControlLogRecord.
    private static Gvx.GvxControl.KernelLogRecord ToControlLogRecord(KernelLogRecordT r) => new()
    {
        Seq = r.Seq,
        Level = r.Level,
        USec = r.Time / 1000,
        Text = Encoding.UTF8.GetString(r.Text),
    };

    // Go: handleKernelLog.
    private void HandleKernelLog(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        KernelLogRequest req = DecodeParams<KernelLogRequest>(raw);
        if (req.Clear && !ControlCapabilities().Contains(Cap.KernelLogClear))
        {
            throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "clearing the kernel log is disabled by sandbox policy");
        }
        (KernelT k, _) = ActiveKernelChecked(ctx);
        KernelLog kl = k.KernelLog();
        ulong first = Math.Max(kl.FirstSeq(), kl.ClearSeq());
        ulong next = kl.NextSeq();
        List<Gvx.GvxControl.KernelLogRecord>? records = null;
        for (ulong seq = first; seq < next; seq++)
        {
            if (!kl.Lookup(seq, out KernelLogRecordT rec) || rec.Seq >= next)
            {
                break;
            }
            if (rec.Seq > seq)
            {
                seq = rec.Seq;
            }
            if (req.MaxLevel > 0 && rec.Level > req.MaxLevel - 1)
            {
                continue;
            }
            (records ??= []).Add(ToControlLogRecord(rec));
        }
        if (req.Tail > 0 && records is not null && records.Count > req.Tail)
        {
            records = records[(records.Count - (int)req.Tail)..];
        }
        if (req.Clear)
        {
            kl.Clear();
        }
        if (!req.Follow)
        {
            stream.Reply(new KernelLogResponse { Records = records });
            return;
        }

        stream.SendResponse(new KernelLogResponse { Records = records });
        ulong cursor = next;
        Entry waitEntry = Entry.NewChannelEntry(EventMask.ReadableEvents, out Gvx.Sync.Notification notify);
        Errno rerr = kl.EventRegister(waitEntry);
        if (rerr != Errno.NOERRNO)
        {
            throw new GvxException(rerr.Message());
        }
        try
        {
            while (true)
            {
                ulong curNext = kl.NextSeq();
                ulong curFirst = Math.Max(kl.FirstSeq(), kl.ClearSeq());
                if (cursor < curFirst)
                {
                    cursor = curFirst;
                }
                while (cursor < curNext)
                {
                    if (!kl.Lookup(cursor, out KernelLogRecordT rec) || rec.Seq >= curNext)
                    {
                        cursor = curNext;
                        break;
                    }
                    cursor = rec.Seq + 1;
                    if (req.MaxLevel > 0 && rec.Level > req.MaxLevel - 1)
                    {
                        continue;
                    }
                    try
                    {
                        stream.SendEvent(ctx, "log", ToControlLogRecord(rec));
                    }
                    catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
                    {
                        return;
                    }
                }
                while (!notify.Receive(50))
                {
                    if (ctx.IsCancellationRequested || _runDone.Task.IsCompleted)
                    {
                        TryCloseEvents(stream);
                        return;
                    }
                }
            }
        }
        finally
        {
            kl.EventUnregister(waitEntry);
        }
    }

    // Go: handleEvents.
    private void HandleEvents(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        EventsRequest req = DecodeParams<EventsRequest>(raw);
        (var ch, Action unsub) = SubscribeEvents();
        try
        {
            stream.SendResponse(new Dictionary<string, object?> { ["subscribed"] = true });
            while (true)
            {
                if (!ch.TryRead(out SandboxEvent? ev))
                {
                    Task<bool> wr = ch.WaitToReadAsync(ctx).AsTask();
                    System.Threading.Tasks.Task.WaitAny(wr, _runDone.Task);
                    if (!wr.IsCompletedSuccessfully || !wr.Result)
                    {
                        TryCloseEvents(stream);
                        return;
                    }
                    continue;
                }
                if (!GvxSdk.MatchesEventFilters(ev, req.Filters))
                {
                    continue;
                }
                try
                {
                    stream.SendEvent(ctx, "event", ev);
                }
                catch (Exception e) when (e is Gvx.Runsc.RunscException or IOException or OperationCanceledException)
                {
                    return;
                }
            }
        }
        finally
        {
            unsub();
        }
    }

    // Go: handleDebugLogLevel.
    private void HandleDebugLogLevel(GvxStream stream, byte[]? raw)
    {
        DebugLogLevelRequest req = DecodeParams<DebugLogLevelRequest>(raw);
        string lower = GoText.TrimSpace(req.Level).ToLowerInvariant();
        LogLevel level = lower switch
        {
            "warning" or "warn" => LogLevel.Warning,
            "info" => LogLevel.Info,
            "debug" => LogLevel.Debug,
            _ => throw ControlErrors.New(ErrorCode.InvalidArgument, $"unsupported log level {GoText.Quote(req.Level)} (want warning, info, or debug)"),
        };
        Log.SetLevel(level);
        EmitEvent("debug", "log_level", new Dictionary<string, string> { ["level"] = lower });
        stream.Reply(new Dictionary<string, object?> { ["level"] = lower });
    }
}

public static partial class GvxSdk
{
    /// <summary>
    /// Reports whether ev matches every filter key (Go: matchesEventFilters).
    /// Values of one key are OR'd; distinct keys are AND'd.
    /// </summary>
    internal static bool MatchesEventFilters(SandboxEvent ev, List<string>? filters)
    {
        if (filters is null || filters.Count == 0)
        {
            return true;
        }
        var groups = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (string raw in filters)
        {
            string trimmed = GoText.TrimSpace(raw);
            if (trimmed.Length == 0)
            {
                continue;
            }
            int eq = trimmed.IndexOf('=');
            if (eq < 0)
            {
                Group(groups, "type").Add(trimmed);
                continue;
            }
            string key = GoText.TrimSpace(trimmed[..eq]).ToLowerInvariant();
            if (key.Length == 0)
            {
                return false;
            }
            Group(groups, key).Add(GoText.TrimSpace(trimmed[(eq + 1)..]));
        }
        foreach ((string key, List<string> vals) in groups)
        {
            string? actual;
            bool exists;
            switch (key)
            {
                case "type":
                    (actual, exists) = (ev.Type, true);
                    break;
                case "action":
                    (actual, exists) = (ev.Action, true);
                    break;
                default:
                    actual = null;
                    exists = ev.Attributes is not null && ev.Attributes.TryGetValue(key, out actual);
                    break;
            }
            if (!exists || !vals.Contains(actual!))
            {
                return false;
            }
        }
        return true;

        static List<string> Group(Dictionary<string, List<string>> g, string k)
        {
            if (!g.TryGetValue(k, out List<string>? l))
            {
                l = [];
                g[k] = l;
            }
            return l;
        }
    }
}
