// Port of pkg/gvx/control_lifecycle.go: Pause, Unpause, lifecycle.stop,
// resource.update, the resource snapshot, and the signal name parser.
// lifecycle.checkpoint and lifecycle.checkpoint_stream are in
// ControlServer.cs and Checkpoint.cs.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.GvxControl;
using Gvx.Netbackend;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using GvxStream = Gvx.GvxControl.Stream;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using Linux = Gvx.Abi.Linux;
using TuningKeys = Gvx.Tuning.Tuning;
using TuningValues = Gvx.Tuning.Values;
using WatchdogT = Gvx.Sentry.Watchdog;

namespace Gvx.Sdk;

public sealed partial class Sandbox
{
    // Go: saveQuiescersLocked. _mu must be held.
    private List<(Action Quiesce, Action Resume)> SaveQuiescersLocked()
    {
        var out_ = new List<(Action, Action)>();
        if (_natForwarder is { } nf)
        {
            out_.Add((nf.QuiesceForSave, () => _ = nf.ResumeAfterSave()));
        }
        if (_portForwarder is { } pf)
        {
            out_.Add((pf.QuiesceForSave, () => _ = pf.ResumeAfterSave()));
        }
        if (_packetLink is { } pl)
        {
            out_.Add((pl.QuiesceForSave, () => _ = pl.ResumeAfterSave()));
        }
        if (_wgEndpoint is { } wg)
        {
            out_.Add((wg.QuiesceForSave, () => _ = wg.ResumeAfterSave()));
        }
        return out_;
    }

    /// <summary>
    /// Pauses every guest task and optionally quiesces host network traffic
    /// (Go: Pause).
    /// </summary>
    public void Pause(CancellationToken ct, bool quiesceNet)
    {
        lock (_mu)
        {
            if (_closing || _closed)
            {
                throw GvxSdk.ErrSandboxClosing;
            }
        }
        // Wait for kernel startup before taking _opMu, as Go does.
        _ = ActiveKernelChecked(ct);

        _opMu.Lock();
        try
        {
            lock (_ckptMu)
            {
                (KernelT k, _) = ActiveKernelNowChecked();
                WatchdogT? dog;
                List<(Action Quiesce, Action Resume)> quiescers;
                lock (_mu)
                {
                    if (_closing || _closed)
                    {
                        throw GvxSdk.ErrSandboxClosing;
                    }
                    if (_userPaused)
                    {
                        throw ControlErrors.New(ErrorCode.AlreadyPaused, "sandbox is already paused");
                    }
                    dog = _activeWatchdog;
                    quiescers = SaveQuiescersLocked();
                }
                dog?.Stop();
                k.Pause();
                if (quiesceNet)
                {
                    foreach ((Action q, _) in quiescers)
                    {
                        q();
                    }
                }
                lock (_mu)
                {
                    _userPaused = true;
                    _userPauseQuiesced = quiesceNet;
                }
                EmitEvent("lifecycle", "pause", new Dictionary<string, string> { ["quiesce_net"] = quiesceNet ? "true" : "false" });
            }
        }
        finally
        {
            _opMu.Unlock();
        }
    }

    /// <summary>Resumes a sandbox that Pause paused (Go: Unpause).</summary>
    public void Unpause(CancellationToken ct)
    {
        _ = ActiveKernelChecked(ct);
        _opMu.Lock();
        try
        {
            lock (_ckptMu)
            {
                (KernelT k, _) = ActiveKernelNowChecked();
                WatchdogT? dog;
                bool wasQuiesced;
                List<(Action Quiesce, Action Resume)> quiescers;
                lock (_mu)
                {
                    if (!_userPaused)
                    {
                        throw ControlErrors.New(ErrorCode.NotPaused, "sandbox is not paused");
                    }
                    dog = _activeWatchdog;
                    wasQuiesced = _userPauseQuiesced;
                    quiescers = SaveQuiescersLocked();
                    _userPaused = false;
                    _userPauseQuiesced = false;
                }
                if (wasQuiesced)
                {
                    foreach ((_, Action r) in quiescers)
                    {
                        r();
                    }
                }
                dog?.Start();
                k.Unpause();
                EmitEvent("lifecycle", "unpause", null);
            }
        }
        finally
        {
            _opMu.Unlock();
        }
    }

    // Go: handlePause.
    private void HandlePause(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        PauseRequest req = DecodeParams<PauseRequest>(raw);
        bool quiesce = req.QuiesceNet ?? true;
        try
        {
            Pause(ctx, quiesce);
        }
        catch (Exception e) when (e is GvxException or Gvx.Runsc.RunscException)
        {
            throw MapControlErr(e);
        }
        stream.Reply(new Dictionary<string, object?> { ["state"] = "paused" });
    }

    // Go: handleUnpause.
    private void HandleUnpause(CancellationToken ctx, GvxStream stream)
    {
        try
        {
            Unpause(ctx);
        }
        catch (Exception e) when (e is GvxException or Gvx.Runsc.RunscException)
        {
            throw MapControlErr(e);
        }
        stream.Reply(new Dictionary<string, object?> { ["state"] = "running" });
    }

    // Go: handleStop.
    private void HandleStop(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        StopRequest req = DecodeParams<StopRequest>(raw);
        string sigName = req.Signal.Length == 0 ? "SIGTERM" : req.Signal;
        if (!GvxSdk.TryParseLinuxSignal(sigName, out long sig, out string? perr))
        {
            throw ControlErrors.New(ErrorCode.InvalidArgument, perr!);
        }
        long timeoutMs = 10_000;
        if (req.TimeoutMS is { } t)
        {
            if (t < 0)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, "stop timeout_ms must be non-negative");
            }
            timeoutMs = t;
        }

        (KernelT k, ThreadGroup tg) = ActiveKernelChecked(ctx);
        WatchdogT? dog = ActiveWatchdog();

        // Unpause first so PID 1 can receive and handle the stop signal.
        UnpauseForShutdown(k, dog);

        Errno err = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)sig });
        if (err != Errno.NOERRNO)
        {
            throw ControlErrors.New(ErrorCode.Internal, $"deliver {sigName}: {err.Message()}");
        }
        EmitEvent("lifecycle", "stop", new Dictionary<string, string> { ["signal"] = sigName });

        if (sig == Linux.SIGKILL)
        {
            stream.Reply(new StopResponse { Signaled = sigName, Killed = true });
            return;
        }
        if (timeoutMs == 0)
        {
            _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
            stream.Reply(new StopResponse { Signaled = sigName, Killed = true });
            return;
        }
        bool done;
        try
        {
            done = _runDone.Task.Wait(TimeSpan.FromMilliseconds(timeoutMs), ctx);
        }
        catch (OperationCanceledException)
        {
            throw CtxErr();
        }
        if (done)
        {
            stream.Reply(new StopResponse { Signaled = sigName, Killed = false });
            return;
        }
        _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
        stream.Reply(new StopResponse { Signaled = sigName, Killed = true });
    }

    // Go: handleResourceUpdate.
    private void HandleResourceUpdate(CancellationToken ctx, GvxStream stream, byte[]? raw)
    {
        ResourceUpdateRequest req = DecodeParams<ResourceUpdateRequest>(raw);
        stream.Reply(UpdateResources(ctx, req));
    }

    // Go: updateResources.
    private ResourceSnapshot UpdateResources(CancellationToken ctx, ResourceUpdateRequest req)
    {
        (KernelT k, _) = ActiveKernelChecked(ctx);
        bool updateQoS = req.NetTXBPS is not null || req.NetRXBPS is not null;
        if (updateQoS)
        {
            _opMu.RLock();
        }
        try
        {
            if (updateQoS)
            {
                (k, _) = ActiveKernelNowChecked();
            }
            lock (_resourceMu)
            {
                ApplyResourceUpdate(k, req, updateQoS);
                return SnapshotResources(k);
            }
        }
        finally
        {
            if (updateQoS)
            {
                _opMu.RUnlock();
            }
        }
    }

    // Go: applyResourceUpdate. It needs _resourceMu and, for QoS, a read lock on _opMu.
    private void ApplyResourceUpdate(KernelT k, ResourceUpdateRequest req, bool updateQoS)
    {
        List<string> caps = ControlCapabilities();
        bool HasCap(string c) => caps.Contains(c);
        long numCPU = Environment.ProcessorCount;

        // Validate all requested fields before mutating any state.
        if (req.MemoryBytes is { } mReq)
        {
            if (!HasCap(Cap.ResourceMemory))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "memory updates are disabled by policy");
            }
            if (mReq < 0 || (mReq > 0 && mReq < GvxSdk.MinMemoryLimit))
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"memory limit {mReq} is invalid (want 0 or >= {GvxSdk.MinMemoryLimit})");
            }
            if (mReq > 0 && !req.ForceMemory)
            {
                MemoryFile? mf;
                lock (_mu)
                {
                    mf = _runMemFile;
                }
                if (mf is not null)
                {
                    mf.FlushCommitScan();
                    _ = mf.UpdateUsage(null);
                    ulong used = mf.Accounting().Total();
                    if ((ulong)mReq < used)
                    {
                        throw ControlErrors.New(ErrorCode.LimitExceeded, $"requested memory limit {mReq} bytes is below current usage {used} bytes (pass --force-memory to allow immediate OOM)");
                    }
                }
            }
        }
        if (req.CPUMillis is not null || req.CPUQuotaUSec is not null || req.CPUPeriodUSec is not null)
        {
            if (!HasCap(Cap.ResourceCPU))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "CPU updates are disabled by policy");
            }
            if (req.CPUMillis is not null && (req.CPUQuotaUSec is not null || req.CPUPeriodUSec is not null))
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, "specify either --cpus or --cpu-quota/--cpu-period, not both");
            }
            if (req.CPUMillis is { } q)
            {
                if (q < 0 || q > numCPU * 1000)
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"CPU quota {q} exceeds host range [0, {numCPU * 1000}]");
                }
            }
            else
            {
                long period = req.CPUPeriodUSec ?? 100000;
                if (period < 1000 || period > 1000000)
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"cpu period {period} us out of range [1000, 1000000]");
                }
                if (req.CPUQuotaUSec is { } cq && cq > 0 && cq < 1000)
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"cpu quota {cq} us must be <= 0 (unlimited) or >= 1000");
                }
            }
        }
        if (req.PidsLimit is { } pl)
        {
            if (!HasCap(Cap.ResourcePids))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "pids limit updates are disabled by policy");
            }
            const long maxPidsLimit = 4 * 1024 * 1024;
            if (pl < 0 || pl > maxPidsLimit)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"pids limit {pl} out of range [0, {maxPidsLimit}]");
            }
        }
        if (updateQoS && _bandwidth is null)
        {
            throw ControlErrors.New(ErrorCode.Unsupported, "NAT bandwidth shaping is unavailable for this sandbox");
        }
        if (req.IsolateLAN is not null || updateQoS)
        {
            if (!HasCap(Cap.ResourceNetwork))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "network policy updates are disabled by policy");
            }
            if (req.IsolateLAN is not null && _natForwarder is null)
            {
                throw ControlErrors.New(ErrorCode.Unsupported, "--isolate-lan requires -net=nat");
            }
        }
        BandwidthRates rates = default;
        if (updateQoS)
        {
            rates = _bandwidth!.Rates();
            if (req.NetTXBPS is { } tx)
            {
                rates.TXBPS = tx;
            }
            if (req.NetRXBPS is { } rx)
            {
                rates.RXBPS = rx;
            }
            if (rates.Validate() is { } verr)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, verr.Message);
            }
        }

        TuningValues parsedTuning = default;
        if (req.Tuning is { Count: > 0 })
        {
            if (!HasCap(Cap.ResourceTuning))
            {
                throw ControlErrors.New(ErrorCode.ForbiddenByPolicy, "tuning updates are disabled by policy");
            }
            lock (_mu)
            {
                parsedTuning = _cfg.Tuning;
            }
            // Go ranges over the map in random order; the port walks it in
            // key order, one of Go's outcomes.
            foreach (string kName in req.Tuning.Keys.Order(StringComparer.Ordinal))
            {
                string rawVal = req.Tuning[kName];
                if (!TuningKeys.IsMutable(kName))
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"tunable {GoText.Quote(kName)} cannot be changed at runtime");
                }
                try
                {
                    parsedTuning = parsedTuning.Set(kName, rawVal);
                }
                catch (Gvx.Tuning.TuningException e)
                {
                    throw ControlErrors.New(ErrorCode.InvalidArgument, $"tunable {kName}={rawVal}: {e.Message}");
                }
            }
        }

        // Apply validated updates.
        var attrs = new Dictionary<string, string>();
        if (req.MemoryBytes is { } m)
        {
            ulong hostRAM = GvxSdk.HostMemory().Bytes;
            TuningValues curTune;
            lock (_mu)
            {
                _cfg.Resources.MemoryBytes = m;
                curTune = _cfg.Tuning;
            }
            Volatile.Write(ref _liveMemoryBytes, m);
            (ulong limit, long interval) = GvxSdk.EffectiveMemoryLimit(m, hostRAM, curTune);
            Volatile.Write(ref _liveMemoryLimit, limit);
            Volatile.Write(ref _liveMemoryIntNS, interval);
            k.SetReportedMemory(m > 0 ? GvxSdk.ReportedMemory(m, hostRAM) : 0);
            _liveMemoryWake.Notify();
            attrs["memory_bytes"] = GvxSdk.Itoa(m);
        }

        if (req.CPUMillis is { } cpuMillis)
        {
            lock (_mu)
            {
                _cfg.Resources.CPUMillis = cpuMillis;
            }
            if (cpuMillis == 0)
            {
                k.SetSandboxCPULimit(-1, 100 * NsPerMs);
            }
            else
            {
                long quota = Math.Max(cpuMillis * 100 * 1000, NsPerMs);
                k.SetSandboxCPULimit(quota, 100 * NsPerMs);
            }
            attrs["cpu_millis"] = GvxSdk.Itoa(cpuMillis);
        }
        else if (req.CPUQuotaUSec is not null || req.CPUPeriodUSec is not null)
        {
            bool limited = k.SandboxCPULimit(out long curQuota, out long curPeriod);
            long period = curPeriod;
            if (period <= 0)
            {
                period = 100 * NsPerMs;
            }
            if (req.CPUPeriodUSec is { } pus)
            {
                period = pus * 1000;
            }
            long quota = limited ? curQuota : -1;
            if (req.CPUQuotaUSec is { } qus)
            {
                quota = qus <= 0 ? -1 : qus * 1000;
            }
            k.SetSandboxCPULimit(quota, period);
            long millis = 0;
            if (quota > 0 && period > 0)
            {
                millis = quota * 1000 / period;
            }
            lock (_mu)
            {
                _cfg.Resources.CPUMillis = millis;
            }
            attrs["cpu_quota_us"] = GvxSdk.Itoa(quota / 1000);
            attrs["cpu_period_us"] = GvxSdk.Itoa(period / 1000);
        }

        if (req.PidsLimit is { } pids)
        {
            if (Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.SetRootPidsMax(k, pids) is { } perr)
            {
                throw ControlErrors.New(ErrorCode.InvalidArgument, $"set pids limit: {perr.Message}");
            }
            lock (_mu)
            {
                _cfg.Resources.PidsLimit = pids;
            }
            attrs["pids_limit"] = GvxSdk.Itoa(pids);
        }

        if (req.IsolateLAN is { } iso && _natForwarder is not null)
        {
            _natForwarder.SetIsolateLAN(iso);
            lock (_mu)
            {
                _cfg.IsolateLAN = iso;
            }
            attrs["isolate_lan"] = iso ? "true" : "false";
        }

        if (req.Tuning is { Count: > 0 })
        {
            lock (_mu)
            {
                _cfg.Tuning = parsedTuning;
            }
            if (_natForwarder is not null)
            {
                _natForwarder.SetDialTimeout(parsedTuning.Duration(TuningKeys.NATDialTimeout));
                _natForwarder.SetUDPIdleTimeout(parsedTuning.Duration(TuningKeys.UDPIdleTimeout));
                _natForwarder.SetDNSTimeouts(parsedTuning.Duration(TuningKeys.DNSTimeout), parsedTuning.Duration(TuningKeys.DNSUpstreamTimeout));
            }
            if (_portForwarder is not null)
            {
                _portForwarder.SetUDPIdleTimeout(parsedTuning.Duration(TuningKeys.UDPIdleTimeout));
                _portForwarder.SetGuestDialWindow(parsedTuning.Duration(TuningKeys.ForwardGuestDialWindow));
                _portForwarder.SetDynamicPollInterval(parsedTuning.Duration(TuningKeys.ForwardDynamicPollInterval));
            }
            ulong hostRAM = GvxSdk.HostMemory().Bytes;
            (_, long interval) = GvxSdk.EffectiveMemoryLimit(Volatile.Read(ref _liveMemoryBytes), hostRAM, parsedTuning);
            Volatile.Write(ref _liveMemoryIntNS, interval);
            _liveMemoryWake.Notify();
            attrs["tuning_keys"] = GvxSdk.Itoa(req.Tuning.Count);
        }
        if (updateQoS)
        {
            SetNATBandwidth(rates);
            if (req.NetTXBPS is not null)
            {
                attrs["net_tx_bps"] = rates.TXBPS.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            if (req.NetRXBPS is not null)
            {
                attrs["net_rx_bps"] = rates.RXBPS.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
        }

        EmitEvent("resource", "update", attrs);
    }

    // Go: snapshotResources.
    private ResourceSnapshot SnapshotResources(KernelT? k)
    {
        Resources res;
        bool isolateLAN;
        TuningValues curTune;
        lock (_mu)
        {
            res = _cfg.Resources;
            isolateLAN = _cfg.IsolateLAN;
            curTune = _cfg.Tuning;
        }
        if (_natForwarder is not null)
        {
            isolateLAN = _natForwarder.IsolateLAN();
        }
        BandwidthRates rates = _bandwidth?.Rates() ?? default;
        long quotaUS = 0, periodUS = 0;
        long pidsLimit = res.PidsLimit;
        if (k is not null)
        {
            if (k.SandboxCPULimit(out long q, out long p))
            {
                quotaUS = q / 1000;
                periodUS = p / 1000;
            }
            (_, long pMax) = Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.RootPidsLimit(k);
            if (pMax > 0)
            {
                pidsLimit = pMax;
            }
        }
        long guestCPU = k is not null ? (long)k.ApplicationCores() : GvxSdk.GuestCPUs(res.CPUMillis, Environment.ProcessorCount);
        var overrides = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (Gvx.Tuning.Entry entry in TuningKeys.Entries())
        {
            if (entry.Mutable && curTune.TryGet(entry.Name, out long v))
            {
                overrides[entry.Name] = entry.Format(v);
            }
        }
        return new ResourceSnapshot
        {
            MemoryBytes = Volatile.Read(ref _liveMemoryBytes),
            CPUMillis = res.CPUMillis,
            CPUQuotaUSec = quotaUS,
            CPUPeriodUSec = periodUS,
            GuestCPUs = guestCPU,
            PidsLimit = pidsLimit,
            IsolateLAN = isolateLAN,
            NetTXBPS = rates.TXBPS,
            NetRXBPS = rates.RXBPS,
            Tuning = overrides,
        };
    }
}

public static partial class GvxSdk
{
    private static readonly Dictionary<string, long> s_signalNames = new(StringComparer.Ordinal)
    {
        ["HUP"] = Linux.SIGHUP,
        ["INT"] = Linux.SIGINT,
        ["QUIT"] = Linux.SIGQUIT,
        ["ILL"] = Linux.SIGILL,
        ["TRAP"] = Linux.SIGTRAP,
        ["ABRT"] = Linux.SIGABRT,
        ["BUS"] = Linux.SIGBUS,
        ["FPE"] = Linux.SIGFPE,
        ["KILL"] = Linux.SIGKILL,
        ["USR1"] = Linux.SIGUSR1,
        ["SEGV"] = Linux.SIGSEGV,
        ["USR2"] = Linux.SIGUSR2,
        ["PIPE"] = Linux.SIGPIPE,
        ["ALRM"] = Linux.SIGALRM,
        ["TERM"] = Linux.SIGTERM,
        ["CHLD"] = Linux.SIGCHLD,
        ["CONT"] = Linux.SIGCONT,
        ["STOP"] = Linux.SIGSTOP,
        ["TSTP"] = Linux.SIGTSTP,
        ["TTIN"] = Linux.SIGTTIN,
        ["TTOU"] = Linux.SIGTTOU,
        ["URG"] = Linux.SIGURG,
        ["XCPU"] = Linux.SIGXCPU,
        ["XFSZ"] = Linux.SIGXFSZ,
        ["VTALRM"] = Linux.SIGVTALRM,
        ["PROF"] = Linux.SIGPROF,
        ["WINCH"] = Linux.SIGWINCH,
        ["IO"] = Linux.SIGIO,
        ["SYS"] = Linux.SIGSYS,
    };

    /// <summary>Parses a signal name or number (Go: parseLinuxSignal). err holds Go's text.</summary>
    internal static bool TryParseLinuxSignal(string raw, out long sig, out string? err)
    {
        sig = 0;
        err = null;
        string s = GoText.TrimSpace(raw);
        if (s.Length == 0)
        {
            err = "signal name is empty";
            return false;
        }
        if (GoText.TryAtoi(s, out long n, out _))
        {
            if (n <= 0 || n > 64)
            {
                err = $"signal number {n} out of range [1, 64]";
                return false;
            }
            sig = n;
            return true;
        }
        string upper = s.ToUpperInvariant();
        if (upper.StartsWith("SIG", StringComparison.Ordinal))
        {
            upper = upper[3..];
        }
        if (s_signalNames.TryGetValue(upper, out sig))
        {
            return true;
        }
        err = $"unknown POSIX signal {GoText.Quote(raw)}";
        return false;
    }
}
