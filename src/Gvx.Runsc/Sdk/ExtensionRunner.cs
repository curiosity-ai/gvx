// Port of pkg/gvx/extension_runner.go: validation, pre-lockdown opening,
// kernel attachment, inspection, and the three-outcome teardown of the
// extensions of a Sandbox.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Sys;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using HostlockdownPkg = Gvx.Hostlockdown.Hostlockdown;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using ShmImporter = Gvx.Shm.Importer;
using ShmOptions = Gvx.Shm.Options;
using ShmPkg = Gvx.Shm.Shm;
using WatchdogT = Gvx.Sentry.Watchdog;

namespace Gvx.Sdk;

public static partial class GvxSdk
{
    /// <summary>Go: defaultExtensionStopTimeout.</summary>
    internal static readonly TimeSpan DefaultExtensionStopTimeout = TimeSpan.FromSeconds(30);

    // Process-wide grants recorded the first time the host lockdown succeeds.
    private static readonly Lock s_extLockdownMu = new();
    private static HashSet<long>? s_extLockdownRecvMsgFD;

    /// <summary>Go: recordProcessExtensionLockdown.</summary>
    internal static void RecordProcessExtensionLockdown(IReadOnlyList<long>? recvMsgFDs)
    {
        lock (s_extLockdownMu)
        {
            if (s_extLockdownRecvMsgFD is not null)
            {
                return;
            }
            var m = new HashSet<long>();
            foreach (long fd in recvMsgFDs ?? [])
            {
                if (fd >= 0)
                {
                    m.Add(fd);
                }
            }
            s_extLockdownRecvMsgFD = m;
        }
    }

    /// <summary>Forgets the recorded grants (tests that replay the Go golden).</summary>
    internal static void ResetProcessExtensionLockdownForTest()
    {
        lock (s_extLockdownMu)
        {
            s_extLockdownRecvMsgFD = null;
        }
    }

    /// <summary>Go: extensionLockdownGrantSatisfied.</summary>
    internal static bool ExtensionLockdownGrantSatisfied(ExtensionLockdown req)
    {
        if (req.RecvMsgFDs is not { Count: > 0 })
        {
            return true;
        }
        lock (s_extLockdownMu)
        {
            if (s_extLockdownRecvMsgFD is null)
            {
                return false;
            }
            foreach (long fd in req.RecvMsgFDs)
            {
                if (!s_extLockdownRecvMsgFD.Contains(fd))
                {
                    return false;
                }
            }
            return true;
        }
    }

    /// <summary>Go: hostMappingAlignForPlatform.</summary>
    internal static ulong HostMappingAlignForPlatform(string platName, long osPageSize)
    {
        if (platName == "hvf")
        {
            return 16384;
        }
        ulong align = Gvx.HostArch.PageSize;
        if (osPageSize > 0 && (ulong)osPageSize > align)
        {
            align = (ulong)osPageSize;
        }
        return align;
    }

    /// <summary>Go: validateConfigExtensions.</summary>
    internal static void ValidateConfigExtensions(Config cfg, bool isRestore) =>
        ValidateConfigExtensions(cfg, isRestore, HostFiles.Goos, HostFiles.Goarch);

    internal static void ValidateConfigExtensions(Config cfg, bool isRestore, string goos, string goarch)
    {
        if (cfg.Extensions is not { Count: > 0 })
        {
            return;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var env = new ValidationEnv(goos, goarch, cfg.Platform, cfg.NetworkMode, cfg.CheckpointDir.Length != 0, isRestore);
        for (int i = 0; i < cfg.Extensions.Count; i++)
        {
            IExtension? ext = cfg.Extensions[i];
            if (ext is null)
            {
                throw InvalidConfig($"extension[{i}] is nil");
            }
            string name = GoText.TrimSpace(ext.Name());
            if (name.Length == 0)
            {
                throw InvalidConfig($"extension[{i}] has an empty name");
            }
            if (!seen.Add(name))
            {
                throw InvalidConfig($"duplicate extension {GoText.Quote(name)}");
            }
            try
            {
                ext.Validate(env);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                throw GvxErrors.Errorf($"gvx: validate extension {GoText.Quote(name)}: {e.Message}", e);
            }
        }
    }
}

public sealed partial class Sandbox
{
    private readonly record struct BoundExtEntry(string Name, IBoundExtension Bound);

    private readonly List<BoundExtEntry> _boundExts = [];
    private readonly List<HelperProcess> _extHelpers = [];
    private bool _extCheckpointBlocked;
    private List<long> _extRecvMsgFDs = [];
    private List<TopologyAddition>? _extSysfsTopologies;
    private ShmImporter? _shmImporter;
    /// <summary>The wait of Close for the guest kernel to stop (Go: extStopTimeout; tests set it).</summary>
    internal TimeSpan ExtStopTimeout { get; set; }

    private static Action<string> ExtLogf(string extName) => msg => Gvx.Log.Infof($"ext[{extName}]: {msg}");

    // Go: openExtensions.
    private void OpenExtensions(CancellationToken ct)
    {
        if (_cfg.Extensions is not { Count: > 0 })
        {
            return;
        }
        (ulong hostRAM, _) = GvxSdk.HostMemory();
        ulong align = GvxSdk.HostMappingAlignForPlatform(_platName, Environment.SystemPageSize);
        _shmImporter = new ShmImporter(new ShmOptions(_platName, align, ShmPkg.DefaultQuotaBytes(hostRAM)));
        bool alreadyLocked = HostlockdownPkg.IsLockedDown();
        var allTopos = new List<TopologyAddition>();
        var recvMsgFDs = new List<long>();
        foreach (IExtension ext in _cfg.Extensions)
        {
            string extName = GoText.TrimSpace(ext.Name());
            var env = new PreLockdownEnv
            {
                PlatformName = _platName,
                HostMappingAlign = align,
                HostRAMBytes = hostRAM,
                SharedMemory = _shmImporter,
                SpawnHelper = (hct, spec) =>
                {
                    if (spec.Name.Length == 0)
                    {
                        spec.Name = extName;
                    }
                    HelperProcess hp = HelperProcess.Spawn(hct, spec);
                    lock (_mu)
                    {
                        _extHelpers.Add(hp);
                    }
                    return hp;
                },
                Logf = ExtLogf(extName),
            };
            IBoundExtension? bound;
            try
            {
                bound = ext.OpenPreLockdown(ct, env);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                throw GvxErrors.Errorf($"gvx: open extension {GoText.Quote(extName)}: {e.Message}", e);
            }
            if (bound is null)
            {
                throw new GvxException($"gvx: extension {GoText.Quote(extName)} returned nil BoundExtension");
            }
            lock (_mu)
            {
                _boundExts.Add(new BoundExtEntry(extName, bound));
            }
            ExtensionLockdown reqs = bound.LockdownRequirements();
            foreach (long fd in reqs.RecvMsgFDs ?? [])
            {
                if (fd < 0)
                {
                    throw GvxSdk.InvalidConfig($"extension {GoText.Quote(extName)} requested negative RecvMsgFD {fd}");
                }
            }
            if (alreadyLocked)
            {
                if (bound.NeedsHelperSpawn())
                {
                    throw GvxErrors.Errorf($"gvx: extension {GoText.Quote(extName)} requires helper spawn: {GvxSdk.ErrLockdownActive.Message}", GvxSdk.ErrLockdownActive);
                }
                if (!GvxSdk.ExtensionLockdownGrantSatisfied(reqs))
                {
                    throw GvxErrors.Errorf($"gvx: extension {GoText.Quote(extName)} requires lockdown grants not present in active lockdown: {GvxSdk.ErrLockdownActive.Message}", GvxSdk.ErrLockdownActive);
                }
            }
            foreach (long fd in reqs.RecvMsgFDs ?? [])
            {
                if (!recvMsgFDs.Contains(fd))
                {
                    recvMsgFDs.Add(fd);
                }
            }
            if (bound.CheckpointPolicy() != CheckpointPolicy.CheckpointSupported)
            {
                _extCheckpointBlocked = true;
            }
            allTopos.AddRange(bound.SysfsTopologies() ?? []);
        }
        if (allTopos.Count > 0)
        {
            try
            {
                Topology.ValidateTopologyAdditions(allTopos);
            }
            catch (TopologyException e)
            {
                throw GvxErrors.Errorf($"gvx: validate extension sysfs topologies: {e.Message}", e);
            }
            _extSysfsTopologies = allTopos;
        }
        _extRecvMsgFDs = recvMsgFDs;
        if (_shmImporter.HasImported())
        {
            _extCheckpointBlocked = true;
        }
    }

    /// <summary>Go: checkExtensionCheckpointGuard. Throws ErrCheckpointExtensionUnsupported.</summary>
    internal void CheckExtensionCheckpointGuard()
    {
        bool blocked;
        ShmImporter? imp;
        lock (_mu)
        {
            blocked = _extCheckpointBlocked;
            imp = _shmImporter;
        }
        if (blocked || (imp is not null && imp.HasImported()))
        {
            throw GvxErrors.Errorf(GvxSdk.ErrCheckpointExtensionUnsupported.Message, GvxSdk.ErrCheckpointExtensionUnsupported);
        }
    }

    // The sysfs InternalData of the extension topologies (boot_vfs.go).
    private object? ExtSysfsInternalData() =>
        _extSysfsTopologies is { Count: > 0 } t ? new InternalData { Topologies = t } : null;

    // Go: attachKernelExtensions.
    private void AttachKernelExtensions(CancellationToken ct, VirtualFilesystem vfsObj)
    {
        BoundExtEntry[] exts;
        ShmImporter? imp;
        lock (_mu)
        {
            exts = [.. _boundExts];
            imp = _shmImporter;
        }
        foreach (BoundExtEntry entry in exts)
        {
            var kenv = new KernelEnv { VFS = vfsObj, SharedMemory = imp, Logf = ExtLogf(entry.Name) };
            try
            {
                entry.Bound.AttachKernel(ct, kenv);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                throw GvxErrors.Errorf($"gvx: attach extension {GoText.Quote(entry.Name)} to kernel: {e.Message}", e);
            }
        }
    }

    // Go: inspectExtensions and statsExtensions.
    private Dictionary<string, byte[]?>? CollectExtensions(bool stats)
    {
        BoundExtEntry[] exts;
        lock (_mu)
        {
            exts = [.. _boundExts];
        }
        Dictionary<string, byte[]?>? output = null;
        foreach (BoundExtEntry entry in exts)
        {
            byte[]? raw;
            try
            {
                raw = stats ? entry.Bound.Stats() : entry.Bound.Inspect();
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                continue;
            }
            if (raw is not { Length: > 0 })
            {
                continue;
            }
            output ??= new Dictionary<string, byte[]?>(exts.Length);
            output[entry.Name] = [.. raw];
        }
        return output;
    }

    // Go: abortExtensions.
    private void AbortExtensions()
    {
        BoundExtEntry[] exts;
        lock (_mu)
        {
            exts = [.. _boundExts];
        }
        for (int i = exts.Length - 1; i >= 0; i--)
        {
            exts[i].Bound.AbortPending();
        }
    }

    // Go: closeBoundExtensions.
    private Exception? CloseBoundExtensions(bool guestUnmapped)
    {
        BoundExtEntry[] exts;
        lock (_mu)
        {
            exts = [.. _boundExts];
        }
        var errs = new List<Exception>();
        for (int i = exts.Length - 1; i >= 0; i--)
        {
            if (exts[i].Bound.Close(guestUnmapped) is { } err)
            {
                errs.Add(GvxErrors.Errorf($"gvx: close extension {GoText.Quote(exts[i].Name)}: {err.Message}", err));
            }
        }
        return GvxErrors.Join([.. errs]);
    }

    // Go: closeExtensionHelpers.
    private Exception? CloseExtensionHelpers()
    {
        HelperProcess[] helpers;
        lock (_mu)
        {
            helpers = [.. _extHelpers];
            _extHelpers.Clear();
        }
        var errs = new List<Exception>();
        for (int i = helpers.Length - 1; i >= 0; i--)
        {
            if (helpers[i].Close() is { } err)
            {
                errs.Add(err);
            }
        }
        return GvxErrors.Join([.. errs]);
    }

    // Go: extensionHelperPIDs (syscallfilter_linux.go).
    internal List<long> ExtensionHelperPIDs()
    {
        lock (_mu)
        {
            // A helper reaped before the lockdown keeps no pid: it may be reused.
            return [.. _extHelpers.Where(h => !h.Done().IsCompleted).Select(h => h.PID())];
        }
    }

    // Go: killActiveExecSessions.
    private void KillActiveExecSessions(KernelT k)
    {
        ExecSession[] sessions;
        lock (_execMu)
        {
            sessions = [.. _execSessions.Values];
        }
        foreach (ExecSession sess in sessions)
        {
            if (sess.Tg is { } tg)
            {
                _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
            }
        }
    }

    // Go: stopKernelForExtensionClose.
    private Exception? StopKernelForExtensionClose(TimeSpan stopTimeout)
    {
        bool runStarted;
        lock (_mu)
        {
            runStarted = _runStarted;
        }
        if (!runStarted)
        {
            return null;
        }
        if (stopTimeout <= TimeSpan.Zero)
        {
            stopTimeout = GvxSdk.DefaultExtensionStopTimeout;
        }
        var deadline = System.Diagnostics.Stopwatch.StartNew();
        TimeSpan Left() => stopTimeout - deadline.Elapsed < TimeSpan.Zero ? TimeSpan.Zero : stopTimeout - deadline.Elapsed;
        int which = System.Threading.Tasks.Task.WaitAny([_runDone.Task, _kernelReady.Task], Left());
        if (which == 0 || _runDone.Task.IsCompleted)
        {
            return null;
        }
        if (which < 0)
        {
            return new GvxException($"gvx: timed out waiting {new Gvx.Time.Duration(stopTimeout.Ticks * 100).ToString()} for sandbox startup to finish before close");
        }
        KernelT? k;
        WatchdogT? dog;
        lock (_mu)
        {
            k = _runningKernel ?? _activeKernel;
            dog = _activeWatchdog;
        }
        if (k is not null)
        {
            UnpauseForShutdown(k, dog);
            AbortExtensions();
            CloseRPCMounts();
            CloseUnixForwards();
            foreach (ThreadGroup tg in k.TaskSet()!.Root.ThreadGroups())
            {
                _ = k.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL });
            }
            KillActiveExecSessions(k);
        }
        else
        {
            AbortExtensions();
        }
        if (_runDone.Task.Wait(Left()))
        {
            return null;
        }
        return new GvxException($"gvx: guest kernel did not exit within {new Gvx.Time.Duration(stopTimeout.Ticks * 100).ToString()} during extension teardown");
    }
}
