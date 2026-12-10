// Port of the restore half of runsc/boot/restore.go (restorer, restore,
// postRestore, the savings, and the TSC offset), containerManager.Restore,
// getRestoreReaders, RestoreSubcontainer, onRestoreDone of controller.go,
// restoreHostFSAccess of loader.go, and containerMounter.configureRestore of
// vfs.go.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Timing;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using Gvx.Specs;
using Gvx.Time;
using CheckpointFilesPkg = Gvx.Sentry.State.CheckpointFiles;
using HostFD = Gvx.Fd.FD;
using HostFSAccess = Gvx.Runsc.Boot.Filter.Config.HostFSAccess;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using Linux = Gvx.Abi.Linux;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;
using SentryState = Gvx.Sentry.State.State;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;
using StateControl = Gvx.Sentry.Control.StateControl;
using TimingTimer = Gvx.Timing.Timer;
using UnetSocket = Gvx.Unet.Socket;
using UrpcClient = Gvx.Urpc.Client;
using Gvx.Runsc.Boot.Filter.Config;

namespace Gvx.Runsc.Boot;

/// <summary>A restore session of a sandbox (Go: restorer).</summary>
internal sealed class Restorer
{
    public readonly Lock Mu = new();

    /// <summary>The number of containers the checkpoint holds.</summary>
    public long TotalContainers;

    /// <summary>The containers restored so far.</summary>
    public readonly List<ContainerInfo> Containers = [];

    /// <summary>The state file reader.</summary>
    public Stream? StateFile;

    /// <summary>The state file metadata.</summary>
    public Dictionary<string, string> Metadata = new(StringComparer.Ordinal);

    /// <summary>The restore timer; the restorer ends it.</summary>
    public TimingTimer? Timer;

    /// <summary>Pages may still load after Restore returns.</summary>
    public bool Background;

    /// <summary>The main MemoryFile of the sandbox.</summary>
    public MemoryFile? MainMF;

    /// <summary>Loads the pages files, if any.</summary>
    public AsyncMFLoader? AsyncMFLoader;

    /// <summary>The platform device file, if any.</summary>
    public HostFD? DeviceFile;

    /// <summary>
    /// When set, the restore only extracts the upper layer of the rootfs to
    /// RootFsOutputTar (Go: extractRootFsMode). As in Go, nothing sets it yet.
    /// </summary>
    public bool ExtractRootFsMode;

    /// <summary>The file that receives the rootfs upper layer tar archive (Go: rootFsOutputTar).</summary>
    public Microsoft.Win32.SafeHandles.SafeFileHandle? RootFsOutputTar;

    public ContainerManager Cm = null!;

    /// <summary>The container specs of the checkpoint, by name.</summary>
    public Dictionary<string, Spec?> CheckpointedSpecs = new(StringComparer.Ordinal);

    /// <summary>Restores a subcontainer and reports whether this started the kernel (Go: restoreSubcontainer).</summary>
    public bool RestoreSubcontainer(Spec spec, Config conf, Loader l, string cid, List<HostFD> stdioFDs, List<HostFD> goferFDs, List<HostFD> goferFilestoreFDs, HostFD? devGoferFD, List<Gvx.Runsc.Specutils.GoferMountConf> goferMountConfs)
    {
        string containerName = RegisterContainer(l, spec, cid);
        var info = new ContainerInfo
        {
            Cid = cid,
            ContainerName = containerName,
            Conf = conf,
            Spec = spec,
            StdioFDs = stdioFDs,
            GoferFDs = goferFDs,
            DevGoferFD = devGoferFD,
            GoferFilestoreFDs = goferFilestoreFDs,
            GoferMountConfs = goferMountConfs,
        };
        return RestoreContainerInfo(l, info);
    }

    // Go: registerContainer. A container without a name gets the lowest
    // unnamed container name of the checkpoint that is not taken.
    private string RegisterContainer(Loader l, Spec spec, string cid)
    {
        lock (l.Mu)
        {
            if (SpecUtil.ContainerName(spec) != "")
            {
                return l.RegisterContainerLocked(spec, cid);
            }
            long? min = null;
            foreach (string name in CheckpointedSpecs.Keys)
            {
                if (Loader.UnnamedContainerNumber(name, out long n) && !l.ContainerIDs.ContainsKey(name))
                {
                    min = min is null ? n : Math.Min(min.Value, n);
                }
            }
            if (min is null)
            {
                return l.RegisterContainerLocked(spec, cid);
            }
            string containerName = Loader.UnnamedContainerPrefix + min.Value.ToString(CultureInfo.InvariantCulture);
            l.RegisterContainerNameLockedInternal(spec, cid, containerName);
            return containerName;
        }
    }

    /// <summary>Restores a container and reports whether this started the kernel (Go: restoreContainerInfo).</summary>
    public bool RestoreContainerInfo(Loader l, ContainerInfo info)
    {
        lock (Mu)
        {
            foreach (ContainerInfo c in Containers)
            {
                if (c.ContainerName == info.ContainerName)
                {
                    throw new InvalidOperationException($"container {GoText.Quote(info.ContainerName)} already restored");
                }
                if (c.Cid == info.Cid)
                {
                    throw new InvalidOperationException($"container CID {GoText.Quote(info.Cid)} already belongs to container {GoText.Quote(c.ContainerName)}");
                }
            }
            Containers.Add(info);
            Log.Infof($"Restored container {Containers.Count} of {TotalContainers}");
            Timer?.Reached($"restore cont {Containers.Count}/{TotalContainers}");
            if (Containers.Count == TotalContainers)
            {
                // Trigger the restore if this is the last container.
                Restore(l);
                return true;
            }
            return false;
        }
    }

    // Go: restore.
    private void Restore(Loader l)
    {
        Log.Infof($"Starting to restore {Containers.Count} containers");

        // Validate that the container specs did not meaningfully change.
        var newSpecs = new Dictionary<string, Spec?>(StringComparer.Ordinal);
        foreach ((string name, Spec spec) in l.GetContainerSpecs())
        {
            newSpecs[name] = spec;
        }
        try
        {
            SpecUtil.RestoreValidateSpec(CheckpointedSpecs, newSpecs, l.Root.Conf);
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"failed to handle restore spec validation: {e.Message}", e);
        }
        NetworkType network = l.Root.Conf.Network;
        if (network != NetworkType.Sandbox && network != NetworkType.None && network != NetworkType.Host)
        {
            throw new InvalidOperationException($"checkpoint not supported when using {network.String()} networking");
        }
        // Checkpoints without the network key predate hostinet support.
        string savedNetwork = Metadata.GetValueOrDefault(Loader.NetworkKey) ?? NetworkType.Sandbox.String();
        bool savedHost = savedNetwork == NetworkType.Host.String();
        if (savedHost != (network == NetworkType.Host))
        {
            throw new InvalidOperationException($"checkpoint created with {savedNetwork} networking cannot be restored with {network.String()} networking");
        }
        HostFSAccess hostFS = l.RestoreHostFSAccess(Containers, Metadata);
        Timer?.Reached("specs validated");

        (ulong tscOffset, bool willJumpBackwards) = ComputeTSCOffset();
        Gvx.Sentry.Platform.IPlatform p;
        try
        {
            p = Loader.CreatePlatform(l.Root.Conf, l.Root.ApplicationCores, DeviceFile, l.SandboxID, Timer, l.PinRing, tscOffset);
        }
        catch (Exception e) when (e is InvalidOperationException or IOException or NotSupportedException)
        {
            throw new InvalidOperationException($"creating platform: {e.Message}", e);
        }
        if (p is not Gvx.Sentry.Platform.ITSCAdjustablePlatform && willJumpBackwards)
        {
            Log.Warningf($"Platform {GoText.Quote(l.Root.Conf.Platform)} does not support TSC offsetting; host TSC is behind snapshot base cycle, timestamps will go backwards");
        }

        // Take the first calibration sample now, so the kernel's first use
        // of the clocks completes the calibration.
        var clocks = new Gvx.Sentry.Time.CalibratedClocks(Loader.ShouldEnableClockMonotonicRaw(l.Root.Spec, l.Root.Conf));
        clocks.Update(false);

        // Start the old watchdog before replacing it below.
        l.StartWatchdog();

        // Replace the kernel with a new one to restore into. The old kernel
        // is paused and not released; see docs/port/divergences.md.
        KernelT oldKernel = l.K;
        l.K = new KernelT(p);
        l.K.SetMemoryFile(MainMF!);
        _ = oldKernel;

        if (l.Root.Conf.ProfileEnable)
        {
            Pprof.Pprof.Initialize();
        }
        if (network == NetworkType.Host)
        {
            // Read before the seccomp filters go in; ConfigureNetwork hands
            // them to the restored host stack.
            l.HostinetPortRange = Gvx.Sentry.Socket.Hostinet.Stack.ReadPortRange();
            l.HostinetNetDevFile = Loader.OpenHostProcFile("/proc/net/dev");
            l.HostinetNetSNMPFile = Loader.OpenHostProcFile("/proc/net/snmp");
        }
        if (l.PinRing.FinalizeRing() is { } perr)
        {
            Log.Warningf($"PERF: Cannot pin files to the pin ring: {perr.Message}. This slows down gVisor sandbox teardown.");
        }

        // Seccomp filters go in before the VFS restore and the state file
        // parse. Hold Mu across the install and the recording of HostFS.
        bool muHeld = true;
        l.Mu.Enter();
        try
        {
            l.InstallSeccompFiltersForRestore(hostFS);
            l.HostFS = hostFS;

            var fdmap = new Dictionary<ResourceID, int>();
            var mfmap = new Dictionary<ResourceID, MemoryFile>();
            var sharedMfs = new HashSet<string>(StringComparer.Ordinal);
            var fsCheckpointedMfs = new HashSet<ResourceID>();
            bool cleanFDs = true;
            try
            {
                foreach (ContainerInfo cont in Containers)
                {
                    // The sandbox has no filesystem or stdios to restore.
                    if (l.NoRootContainerEnabled && cont.Cid == l.Root.Cid)
                    {
                        continue;
                    }
                    try
                    {
                        l.ConfigureRestore(cont, fdmap, mfmap, sharedMfs, fsCheckpointedMfs);
                    }
                    catch (Exception e) when (e is InvalidOperationException or NotSupportedException)
                    {
                        throw new InvalidOperationException($"configuring filesystem restore: {e.Message}", e);
                    }
                    for (int i = 0; i < cont.StdioFDs.Count; i++)
                    {
                        fdmap[HostPkg.MakeResourceID(cont.ContainerName, i)] = (int)cont.StdioFDs[i].Release();
                    }
                    foreach (FDMappingFD customFD in cont.PassFDs)
                    {
                        fdmap[HostPkg.MakeResourceID(cont.ContainerName, customFD.Guest)] = (int)customFD.Host.FD;
                    }
                }
                cleanFDs = false;
            }
            finally
            {
                if (cleanFDs)
                {
                    var borrowed = new HashSet<long>();
                    foreach (ContainerInfo cont in Containers)
                    {
                        foreach (FDMappingFD customFD in cont.PassFDs)
                        {
                            borrowed.Add(customFD.Host.FD);
                        }
                    }
                    foreach (int raw in fdmap.Values.Distinct())
                    {
                        if (!borrowed.Contains(raw))
                        {
                            HostFD.New(raw).Close();
                        }
                    }
                }
            }

            IContext ctx = l.K.SupervisorContext();
            ctx = Gvx.Context.WithValue(ctx, Gvx.Sentry.Vfs.Vfs.CtxRestoreFilesystemFDMap, (IReadOnlyDictionary<ResourceID, int>)fdmap);
            ctx = Gvx.Sentry.Pgalloc.MemoryFile.WithMemoryFileMap(ctx, mfmap);
            ctx = Gvx.Context.WithValue(ctx, Gvx.Devutil.Devutil.ContextID.CtxDevGoferClientProvider, new KernelDevGoferProvider(l.K));
            if (l.FsRestore is not null)
            {
                ctx = KernelT.WithFSRestore(ctx, fsCheckpointedMfs);
            }
            AsyncMFLoader?.KickoffPrivate(ctx, mfmap);
            ctx = l.PrepareNvproxyRestoreContextLocked(ctx, Metadata);
            ctx = l.PrepareTPURestoreContextLocked(ctx, Metadata);

            // Load the state.
            Timer?.Reached("loading kernel");
            if (ExtractRootFsMode)
            {
                try
                {
                    l.K.ExtractRootfsUpperLayer(ctx, StateFile!, AsyncMFLoader, clocks, RootFsOutputTar!);
                }
                catch (Exception e) when (e is Gvx.State.StateException or InvalidOperationException or IOException)
                {
                    throw new InvalidOperationException($"failed to extract rootfs upper layer: {e.Message}", e);
                }
                Timer?.Reached("rootfs upper layer extracted");
                return;
            }
            try
            {
                l.K.LoadFrom(ctx, StateFile!, AsyncMFLoader, clocks, null, l);
            }
            catch (Exception e) when (e is Gvx.State.StateException or InvalidOperationException or IOException or NotSupportedException)
            {
                throw new InvalidOperationException($"failed to load kernel: {e.Message}", e);
            }
            // Stop the restore if a hash does not cover all of the data.
            try
            {
                ((Gvx.Compressio.VerifiableStream)StateFile!).Verify();
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw new InvalidOperationException($"statefile integrity check failed: {e.Message}", e);
            }
            Timer?.Reached("kernel loaded");

            if (AsyncMFLoader is not null)
            {
                if (Background)
                {
                    if (AsyncMFLoader.WaitMetadata() is { } merr)
                    {
                        throw new InvalidOperationException(merr.Message, merr);
                    }
                    Timer?.Reached("MF metadata loaded");
                    AsyncMFLoader.Unthrottle();
                }
                else
                {
                    if (AsyncMFLoader.Wait() is { } werr)
                    {
                        throw new InvalidOperationException(werr.Message, werr);
                    }
                    Timer?.Reached("MFs loaded");
                }
            }

            // A new kernel needs a new watchdog.
            l.ReplaceWatchdogForRestore();
            l.Root.ProcArgs = new CreateProcessArgs();

            // Update every task with its new container ID, hostname, and domain name.
            var visitedUTS = new HashSet<UTSNamespace>(ReferenceEqualityComparer.Instance);
            foreach (KTask task in l.K.TaskSet()!.Root.TasksList())
            {
                string oldCid = task.ContainerID();
                string name = l.K.ContainerName(oldCid);
                if (!l.ContainerIDs.TryGetValue(name, out string? newCid))
                {
                    throw new InvalidOperationException($"unable to remap task with CID {GoText.Quote(oldCid)} (name: {GoText.Quote(name)}). Available names: map[{string.Join(' ', l.ContainerIDs.OrderBy(kv => kv.Key, StringComparer.Ordinal).Select(kv => kv.Key + ":" + kv.Value))}]");
                }
                task.RestoreContainerID(newCid);
                if (task.UTSNamespace() is { } utsns && visitedUTS.Add(utsns))
                {
                    utsns.RestoreSpecValues(l.Root.Spec.Hostname, l.Root.Spec.Domainname);
                }
            }

            // Rebuild the processes map with the restored root processes.
            var specsByCID = new Dictionary<string, Spec?>(StringComparer.Ordinal);
            foreach ((string name, string cid) in l.ContainerIDs)
            {
                specsByCID[cid] = l.ContainerSpecs.GetValueOrDefault(name);
            }
            foreach (ThreadGroup tg in l.K.RootPIDNamespace().ThreadGroups())
            {
                if (tg.IsContainerInit())
                {
                    string cid = tg.Leader()!.ContainerID();
                    if (!l.Processes.TryGetValue(new ExecID(cid, 0), out ExecProcess? proc))
                    {
                        throw new InvalidOperationException($"unable to find container root process with CID {GoText.Quote(cid)}, processes: {l.Processes}");
                    }
                    proc.Tg = tg;
                    RestoreNamespacePathsLocked(proc, specsByCID.GetValueOrDefault(cid), cid == l.Root.Cid);
                }
            }

            // Kill the processes exec'd before the checkpoint: their callers
            // are gone.
            Log.Debugf($"Killing any exec session that existed previously");
            foreach (ThreadGroup tg in l.K.RootPIDNamespace().ThreadGroups())
            {
                if (tg.Leader() is { Origin: TaskOrigin.OriginExec })
                {
                    Log.Infof($"Killing exec'd process, PID: {tg.ID().Value}");
                    if (l.K.SendExternalSignalThreadGroup(tg, new SignalInfo { Signo = (int)Linux.SIGKILL }) is var kerr && kerr != Errno.NOERRNO)
                    {
                        Log.Warningf($"Failed to kill exec process after restore: {kerr.Message()}");
                    }
                }
            }

            l.K.RestoreContainerMapping(l.ContainerIDs);
            foreach ((string cid, Spec? spec) in specsByCID)
            {
                if (spec?.Process is { } process)
                {
                    l.K.SetContainerEnv(cid, process.Env ?? []);
                }
            }
            l.K.SetSaver(l);
            l.CreateNvproxyDeviceFilesAfterRestore(ctx);

            // Refresh the control server with the new kernel.
            l.RefreshControlHandlers();

            muHeld = false;
            l.Mu.Exit();
        }
        finally
        {
            if (muHeld)
            {
                l.Mu.Exit();
            }
        }

        l.LifecycleCPUs.ReleaseForRestore();
        Timer?.Reached("Starting sandbox");
        try
        {
            Cm.OnStart();
        }
        catch (InvalidOperationException e)
        {
            throw new InvalidOperationException($"restorer.readyToStart callback failed: {e.Message}", e);
        }
        StateFile!.Dispose();
        KernelT k = l.K;
        var t = new Thread(() => PostRestore(k)) { IsBackground = true, Name = "post-restore" };
        t.Start();
    }

    // Go: restoreNamespacePathsLocked. Lets containers started after the
    // restore join the namespaces of a restored container by path.
    private static void RestoreNamespacePathsLocked(ExecProcess proc, Spec? spec, bool isRoot)
    {
        if (spec is null)
        {
            return;
        }
        if (SpecUtil.GetNS(SpecsGo.PIDNamespace, spec, out LinuxNamespace ns) && !isRoot && proc.Pidns is null)
        {
            proc.PidnsPath = ns.Path;
            proc.Pidns = proc.Tg!.PIDNamespace();
            proc.Pidns.IncRef();
        }
        if (SpecUtil.GetNS(SpecsGo.CgroupNamespace, spec, out LinuxNamespace cns))
        {
            proc.CgroupnsPath = cns.Path;
        }
    }

    // Go: postRestore.
    private void PostRestore(KernelT k)
    {
        void Fail(Exception err)
        {
            Cm.OnRestoreFailed(err);
            Log.Warningf($"Killing the sandbox after restore failed: {err.Message}");
            k.Kill(Linux.WaitStatusTerminationSignal(Linux.SIGKILL));
            Cm.L.StopIfKilled();
        }
        // PostRestore may wait for an application hook. Observe page loading
        // independently so its failures are reported at once.
        var postRestore = System.Threading.Tasks.Task.Factory.StartNew<Exception?>(() =>
        {
            try
            {
                StateControl.PostRestore(k);
                return null;
            }
            catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException)
            {
                return e;
            }
        }, TaskCreationOptions.LongRunning);
        System.Threading.Tasks.Task<Exception?> pageLoad = AsyncMFLoader is { } mfl
            ? System.Threading.Tasks.Task.Factory.StartNew(mfl.Wait, TaskCreationOptions.LongRunning)
            : System.Threading.Tasks.Task.FromResult<Exception?>(null);
        System.Threading.Tasks.Task.WaitAny(postRestore, pageLoad);
        if (!postRestore.IsCompleted && pageLoad.Result is Exception early)
        {
            Fail(new InvalidOperationException($"async MemoryFile loading failed: {early.Message}", early));
            return;
        }
        if (postRestore.Result is { } perr)
        {
            Fail(new InvalidOperationException($"post restore work failed: {perr.Message}", perr));
            return;
        }
        // The saved count predates the checkpoint's completion. Increment it
        // only after post-restore work succeeds.
        k.IncCheckpointGenOnRestore();
        if (pageLoad.Result is { } lerr)
        {
            Fail(new InvalidOperationException($"async MemoryFile loading failed: {lerr.Message}", lerr));
            return;
        }
        var s = new Savings();
        if (CalculateCPUSavings(s) is { } cerr)
        {
            Log.Warningf($"Failed to calculate CPU savings: {cerr}");
        }
        if (CalculateWallTimeSavings(s) is { } werr)
        {
            Log.Warningf($"Failed to calculate walltime savings: {werr}");
        }
        Cm.OnRestoreDone(s);
        Log.Infof($"Restore successful");
    }

    // Go: calculateCPUSavings. Returns the error text, or null.
    private string? CalculateCPUSavings(Savings s)
    {
        if (SentryState.CPUTime(out long t) is { } err)
        {
            return $"failed to get CPU time usage for restore, err: {err.Message}";
        }
        if (!Metadata.TryGetValue(SentryState.GvisorCPUUsageKey, out string? savedTimeStr))
        {
            return "failed to retrieve CPU time usage from the metadata";
        }
        if (DurationParser.Parse(savedTimeStr, out Duration savedTime) is { } perr)
        {
            return $"cpu time usage in metadata {savedTimeStr} is invalid, err: {perr.Message}";
        }
        s.CPUTimeSaved = savedTime.Nanoseconds() - t;
        Log.Infof($"CPU time saved with restore: {s.CPUTimeSaved / 1_000_000} ms, restore CPU time: {t / 1_000_000} ms");
        return null;
    }

    // Go: calculateWallTimeSavings. Returns the error text, or null.
    private string? CalculateWallTimeSavings(Savings s)
    {
        if (!Metadata.TryGetValue(SentryState.GvisorWallTimeKey, out string? savedWtStr))
        {
            return "failed to retrieve walltime from the metadata";
        }
        if (DurationParser.Parse(savedWtStr, out Duration savedWt) is { } perr)
        {
            return $"walltime in metadata {savedWtStr} is invalid, err: {perr.Message}";
        }
        long wt = GoTime.Now().Sub(Gvx.Runsc.Starttime.Starttime.Get());
        s.WallTimeSaved = savedWt.Nanoseconds() - wt;
        Log.Infof($"Walltime saved with restore: {s.WallTimeSaved / 1_000_000} ms, restore walltime: {wt / 1_000_000} ms");
        return null;
    }

    // Go: computeTSCOffset. Returns the guest TSC offset to apply and
    // whether timestamps go backwards without it.
    private (ulong, bool) ComputeTSCOffset()
    {
        if (!Metadata.TryGetValue(Loader.MetadataTSCSnapshotCycleKey, out string? cycleStr) ||
            !Metadata.TryGetValue(Loader.MetadataTSCSnapshotFrequencyKey, out string? freqStr) ||
            !Metadata.TryGetValue(Loader.MetadataTSCSnapshotRealtimeNsecKey, out string? realtimeStr))
        {
            return (0, false);
        }
        if (!ulong.TryParse(cycleStr, NumberStyles.None, CultureInfo.InvariantCulture, out ulong baseCycle))
        {
            Log.Warningf($"Failed to parse snapshot TSC cycle {GoText.Quote(cycleStr)}");
            return (0, false);
        }
        if (!ulong.TryParse(freqStr, NumberStyles.None, CultureInfo.InvariantCulture, out ulong baseFreq))
        {
            Log.Warningf($"Failed to parse snapshot TSC frequency {GoText.Quote(freqStr)}");
            return (0, false);
        }
        if (!ulong.TryParse(realtimeStr, NumberStyles.None, CultureInfo.InvariantCulture, out ulong baseRealtime))
        {
            Log.Warningf($"Failed to parse snapshot TSC realtime {GoText.Quote(realtimeStr)}");
            return (0, false);
        }
        if (!Gvx.Sentry.Time.TimeKeeping.HostTSCRealtime(out long curCycle, out long curRealtime))
        {
            return (0, false);
        }
        if (!TscOffsetFromSnapshot(baseCycle, baseFreq, baseRealtime, (ulong)curCycle, (ulong)curRealtime, out ulong offset))
        {
            return (0, false);
        }
        Log.Infof($"Computed snapshot TSC offset: {offset}");
        return (offset, (ulong)curCycle < baseCycle);
    }

    /// <summary>
    /// The guest TSC offset that places the guest TSC at baseCycle plus the
    /// cycles elapsed at baseFreq since baseRealtime, given that the host TSC
    /// reads curCycle at curRealtime (Go: tscOffsetFromSnapshot). Returns
    /// false if the elapsed cycle count does not fit in 64 bits.
    /// </summary>
    internal static bool TscOffsetFromSnapshot(ulong baseCycle, ulong baseFreq, ulong baseRealtime, ulong curCycle, ulong curRealtime, out ulong offset)
    {
        const ulong nsPerSec = 1_000_000_000;
        long deltaNs = (long)curRealtime - (long)baseRealtime;
        if (deltaNs < 0)
        {
            Log.Warningf($"Realtime clock ({curRealtime} ns) is behind the snapshot realtime ({baseRealtime} ns), assuming no time passed");
            deltaNs = 0;
        }
        UInt128 prod = (UInt128)(ulong)deltaNs * baseFreq;
        if ((ulong)(prod >> 64) >= nsPerSec)
        {
            Log.Warningf($"Elapsed TSC cycles overflow: {deltaNs} ns at {baseFreq} Hz");
            offset = 0;
            return false;
        }
        ulong deltaCycles = (ulong)(prod / nsPerSec);
        offset = baseCycle + deltaCycles - curCycle;
        return true;
    }
}

internal sealed partial class ContainerManager
{
    /// <summary>The restore session, if a restore runs.</summary>
    internal Restorer? Restorer;

    /// <summary>Loads the sandbox from a checkpoint (Go: Restore).</summary>
    public RestoreReply Restore(RestoreOpts o)
    {
        TimingTimer timer = Gvx.Runsc.Starttime.Starttime.Timer("Restore");
        timer.Reached("cm.Restore RPC");
        Log.Debugf($"containerManager.Restore");
        bool muHeld = true;
        L.Mu.Enter();
        Stream? stateFile = null;
        Stream? pagesMetadata = null;
        IAsyncReader? pagesFile = null;
        try
        {
            if (L.State != LoaderState.Created)
            {
                throw new InvalidOperationException($"cannot restore a container in state={L.State.String()}");
            }
            try
            {
                L.LifecycleCPUs.HoldForRestore();
                // A sandbox created with filesystem restore files must do a
                // split filesystem restore, and only such a sandbox can.
                if ((L.FsRestore is not null) != o.SplitFSRestore)
                {
                    if (o.SplitFSRestore)
                    {
                        throw new InvalidOperationException("split filesystem restore requested, but sandbox was created without filesystem restore files");
                    }
                    throw new InvalidOperationException("filesystem restore files were donated during sandbox creation, but split filesystem restore was not requested");
                }
                if ((o.Files?.Length ?? 0) == 0)
                {
                    throw new InvalidOperationException("at least one file must be passed to Restore");
                }
                long readerCPUs = o.Background ? L.Root.ApplicationCores : L.LifecycleCPUs.Num;
                (stateFile, pagesMetadata, pagesFile) = GetRestoreReaders(o, readerCPUs);
                timer.Reached("got restore readers");

                Restorer = new Restorer { Cm = this, Background = o.Background, Timer = timer };
                try
                {
                    Restorer.MainMF = Loader.CreateMemoryFile(L.Root.Conf.AppHugePages, L.HostTHP);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"creating memory file: {e.Message}", e);
                }
                timer.Reached("created MemoryFile");
                if (o.HavePagesFile)
                {
                    Restorer.AsyncMFLoader = new AsyncMFLoader(Gvx.Context.Background(), pagesMetadata!, pagesFile!, Restorer.MainMF, new Gvx.Sentry.Pgalloc.AsyncPagesFileLoadOpts { Throttled = o.Background });
                    pagesMetadata = null;
                    pagesFile = null;
                    timer.Reached("created async MF loader");
                }
                try
                {
                    Restorer.StateFile = SentryState.NewStatefileReader(stateFile!, default, out Dictionary<string, string> metadata);
                    Restorer.Metadata = metadata;
                }
                catch (IOException e)
                {
                    throw new InvalidOperationException($"creating statefile reader: {e.Message}", e);
                }
                stateFile = null;
                timer.Reached("created statefile reader");
                L.State = LoaderState.RestoringUnstarted;
                muHeld = false;
                L.Mu.Exit();

                if (o.HaveDeviceFile)
                {
                    var h = o.Files![^1];
                    long fd = h.DangerousGetHandle();
                    h.SetHandleAsInvalid();
                    Restorer.DeviceFile = HostFD.New(fd);
                }

                // Pause the kernel while the new one is built.
                L.K.Pause();

                if (!Restorer.Metadata.TryGetValue(Loader.ContainerCountKey, out string? countStr))
                {
                    throw new InvalidOperationException("container count not present in state file");
                }
                if (!long.TryParse(countStr, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long count))
                {
                    throw new InvalidOperationException($"invalid container count: strconv.Atoi: parsing {GoText.Quote(countStr)}: invalid syntax");
                }
                if (count < 1)
                {
                    throw new InvalidOperationException($"invalid container count value: {count}");
                }
                Restorer.TotalContainers = count;
                Log.Infof($"Restoring a total of {count} containers");
                if (!Restorer.Metadata.TryGetValue(Loader.ContainerSpecsKey, out string? containerSpecs))
                {
                    throw new InvalidOperationException("container specs not found in metadata during restore");
                }
                Restorer.CheckpointedSpecs = SpecUtil.GetSpecsFromString(containerSpecs) ?? new Dictionary<string, Spec?>(StringComparer.Ordinal);
                string checkpointVersion = Restorer.Metadata.GetValueOrDefault(Loader.VersionKey) ?? "";
                string currentVersion = Gvx.Runsc.Version.Version.Get();
                if (checkpointVersion != currentVersion)
                {
                    throw new InvalidOperationException($"runsc version does not match across checkpoint restore, checkpoint: {checkpointVersion} current: {currentVersion}");
                }
                bool saved = Restorer.Metadata.GetValueOrDefault(Loader.NoRootContainerKey) == "true";
                if (saved != L.NoRootContainerEnabled)
                {
                    throw new InvalidOperationException($"checkpoint taken with no-root-container={(saved ? "true" : "false")} cannot be restored with no-root-container={(L.NoRootContainerEnabled ? "true" : "false")}");
                }
                timer.Reached("restorer initialized");
                return new RestoreReply { KernelStarted = Restorer.RestoreContainerInfo(L, L.Root) };
            }
            catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException or Gvx.State.StateException)
            {
                if (muHeld)
                {
                    muHeld = false;
                    L.Mu.Exit();
                }
                OnRestoreFailed(new InvalidOperationException($"Restore failed: {e.Message}", e));
                throw;
            }
        }
        finally
        {
            if (muHeld)
            {
                L.Mu.Exit();
            }
            stateFile?.Dispose();
            pagesMetadata?.Dispose();
            pagesFile?.Close();
        }
    }

    // Go: getRestoreReaders.
    private static (Stream State, Stream? PagesMetadata, IAsyncReader? PagesFile) GetRestoreReaders(RestoreOpts o, long cpus)
    {
        if (o.UseCheckpointGofer)
        {
            return GetRestoreReadersForCheckpointGofer(o);
        }
        HostFD stateFile = ReleaseFD(o, 0);
        bool ok = false;
        try
        {
            if (Gvx.Interop.Posix.FstatSize((int)stateFile.FD, out long size) is var r && r < 0)
            {
                throw new InvalidOperationException(LinuxErr.HostMessage(HostErrnoFrom(r)));
            }
            if (size == 0)
            {
                throw new InvalidOperationException("statefile cannot be empty");
            }
            if (!o.HavePagesFile)
            {
                ok = true;
                return (new Gvx.Fd.FDStream(stateFile), null, null);
            }
            HostFD pagesMetadataFile = ReleaseFD(o, 1);
            HostFD pagesFile = ReleaseFD(o, 2);
            ok = true;
            // The wire format reads one byte at a time; buffer the pages metadata file.
            return (new Gvx.Fd.FDStream(stateFile),
                new BufioReadCloser(new Gvx.Fd.FDStream(pagesMetadataFile)),
                PagesFile.NewFDReaderDefault((int)pagesFile.Release(), (int)cpus));
        }
        finally
        {
            if (!ok)
            {
                stateFile.Close();
            }
        }
    }

    private static Errno HostErrnoFrom(long negErrno) => (Errno)(int)-negErrno;

    // Go: getRestoreReadersForCheckpointGofer.
    private static (Stream State, Stream? PagesMetadata, IAsyncReader? PagesFile) GetRestoreReadersForCheckpointGofer(RestoreOpts o)
    {
        if (HostFD.NewFromFile(o.Files![0], out HostFD dup) is var derr && derr != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"failed to dup checkpoint gofer client FD: {LinuxErr.HostMessage(derr)}");
        }
        int clientFD = (int)dup.Release();
        if (UnetSocket.NewSocket(clientFD, out UnetSocket? clientSock) is var serr && serr != Errno.NOERRNO)
        {
            HostFD.New(clientFD).Close();
            throw new InvalidOperationException($"failed to create unet.Socket for checkpoint gofer client FD: {serr.Message()}");
        }
        Gvx.Sentry.State.Stateipc.AsyncFileClient afc;
        try
        {
            afc = Gvx.Sentry.State.Stateipc.AsyncFileClient.New(new UrpcClient(clientSock!));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to create stateipc client: {e.Message}", e);
        }
        try
        {
            Stream stateFile = OpenBufReader(afc, CheckpointFilesPkg.StateFileName, "state file");
            IAsyncReader pagesMetadataAsync;
            try
            {
                pagesMetadataAsync = afc.OpenRead(CheckpointFilesPkg.PagesMetadataFileName);
            }
            catch (StateioException e)
            {
                // urpc keeps only the text, so assume the file does not exist.
                Log.Infof($"Failed to open pages metadata file: {e.Message}");
                o.HavePagesFile = false;
                return (stateFile, null, null);
            }
            Stream pagesMetadata;
            try
            {
                pagesMetadata = new BufReaderStream(BufReader.New(pagesMetadataAsync, 8 << 20));
            }
            catch (StateioException e)
            {
                stateFile.Dispose();
                throw new InvalidOperationException($"failed to buffer pages metadata file: {e.Message}", e);
            }
            IAsyncReader pagesFile;
            try
            {
                pagesFile = afc.OpenRead(CheckpointFilesPkg.PagesFileName);
            }
            catch (StateioException e)
            {
                pagesMetadata.Dispose();
                stateFile.Dispose();
                throw new InvalidOperationException($"failed to open pages file: {e.Message}", e);
            }
            o.HavePagesFile = true;
            return (stateFile, pagesMetadata, pagesFile);
        }
        finally
        {
            afc.DecRef();
        }
    }

    private static Stream OpenBufReader(Gvx.Sentry.State.Stateipc.AsyncFileClient afc, string name, string desc)
    {
        IAsyncReader ar;
        try
        {
            ar = afc.OpenRead(name);
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to open {desc}: {e.Message}", e);
        }
        try
        {
            return new BufReaderStream(BufReader.New(ar, 8 << 20));
        }
        catch (StateioException e)
        {
            throw new InvalidOperationException($"failed to buffer {desc}: {e.Message}", e);
        }
    }

    // Go: o.ReleaseFD(i).
    private static HostFD ReleaseFD(RestoreOpts o, int i)
    {
        var h = o.Files![i];
        long fd = h.DangerousGetHandle();
        h.SetHandleAsInvalid();
        return HostFD.New(fd);
    }

    /// <summary>Records a completed restore (Go: onRestoreDone).</summary>
    internal void OnRestoreDone(Savings s)
    {
        L.SetRestoreDone(s);
        Restorer = null;
        L.ReleaseStartupHeapWhenIdle();
    }

    /// <summary>Restores a subcontainer (Go: RestoreSubcontainer).</summary>
    public RestoreReply RestoreSubcontainer(StartArgs args)
    {
        Log.Debugf($"containerManager.RestoreSubcontainer, cid: {args.CID}");
        LoaderState state;
        lock (L.Mu)
        {
            state = L.State;
        }
        if (state != LoaderState.RestoringUnstarted)
        {
            throw new InvalidOperationException($"sandbox is not being restored, cannot restore subcontainer: state={state.String()}");
        }
        try
        {
            if (args.Spec is null)
            {
                throw new InvalidOperationException("start arguments missing spec");
            }
            if (args.Conf is null)
            {
                throw new InvalidOperationException("start arguments missing config");
            }
            if (args.CID == "")
            {
                throw new InvalidOperationException("start argument missing container ID");
            }
            int expectedFDs = 1 + (int)args.NumGoferFilestoreFDs;
            if (args.IsDevIoFilePresent)
            {
                expectedFDs++;
            }
            bool terminal = args.Spec.Process?.Terminal ?? false;
            if (!terminal)
            {
                expectedFDs += 3;
            }
            if (args.IsRootfsUpperTarFilePresent)
            {
                throw new InvalidOperationException("rootfs upper tar file is not supported during restore");
            }
            var files = args.Files ?? [];
            if (files.Length < expectedFDs)
            {
                throw new InvalidOperationException($"restore arguments must contain at least {expectedFDs} FDs, but only got {files.Length}");
            }
            SpecUtil.LogSpecDebug(args.Spec, args.Conf.OCISeccomp);
            int next = 0;
            var stdios = new List<HostFD>();
            if (!terminal)
            {
                for (int i = 0; i < 3; i++)
                {
                    stdios.Add(DupFile(files[next++], "stdio files"));
                }
            }
            var goferFilestoreFDs = new List<HostFD>();
            for (int i = 0; i < args.NumGoferFilestoreFDs; i++)
            {
                goferFilestoreFDs.Add(DupFile(files[next++], "overlay filestore file"));
            }
            HostFD? devGoferFD = null;
            if (args.IsDevIoFilePresent)
            {
                devGoferFD = DupFile(files[next++], "dev gofer file");
            }
            var goferFDs = new List<HostFD>();
            while (next < files.Length)
            {
                goferFDs.Add(DupFile(files[next++], "gofer files"));
            }
            bool started = Restorer!.RestoreSubcontainer(args.Spec, args.Conf, L, args.CID, stdios, goferFDs, goferFilestoreFDs, devGoferFD, [.. args.GoferMountConfs ?? []]);
            Log.Debugf($"Container restored, cid: {args.CID}");
            return new RestoreReply { KernelStarted = started };
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException or IOException or Gvx.State.StateException)
        {
            Log.Debugf($"containerManager.RestoreSubcontainer failed, cid: {args.CID}, err: {e.Message}");
            OnRestoreFailed(new InvalidOperationException($"RestoreSubcontainer failed: {e.Message}", e));
            throw;
        }
    }

    private static HostFD DupFile(Microsoft.Win32.SafeHandles.SafeFileHandle file, string what)
    {
        if (HostFD.NewFromFile(file, out HostFD f) is var e && e != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"error dup'ing {what}: {LinuxErr.HostMessage(e)}");
        }
        return f;
    }
}

/// <summary>A Stream over a stateio.BufReader, which it closes.</summary>
internal sealed class BufReaderStream(BufReader r) : Stream
{
    private bool _closed;

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        Errno err = r.Read(buffer, out int n);
        if (err == GoErr.EOF || (n > 0 && err != Errno.NOERRNO))
        {
            return n;
        }
        if (err != Errno.NOERRNO)
        {
            throw new IOException(err.Message());
        }
        return n;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_closed)
        {
            _closed = true;
            r.Close();
        }
        base.Dispose(disposing);
    }
}

public sealed partial class Loader
{
    /// <summary>
    /// The host filesystem seccomp level to install when restoring
    /// containers from a checkpoint with the given metadata (Go:
    /// restoreHostFSAccess).
    /// </summary>
    internal HostFSAccess RestoreHostFSAccess(IEnumerable<ContainerInfo> containers, IReadOnlyDictionary<string, string> metadata) =>
        HostFSAccessFor(SavedHostFSAccess(metadata), containers);

    internal bool NoRootContainerEnabled => _noRootContainer.Enabled;

    internal void StartWatchdog() => _watchdog.Start();

    internal void RefreshControlHandlers() => _ctrl.RefreshHandlers();

    internal void InstallSeccompFiltersForRestore(HostFSAccess hostFS) => InstallSeccompFilters(hostFS);

    internal void RegisterContainerNameLockedInternal(Spec spec, string cid, string containerName) => RegisterContainerNameLocked(spec, cid, containerName);

    // Go: the watchdog replacement of restore.
    internal void ReplaceWatchdogForRestore()
    {
        var dogOpts = Gvx.Sentry.Watchdog.DefaultOpts;
        dogOpts.TaskTimeoutAction = Gvx.Sentry.Watchdog.ParseAction(Root.Conf.WatchdogAction);
        // Give the containers extra time to restore.
        dogOpts.StartupTimeout = 3L * 60 * 1_000_000_000;
        var dog = Gvx.Sentry.Watchdog.New(K, dogOpts);
        _watchdog.Stop();
        _watchdog = dog;
    }

    /// <summary>Records a completed restore and wakes waiters (Go: the loader half of onRestoreDone).</summary>
    internal void SetRestoreDone(Savings s)
    {
        lock (Mu)
        {
            State = LoaderState.Restored;
            _savings = s;
        }
        _restoreDone.Set();
    }

    /// <summary>
    /// Adds the restore descriptors of a container's gofer mounts to fdmap
    /// (Go: containerMounter.configureRestore). Callers hold Mu.
    /// </summary>
    internal void ConfigureRestore(ContainerInfo cont, Dictionary<ResourceID, int> fdmap, Dictionary<ResourceID, MemoryFile> mfmap, HashSet<string> sharedMfs, HashSet<ResourceID> fsCheckpointedMfs)
    {
        ContainerMounter c = NewContainerMounter(cont);
        // The rootfs always takes a gofer descriptor.
        var rootKey = new ResourceID(c.ContainerName, "/");
        fdmap[rootKey] = c.GoferFDs.Remove();
        if (c.GoferMountConfs[0].IsFilestorePresent())
        {
            MemoryFile mf;
            bool loaded;
            try
            {
                (mf, loaded) = CreatePrivateMemoryFile(c.GoferFilestoreFDs.RemoveAsFD(), rootKey, c.ContainerID, FsRestore);
            }
            catch (InvalidOperationException e)
            {
                throw new InvalidOperationException($"failed to create private memory file for mount rootfs: {e.Message}", e);
            }
            mfmap[rootKey] = mf;
            if (loaded)
            {
                fsCheckpointedMfs.Add(rootKey);
            }
        }
        // PrepareMounts takes the remaining descriptors for submounts.
        List<MountInfo> mounts = PrepareMounts(c, c.Conf);
        foreach (MountInfo submount in mounts)
        {
            if (submount.Hint is not null && submount.Hint.ShouldShareMount())
            {
                if (sharedMfs.Contains(submount.Hint.Name))
                {
                    // Another container restored this shared mount.
                    submount.GoferFD?.Close();
                    submount.GoferFD = null;
                    submount.FilestoreFD?.Close();
                    submount.FilestoreFD = null;
                    continue;
                }
                sharedMfs.Add(submount.Hint.Name);
            }
            var key = new ResourceID(c.ContainerName, submount.Mount.Destination);
            if (submount.GoferFD is not null)
            {
                fdmap[key] = (int)submount.GoferFD.Release();
            }
            if (submount.FilestoreFD is not null)
            {
                HostFD filestore = submount.FilestoreFD;
                submount.FilestoreFD = null;
                MemoryFile mf;
                bool loaded;
                try
                {
                    (mf, loaded) = CreatePrivateMemoryFile(filestore, key, c.ContainerID, FsRestore);
                }
                catch (InvalidOperationException e)
                {
                    throw new InvalidOperationException($"failed to create private memory file for mount {GoText.Quote(submount.Mount.Destination)}: {e.Message}", e);
                }
                mfmap[key] = mf;
                if (loaded)
                {
                    fsCheckpointedMfs.Add(key);
                }
            }
        }
    }
}
