// Port of pkg/gvx/restore.go (Restore, restoreNetworkArgs, openManifestLayers,
// and the instance checks of validateCheckpointManifest), the restore parts
// of erofs_restore.go (the EROFS descriptor map), and runRestoredKernel and
// activateRestoredStdio of kernel_runner.go and boot_stdio.go.
//
// The restore loads the kernel that a C# Checkpoint saved. Hostfs binds and
// hostfs volumes reopen their workspaces in restore mode (wsMap). rpcfs mounts restore detached, or attached to the client of
// a ServeMount: its Client, or a local client over its host path
// (RpcfsLocal.cs).

using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Sentry.Checkpoint;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.State.Stateio;
using Gvx.Sentry.Vfs;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using InetStack = Gvx.Sentry.Inet.IStack;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using NB = Gvx.Netbackend.Netbackend;
using NetStack = Gvx.Tcpip.Stack.Stack;
using SentryNetstack = Gvx.Sentry.Socket.Netstack.Stack;
using TuningKeys = Gvx.Tuning.Tuning;
using X86 = Gvx.Cpuid.Amd64.Cpuid;

namespace Gvx.Sdk;

/// <summary>Configures Restore (Go: RestoreOptions).</summary>
public sealed record RestoreOptions
{
    /// <summary>The directory with manifest.json, state.img, pages.meta, and pages.img.</summary>
    public string Dir { get; init; } = "";
}

/// <summary>Reattaches the network of a restored root stack (Go: restoreNetworkArgs).</summary>
internal sealed class RestoreNetworkArgs(Sandbox sb, ManifestEth0? eth0) : Gvx.Sentry.Inet.INetworkArgs
{
    /// <summary>The failure behind an errno result, with Go's text.</summary>
    public Exception? Err;

    public Errno ConfigureNetwork(InetStack st)
    {
        try
        {
            sb.ConfigureRestoredNetwork(st, eth0);
            return Errno.NOERRNO;
        }
        catch (GvxException e)
        {
            Err = e;
            return Errno.EINVAL;
        }
    }
}

public sealed partial class Sandbox
{
    private Dictionary<string, bool>? _restoreBackingRO;
    private bool _openForRestore;
    private KernelT? _restoredKernel;
    private RestoreStdioCollector? _restoredStdio;

    // Go: restoreNetworkArgs.ConfigureNetwork.
    internal void ConfigureRestoredNetwork(InetStack st, ManifestEth0? eth0)
    {
        if (st is not SentryNetstack ns || ns.TcpipStack is null)
        {
            throw new GvxException("gvx: restored root network stack is nil");
        }
        NetStack restored = ns.TcpipStack;
        Eth0Config? cfg = eth0 is null ? null : new Eth0Config
        {
            Addresses = [.. eth0.Addresses ?? []],
            MTU = eth0.MTU,
            Routes = [.. (eth0.Routes ?? []).Select(static r => new Eth0Route(r.Destination, r.Gateway, r.MTU))],
        };
        void Rebind()
        {
            if (_portForwarder?.RebindRestore(restored) is { } perr)
            {
                throw new GvxException($"gvx: rebind port forwarder to restored stack: {perr.Message}");
            }
        }
        switch (_cfg.NetworkMode)
        {
            case NetworkMode.NAT:
                if (_natForwarder is null)
                {
                    throw new GvxException("gvx: NAT forwarder is nil during restore");
                }
                if (_natForwarder.AttachRestoredStackWithConfig(restored, cfg) is { } nerr)
                {
                    throw new GvxException($"gvx: attach restored NAT stack: {nerr.Message}");
                }
                Rebind();
                // The guest stack of New is dead now: the forwarder moved to
                // the restored stack.
                if (_netStack is not null && !ReferenceEquals(_netStack, restored))
                {
                    _netStack.Close();
                }
                break;
            case NetworkMode.WireGuard:
                if (_wgEndpoint is null)
                {
                    throw new GvxException("gvx: WireGuard endpoint is nil during restore");
                }
                if (_wgEndpoint.AttachRestoredStack(restored) is { } werr)
                {
                    throw new GvxException($"gvx: attach restored WireGuard stack: {werr.Message}");
                }
                Rebind();
                break;
            case NetworkMode.Link:
                if (_packetLink is null)
                {
                    throw new GvxException("gvx: packet link is nil during restore");
                }
                if (_packetLink.AttachRestoredStackWithConfig(restored, cfg) is { } lerr)
                {
                    throw new GvxException($"gvx: attach restored packet link stack: {lerr.Message}");
                }
                Rebind();
                break;
            case NetworkMode.None:
                Rebind();
                if (_netStack is not null && !ReferenceEquals(_netStack, restored))
                {
                    _netStack.Close();
                }
                if (NB.AttachRestoredLoopbackStack(restored) is { } aerr)
                {
                    throw new GvxException($"gvx: attach restored loopback stack: {aerr.Message}");
                }
                break;
            default:
                throw new GvxException($"gvx: unsupported network mode {GoText.Quote(_cfg.NetworkMode)} during restore");
        }
        _netStack = restored;
    }

    /// <summary>
    /// Loads the checkpoint bundle in opts.Dir into a new Sandbox (Go:
    /// Restore). It opens every host handle, validates manifest.json, and
    /// applies the host lockdown before it loads the untrusted pages and
    /// kernel state. Restore owns Config.CheckpointListener,
    /// Config.ControlListener, and Config.LinkConn, and closes them on failure.
    /// </summary>
    public static Sandbox Restore(CancellationToken ct, Config cfg, RestoreOptions opts)
    {
        GvxSdk.InitRuntimeGlobals();
        GvxStateModel.Register();
        cfg = cfg.Clone();
        CheckpointManifest manifest;
        Dictionary<string, bool> restoreBackingRO;
        bool allowUnconfined;
        try
        {
            if (opts.Dir.Length == 0)
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: RestoreOptions.Dir is empty", GvxErrors.ErrInvalidConfig);
            }
            if (cfg.HttpProxy is not null)
            {
                // C#-only: checkpoints never run with the proxy, so no bundle carries its state.
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: the HTTP egress proxy cannot apply to Restore", GvxErrors.ErrInvalidConfig);
            }
            string profile = GvxSdk.ParseCPUProfile(cfg.CPUProfile);
            if (profile != CPUProfile.Host)
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: CPUProfile {GoText.Quote(profile)} cannot apply to Restore: the bundle holds the CPU features of the saved guest", GvxErrors.ErrInvalidConfig);
            }
            if (cfg.Extensions is { Count: > 0 })
            {
                GvxSdk.ValidateConfigExtensions(cfg, true);
                throw GvxErrors.ErrCheckpointExtensionUnsupported;
            }
            foreach (Mount cm in cfg.Mounts ?? [])
            {
                if (cm.Ephemeral)
                {
                    throw GvxErrors.Errorf($"{GvxErrors.ErrInvalidConfig.Message}: ephemeral ext4lite volume at {GoText.Quote(cm.GuestPath)} cannot be restored", GvxErrors.ErrInvalidConfig);
                }
            }
            manifest = GvxSdk.ReadAndParseManifest(opts.Dir);
            GvxSdk.ValidateManifestNATPolicy(manifest, cfg.NetworkPolicy is not null);
            GvxSdk.ValidateManifestMountsPreflight(manifest);
            allowUnconfined = cfg.AllowUnconfinedSystrap || Environment.GetEnvironmentVariable("GVX_ALLOW_NO_HYPERVISOR") == "1";
            cfg.Platform = GvxSdk.RestorePlatform(HostFiles.Goos, cfg.Platform, manifest.Platform, allowUnconfined);
            if (cfg.NetworkMode.Length == 0 && manifest.NetMode.Length != 0)
            {
                cfg.NetworkMode = manifest.NetMode;
            }
            if (cfg.Architecture.Length == 0 && manifest.Arch.Length != 0)
            {
                cfg.Architecture = manifest.Arch;
            }
            GvxSdk.InheritRestoreMountLimits(cfg, manifest);
            cfg.NormalizeWithMode(manifest.LayerDigests is { Count: > 0 });
            if (manifest.RootVolume != (cfg.RootVolume.Length != 0))
            {
                throw GvxErrors.Errorf($"{GvxErrors.ErrCheckpointManifest.Message}: root volume mismatch: bundle has {B(manifest.RootVolume)}, config has {B(cfg.RootVolume.Length != 0)}", GvxErrors.ErrCheckpointManifest);
            }
            restoreBackingRO = GvxSdk.PrepareRestoreConfigMounts(cfg, manifest, HostEnv.Current);
            GvxSdk.ApplyHostMemoryDefaults();
        }
        catch
        {
            CloseOwnedHandles(cfg);
            throw;
        }

        var sb = new Sandbox(cfg)
        {
            _restoreBackingRO = restoreBackingRO,
            _detachDebugLog = GvxSdk.AttachDebugLogSink(cfg.DebugLog),
        };
        sb.InitControlState();
        FileStream? stateFile = null, pagesMetaFile = null, pagesFile = null;
        Dictionary<ResourceID, int>? fdMap = null;
        try
        {
            sb.CaptureHostIdentity();
            if (cfg.HostCACerts)
            {
                try
                {
                    sb._hostCARoots = Gvx.Hostcerts.Hostcerts.Collect(cfg.Warnings is null ? null : new StreamWriter(cfg.Warnings) { AutoFlush = true });
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw GvxErrors.Errorf($"gvx: read the host root certificates: {e.Message}", e);
                }
            }
            FileStream OpenReadOnly(string name)
            {
                try
                {
                    return GvxSdk.OpenBundleFileRead(opts.Dir, name);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or GvxException)
                {
                    throw GvxErrors.Errorf($"gvx: open checkpoint file {GoText.Quote(HostFiles.Join(opts.Dir, name))}: {e.Message}", e);
                }
            }
            stateFile = OpenReadOnly(GvxSdk.CheckpointStateFileName);
            pagesMetaFile = OpenReadOnly(GvxSdk.CheckpointPagesMetaFileName);
            pagesFile = OpenReadOnly(GvxSdk.CheckpointPagesFileName);

            OpenedPlatform opened = OpenPlatform(cfg.Platform, !cfg.DisableHostLockdown, allowUnconfined);
            sb._plat = (Gvx.Sentry.Platform.IPlatform)opened.Plat!;
            sb._platName = opened.Name;
            sb._fallbackFrom = opened.FallbackFrom;
            _ = sb._plat.MinUserAddress();
            sb._featureSet = X86.HostFeatureSet();
            // The clocks prepare their counter thunk with mprotect, which the
            // host lockdown denies, so they start before it (Go samples them
            // right before the load).
            Gvx.Sentry.Time.IClocks clocks = sb.NewBootClocks();

            if (sb.HasLayerSource())
            {
                sb.InitOCILayers(ct);
            }
            else
            {
                sb.OpenManifestLayers(manifest.LayerDigests ?? []);
            }

            sb._openForRestore = true;
            sb.OpenMounts();
            sb.OpenServeMountsForRestore();
            sb.ValidateCheckpointManifest(manifest);
            sb.InitNetstack();

            ulong hostRAM = GvxSdk.HostMemory().Bytes;
            (ulong restoreLimit, _) = GvxSdk.EffectiveMemoryLimit(sb._cfg.Resources.MemoryBytes, hostRAM, sb._cfg.Tuning);
            MemoryFile mf = GvxSdk.CreateKernelMemoryFile(GvxSdk.RestoreFileLimit(restoreLimit, manifest.MemoryLimitBytes), sb._platName == "systrap");
            sb._memFile = mf;
            sb.AttachChunkMemory();

            if (cfg.CheckpointDir.Length != 0)
            {
                sb._ckptFiles = CheckpointBundleFiles.Open(cfg.CheckpointDir);
            }

            if (!cfg.DisableHostLockdown)
            {
                try
                {
                    sb._lockdown = sb.ApplyHostLockdown();
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    throw GvxErrors.Errorf($"gvx: apply host lockdown: {e.Message}", e);
                }
                InstallHostLockdownBridges();
            }

            var k = new KernelT(sb._plat!) { AllowSUID = sb._cfg.AllowSUID };
            k.SetMemoryFile(mf);
            if (sb._cfg.Resources.MemoryBytes > 0)
            {
                k.SetReportedMemory(GvxSdk.ReportedMemory(sb._cfg.Resources.MemoryBytes, hostRAM));
            }
            _ = k.SetKernelLogBufLen(sb._cfg.Tuning.Size(TuningKeys.KernelLogBufLen));

            IContext loadCtx = k.SupervisorContext();
            fdMap = sb.BuildRestoreEROFSFDMap();
            loadCtx = Gvx.Context.WithValue(loadCtx, VfsPkg.CtxRestoreFilesystemFDMap, (IReadOnlyDictionary<ResourceID, int>)fdMap);
            var mfMap = new Dictionary<ResourceID, MemoryFile>();
            loadCtx = MemoryFile.WithMemoryFileMap(loadCtx, mfMap);
            Dictionary<ResourceID, Gvx.Sentry.Fsimpl.Hostfs.Workspace> wsMap = sb.RestoreWorkspaceMap();
            if (wsMap.Count > 0)
            {
                loadCtx = Gvx.Sentry.Fsimpl.Hostfs.Workspace.WithRestoreWorkspaces(loadCtx, wsMap);
            }
            Dictionary<string, Ext4Volume> volMap = sb.RestoreVolumeMap();
            if (volMap.Count > 0)
            {
                loadCtx = Gvx.Context.WithValue(loadCtx, Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.CtxRestoreVolumeMap, volMap);
            }
            loadCtx = sb.WithRpcfsRestoreConfig(loadCtx, manifest);
            var collector = new RestoreStdioCollector();
            loadCtx = Gvx.Context.WithValue(loadCtx, RestoreContext.Collector, collector);
            bool rawHost = false;
            if (cfg.TTY || GvxSdk.IsHostTerminal(cfg.Stdin))
            {
                rawHost = GvxSdk.IsHostTerminal(cfg.Stdin) || GvxSdk.IsHostTerminal(cfg.Stdout);
            }
            loadCtx = Gvx.Context.WithValue(loadCtx, RestoreContext.Stdio, new RestoreStdio(cfg.Stdin, cfg.Stdout, cfg.Stderr, rawHost));


            var asyncMFLoader = new AsyncMFLoader(loadCtx, new BufioReadCloser(pagesMetaFile), new IOReader(new FileReaderAt(pagesFile), 4 << 20, 1024, 4), mf);
            pagesMetaFile = null;
            pagesFile = null;
            asyncMFLoader.KickoffPrivate(loadCtx, mfMap);

            var netArgs = new RestoreNetworkArgs(sb, manifest.Eth0);
            Exception? loadErr = null;
            using (var stateReader = new BufioReadCloser(stateFile))
            {
                stateFile = null;
                try
                {
                    k.LoadFrom(loadCtx, stateReader, asyncMFLoader, clocks, null, netArgs);
                }
                catch (Exception e) when (e is Gvx.State.StateException or IOException or InvalidOperationException or NotSupportedException)
                {
                    loadErr = netArgs.Err ?? e;
                }
            }
            Exception? waitErr = asyncMFLoader.Wait();
            if (loadErr is not null || waitErr is not null)
            {
                k.Timekeeper()?.Destroy();
                Exception err = loadErr ?? waitErr!;
                throw err is GvxException ? err : GvxErrors.Errorf(err.Message, err);
            }
            k.IncCheckpointGenOnRestore();
            sb._restoredKernel = k;
            sb._restoredStdio = collector;
            return sb;
        }
        catch (Exception e)
        {
            stateFile?.Dispose();
            pagesMetaFile?.Dispose();
            pagesFile?.Dispose();
            Exception? closeErr = sb.Close();
            if (closeErr is not null)
            {
                throw GvxErrors.Errorf(e.Message + "\n" + closeErr.Message, e, closeErr);
            }
            throw;
        }
        finally
        {
            // Close the descriptors that no restored filesystem claimed.
            if (fdMap is not null)
            {
                foreach (int fd in fdMap.Values)
                {
                    _ = Gvx.Interop.Posix.Close(fd);
                }
            }
        }
    }

    private static string B(bool b) => b ? "true" : "false";

    // Go: hasLayerSource.
    private bool HasLayerSource() =>
        _cfg.OCILayerTars is { Count: > 0 } || _cfg.OCIImage.Length != 0 || _cfg.ELFBytes is { Length: > 0 } || _cfg.BinaryPath.Length != 0;

    // Go: openManifestLayers. Opens the cached EROFS layers that the bundle names.
    private void OpenManifestLayers(List<string> digests)
    {
        if (digests.Count == 0)
        {
            return;
        }
        Gvx.Oci.LayerCache cache = GvxSdk.ConfigLayerCache(_cfg);
        List<FileStream> files = cache.OpenLayerHandles(digests);
        try
        {
            for (int i = 0; i < files.Count; i++)
            {
                _layerHandles.Add(files[i]);
                _layerDigests.Add(GvxSdk.NormalizeEROFSDigest(digests[i]));
                _layerBytes += (ulong)files[i].Length;
            }
            files.Clear();
        }
        finally
        {
            foreach (FileStream f in files)
            {
                f.Dispose();
            }
        }
    }

    // Go: BuildRestoreEROFSFDMap over EROFSLayerMounts. Each layer handle is
    // duplicated under the unique ID that its filesystem saved.
    private Dictionary<ResourceID, int> BuildRestoreEROFSFDMap()
    {
        var fdMap = new Dictionary<ResourceID, int>();
        for (int i = 0; i < _layerHandles.Count; i++)
        {
            string digest = i < _layerDigests.Count ? _layerDigests[i] : "";
            ResourceID id = GvxSdk.EROFSUniqueID("/", i, digest);
            int dupFD = Gvx.Interop.Posix.Dup((int)_layerHandles[i].SafeFileHandle.DangerousGetHandle());
            if (dupFD < 0)
            {
                foreach (int fd in fdMap.Values)
                {
                    _ = Gvx.Interop.Posix.Close(fd);
                }
                throw new GvxException($"gvx: dup EROFS layer handle {GoText.Quote(id.ToString())}: {Gvx.Host.HostErrno.FromResult(dupFD).Message()}");
            }
            Gvx.Interop.Posix.Fcntl(dupFD, 2 /* F_SETFD */, 1 /* FD_CLOEXEC */);
            fdMap[id] = dupFD;
        }
        return fdMap;
    }

    // The hostfs workspaces by the unique IDs their filesystems saved (the
    // wsMap of Go's Restore).
    private Dictionary<ResourceID, Gvx.Sentry.Fsimpl.Hostfs.Workspace> RestoreWorkspaceMap()
    {
        var wsMap = new Dictionary<ResourceID, Gvx.Sentry.Fsimpl.Hostfs.Workspace>();
        foreach (SandboxMount sm in _mounts)
        {
            if (sm.Workspace is null)
            {
                continue;
            }
            string path = sm.Mount.Kind == MountKind.Overlay ? GvxSdk.OverlayLowerUniqueID(sm.Mount.GuestPath) : sm.Mount.GuestPath;
            wsMap[HostfsUniqueID(path)] = sm.Workspace;
        }
        return wsMap;
    }

    // The ext4lite volumes by the unique IDs their filesystems saved (the
    // volMap of Go's Restore).
    private Dictionary<string, Ext4Volume> RestoreVolumeMap()
    {
        var volMap = new Dictionary<string, Ext4Volume>(StringComparer.Ordinal);
        if (_rootVolume is not null)
        {
            volMap[GvxSdk.RootVolumeUniqueID] = _rootVolume;
        }
        foreach (SandboxMount sm in _mounts)
        {
            if (sm.Mount.Kind == MountKind.Overlay)
            {
                if (sm.Volume is not null)
                {
                    volMap[GvxSdk.OverlayLowerUniqueID(sm.Mount.GuestPath)] = sm.Volume;
                }
                if (sm.UpperVolume is not null)
                {
                    volMap[GvxSdk.OverlayUpperUniqueID(sm.Mount.GuestPath)] = sm.UpperVolume;
                }
            }
            else if (sm.Volume is not null)
            {
                volMap[sm.Mount.GuestPath] = sm.Volume;
            }
        }
        return volMap;
    }

    // Go: validateCheckpointManifest, the checks that need the opened sandbox.
    private void ValidateCheckpointManifest(CheckpointManifest m)
    {
        const string CM = "gvx: invalid checkpoint manifest";
        GvxException Err(string msg) => GvxErrors.Errorf($"{CM}: {msg}", GvxErrors.ErrCheckpointManifest);
        GvxSdk.ValidateManifestNATPolicy(m, _cfg.NetworkPolicy is not null);
        GvxSdk.ValidateManifestMountsPreflight(m);
        if (m.GOOS != HostFiles.Goos)
        {
            throw Err($"host OS mismatch: bundle has {GoText.Quote(m.GOOS)}, current host is {GoText.Quote(HostFiles.Goos)}");
        }
        if (m.GOARCH != HostFiles.Goarch)
        {
            throw Err($"host architecture mismatch: bundle has {GoText.Quote(m.GOARCH)}, current host is {GoText.Quote(HostFiles.Goarch)}");
        }
        string wantArch = _cfg.Architecture.Length != 0 ? _cfg.Architecture : HostFiles.Goarch;
        if (m.Arch != wantArch)
        {
            throw Err($"guest architecture mismatch: bundle has {GoText.Quote(m.Arch)}, config has {GoText.Quote(wantArch)}");
        }
        if (m.Platform != _platName)
        {
            throw Err($"platform mismatch: bundle has {GoText.Quote(m.Platform)}, active platform is {GoText.Quote(_platName)}");
        }
        if (m.UserAddressHoles is { Count: > 0 })
        {
            throw Err($"user address holes mismatch: bundle has [{string.Join(" ", m.UserAddressHoles.Select(static h => $"{{{h.Start} {h.End}}}"))}], active platform has []");
        }
        List<string> bundleDigests = m.LayerDigests ?? [];
        if (!bundleDigests.SequenceEqual(_layerDigests, StringComparer.Ordinal))
        {
            throw Err($"OCI layer digests mismatch: bundle has [{string.Join(" ", bundleDigests)}], config resolved [{string.Join(" ", _layerDigests)}]");
        }
        bool hasRootVol = _rootVolume is not null;
        if (m.RootVolume != hasRootVol)
        {
            throw Err($"root volume mismatch: bundle has {B(m.RootVolume)}, config has {B(hasRootVol)}");
        }
        List<PreparedMountInfo> prepared = PreparedMountInfos();
        GvxSdk.ValidateManifestMounts(m.Mounts, prepared, EffectiveServeMounts());
        lock (_mu)
        {
            // validateManifestMounts marks dynamic mounts and adds the
            // dynamic tmpfs mounts that the config omits.
            var byPath = _mounts.ToDictionary(static sm => sm.Mount.GuestPath, StringComparer.Ordinal);
            var added = new List<SandboxMount>();
            foreach (PreparedMountInfo p in prepared)
            {
                if (byPath.TryGetValue(p.Mount.GuestPath, out SandboxMount? sm))
                {
                    sm.Dynamic = p.Dynamic;
                }
                else
                {
                    added.Add(new SandboxMount(p.Mount) { Dynamic = p.Dynamic });
                }
            }
            if (added.Count > 0)
            {
                _mounts.AddRange(added);
                _mounts = [.. _mounts.OrderBy(static sm => sm.Mount.GuestPath.Count(static c => c == '/'))];
            }
        }
        if (m.NetMode.Length != 0 && m.NetMode != _cfg.NetworkMode)
        {
            throw Err($"network mode mismatch: bundle has {GoText.Quote(m.NetMode)}, config has {GoText.Quote(_cfg.NetworkMode)}");
        }
    }

    // Go: runRestoredKernel.
    private (int, Exception?) RunRestoredKernel(CancellationToken ct)
    {
        try
        {
            GvxSdk.InitRuntimeGlobals();
            Action? detach = null;
            if (_detachDebugLog is null && _cfg.DebugLog is not null)
            {
                detach = GvxSdk.AttachDebugLogSink(_cfg.DebugLog);
            }
            KernelT? k;
            RestoreStdioCollector? collector;
            MemoryFile? mf;
            lock (_mu)
            {
                k = _restoredKernel;
                _restoredKernel = null;
                collector = _restoredStdio;
                _restoredStdio = null;
                mf = _memFile;
                _memFile = null;
                if (mf is not null)
                {
                    _runMemFile = mf;
                }
            }
            if (k is null || mf is null)
            {
                return (1, GvxSdk.ErrRunConsumed);
            }
            Action? cleanupNetLog = null;
            Action? cleanupStdio = null;
            try
            {
                if (_netStack is { } ns)
                {
                    Gvx.Sentry.Socket.Netfilter.Netfilter.SetStackLog(ns, GvxSdk.KernelLogFunc(k));
                    cleanupNetLog = () => Gvx.Sentry.Socket.Netfilter.Netfilter.SetStackLog(ns, null);
                }
                ThreadGroup? tg = k.GlobalInit();
                if (tg is null)
                {
                    return (1, new GvxException("gvx: restored kernel has no global init process"));
                }
                cleanupStdio = ActivateRestoredStdio(tg, collector);
                ApplyInitialKernelLimits(k);
                if (_cfg.UnixForwards is { Count: > 0 })
                {
                    IContext sctx = k.SupervisorContext();
                    (VirtualDentry root, MountNamespace mntns) = GuestRoot(sctx, k);
                    var creds = Gvx.Sentry.Kernel.Auth.Credentials.NewRootCredentials(k.RootUserNamespace()!);
                    try
                    {
                        StartBootUnixForwards(ct, k, creds, root, mntns);
                    }
                    finally
                    {
                        root.DecRef(sctx);
                        mntns.DecRef(sctx);
                    }
                }
                return ExecuteActiveKernel(ct, k, tg, mf, GvxSdk.HostMemory().Bytes, "gvx: start restored Sentry kernel");
            }
            finally
            {
                cleanupStdio?.Invoke();
                CloseUnixForwards();
                cleanupNetLog?.Invoke();
                k.Timekeeper()?.Destroy();
                detach?.Invoke();
            }
        }
        catch (Exception e) when (e is GvxException or IOException or InvalidOperationException or VfsException)
        {
            return (1, e);
        }
        finally
        {
            CloseRunDone();
        }
    }

    // Go: activateRestoredStdio. Puts the host terminal in raw mode, starts
    // the host readers of the restored terminals and stdin pumps, and
    // registers them for checkpoint quiescing.
    private Action ActivateRestoredStdio(ThreadGroup tg, RestoreStdioCollector? collector)
    {
        List<TtyState> ttys = [];
        List<StdinPump> pumps = [];
        if (collector is not null)
        {
            lock (collector.Mu)
            {
                ttys.AddRange(collector.Ttys);
                pumps.AddRange(collector.Pumps);
            }
        }
        if (tg.TTY()?.Operations is TtyState ts && !ttys.Contains(ts))
        {
            ttys.Add(ts);
        }
        var cleanups = new List<Action>();
        if (_cfg.TTY || GvxSdk.IsHostTerminal(_cfg.Stdin))
        {
            (Action restoreTerm, _) = GvxSdk.EnterHostRawMode(_cfg.Stdin, _cfg.Stdout);
            cleanups.Add(restoreTerm);
            if (ttys.Count > 0)
            {
                List<TtyState> resized = ttys;
                cleanups.Add(GvxSdk.WatchHostWinch(_cfg.Stdin, _cfg.Stdout, (r, c) =>
                {
                    foreach (TtyState t in resized)
                    {
                        t.DeliverWinsize(new Gvx.Abi.Winsize { Row = r, Col = c });
                    }
                }));
            }
        }
        foreach (TtyState t in ttys)
        {
            t.EnsurePumpStarted();
            cleanups.Add(AddStdioQuiescer(t));
            cleanups.Add(t.Stop);
        }
        foreach (StdinPump p in pumps)
        {
            p.ActivateRestored();
            cleanups.Add(AddStdioQuiescer(p));
            cleanups.Add(p.Stop);
        }
        return () =>
        {
            for (int i = cleanups.Count - 1; i >= 0; i--)
            {
                cleanups[i]();
            }
        };
    }
}
