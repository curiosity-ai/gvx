// Port of the mount opening of pkg/gvx/mounts.go (validateHostMountPlacements,
// openMountsWithMode, prepareHostPath, sortMountsByDepth, hostMounts,
// usesHostDirs, closeMounts) and of chunkmemory.go.
//
// It also ports openVolumeImageWithMode, checkNoLegacyHostfsVolume, and the
// ext4lite volume paths of openMountsWithMode (restore mode is not ported).

using Gvx.Errors;
using Gvx.Runsc;
using Gvx.Sentry.Fsimpl.Chunkcache;
using Gvx.Sentry.Fsimpl.Ext4lite;
using Ext4 = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite;
using Ext4Volume = Gvx.Sentry.Fsimpl.Ext4lite.Volume;
using LinuxAbi = Gvx.Abi.Linux;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Safemem;
using HostMount = Gvx.Hostlockdown.HostMount;
using HostfsWorkspace = Gvx.Sentry.Fsimpl.Hostfs.Workspace;
using UsageKind = Gvx.Sentry.Usage.MemoryKind;
using WorkspaceOpenOptions = Gvx.Sentry.Fsimpl.Hostfs.WorkspaceOpenOptions;

namespace Gvx.Sdk;

/// <summary>
/// A Mount that New has prepared (Go: sandboxMount). A bind mount or a hostfs
/// volume holds its absolute host path and its open hostfs workspace. An
/// ext4lite volume holds its open volume.
/// </summary>
internal sealed class SandboxMount(Mount m)
{
    public Mount Mount = m;
    public string HostPath = "";
    public bool HostFile;
    public bool BackingReadOnly;
    public HostfsWorkspace? Workspace;
    public Ext4Volume? Volume;
    public Ext4Volume? UpperVolume;
    public bool Dynamic;

    /// <summary>The mount holds a consumed macOS Seatbelt file extension (Go: hasSandboxExt).</summary>
    public bool HasSandboxExt;

    /// <summary>The handle of that extension (Go: sandboxExtHandle).</summary>
    public long SandboxExtHandle = -1;
}

/// <summary>A size-capped ext4lite volume and its guest path (Go: cappedVolumeBinding).</summary>
internal readonly record struct CappedVolumeBinding(string GuestPath, Ext4Volume Volume, long MaxBytes);

/// <summary>The identity of a hostfs workspace (Go: workspaceKey).</summary>
internal readonly record struct WorkspaceKey(string Path, bool File, bool ReadOnly, bool IgnoreMeta, string PermMode, string SymlinkMode);

/// <summary>Moves the chunks of mapped files into the kernel memory file (Go: memoryFileChunks).</summary>
internal sealed partial class MemoryFileChunks(MemoryFile mf) : IChunkMemory
{
    public MemoryFile MemoryFile { get; } = mf;

    public Errno AllocateChunk(ulong length, out FileRange fr) => MemoryFile.Allocate(length, new AllocOpts { Kind = UsageKind.Anonymous }, out fr);

    public void IncRef(FileRange fr, uint memCgID) => MemoryFile.IncRef(fr, memCgID);

    public void DecRef(FileRange fr) => MemoryFile.DecRef(fr);

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => MemoryFile.MapInternal(fr, at, out bs);

    public MemoryType MemoryType() => MemoryFile.MemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemoryFile.BufferReadAt(off, dst, out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemoryFile.BufferWriteAt(off, src, out n);

    public Errno DataFD(FileRange fr, out long fd) => MemoryFile.DataFD(fr, out fd);

    public long FD() => MemoryFile.FD();
}

public sealed partial class Sandbox
{
    /// <summary>
    /// Moves the chunks of mapped files into the kernel memory file. Linux
    /// systrap maps writable guest pages by the host descriptor of the memory
    /// file (Go: attachChunkMemory).
    /// </summary>
    private void AttachChunkMemory()
    {
        if (_memFile is null)
        {
            return;
        }
        var chunks = new MemoryFileChunks(_memFile);
        foreach (HostfsWorkspace ws in _workspaces)
        {
            ws.SetChunkMemory(chunks);
        }
        foreach (Ext4Volume vol in _volumes)
        {
            vol.SetChunkMemory(chunks);
        }
        _rootVolume?.SetChunkMemory(chunks);
    }

    // The placement record of validateHostMountPlacements.
    private sealed record HostMountPlacement(string GuestPath, string HostPath, bool IsFile, bool IgnoreMeta, bool UsesMeta, string MetaPath, string EffMeta, string SymlinkMode, string PermMode);

    private static Exception Invalid(string msg) => GvxErrors.Errorf($"{msg}: {GvxErrors.ErrInvalidConfig.Message}", GvxErrors.ErrInvalidConfig);

    private static Exception Invalid(string msg, Exception inner) => GvxErrors.Errorf($"{msg}: {inner.Message}: {GvxErrors.ErrInvalidConfig.Message}", inner, GvxErrors.ErrInvalidConfig);

    // Go: resolveHostPathCandidate.
    private (string Path, bool IsFile) ResolveHostPathCandidate(Mount m)
    {
        if (m.Kind == MountKind.Volume)
        {
            string root;
            try
            {
                root = _cfg.VolumeRoot();
            }
            catch (Exception e) when (e is GvxException or IOException)
            {
                throw GvxErrors.Errorf($"gvx: locate the volume directory: {e.Message}", e);
            }
            return (HostFiles.Join(root, m.VolumeName), false);
        }
        string abs = HostFiles.Abs(m.HostPath);
        HostPathType kind;
        try
        {
            kind = GvxSdk.ClassifyHostPath(abs);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            throw GvxErrors.Errorf($"gvx: bind source {GoText.Quote(abs)}: {e.Message}", e);
        }
        if (kind == HostPathType.File)
        {
            if (!HostFiles.EvalSymlinks(abs, out string resolved))
            {
                throw new GvxException($"gvx: resolve bind source {GoText.Quote(abs)}: lstat {abs}: no such file or directory");
            }
            return (resolved, true);
        }
        return (abs, false);
    }

    /// <summary>
    /// Verifies every hostfs mount and its MetaDir before any host directory
    /// is created, and returns the normalized MetaDir by mount index (Go:
    /// validateHostMountPlacements).
    /// </summary>
    internal Dictionary<int, string> ValidateHostMountPlacements(List<Mount> mounts)
    {
        var placements = new List<HostMountPlacement>();
        var normMeta = new Dictionary<int, string>();
        for (int i = 0; i < mounts.Count; i++)
        {
            Mount m = mounts[i];
            if (m.Kind == MountKind.Tmpfs)
            {
                continue;
            }
            if (m.Kind == MountKind.Overlay)
            {
                if (!m.IsOverlayHostLower)
                {
                    continue;
                }
            }
            else if (m.Kind == MountKind.Volume)
            {
                string driver = _cfg.ResolveVolumeDriverWithMigrate(m, false, HostEnv.Current);
                if ((m.SizeBytes > 0 || m.Ephemeral) && driver != MountDriver.Ext4lite)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support size or ephemeral");
                }
                if (m.MetaDir.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support MetaDir");
                }
                if (m.SymlinkMode.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support SymlinkMode");
                }
                if (m.PermMode.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support PermMode");
                }
                if (driver == MountDriver.Ext4lite)
                {
                    continue;
                }
            }

            (string hostPath, bool isFile) = ResolveHostPathCandidate(m);
            if (isFile && m.GuestPath == GvxSdk.WorkspaceGuestPath && _cfg.WorkspacePath.Length != 0)
            {
                throw Invalid($"gvx: WorkspacePath {GoText.Quote(hostPath)} is a file: it must be a directory");
            }
            if (isFile && m.MetaDir.Length != 0)
            {
                throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support MetaDir");
            }
            if (isFile && m.SymlinkMode.Length != 0)
            {
                throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support SymlinkMode");
            }
            if (isFile && m.PermMode.Length != 0)
            {
                throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support PermMode");
            }
            string effPermMode;
            try
            {
                effPermMode = GvxSdk.ParseHostPermMode(m.PermMode);
            }
            catch (GvxException e)
            {
                throw Invalid($"gvx: mount {m.GuestPath}", e);
            }
            if (effPermMode == HostPermMode.Host)
            {
                if (m.MetaDir.Length != 0)
                {
                    throw Invalid($"gvx: mount {m.GuestPath}: PermMode {GoText.Quote(HostPermMode.Host)} cannot be combined with MetaDir");
                }
                if (m.SymlinkMode == SymlinkMode.Virtual)
                {
                    throw Invalid($"gvx: mount {m.GuestPath}: PermMode {GoText.Quote(HostPermMode.Host)} cannot be combined with SymlinkMode {GoText.Quote(SymlinkMode.Virtual)}");
                }
            }
            string effSymlinkMode;
            try
            {
                effSymlinkMode = GvxSdk.ParseSymlinkMode(m.SymlinkMode);
                GvxSdk.CheckSymlinkModeHost(effSymlinkMode, HostFiles.Goos);
            }
            catch (GvxException e)
            {
                throw Invalid($"gvx: mount {m.GuestPath}", e);
            }
            if (effPermMode == HostPermMode.Host && m.SymlinkMode.Length == 0)
            {
                effSymlinkMode = SymlinkMode.Contained;
            }

            string metaPath = "";
            if (m.MetaDir.Length != 0)
            {
                try
                {
                    GvxSdk.ValidateMetaDir(m.MetaDir);
                }
                catch (Exception e) when (e is GvxException or GoPathException)
                {
                    throw Invalid($"gvx: mount {m.GuestPath}", e);
                }
                string absMeta = HostFiles.Abs(m.MetaDir);
                string candMeta = GvxSdk.ResolveSymlinkPrefix(HostFiles.Clean(absMeta));
                if (!GvxSdk.SameHostPath(hostPath, candMeta))
                {
                    if (GvxSdk.HostPathContainsStrict(hostPath, candMeta))
                    {
                        throw Invalid($"gvx: mount {m.GuestPath}: MetaDir {GoText.Quote(m.MetaDir)} must not lie inside host path {GoText.Quote(hostPath)}");
                    }
                    if (GvxSdk.HostPathContainsStrict(candMeta, hostPath))
                    {
                        throw Invalid($"gvx: mount {m.GuestPath}: MetaDir {GoText.Quote(m.MetaDir)} must not be an ancestor of host path {GoText.Quote(hostPath)}");
                    }
                    metaPath = candMeta;
                }
            }
            string effMeta = metaPath.Length != 0 ? metaPath : hostPath;

            bool ignoreMeta = m.IsOverlayHostLower;
            bool usesMeta = !ignoreMeta && effPermMode != HostPermMode.Host;
            if (ignoreMeta && isFile)
            {
                throw Invalid($"gvx: overlay lower {GoText.Quote(hostPath)} must be a directory");
            }
            foreach (HostMountPlacement prev in placements)
            {
                if (!isFile && !prev.IsFile && !ignoreMeta && !prev.IgnoreMeta)
                {
                    bool sameHost = GvxSdk.SameHostPath(hostPath, prev.HostPath);
                    if (sameHost && effPermMode != prev.PermMode)
                    {
                        throw Invalid($"gvx: mounts {prev.GuestPath} and {m.GuestPath} share host path {GoText.Quote(hostPath)} with conflicting PermMode settings");
                    }
                    if (sameHost && effSymlinkMode != prev.SymlinkMode)
                    {
                        throw Invalid($"gvx: mounts {prev.GuestPath} and {m.GuestPath} share host path {GoText.Quote(hostPath)} with conflicting SymlinkMode settings");
                    }
                    if (usesMeta && prev.UsesMeta)
                    {
                        bool sameEff = GvxSdk.SameHostPath(effMeta, prev.EffMeta);
                        if (sameHost && !sameEff)
                        {
                            throw Invalid($"gvx: mounts {prev.GuestPath} and {m.GuestPath} share host path {GoText.Quote(hostPath)} with conflicting MetaDir settings");
                        }
                        if (!sameHost && sameEff)
                        {
                            throw Invalid($"gvx: mounts {prev.GuestPath} and {m.GuestPath} target distinct host directories with the same metadata directory");
                        }
                    }
                }
                if (metaPath.Length != 0)
                {
                    if (GvxSdk.SameHostPath(metaPath, prev.HostPath) || GvxSdk.HostPathContainsStrict(prev.HostPath, metaPath) || GvxSdk.HostPathContainsStrict(metaPath, prev.HostPath))
                    {
                        throw Invalid($"gvx: mount {m.GuestPath} MetaDir {GoText.Quote(m.MetaDir)} overlaps mount {prev.GuestPath} host path");
                    }
                    if (prev.MetaPath.Length != 0 && (GvxSdk.HostPathContainsStrict(prev.MetaPath, metaPath) || GvxSdk.HostPathContainsStrict(metaPath, prev.MetaPath)))
                    {
                        throw Invalid($"gvx: mount {m.GuestPath} MetaDir {GoText.Quote(m.MetaDir)} overlaps mount {prev.GuestPath} MetaDir");
                    }
                }
                if (prev.MetaPath.Length != 0)
                {
                    if (GvxSdk.SameHostPath(prev.MetaPath, hostPath) || GvxSdk.HostPathContainsStrict(hostPath, prev.MetaPath) || GvxSdk.HostPathContainsStrict(prev.MetaPath, hostPath))
                    {
                        throw Invalid($"gvx: mount {m.GuestPath} host path {GoText.Quote(hostPath)} overlaps mount {prev.GuestPath} MetaDir");
                    }
                }
            }
            placements.Add(new HostMountPlacement(m.GuestPath, hostPath, isFile, ignoreMeta, usesMeta, metaPath, effMeta, effSymlinkMode, effPermMode));
            normMeta[i] = metaPath;
        }
        return normMeta;
    }

    /// <summary>
    /// Prepares the host paths, opens one hostfs workspace for each bind mount
    /// and hostfs volume, and records the mounts in the order the guest
    /// mounts them (Go: openMounts). It must run before the host lockdown.
    /// </summary>
    internal void OpenMounts()
    {
        var shared = new Dictionary<WorkspaceKey, HostfsWorkspace>();
        List<Mount> mountList = _cfg.MountList();
        Dictionary<int, string> normMeta = ValidateHostMountPlacements(mountList);
        var rwVolumes = new HashSet<string>(StringComparer.Ordinal);
        var roVolumes = new Dictionary<string, Ext4Volume>(StringComparer.Ordinal);
        var roLimits = new Dictionary<string, long>(StringComparer.Ordinal);

        Ext4Volume OpenRW(Mount vm)
        {
            string image = _cfg.VolumeImagePath(vm);
            if (rwVolumes.Contains(image) || roVolumes.ContainsKey(image))
            {
                throw Invalid($"gvx: volume {vm.VolumeLabel()} is mounted twice");
            }
            rwVolumes.Add(image);
            return OpenVolumeImage(vm, image);
        }
        Ext4Volume OpenRO(Mount vm)
        {
            vm = vm with { ReadOnly = true };
            string image = _cfg.VolumeImagePath(vm);
            if (rwVolumes.Contains(image))
            {
                throw Invalid($"gvx: volume {vm.VolumeLabel()} is mounted twice");
            }
            if (roLimits.TryGetValue(image, out long lim) && lim != vm.SizeBytes)
            {
                throw Invalid($"gvx: shared read-only volume {vm.VolumeLabel()} has conflicting size limits ({lim} vs {vm.SizeBytes})");
            }
            if (roVolumes.TryGetValue(image, out Ext4Volume? existing))
            {
                return existing;
            }
            Ext4Volume vol = OpenVolumeImage(vm, image);
            roVolumes[image] = vol;
            roLimits[image] = vm.SizeBytes;
            _volumes.Add(vol);
            return vol;
        }

        if (_cfg.RootVolume.Length != 0)
        {
            Mount rm = Config.ParseRootVolumeMount(_cfg.RootVolume);
            string image = _cfg.VolumeImagePath(rm);
            CheckNoLegacyHostfsVolume(rm, image);
            rwVolumes.Add(image);
            _rootVolume = OpenVolumeImage(rm, image);
        }
        for (int idx = 0; idx < mountList.Count; idx++)
        {
            Mount m = mountList[idx];
            if (m.Kind == MountKind.Volume)
            {
                string driver = _cfg.ResolveVolumeDriver(m);
                if ((m.SizeBytes > 0 || m.Ephemeral) && driver != MountDriver.Ext4lite)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support size or ephemeral");
                }
                if (m.MetaDir.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support MetaDir");
                }
                if (m.SymlinkMode.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support SymlinkMode");
                }
                if (m.PermMode.Length != 0 && driver != MountDriver.Hostfs)
                {
                    throw Invalid($"gvx: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support PermMode");
                }
                m = m with { Driver = driver };
            }
            var sm = new SandboxMount(m);
            if (m.Kind == MountKind.Tmpfs)
            {
                sm.BackingReadOnly = false;
            }
            else if (m.Kind == MountKind.Overlay)
            {
                sm.BackingReadOnly = m.ReadOnly;
                if (_restoreBackingRO is not null && _restoreBackingRO.TryGetValue(m.GuestPath, out bool overlayRO))
                {
                    sm.BackingReadOnly = overlayRO;
                }
                if (!m.IsOverlayHostLower)
                {
                    OpenOverlayVolumeLower(sm, m, OpenRW, OpenRO);
                    _mounts.Add(sm);
                    continue;
                }
                (string hostPath, bool isFile) = PrepareHostPath(m);
                if (isFile)
                {
                    throw Invalid($"gvx: overlay lower {GoText.Quote(hostPath)} must be a directory");
                }
                sm.HostPath = hostPath;
                string effPermMode;
                try
                {
                    effPermMode = GvxSdk.ParseHostPermMode(m.PermMode);
                }
                catch (GvxException e)
                {
                    throw Invalid($"gvx: mount {m.GuestPath}", e);
                }
                string effSymlinkMode = m.SymlinkMode;
                if (effSymlinkMode.Length == 0)
                {
                    effSymlinkMode = effPermMode == HostPermMode.Host ? SymlinkMode.Contained : SymlinkMode.Virtual;
                }
                WorkspaceKey key = NewWorkspaceKey(hostPath, false, true, true, effPermMode, effSymlinkMode);
                if (!shared.TryGetValue(key, out HostfsWorkspace? ws))
                {
                    ws = OpenWorkspace(hostPath, new WorkspaceOpenOptions
                    {
                        ReadOnly = true,
                        IgnoreMeta = true,
                        SymlinkMode = effSymlinkMode,
                        PermMode = effPermMode,
                        RestoreMode = _openForRestore,
                    }, $"gvx: open overlay lower {m.GuestPath} from {GoText.Quote(hostPath)}");
                    shared[key] = ws;
                    _workspaces.Add(ws);
                }
                sm.Workspace = ws;
                if (m.HasOverlayUpper)
                {
                    Mount upperMount = m.OverlayUpperMount();
                    string upperImg = _cfg.VolumeImagePath(upperMount);
                    if (GvxSdk.SameHostPath(hostPath, upperImg) || GvxSdk.HostPathContainsStrict(hostPath, upperImg))
                    {
                        throw Invalid($"gvx: overlay upper {upperMount.VolumeLabel()} must not lie inside read-only host lower {GoText.Quote(hostPath)}");
                    }
                    CheckNoLegacyHostfsVolume(upperMount, upperImg);
                    Ext4Volume upperVol = OpenRW(upperMount);
                    _volumes.Add(upperVol);
                    sm.UpperVolume = upperVol;
                }
            }
            else if (m.Kind == MountKind.Volume && m.Driver == MountDriver.Ext4lite)
            {
                if (m.Ephemeral)
                {
                    if (_openForRestore)
                    {
                        throw Invalid($"{GvxErrors.ErrInvalidConfig.Message}: ephemeral ext4lite volume at {GoText.Quote(m.GuestPath)} cannot be restored");
                    }
                    _hasEphemeralVolume = true;
                    Ext4Volume vol = OpenEphemeralVolume(m);
                    _volumes.Add(vol);
                    sm.Volume = vol;
                    sm.BackingReadOnly = false;
                }
                else
                {
                    bool backingRO = m.ReadOnly;
                    if (_openForRestore && _restoreBackingRO is not null && _restoreBackingRO.TryGetValue(m.GuestPath, out bool savedRO))
                    {
                        backingRO = savedRO;
                    }
                    sm.BackingReadOnly = backingRO;
                    Mount openMount = m with { ReadOnly = backingRO };
                    if (backingRO)
                    {
                        sm.Volume = OpenRO(openMount);
                    }
                    else
                    {
                        Ext4Volume vol = OpenRW(openMount);
                        _volumes.Add(vol);
                        sm.Volume = vol;
                    }
                    if (m.SizeBytes > 0)
                    {
                        _cappedVolumes.Add(new CappedVolumeBinding(m.GuestPath, sm.Volume, m.SizeBytes));
                    }
                }
            }
            else
            {
                (string hostPath, bool isFile) = PrepareHostPath(m);
                if (isFile && m.GuestPath == GvxSdk.WorkspaceGuestPath && _cfg.WorkspacePath.Length != 0)
                {
                    throw Invalid($"gvx: WorkspacePath {GoText.Quote(hostPath)} is a file: it must be a directory");
                }
                if (isFile && m.MetaDir.Length != 0)
                {
                    throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support MetaDir");
                }
                if (isFile && m.SymlinkMode.Length != 0)
                {
                    throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support SymlinkMode");
                }
                if (isFile && m.PermMode.Length != 0)
                {
                    throw Invalid($"gvx: mount {m.GuestPath} is a regular file and does not support PermMode");
                }
                string metaDir = normMeta.TryGetValue(idx, out string? md) ? md : "";
                sm.HostPath = hostPath;
                sm.HostFile = isFile;
                string effPermMode;
                try
                {
                    effPermMode = GvxSdk.ParseHostPermMode(m.PermMode);
                }
                catch (GvxException e)
                {
                    throw Invalid($"gvx: mount {m.GuestPath}", e);
                }
                string effSymlinkMode = "";
                if (!isFile)
                {
                    if (m.SymlinkMode.Length != 0)
                    {
                        effSymlinkMode = m.SymlinkMode;
                    }
                    else
                    {
                        effSymlinkMode = effPermMode == HostPermMode.Host ? SymlinkMode.Contained : SymlinkMode.Virtual;
                    }
                }
                WorkspaceKey key = NewWorkspaceKey(hostPath, isFile, m.ReadOnly, false, effPermMode, effSymlinkMode);
                if (!shared.TryGetValue(key, out HostfsWorkspace? ws))
                {
                    ws = OpenWorkspace(hostPath, new WorkspaceOpenOptions
                    {
                        ReadOnly = m.ReadOnly,
                        MetaDir = metaDir,
                        SymlinkMode = isFile ? "" : effSymlinkMode,
                        PermMode = isFile ? "" : effPermMode,
                        RestoreMode = _openForRestore,
                    }, $"gvx: open mount {m.GuestPath} from {GoText.Quote(hostPath)}");
                    shared[key] = ws;
                    _workspaces.Add(ws);
                }
                sm.Workspace = ws;
                sm.BackingReadOnly = ws.ReadOnly();
            }
            _mounts.Add(sm);
            if (m.GuestPath == GvxSdk.WorkspaceGuestPath && m.Kind != MountKind.Overlay)
            {
                _workspace = sm.Workspace;
            }
        }
        SortMountsByDepth(_mounts);
    }

    // The volume-lower branch of an overlay mount in Go's openMountsWithMode.
    private void OpenOverlayVolumeLower(SandboxMount sm, Mount m, Func<Mount, Ext4Volume> openRW, Func<Mount, Ext4Volume> openRO)
    {
        string lowerImg = _cfg.VolumeImagePath(m);
        CheckNoLegacyHostfsVolume(m, lowerImg);
        if (m.HasOverlayUpper)
        {
            Mount upperMount = m.OverlayUpperMount();
            string upperImg = _cfg.VolumeImagePath(upperMount);
            if (lowerImg == upperImg)
            {
                throw Invalid($"gvx: overlay volume {upperMount.VolumeLabel()} is mounted twice");
            }
            CheckNoLegacyHostfsVolume(upperMount, upperImg);
            Ext4Volume upperVol = openRW(upperMount);
            _volumes.Add(upperVol);
            sm.UpperVolume = upperVol;
        }
        sm.Volume = openRO(m with { SizeBytes = 0 });
    }

    // Go: checkNoLegacyHostfsVolume.
    private static void CheckNoLegacyHostfsVolume(Mount m, string image)
    {
        if (m.ImagePath.Length != 0)
        {
            return;
        }
        if (HostFiles.TryStat(image, out _) == Errno.ENOENT)
        {
            string legacyDir = HostFiles.Join(HostFiles.Dir(image), m.VolumeName);
            if (HostFiles.TryStat(legacyDir, out HostStat st) == Errno.NOERRNO && st.IsDir)
            {
                throw GvxSdk.InvalidConfig($"volume {GoText.Quote(m.VolumeName)} already exists with driver {GoText.Quote(MountDriver.Hostfs)}");
            }
        }
    }

    /// <summary>
    /// Opens the image file of an ext4lite volume and creates it when it does
    /// not exist; a read-only mount never creates it (Go: openVolumeImage).
    /// </summary>
    private Ext4Volume OpenVolumeImage(Mount m, string image) => OpenVolumeImageWithMode(m, image, _openForRestore);

    // Go: openVolumeImageWithMode. A restore never creates the image and
    // defers the orphan cleanup of a writable volume to CompleteRestore.
    private static Ext4Volume OpenVolumeImageWithMode(Mount m, string image, bool forRestore)
    {
        if (VolumeFileStat.Try(image, true, out VolumeFileStat st) == Errno.NOERRNO && !st.IsRegular)
        {
            string typ = HostFiles.TryStat(image, out HostStat hs) == Errno.NOERRNO ? hs.TypeString() : "?---------";
            throw Invalid($"gvx: volume {m.VolumeLabel()}: {GoText.Quote(image)} is not a regular file (mode {typ})");
        }
        int flags = LinuxAbi.O_RDWR | LinuxAbi.O_CREAT;
        if (m.ReadOnly)
        {
            flags = LinuxAbi.O_RDONLY;
        }
        else if (forRestore)
        {
            flags = LinuxAbi.O_RDWR;
        }
        else if (m.ImagePath.Length == 0)
        {
            try
            {
                GoOs.MkdirAll(HostFiles.Dir(image), 0x1C0 /* 0o700 */);
            }
            catch (GoPathError e)
            {
                throw GvxErrors.Errorf($"gvx: create the volume directory: {e.Message}", e);
            }
        }
        int fd;
        try
        {
            fd = GoOs.Open(image, flags, 0x180 /* 0o600 */);
        }
        catch (GoPathError e)
        {
            throw GvxErrors.Errorf($"gvx: open volume {m.VolumeLabel()}: {e.Message}", e);
        }
        Ext4Error? err = Ext4Volume.Open(new Microsoft.Win32.SafeHandles.SafeFileHandle(fd, ownsHandle: true), new VolumeOptions
        {
            ReadOnly = m.ReadOnly,
            MaxBytes = m.SizeBytes,
            DeferOrphanCleanup = forRestore && !m.ReadOnly,
        }, out Ext4Volume? vol);
        if (err is null)
        {
            return vol!;
        }
        if (err.Is(Ext4.ErrVolumeInUse))
        {
            throw GvxErrors.Errorf($"gvx: volume {m.VolumeLabel()} is in use by another sandbox: {err.Message}", new Ext4ErrorException(err));
        }
        if (err.Is(Ext4.ErrInvalidVolumeSize) || err.Is(Ext4.ErrVolumeExceedsMaxBytes))
        {
            throw GvxErrors.Errorf($"gvx: mount volume {m.VolumeLabel()} from {GoText.Quote(image)}: {GvxErrors.ErrInvalidConfig.Message}: {err.Message}", GvxErrors.ErrInvalidConfig, new Ext4ErrorException(err));
        }
        throw GvxErrors.Errorf($"gvx: mount volume {m.VolumeLabel()} from {GoText.Quote(image)}: {err.Message}", new Ext4ErrorException(err));
    }


    private static HostfsWorkspace OpenWorkspace(string hostPath, WorkspaceOpenOptions opts, string prefix)
    {
        string? err = HostfsWorkspace.TryOpenWorkspace(hostPath, opts, out HostfsWorkspace? ws);
        if (err is not null)
        {
            throw new GvxException($"{prefix}: {err}");
        }
        return ws!;
    }

    /// <summary>
    /// The key of a host path; symbolic links resolve when they can, so two
    /// names of one path share a key (Go: newWorkspaceKey).
    /// </summary>
    internal static WorkspaceKey NewWorkspaceKey(string hostPath, bool file, bool readOnly, bool ignoreMeta, string permMode, string symlinkMode)
    {
        if (HostFiles.EvalSymlinks(hostPath, out string resolved))
        {
            hostPath = resolved;
        }
        return new WorkspaceKey(hostPath, file, readOnly, ignoreMeta, permMode, symlinkMode);
    }

    /// <summary>
    /// The absolute host path of a bind or volume mount and whether it is a
    /// regular file. It creates a missing directory when the mount asks (Go:
    /// prepareHostPath).
    /// </summary>
    private (string Path, bool IsFile) PrepareHostPath(Mount m)
    {
        if (m.Kind == MountKind.Volume)
        {
            string root;
            try
            {
                root = _cfg.VolumeRoot();
            }
            catch (Exception e) when (e is GvxException or IOException)
            {
                throw GvxErrors.Errorf($"gvx: locate the volume directory: {e.Message}", e);
            }
            string dir = HostFiles.Join(root, m.VolumeName);
            MkdirAll(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, $"gvx: create volume {GoText.Quote(m.VolumeName)}");
            return (dir, false);
        }
        string abs = HostFiles.Abs(m.HostPath);
        HostPathType kind;
        try
        {
            kind = GvxSdk.ClassifyHostPath(abs);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            throw GvxErrors.Errorf($"gvx: bind source {GoText.Quote(abs)}: {e.Message}", e);
        }
        switch (kind)
        {
            case HostPathType.File:
                if (!HostFiles.EvalSymlinks(abs, out string resolved))
                {
                    throw new GvxException($"gvx: resolve bind source {GoText.Quote(abs)}: lstat {abs}: no such file or directory");
                }
                return (resolved, true);
            case HostPathType.Missing:
                if (m.CreateHostPathIfMissing)
                {
                    MkdirAll(abs, (UnixFileMode)0x1ED, $"gvx: create bind source {GoText.Quote(abs)}");
                }
                break;
        }
        return (abs, false);
    }

    // os.MkdirAll with Go's error text after prefix.
    private static void MkdirAll(string dir, UnixFileMode mode, string prefix)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(dir);
            }
            else
            {
                Directory.CreateDirectory(dir, mode);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Errno errno = e is UnauthorizedAccessException ? Errno.EACCES : Errno.EIO;
            throw GvxErrors.Errorf($"{prefix}: mkdir {dir}: {errno.Message()}", e);
        }
    }

    /// <summary>
    /// Orders mounts by increasing guest path depth; mounts of equal depth
    /// keep their order (Go: sortMountsByDepth).
    /// </summary>
    internal static void SortMountsByDepth(List<SandboxMount> mounts)
    {
        SandboxMount[] sorted = [.. mounts.Select((m, i) => (m, i)).OrderBy(static p => p.m.Mount.GuestPath.Count(static c => c == '/')).ThenBy(static p => p.i).Select(static p => p.m)];
        mounts.Clear();
        mounts.AddRange(sorted);
    }

    /// <summary>The host directories and files that the lockdown must allow (Go: hostMounts).</summary>
    internal List<HostMount> HostMounts()
    {
        var list = new List<HostMount>();
        var metaIndices = new List<int>();
        foreach (SandboxMount m in _mounts)
        {
            if (m.Mount.Kind == MountKind.Overlay)
            {
                if (m.Workspace is not null)
                {
                    list.Add(new HostMount { Path = m.HostPath, ReadOnly = true, File = false });
                }
                continue;
            }
            if (m.Mount.Kind != MountKind.Tmpfs && m.Volume is null)
            {
                list.Add(new HostMount { Path = m.HostPath, ReadOnly = m.Mount.ReadOnly, File = m.HostFile });
                if (m.Workspace is not null)
                {
                    string metaDir = m.Workspace.MetaDir();
                    if (metaDir.Length != 0)
                    {
                        bool matched = false;
                        foreach (int idx in metaIndices)
                        {
                            if (GvxSdk.SameHostPath(list[idx].Path, metaDir))
                            {
                                list[idx] = list[idx] with { ReadOnly = list[idx].ReadOnly && m.Mount.ReadOnly };
                                matched = true;
                                break;
                            }
                        }
                        if (!matched)
                        {
                            metaIndices.Add(list.Count);
                            list.Add(new HostMount { Path = metaDir, ReadOnly = m.Mount.ReadOnly, File = false });
                        }
                    }
                }
            }
        }
        foreach (SandboxServeMount sm in _serveMounts)
        {
            if (sm.HostPath.Length != 0)
            {
                list.Add(new HostMount { Path = sm.HostPath, ReadOnly = sm.Mount.ReadOnly, File = sm.SingleFile });
            }
        }
        return list;
    }

    /// <summary>Whether a mount opened a host directory or file (Go: usesHostDirs).</summary>
    internal bool UsesHostDirs()
    {
        foreach (SandboxMount m in _mounts)
        {
            if (m.Workspace is not null || (m.Mount.Kind != MountKind.Tmpfs && m.Mount.Kind != MountKind.Overlay && m.Volume is null))
            {
                return true;
            }
        }
        foreach (SandboxServeMount sm in _serveMounts)
        {
            if (sm.HostPath.Length != 0)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Closes every hostfs workspace and every ext4lite volume once (Go: closeMounts).</summary>
    // The macOS Seatbelt file extensions that dynamic binds consumed (Go: sandboxExtHandles).
    private readonly List<long> _sandboxExtHandles = [];

    // Revokes a consumed extension; a failure has no caller to report to.
    private static void ReleaseSandboxExt(long handle)
    {
        try
        {
            Gvx.Hostlockdown.Hostlockdown.ReleaseFileExtension(handle);
        }
        catch (Gvx.Hostlockdown.LockdownException)
        {
        }
    }

    internal Exception? CloseMounts()
    {
        var errs = new List<Exception>();
        foreach (HostfsWorkspace ws in _workspaces)
        {
            Errno err = ws.Close();
            if (err != Errno.NOERRNO)
            {
                errs.Add(new LinuxErrorException(err));
            }
        }
        foreach (long h in _sandboxExtHandles)
        {
            try
            {
                Gvx.Hostlockdown.Hostlockdown.ReleaseFileExtension(h);
            }
            catch (Gvx.Hostlockdown.LockdownException e)
            {
                errs.Add(e);
            }
        }
        _sandboxExtHandles.Clear();
        foreach (Ext4Volume vol in _volumes)
        {
            Ext4Error? err = vol.Close();
            if (err is not null)
            {
                errs.Add(GvxErrors.Errorf($"gvx: close volume: {err.Message}", new Ext4ErrorException(err)));
            }
        }
        if (_rootVolume is not null)
        {
            Ext4Error? err = _rootVolume.Close();
            if (err is not null)
            {
                errs.Add(GvxErrors.Errorf($"gvx: close root volume: {err.Message}", new Ext4ErrorException(err)));
            }
            _rootVolume = null;
        }
        _workspaces = [];
        _volumes = [];
        _cappedVolumes = [];
        _mounts = [];
        _workspace = null;
        _rootUpperExisting = false;
        return GvxErrors.Join([.. errs]);
    }
}
