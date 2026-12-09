// Port of the Config mount validation of pkg/gvx/mounts.go (validateMounts,
// validateRootVolume, validateVolumeConflicts, Mount.validate,
// validateBindSource, hasHostDirs, mountList, volumeImagePath, and
// resolveVolumeDriver) and of volumeRoot in pkg/gvx/volume_dir.go.

using Gvx.Errors;

namespace Gvx.Sdk;

public sealed partial class Config
{
    private const string IC = "gvx: invalid configuration";

    private static GvxException Invalid(string msg, params Exception[] more) => GvxErrors.Errorf(msg, [GvxErrors.ErrInvalidConfig, .. more]);

    /// <summary>validateMounts: a bad entry, a duplicate guest path, or /workspace twice.</summary>
    internal void ValidateMounts(HostEnv host)
    {
        var guestPaths = new HashSet<string>(StringComparer.Ordinal);
        if (WorkspaceMetaDir.Length != 0 && WorkspacePath.Length == 0)
        {
            throw Invalid($"{IC}: WorkspaceMetaDir requires WorkspacePath");
        }
        if (WorkspaceSymlinkMode.Length != 0)
        {
            if (WorkspacePath.Length == 0)
            {
                throw Invalid($"{IC}: WorkspaceSymlinkMode requires WorkspacePath");
            }
            try
            {
                GvxSdk.ParseSymlinkMode(WorkspaceSymlinkMode);
                GvxSdk.CheckSymlinkModeHost(WorkspaceSymlinkMode, host.Goos);
            }
            catch (GvxException e)
            {
                throw Invalid($"{IC}: WorkspaceSymlinkMode: {e.Message}", e);
            }
        }
        if (WorkspacePermMode.Length != 0)
        {
            if (WorkspacePath.Length == 0)
            {
                throw Invalid($"{IC}: WorkspacePermMode requires WorkspacePath");
            }
            try
            {
                GvxSdk.ParseHostPermMode(WorkspacePermMode);
            }
            catch (GvxException e)
            {
                throw Invalid($"{IC}: WorkspacePermMode: {e.Message}", e);
            }
            if (WorkspacePermMode == HostPermMode.Host)
            {
                if (host.Goos == "windows")
                {
                    throw Invalid($"{IC}: WorkspacePermMode \"host\" is unsupported on Windows");
                }
                if (WorkspaceMetaDir.Length != 0)
                {
                    throw Invalid($"{IC}: WorkspacePermMode \"host\" cannot be combined with WorkspaceMetaDir");
                }
                if (WorkspaceSymlinkMode == SymlinkMode.Virtual)
                {
                    throw Invalid($"{IC}: WorkspacePermMode \"host\" cannot be combined with WorkspaceSymlinkMode \"virtual\"");
                }
            }
        }
        if (WorkspacePath.Length != 0)
        {
            if (WorkspaceMetaDir.Length != 0)
            {
                try
                {
                    GvxSdk.ValidateMetaDir(WorkspaceMetaDir);
                }
                catch (Exception e) when (e is GvxException or GoPathException)
                {
                    throw Invalid($"{IC}: WorkspaceMetaDir: {e.Message}", e);
                }
            }
            guestPaths.Add(GvxSdk.WorkspaceGuestPath);
        }
        bool hasCheckpointDir = GoText.TrimSpace(CheckpointDir).Length != 0;
        List<Mount> mounts = Mounts ?? [];
        for (int i = 0; i < mounts.Count; i++)
        {
            Mount m = mounts[i];
            try
            {
                ValidateMount(m, host.Goos);
            }
            catch (Exception e) when (e is GvxException or GoPathException)
            {
                throw Invalid($"{IC}: mount {i} ({m.GuestPath}): {e.Message}", e);
            }
            if (hasCheckpointDir && m.Ephemeral)
            {
                throw Invalid($"{IC}: mount {i} ({m.GuestPath}): CheckpointDir cannot be combined with an ephemeral ext4lite volume: {GvxErrors.ErrCheckpointEphemeralVolume.Message}", GvxErrors.ErrCheckpointEphemeralVolume);
            }
            if (!guestPaths.Add(m.GuestPath))
            {
                if (m.GuestPath == GvxSdk.WorkspaceGuestPath && WorkspacePath.Length != 0)
                {
                    throw Invalid($"{IC}: mount {i} at {m.GuestPath} conflicts with WorkspacePath");
                }
                throw Invalid($"{IC}: two mounts use the guest path {m.GuestPath}");
            }
        }
        List<ServeMount> serve = ServeMounts ?? [];
        for (int i = 0; i < serve.Count; i++)
        {
            ServeMount sm = serve[i];
            try
            {
                GvxSdk.ValidateGuestPath(sm.GuestPath);
            }
            catch (GvxException e)
            {
                throw Invalid($"{IC}: serve mount {i} ({sm.GuestPath}): {e.Message}", e);
            }
            if (sm.Client is null && GoText.TrimSpace(sm.HostPath).Length == 0)
            {
                throw Invalid($"{IC}: serve mount {i} ({sm.GuestPath}) requires HostPath or Client");
            }
            if (!guestPaths.Add(sm.GuestPath))
            {
                throw Invalid($"{IC}: two mounts use the guest path {sm.GuestPath}");
            }
        }
        ValidateVolumeConflicts("", host);
    }

    /// <summary>parseRootVolumeMount: a managed volume name or a host image path.</summary>
    internal static Mount ParseRootVolumeMount(string spec)
    {
        if (GoText.TrimSpace(spec).Length == 0)
        {
            throw Invalid($"{IC}: root volume must not be empty");
        }
        var m = new Mount { Kind = MountKind.Volume, Driver = MountDriver.Ext4lite };
        if (GvxSdk.IsHostPathSource(spec))
        {
            if (spec.EndsWith('/') || spec.EndsWith('\\'))
            {
                throw Invalid($"{IC}: root volume image path {GoText.Quote(spec)} must name a file, not a directory");
            }
            m.ImagePath = spec;
            return m;
        }
        if (!GvxSdk.VolumeNamePattern.IsMatch(spec))
        {
            throw Invalid($"{IC}: invalid root volume name {GoText.Quote(spec)}");
        }
        m.VolumeName = spec;
        return m;
    }

    /// <summary>validateRootVolume: syntax, image layers, and ReadOnlyRoot.</summary>
    internal void ValidateRootVolume(bool hasManifestLayers, HostEnv host)
    {
        if (RootVolume.Length == 0)
        {
            return;
        }
        Mount m = ParseRootVolumeMount(RootVolume);
        if (m.ImagePath.Length != 0 && HostFiles.TryStat(m.ImagePath, out HostStat st) == Errno.NOERRNO && !st.IsRegular)
        {
            throw Invalid($"{IC}: root volume {GoText.Quote(m.ImagePath)} is not a regular file (mode {st.TypeString()})");
        }
        string rootImg = VolumeImagePathWithMigrate(m, false, host);
        ValidateVolumeConflicts(rootImg, host);
        if (ReadOnlyRoot)
        {
            throw Invalid($"{IC}: RootVolume cannot be combined with ReadOnlyRoot");
        }
        if (!hasManifestLayers && OCIImage.Length == 0 && (OCILayerTars is null || OCILayerTars.Count == 0))
        {
            throw Invalid($"{IC}: RootVolume requires OCI image layers (set OCIImage or OCILayerTars)");
        }
    }

    internal void ValidateVolumeConflicts(string rootImg, HostEnv host)
    {
        var rwImages = new HashSet<string>(StringComparer.Ordinal);
        var roImages = new HashSet<string>(StringComparer.Ordinal);
        var roLimits = new Dictionary<string, long>(StringComparer.Ordinal);
        if (rootImg.Length != 0)
        {
            rwImages.Add(rootImg);
        }
        void CheckRW(string img, string label)
        {
            if (rwImages.Contains(img) || roImages.Contains(img))
            {
                throw Invalid($"{IC}: volume {label} is mounted twice");
            }
            rwImages.Add(img);
        }
        void CheckRO(string img, string label, long limit)
        {
            if (rwImages.Contains(img))
            {
                throw Invalid($"{IC}: volume {label} is mounted twice");
            }
            if (roLimits.TryGetValue(img, out long prev) && prev != limit)
            {
                throw Invalid($"{IC}: shared read-only volume {label} has conflicting size limits ({prev} vs {limit})");
            }
            roImages.Add(img);
            roLimits[img] = limit;
        }

        foreach (Mount m in Mounts ?? [])
        {
            switch (m.Kind)
            {
                case MountKind.Volume:
                {
                    if (m.Ephemeral)
                    {
                        continue;
                    }
                    string driver;
                    try
                    {
                        driver = ResolveVolumeDriverWithMigrate(m, false, host);
                    }
                    catch (GvxException)
                    {
                        continue;
                    }
                    if (driver != MountDriver.Ext4lite)
                    {
                        if (m.SizeBytes > 0)
                        {
                            throw Invalid($"{IC}: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support size");
                        }
                        continue;
                    }
                    if (m.MetaDir.Length != 0)
                    {
                        throw Invalid($"{IC}: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support MetaDir");
                    }
                    if (m.SymlinkMode.Length != 0)
                    {
                        throw Invalid($"{IC}: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support SymlinkMode");
                    }
                    if (m.PermMode.Length != 0)
                    {
                        throw Invalid($"{IC}: volume {m.VolumeLabel()} uses driver {GoText.Quote(driver)}, which does not support PermMode");
                    }
                    string img;
                    try
                    {
                        img = VolumeImagePathWithMigrate(m, false, host);
                    }
                    catch (GvxException)
                    {
                        continue;
                    }
                    if (m.ReadOnly)
                    {
                        CheckRO(img, m.VolumeLabel(), m.SizeBytes);
                    }
                    else
                    {
                        CheckRW(img, m.VolumeLabel());
                    }
                    break;
                }
                case MountKind.Overlay:
                {
                    string lowerImg = "";
                    if (!m.IsOverlayHostLower)
                    {
                        try
                        {
                            lowerImg = VolumeImagePathWithMigrate(m, false, host);
                        }
                        catch (GvxException)
                        {
                            continue;
                        }
                    }
                    if (m.HasOverlayUpper)
                    {
                        Mount upperMount = m.OverlayUpperMount();
                        string upperImg;
                        try
                        {
                            upperImg = VolumeImagePathWithMigrate(upperMount, false, host);
                        }
                        catch (GvxException)
                        {
                            continue;
                        }
                        if (m.IsOverlayHostLower)
                        {
                            string absLower = HostFiles.Abs(m.HostPath);
                            if (GvxSdk.SameHostPath(absLower, upperImg) || GvxSdk.HostPathContainsStrict(absLower, upperImg))
                            {
                                throw Invalid($"{IC}: overlay upper {upperMount.VolumeLabel()} must not lie inside read-only host lower {GoText.Quote(m.HostPath)}");
                            }
                        }
                        if (lowerImg.Length != 0 && lowerImg == upperImg)
                        {
                            throw Invalid($"{IC}: overlay volume {upperMount.VolumeLabel()} is mounted twice as lower and upper");
                        }
                        CheckRW(upperImg, upperMount.VolumeLabel());
                    }
                    if (lowerImg.Length != 0)
                    {
                        CheckRO(lowerImg, m.VolumeLabel(), 0);
                    }
                    break;
                }
            }
        }
    }

    /// <summary>Mount.validate: checks one mount; the caller adds the context.</summary>
    internal static void ValidateMount(Mount m, string goos)
    {
        GvxSdk.ValidateGuestPath(m.GuestPath);
        if (m.TmpfsSizeBytes < 0 || (m.TmpfsSizeBytes > 0 && m.Kind != MountKind.Tmpfs && (m.Kind != MountKind.Overlay || m.HasOverlayUpper)))
        {
            throw new GvxException("TmpfsSizeBytes must be zero or positive and applies to tmpfs or ephemeral overlay mounts only");
        }
        if (m.Scratch)
        {
            if (m.Kind != MountKind.Overlay)
            {
                throw new GvxException("Scratch applies to overlay mounts only");
            }
            if (m.ReadOnly)
            {
                throw new GvxException("Scratch cannot be combined with ReadOnly");
            }
        }
        if (m.SizeBytes < 0)
        {
            throw new GvxException("SizeBytes must be zero or positive");
        }
        if (m.SizeBytes > 0)
        {
            if (m.Kind != MountKind.Volume)
            {
                throw new GvxException("SizeBytes applies to volume mounts only");
            }
            if (m.Driver == MountDriver.Hostfs)
            {
                throw new GvxException("SizeBytes requires the ext4lite volume driver");
            }
            Ext4liteLimits.ValidateMaxBytes(m.SizeBytes);
        }
        if (m.Ephemeral)
        {
            if (m.Kind != MountKind.Volume)
            {
                throw new GvxException("Ephemeral applies to volume mounts only");
            }
            if (m.Driver == MountDriver.Hostfs)
            {
                throw new GvxException("Ephemeral requires the ext4lite volume driver");
            }
            if (m.HostPath.Length != 0 || m.VolumeName.Length != 0 || m.ImagePath.Length != 0)
            {
                throw new GvxException("an ephemeral volume mount takes no HostPath, VolumeName, or ImagePath");
            }
            if (m.ReadOnly)
            {
                throw new GvxException("an ephemeral volume mount cannot be read-only");
            }
        }
        if (m.CreateHostPathIfMissing && m.Kind != MountKind.Bind)
        {
            throw new GvxException("CreateHostPathIfMissing applies to bind mounts only");
        }
        bool notHostfsVolume = m.Ephemeral || m.ImagePath.Length != 0 || (m.Driver.Length != 0 && m.Driver != MountDriver.Hostfs);
        if (m.MetaDir.Length != 0)
        {
            const string msg = "MetaDir applies to directory bind mounts and hostfs volumes only";
            switch (m.Kind)
            {
                case MountKind.Bind:
                    break;
                case MountKind.Volume:
                    if (notHostfsVolume)
                    {
                        throw new GvxException(msg);
                    }
                    break;
                default:
                    throw new GvxException(msg);
            }
            GvxSdk.ValidateMetaDir(m.MetaDir);
        }
        if (m.SymlinkMode.Length != 0)
        {
            GvxSdk.ParseSymlinkMode(m.SymlinkMode);
            GvxSdk.CheckSymlinkModeHost(m.SymlinkMode, goos);
            const string msg = "SymlinkMode applies to directory bind mounts and hostfs volumes only";
            switch (m.Kind)
            {
                case MountKind.Bind:
                    break;
                case MountKind.Volume:
                    if (notHostfsVolume)
                    {
                        throw new GvxException(msg);
                    }
                    break;
                case MountKind.Overlay:
                    if (m.HostPath.Length == 0)
                    {
                        throw new GvxException("SymlinkMode on an overlay mount needs a host directory lower");
                    }
                    break;
                default:
                    throw new GvxException(msg);
            }
        }
        if (m.PermMode.Length != 0)
        {
            GvxSdk.ParseHostPermMode(m.PermMode);
            const string msg = "PermMode applies to directory bind mounts and hostfs volumes only";
            switch (m.Kind)
            {
                case MountKind.Bind:
                    break;
                case MountKind.Volume:
                    if (notHostfsVolume)
                    {
                        throw new GvxException(msg);
                    }
                    break;
                case MountKind.Overlay:
                    if (m.HostPath.Length == 0)
                    {
                        throw new GvxException("PermMode on an overlay mount needs a host directory lower");
                    }
                    break;
                default:
                    throw new GvxException(msg);
            }
            if (m.PermMode == HostPermMode.Host)
            {
                if (goos == "windows")
                {
                    throw new GvxException("PermMode \"host\" is unsupported on Windows");
                }
                if (m.MetaDir.Length != 0)
                {
                    throw new GvxException("PermMode \"host\" cannot be combined with MetaDir");
                }
                if (m.SymlinkMode == SymlinkMode.Virtual)
                {
                    throw new GvxException("PermMode \"host\" cannot be combined with SymlinkMode \"virtual\"");
                }
            }
        }
        if (m.HasOverlayUpper && m.Kind != MountKind.Overlay)
        {
            throw new GvxException("UpperVolumeName and UpperImagePath apply to overlay mounts only");
        }
        if (m.Driver.Length != 0 && m.Kind != MountKind.Volume && m.Kind != MountKind.Overlay)
        {
            throw new GvxException("Driver applies to volume and overlay mounts only");
        }
        switch (m.Kind)
        {
            case MountKind.Bind:
                if (m.VolumeName.Length != 0 || m.ImagePath.Length != 0)
                {
                    throw new GvxException("a bind mount takes no VolumeName or ImagePath");
                }
                ValidateBindSource(m);
                return;
            case MountKind.Volume:
                if (m.HostPath.Length != 0)
                {
                    throw new GvxException("a volume mount takes no HostPath");
                }
                if (m.Ephemeral)
                {
                    return;
                }
                if (m.ImagePath.Length != 0)
                {
                    if (m.VolumeName.Length != 0)
                    {
                        throw new GvxException("a volume mount takes VolumeName or ImagePath, not both");
                    }
                    if (m.Driver.Length != 0 && m.Driver != MountDriver.Ext4lite)
                    {
                        throw new GvxException($"a volume with an ImagePath needs the ext4lite driver, not {GoText.Quote(m.Driver)}");
                    }
                    return;
                }
                if (!GvxSdk.VolumeNamePattern.IsMatch(m.VolumeName))
                {
                    throw new GvxException($"invalid volume name {GoText.Quote(m.VolumeName)}");
                }
                if (m.Driver is not ("" or MountDriver.Ext4lite or MountDriver.Hostfs))
                {
                    throw new GvxException($"unsupported volume driver {GoText.Quote(m.Driver)} (use ext4lite or hostfs)");
                }
                return;
            case MountKind.Overlay:
                if (m.HostPath.Length != 0)
                {
                    if (m.VolumeName.Length != 0 || m.ImagePath.Length != 0)
                    {
                        throw new GvxException("an overlay mount takes HostPath, VolumeName, or ImagePath for lower base, not multiple");
                    }
                    if (m.Driver.Length != 0 && m.Driver != MountDriver.Hostfs)
                    {
                        throw new GvxException($"an overlay mount with HostPath needs driver \"hostfs\", not {GoText.Quote(m.Driver)}");
                    }
                    HostPathType kind;
                    try
                    {
                        kind = GvxSdk.ClassifyHostPath(m.HostPath);
                    }
                    catch (Exception e) when (e is GvxException or GoPathException)
                    {
                        throw GvxErrors.Errorf($"overlay lower host directory {GoText.Quote(m.HostPath)}: {e.Message}", e);
                    }
                    if (kind == HostPathType.Missing)
                    {
                        throw new GvxException($"overlay lower host directory {GoText.Quote(m.HostPath)} does not exist");
                    }
                    if (kind != HostPathType.Dir)
                    {
                        throw new GvxException($"overlay lower {GoText.Quote(m.HostPath)} must be a directory");
                    }
                }
                else
                {
                    switch (m.Driver)
                    {
                        case "":
                        case MountDriver.Ext4lite:
                            break;
                        case MountDriver.Hostfs:
                            throw new GvxException("an overlay mount with driver=hostfs requires HostPath");
                        default:
                            throw new GvxException($"unsupported overlay driver {GoText.Quote(m.Driver)} (use \"ext4lite\" or \"hostfs\")");
                    }
                    if (m.ImagePath.Length != 0)
                    {
                        if (m.VolumeName.Length != 0)
                        {
                            throw new GvxException("an overlay mount takes VolumeName or ImagePath for lower base, not both");
                        }
                        if (m.ImagePath.EndsWith('/') || m.ImagePath.EndsWith('\\'))
                        {
                            throw new GvxException($"overlay lower image path {GoText.Quote(m.ImagePath)} must name a file");
                        }
                    }
                    else if (!GvxSdk.VolumeNamePattern.IsMatch(m.VolumeName))
                    {
                        throw new GvxException($"invalid volume name {GoText.Quote(m.VolumeName)}");
                    }
                }
                if (m.UpperImagePath.Length != 0 && m.UpperVolumeName.Length != 0)
                {
                    throw new GvxException("an overlay mount takes UpperVolumeName or UpperImagePath, not both");
                }
                if (m.HasOverlayUpper)
                {
                    if (m.ReadOnly)
                    {
                        throw new GvxException("a read-only overlay mount cannot set an upper volume");
                    }
                    if (m.UpperImagePath.Length != 0)
                    {
                        if (m.UpperImagePath.EndsWith('/') || m.UpperImagePath.EndsWith('\\'))
                        {
                            throw new GvxException($"overlay upper image path {GoText.Quote(m.UpperImagePath)} must name a file");
                        }
                    }
                    else if (!GvxSdk.VolumeNamePattern.IsMatch(m.UpperVolumeName))
                    {
                        throw new GvxException($"invalid upper volume name {GoText.Quote(m.UpperVolumeName)}");
                    }
                    if ((m.VolumeName.Length != 0 && m.VolumeName == m.UpperVolumeName) ||
                        (m.ImagePath.Length != 0 && m.UpperImagePath.Length != 0 && HostFiles.Clean(m.ImagePath) == HostFiles.Clean(m.UpperImagePath)))
                    {
                        throw new GvxException("overlay lower and upper volumes must differ");
                    }
                }
                return;
            case MountKind.Tmpfs:
                if (m.HostPath.Length != 0 || m.VolumeName.Length != 0 || m.ImagePath.Length != 0)
                {
                    throw new GvxException("a tmpfs mount takes no HostPath, VolumeName, or ImagePath");
                }
                return;
            default:
                throw new GvxException($"unsupported mount kind {GoText.Quote(m.Kind)}");
        }
    }

    /// <summary>validateBindSource: an existing directory or regular file.</summary>
    private static void ValidateBindSource(Mount m)
    {
        if (m.HostPath.Length == 0)
        {
            throw new GvxException("a bind mount needs HostPath");
        }
        HostPathType kind;
        try
        {
            kind = GvxSdk.ClassifyHostPath(m.HostPath);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            throw GvxErrors.Errorf($"bind source {GoText.Quote(m.HostPath)}: {e.Message}", e);
        }
        if (kind == HostPathType.Missing && !m.CreateHostPathIfMissing)
        {
            throw new GvxException($"bind source {GoText.Quote(m.HostPath)} does not exist");
        }
        if (kind == HostPathType.File && m.MetaDir.Length != 0)
        {
            throw new GvxException($"bind source {GoText.Quote(m.HostPath)} is a regular file: MetaDir applies to directory mounts only");
        }
        if (kind == HostPathType.File && m.SymlinkMode.Length != 0)
        {
            throw new GvxException($"bind source {GoText.Quote(m.HostPath)} is a regular file: SymlinkMode applies to directory mounts only");
        }
        if (kind == HostPathType.File && m.PermMode.Length != 0)
        {
            throw new GvxException($"bind source {GoText.Quote(m.HostPath)} is a regular file: PermMode applies to directory mounts only");
        }
    }

    /// <summary>hasHostDirs: the configuration asks for a host path.</summary>
    internal bool HasHostDirs()
    {
        if (WorkspacePath.Length != 0)
        {
            return true;
        }
        foreach (Mount m in Mounts ?? [])
        {
            if (m.Kind == MountKind.Tmpfs)
            {
                continue;
            }
            if (m.Kind == MountKind.Overlay)
            {
                if (m.IsOverlayHostLower)
                {
                    return true;
                }
                continue;
            }
            if (m.Kind == MountKind.Volume && m.Driver != MountDriver.Hostfs)
            {
                continue;
            }
            return true;
        }
        return false;
    }

    /// <summary>mountList: the WorkspacePath mount first, then Mounts.</summary>
    internal List<Mount> MountList()
    {
        var list = new List<Mount>((Mounts?.Count ?? 0) + 1);
        if (WorkspacePath.Length != 0)
        {
            list.Add(new Mount
            {
                Kind = MountKind.Bind,
                HostPath = WorkspacePath,
                GuestPath = GvxSdk.WorkspaceGuestPath,
                ReadOnly = WorkspaceReadOnly,
                MetaDir = WorkspaceMetaDir,
                SymlinkMode = WorkspaceSymlinkMode,
                PermMode = WorkspacePermMode,
            });
        }
        list.AddRange(Mounts ?? []);
        return list;
    }

    /// <summary>volumeImagePath: the image file of an ext4lite volume, migrating the volume directory.</summary>
    internal string VolumeImagePath(Mount m) => VolumeImagePathWithMigrate(m, true, HostEnv.Current);

    internal string VolumeImagePathWithMigrate(Mount m, bool migrate, HostEnv host)
    {
        if (m.ImagePath.Length != 0)
        {
            return GvxSdk.ResolveSymlinkPrefix(HostFiles.Abs(m.ImagePath));
        }
        string root;
        try
        {
            root = VolumeRootWithMigrate(migrate, host);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: locate the volume directory: {e.Message}", e);
        }
        return GvxSdk.ResolveSymlinkPrefix(HostFiles.Join(root, m.VolumeName + ".ext4"));
    }

    /// <summary>resolveVolumeDriver: an explicit driver, ext4lite, or an older hostfs directory.</summary>
    internal string ResolveVolumeDriver(Mount m) => ResolveVolumeDriverWithMigrate(m, true, HostEnv.Current);

    internal string ResolveVolumeDriverWithMigrate(Mount m, bool migrate, HostEnv host)
    {
        if (m.Driver.Length != 0)
        {
            return m.Driver;
        }
        if (m.Ephemeral || m.ImagePath.Length != 0)
        {
            return MountDriver.Ext4lite;
        }
        string image = VolumeImagePathWithMigrate(m, migrate, host);
        if (HostFiles.TryStat(image, out _) == Errno.NOERRNO)
        {
            return MountDriver.Ext4lite;
        }
        string root = HostFiles.Dir(image);
        if (HostFiles.TryStat(HostFiles.Join(root, m.VolumeName), out HostStat st) == Errno.NOERRNO && st.IsDir)
        {
            return MountDriver.Hostfs;
        }
        return MountDriver.Ext4lite;
    }

    /// <summary>volumeRoot: the directory that holds named volumes.</summary>
    internal string VolumeRoot() => VolumeRootWithMigrate(true, HostEnv.Current);

    internal string VolumeRootWithMigrate(bool migrate, HostEnv host)
    {
        string dir = GoText.TrimSpace(VolumeDir);
        if (dir.Length != 0)
        {
            return HostFiles.Abs(dir);
        }
        dir = GoText.TrimSpace(OCICacheDir);
        if (dir.Length != 0)
        {
            return HostFiles.Abs(HostFiles.Join(dir, "volumes"));
        }
        dir = GoText.TrimSpace(host.Getenv(GvxSdk.VolumeDirEnv));
        if (dir.Length != 0)
        {
            return HostFiles.Abs(dir);
        }
        string root = GvxSdk.DefaultVolumeDirFor(host.Goos, host.Getenv, static () => (HostFiles.UserHomeDir(out string? e), e), static e => HostFiles.Join(e));
        string? layers = host.DefaultCacheDir();
        if (layers is null)
        {
            return root;
        }
        string legacy = HostFiles.Join(HostFiles.Dir(layers), "volumes");
        return migrate ? GvxSdk.MigrateVolumeRoot(legacy, root) : GvxSdk.ExistingVolumeRoot(legacy, root);
    }
}
