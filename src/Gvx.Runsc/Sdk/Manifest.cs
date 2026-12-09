// Port of the checkpoint manifest of pkg/gvx/checkpoint.go
// (CheckpointManifest versions 1 to 3, its JSON form, and
// sandboxManifestMounts) and of the manifest checks of pkg/gvx/restore.go
// (readAndParseManifest, validateManifestNATPolicy,
// validateManifestMountsPreflight, inheritRestoreMountLimits,
// prepareRestoreConfigMounts, and the mount comparison of
// validateManifestMounts).

using System.Text;
using Gvx.Specs;
using Gvx.Time;

namespace Gvx.Sdk;

/// <summary>One reserved guest virtual address range (Go: AddrHoleEntry).</summary>
[GoName("gvx.AddrHoleEntry")]
public sealed class AddrHoleEntry : GoStruct
{
    [Json("start")]
    public ulong Start;

    [Json("end")]
    public ulong End;
}

/// <summary>The persistent ext4lite byte cap of a mount (Go: ManifestVolumeLimit).</summary>
[GoName("gvx.ManifestVolumeLimit")]
public sealed class ManifestVolumeLimit : GoStruct
{
    [Json("max_bytes")]
    public long MaxBytes;
}

/// <summary>One mount in a checkpoint manifest (Go: ManifestMount).</summary>
[GoName("gvx.ManifestMount")]
public sealed class ManifestMount : GoStruct
{
    [Json("type")]
    [GoType("gvx.MountKind")]
    public string Type = "";

    [Json("guest_path")]
    public string GuestPath = "";

    [Json("read_only")]
    public bool ReadOnly;

    [Json("backing_read_only", true)]
    public bool? BackingReadOnly;

    [Json("kind", true)]
    public string Kind = "";

    [Json("dynamic", true)]
    public bool Dynamic;

    [Json("label", true)]
    public string Label = "";

    [Json("single_file", true)]
    public bool SingleFile;

    [Json("ephemeral", true)]
    public bool Ephemeral;

    [Json("scratch", true)]
    public bool Scratch;

    [Json("perm_mode", true)]
    [GoType("gvx.HostPermMode")]
    public string PermMode = "";

    [Json("symlink_mode", true)]
    [GoType("gvx.SymlinkMode")]
    public string SymlinkMode = "";

    [Json("volume_limit", true)]
    public ManifestVolumeLimit? VolumeLimit;
}

/// <summary>One route of eth0 (Go: netbackend.Eth0Route).</summary>
[GoName("netbackend.Eth0Route")]
public sealed class ManifestEth0Route : GoStruct
{
    [Json("destination")]
    public string Destination = "";

    [Json("gateway", true)]
    public string Gateway = "";

    [Json("mtu", true)]
    public uint MTU;
}

/// <summary>The eth0 settings that a restore applies again (Go: netbackend.Eth0Config).</summary>
[GoName("netbackend.Eth0Config")]
public sealed class ManifestEth0 : GoStruct
{
    [Json("addresses", true)]
    public List<string>? Addresses;

    [Json("mtu", true)]
    public uint MTU;

    [Json("routes", true)]
    public List<ManifestEth0Route>? Routes;
}

/// <summary>manifest.json of a checkpoint bundle (Go: CheckpointManifest).</summary>
[GoName("gvx.CheckpointManifest")]
public sealed class CheckpointManifest : GoStruct
{
    static CheckpointManifest()
    {
        GoTypes.RegisterCollection(typeof(List<AddrHoleEntry>), static () => new List<AddrHoleEntry>());
        GoTypes.RegisterCollection(typeof(List<ManifestMount>), static () => new List<ManifestMount>());
        GoTypes.RegisterCollection(typeof(List<ManifestEth0Route>), static () => new List<ManifestEth0Route>());
        GoTypes.RegisterCollection(typeof(List<string>), static () => new List<string>());
    }

    [Json("version")]
    [GoType("int")]
    public long Version;

    [Json("goos")]
    public string GOOS = "";

    [Json("goarch")]
    public string GOARCH = "";

    [Json("platform")]
    public string Platform = "";

    [Json("arch")]
    public string Arch = "";

    [Json("user_address_holes", true)]
    public List<AddrHoleEntry>? UserAddressHoles;

    [Json("layer_digests", true)]
    public List<string>? LayerDigests;

    [Json("root_volume", true)]
    public bool RootVolume;

    [Json("mounts", true)]
    public List<ManifestMount>? Mounts;

    [Json("net_mode")]
    [GoType("gvx.NetworkMode")]
    public string NetMode = "";

    [Json("nat_policy_required", true)]
    public bool NATPolicyRequired;

    [Json("eth0", true)]
    public ManifestEth0? Eth0;

    [Json("memory_limit_bytes", true)]
    public ulong MemoryLimitBytes;

    [Json("created_at")]
    public GoTime CreatedAt;

    /// <summary>MarshalJSON: nat_policy_required is written in version 3 and omitted before.</summary>
    public byte[] MarshalJSON()
    {
        if (Version < GvxSdk.CheckpointManifestVolumeLimitVersion)
        {
            CheckpointManifest cp = Copy<CheckpointManifest>();
            cp.NATPolicyRequired = false;
            return SpecJson.Marshal(cp);
        }
        var v3 = new CheckpointManifestV3
        {
            Version = Version,
            GOOS = GOOS,
            GOARCH = GOARCH,
            Platform = Platform,
            Arch = Arch,
            UserAddressHoles = UserAddressHoles,
            LayerDigests = LayerDigests,
            RootVolume = RootVolume,
            Mounts = Mounts,
            NetMode = NetMode,
            NATPolicyRequired = NATPolicyRequired,
            Eth0 = Eth0,
            MemoryLimitBytes = MemoryLimitBytes,
            CreatedAt = CreatedAt,
        };
        return SpecJson.Marshal(v3);
    }
}

/// <summary>The version 3 form of CheckpointManifest.MarshalJSON (Go: v3Manifest).</summary>
[GoName("gvx.v3Manifest")]
internal sealed class CheckpointManifestV3 : GoStruct
{
    [Json("version")]
    [GoType("int")]
    public long Version;

    [Json("goos")]
    public string GOOS = "";

    [Json("goarch")]
    public string GOARCH = "";

    [Json("platform")]
    public string Platform = "";

    [Json("arch")]
    public string Arch = "";

    [Json("user_address_holes", true)]
    public List<AddrHoleEntry>? UserAddressHoles;

    [Json("layer_digests", true)]
    public List<string>? LayerDigests;

    [Json("root_volume", true)]
    public bool RootVolume;

    [Json("mounts", true)]
    public List<ManifestMount>? Mounts;

    [Json("net_mode")]
    [GoType("gvx.NetworkMode")]
    public string NetMode = "";

    [Json("nat_policy_required")]
    public bool NATPolicyRequired;

    [Json("eth0", true)]
    public ManifestEth0? Eth0;

    [Json("memory_limit_bytes", true)]
    public ulong MemoryLimitBytes;

    [Json("created_at")]
    public GoTime CreatedAt;
}

/// <summary>What sandboxManifestMounts reads of a prepared mount (Go: sandboxMount).</summary>
internal sealed record PreparedMountInfo
{
    public required Mount Mount { get; init; }

    /// <summary>The absolute host path of a bind mount or hostfs volume.</summary>
    public string HostPath { get; init; } = "";

    public bool HostFile { get; init; }

    public bool BackingReadOnly { get; init; }

    public bool Dynamic { get; set; }

    /// <summary>A hostfs workspace is open.</summary>
    public bool HasWorkspace { get; init; }

    /// <summary>An ext4lite volume is open.</summary>
    public bool HasVolume { get; init; }

    /// <summary>An ext4lite upper volume is open.</summary>
    public bool HasUpperVolume { get; init; }
}

public static partial class GvxSdk
{
    /// <summary>CheckpointManifestVersion: bundles without a NAT policy or capped volumes.</summary>
    public const long CheckpointManifestVersion = 1;

    /// <summary>checkpointManifestNATPolicyVersion.</summary>
    internal const long CheckpointManifestNATPolicyVersion = 2;

    /// <summary>checkpointManifestVolumeLimitVersion.</summary>
    internal const long CheckpointManifestVolumeLimitVersion = 3;

    internal const string CheckpointManifestFileName = "manifest.json";
    internal const string CheckpointStateFileName = "state.img";
    internal const string CheckpointPagesMetaFileName = "pages.meta";
    internal const string CheckpointPagesFileName = "pages.img";

    /// <summary>maxManifestBytes bounds manifest.json.</summary>
    internal const int MaxManifestBytes = 1 << 20;

    private const string CM = "gvx: invalid checkpoint manifest";

    private static GvxException ManifestError(string msg, params Exception[] more) => GvxErrors.Errorf(msg, [GvxErrors.ErrCheckpointManifest, .. more]);

    /// <summary>readManifestBytes: manifest.json, failing above maxManifestBytes.</summary>
    internal static byte[] ReadManifestBytes(Stream f)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[32 * 1024];
        while (ms.Length <= MaxManifestBytes)
        {
            int want = (int)Math.Min(buf.Length, MaxManifestBytes + 1 - ms.Length);
            int n = f.Read(buf, 0, want);
            if (n <= 0)
            {
                break;
            }
            ms.Write(buf, 0, n);
        }
        if (ms.Length > MaxManifestBytes)
        {
            throw new GvxException($"file exceeds {MaxManifestBytes} bytes");
        }
        return ms.ToArray();
    }

    /// <summary>
    /// openBundleFile for reading: name must be a regular file directly in
    /// dir (os.OpenRoot, Root.Lstat, Root.OpenFile).
    /// </summary>
    internal static FileStream OpenBundleFileRead(string dir, string name)
    {
        Errors.Errno e = HostFiles.TryStat(dir, out HostStat ds);
        if (e != Errors.Errno.NOERRNO)
        {
            throw new GoPathException("open", dir, e);
        }
        if (!ds.IsDir)
        {
            throw new GoPathException("open", dir, Errors.Errno.ENOTDIR);
        }
        e = HostFiles.TryStat(HostFiles.Join(dir, name), out HostStat st, follow: false);
        if (e != Errors.Errno.NOERRNO)
        {
            throw new GoPathException("statat", name, e);
        }
        if (!st.IsRegular)
        {
            throw new GvxException($"{name} is not a regular file (mode {st.ModeString()})");
        }
        return new FileStream(HostFiles.Join(dir, name), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    /// <summary>readAndParseManifest: reads and decodes dir/manifest.json.</summary>
    internal static CheckpointManifest ReadAndParseManifest(string dir)
    {
        string manifestPath = HostFiles.Join(dir, CheckpointManifestFileName);
        byte[] data;
        try
        {
            using FileStream f = OpenBundleFileRead(dir, CheckpointManifestFileName);
            data = ReadManifestBytes(f);
        }
        catch (Exception e) when (e is GvxException or GoPathException)
        {
            throw ManifestError($"{CM}: read {GoText.Quote(manifestPath)}: {e.Message}", e);
        }
        return ParseManifest(data, manifestPath);
    }

    /// <summary>The JSON decode of readAndParseManifest; manifestPath names the file in errors.</summary>
    internal static CheckpointManifest ParseManifest(ReadOnlySpan<byte> data, string manifestPath)
    {
        var m = new CheckpointManifest();
        string? err = SpecJson.Unmarshal(data, m);
        if (err is not null)
        {
            throw ManifestError($"{CM}: decode {GoText.Quote(manifestPath)}: {err}", new GvxException(err));
        }
        return m;
    }

    /// <summary>validateManifestNATPolicy: the version rules of nat_policy_required.</summary>
    internal static void ValidateManifestNATPolicy(CheckpointManifest m, bool supplied)
    {
        switch (m.Version)
        {
            case CheckpointManifestVersion:
                if (m.NATPolicyRequired)
                {
                    throw ManifestError($"{CM}: version {m.Version} cannot set nat_policy_required");
                }
                return;
            case CheckpointManifestNATPolicyVersion:
                if (m.NetMode != NetworkMode.NAT)
                {
                    throw ManifestError($"{CM}: version {m.Version} requires NAT");
                }
                if (!supplied)
                {
                    throw ManifestError($"{CM}: this bundle requires a NAT policy; pass --nat-policy-file");
                }
                return;
            case CheckpointManifestVolumeLimitVersion:
                if (m.NATPolicyRequired)
                {
                    if (m.NetMode != NetworkMode.NAT)
                    {
                        throw ManifestError($"{CM}: version {m.Version} with nat_policy_required requires NAT");
                    }
                    if (!supplied)
                    {
                        throw ManifestError($"{CM}: this bundle requires a NAT policy; pass --nat-policy-file");
                    }
                }
                return;
            default:
                throw ManifestError($"{CM}: unsupported version {m.Version}");
        }
    }

    /// <summary>validateManifestMountsPreflight: paths, ephemeral volumes, and volume limits.</summary>
    internal static void ValidateManifestMountsPreflight(CheckpointManifest m)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int capped = 0;
        foreach (ManifestMount mm in m.Mounts ?? [])
        {
            try
            {
                ValidateGuestPath(mm.GuestPath);
            }
            catch (GvxException e)
            {
                throw ManifestError($"{CM}: invalid manifest mount path {GoText.Quote(mm.GuestPath)}: {e.Message}");
            }
            if (!seen.Add(mm.GuestPath))
            {
                throw ManifestError($"{CM}: duplicate manifest mount path {GoText.Quote(mm.GuestPath)}");
            }
            if (mm.Ephemeral)
            {
                throw ManifestError($"{CM}: manifest mount {GoText.Quote(mm.GuestPath)} names an ephemeral volume");
            }
            if (mm.BackingReadOnly == true && !mm.ReadOnly)
            {
                throw ManifestError($"{CM}: manifest mount {GoText.Quote(mm.GuestPath)} has a writable guest view with a read-only backing file");
            }
            if (mm.VolumeLimit is not null)
            {
                if (m.Version < CheckpointManifestVolumeLimitVersion)
                {
                    throw ManifestError($"{CM}: manifest version {m.Version} cannot contain volume_limit at {GoText.Quote(mm.GuestPath)}");
                }
                if (mm.Type != MountKind.Volume || mm.Kind != "ext4lite")
                {
                    throw ManifestError($"{CM}: manifest volume_limit at {GoText.Quote(mm.GuestPath)} requires type=volume and kind=ext4lite");
                }
                if (mm.VolumeLimit.MaxBytes <= 0)
                {
                    throw ManifestError($"{CM}: manifest volume_limit at {GoText.Quote(mm.GuestPath)} must be positive, got {mm.VolumeLimit.MaxBytes}");
                }
                try
                {
                    Ext4liteLimits.ValidateMaxBytes(mm.VolumeLimit.MaxBytes);
                }
                catch (GvxException e)
                {
                    throw ManifestError($"{CM}: invalid manifest volume_limit at {GoText.Quote(mm.GuestPath)}: {e.Message}");
                }
                capped++;
            }
        }
        if (m.Version == CheckpointManifestVolumeLimitVersion && capped == 0)
        {
            throw ManifestError($"{CM}: manifest version {m.Version} requires at least one capped volume mount");
        }
    }

    private static Dictionary<string, ManifestMount> BundleByPath(CheckpointManifest m)
    {
        var d = new Dictionary<string, ManifestMount>(StringComparer.Ordinal);
        foreach (ManifestMount mm in m.Mounts ?? [])
        {
            if (mm.Type != MountKind.RPCFS)
            {
                d[mm.GuestPath] = mm;
            }
        }
        return d;
    }

    /// <summary>inheritRestoreMountLimits: config volumes take the bundle's size caps.</summary>
    internal static void InheritRestoreMountLimits(Config cfg, CheckpointManifest m)
    {
        Dictionary<string, ManifestMount> bundle = BundleByPath(m);
        foreach (Mount cm in cfg.Mounts ?? [])
        {
            if (cm.Ephemeral)
            {
                continue;
            }
            if (!bundle.TryGetValue(cm.GuestPath, out ManifestMount? bm) || bm.VolumeLimit is null)
            {
                continue;
            }
            if (cm.Kind != MountKind.Volume)
            {
                throw ManifestError($"{CM}: capped mount {GoText.Quote(cm.GuestPath)} requires type=volume, config has {cm.Kind}");
            }
            if (cm.SizeBytes == 0)
            {
                cm.SizeBytes = bm.VolumeLimit.MaxBytes;
            }
            else if (cm.SizeBytes != bm.VolumeLimit.MaxBytes)
            {
                throw ManifestError($"{CM}: volume limit mismatch at {GoText.Quote(cm.GuestPath)}: bundle has {bm.VolumeLimit.MaxBytes} bytes, config has {cm.SizeBytes} bytes");
            }
        }
    }

    /// <summary>
    /// prepareRestoreConfigMounts: applies the saved backing access and size
    /// caps to the config mounts; returns the saved backing access by path.
    /// </summary>
    internal static Dictionary<string, bool> PrepareRestoreConfigMounts(Config cfg, CheckpointManifest m, HostEnv host)
    {
        foreach (Mount cm in cfg.Mounts ?? [])
        {
            if (cm.Ephemeral)
            {
                throw GvxErrors.Errorf($"gvx: invalid configuration: ephemeral ext4lite volume at {GoText.Quote(cm.GuestPath)} cannot be restored", GvxErrors.ErrInvalidConfig);
            }
        }
        Dictionary<string, ManifestMount> bundle = BundleByPath(m);
        var backingRO = new Dictionary<string, bool>(StringComparer.Ordinal);
        bool inherited = false;
        foreach (Mount cm in cfg.Mounts ?? [])
        {
            if (!bundle.TryGetValue(cm.GuestPath, out ManifestMount? bm))
            {
                if (cm.SizeBytes > 0)
                {
                    throw ManifestError($"{CM}: mounts mismatch: config has unexpected capped mount {GoText.Quote(cm.GuestPath)}");
                }
                continue;
            }
            if (bm.VolumeLimit is not null)
            {
                if (cm.Kind != MountKind.Volume)
                {
                    throw ManifestError($"{CM}: capped mount {GoText.Quote(cm.GuestPath)} requires type=volume, config has {cm.Kind}");
                }
                string driver = cfg.ResolveVolumeDriverWithMigrate(cm, false, host);
                if (driver != MountDriver.Ext4lite)
                {
                    throw GvxErrors.Errorf($"gvx: invalid configuration: capped mount {GoText.Quote(cm.GuestPath)} requires driver \"ext4lite\", resolved {GoText.Quote(driver)}", GvxErrors.ErrInvalidConfig);
                }
                bool savedBackingRO = bm.BackingReadOnly ?? bm.ReadOnly;
                if (!savedBackingRO && cm.ReadOnly)
                {
                    throw ManifestError($"{CM}: capped mount {GoText.Quote(cm.GuestPath)} was saved with a writable backing file and cannot be restored read-only");
                }
                if (savedBackingRO && !cm.ReadOnly)
                {
                    throw ManifestError($"{CM}: capped mount {GoText.Quote(cm.GuestPath)} was saved with a read-only backing file and cannot be restored read-write");
                }
                backingRO[cm.GuestPath] = savedBackingRO;
                cm.ReadOnly = bm.ReadOnly;
                if (cm.SizeBytes == 0)
                {
                    cm.SizeBytes = bm.VolumeLimit.MaxBytes;
                    inherited = true;
                }
                else if (cm.SizeBytes != bm.VolumeLimit.MaxBytes)
                {
                    throw ManifestError($"{CM}: volume limit mismatch at {GoText.Quote(cm.GuestPath)}: bundle has {bm.VolumeLimit.MaxBytes} bytes, config has {cm.SizeBytes} bytes");
                }
            }
            else if (cm.SizeBytes > 0)
            {
                throw ManifestError($"{CM}: mount {GoText.Quote(cm.GuestPath)} has no saved volume limit in checkpoint bundle, cannot set size={cm.SizeBytes} on restore");
            }
            else if (bm.Type == MountKind.Overlay && bm.ReadOnly && bm.BackingReadOnly == false)
            {
                if (cm.Kind == MountKind.Overlay && !cm.ReadOnly)
                {
                    backingRO[cm.GuestPath] = false;
                    cm.ReadOnly = true;
                }
            }
        }
        if (inherited)
        {
            string rootImg = "";
            if (cfg.RootVolume.Length != 0)
            {
                Mount rm = Config.ParseRootVolumeMount(cfg.RootVolume);
                rootImg = cfg.VolumeImagePathWithMigrate(rm, false, host);
            }
            cfg.ValidateVolumeConflicts(rootImg, host);
        }
        return backingRO;
    }

    /// <summary>sandboxManifestMounts: the manifest records of the prepared mounts.</summary>
    internal static List<ManifestMount>? SandboxManifestMounts(IReadOnlyList<PreparedMountInfo> mounts)
    {
        if (mounts.Count == 0)
        {
            return null;
        }
        var outv = new List<ManifestMount>(mounts.Count);
        foreach (PreparedMountInfo sm in mounts)
        {
            Mount m = sm.Mount;
            string kind = "tmpfs";
            string label = "";
            bool? backingReadOnly = null;
            ManifestVolumeLimit? limit = null;
            switch (m.Kind)
            {
                case MountKind.Bind:
                    kind = "hostfs";
                    label = sm.HostPath.Length != 0 ? sm.HostPath : m.HostPath;
                    break;
                case MountKind.Volume:
                    if (sm.HasVolume)
                    {
                        kind = "ext4lite";
                        label = m.VolumeName.Length != 0 ? m.VolumeName : m.ImagePath;
                        if (!m.Ephemeral && m.SizeBytes > 0)
                        {
                            limit = new ManifestVolumeLimit { MaxBytes = m.SizeBytes };
                            backingReadOnly = sm.BackingReadOnly;
                        }
                    }
                    else
                    {
                        kind = "hostfs";
                        label = m.VolumeName.Length != 0 ? m.VolumeName : sm.HostPath;
                    }
                    break;
                case MountKind.Overlay:
                    if (m.ReadOnly && !sm.BackingReadOnly)
                    {
                        backingReadOnly = false;
                    }
                    if (sm.HasWorkspace)
                    {
                        kind = sm.HasUpperVolume ? "overlay:hostfs:ext4lite" : "overlay:hostfs:tmpfs";
                        label = sm.HostPath.Length != 0 ? sm.HostPath : m.HostPath;
                    }
                    else
                    {
                        kind = sm.HasUpperVolume ? "overlay:ext4lite" : "overlay:tmpfs";
                        label = m.VolumeLabel();
                    }
                    break;
            }
            outv.Add(new ManifestMount
            {
                Type = m.Kind,
                GuestPath = m.GuestPath,
                ReadOnly = m.ReadOnly,
                BackingReadOnly = backingReadOnly,
                Kind = kind,
                Dynamic = sm.Dynamic,
                Label = label,
                Ephemeral = m.Ephemeral,
                Scratch = m.Scratch,
                PermMode = m.PermMode == HostPermMode.Host ? HostPermMode.Host : "",
                SymlinkMode = m.SymlinkMode == SymlinkMode.Host ? SymlinkMode.Host : "",
                VolumeLimit = limit,
            });
        }
        return outv;
    }

    /// <summary>The manifest version and the nat_policy_required field of buildCheckpointManifest.</summary>
    internal static (long Version, bool NATPolicyField) ManifestVersion(IReadOnlyList<ManifestMount>? mounts, bool natRequired)
    {
        bool hasLimit = mounts?.Any(static mm => mm.VolumeLimit is not null) ?? false;
        if (hasLimit)
        {
            return (CheckpointManifestVolumeLimitVersion, natRequired);
        }
        return (natRequired ? CheckpointManifestNATPolicyVersion : CheckpointManifestVersion, false);
    }

    internal static bool ManifestPermModeEqual(string a, string b)
    {
        if (a.Length == 0)
        {
            a = HostPermMode.Virtual;
        }
        if (b.Length == 0)
        {
            b = HostPermMode.Virtual;
        }
        return a == b;
    }

    internal static bool ManifestSymlinkModeEqual(string a, string b)
    {
        string na, nb;
        try
        {
            na = ParseSymlinkMode(a);
            nb = ParseSymlinkMode(b);
        }
        catch (GvxException)
        {
            return false;
        }
        return (na == SymlinkMode.Host) == (nb == SymlinkMode.Host);
    }

    internal static bool ManifestVolumeLimitEqual(ManifestVolumeLimit? a, ManifestVolumeLimit? b) =>
        a is null || b is null ? a is null && b is null : a.MaxBytes == b.MaxBytes;

    /// <summary>
    /// validateManifestMounts: compares the bundle mounts with the prepared
    /// mounts of the restoring sandbox. Sets Dynamic on prepared mounts that the
    /// bundle marks dynamic and adds the dynamic tmpfs mounts the config omits.
    /// </summary>
    internal static void ValidateManifestMounts(List<ManifestMount>? bundleMounts, List<PreparedMountInfo> prepared, IReadOnlyList<ServeMount> serveMounts)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var other = new Dictionary<string, ManifestMount>(StringComparer.Ordinal);
        var rpc = new Dictionary<string, ManifestMount>(StringComparer.Ordinal);
        foreach (ManifestMount mm in bundleMounts ?? [])
        {
            try
            {
                ValidateGuestPath(mm.GuestPath);
            }
            catch (GvxException e)
            {
                throw ManifestError($"{CM}: invalid manifest mount path {GoText.Quote(mm.GuestPath)}: {e.Message}");
            }
            if (!seen.Add(mm.GuestPath))
            {
                throw ManifestError($"{CM}: duplicate manifest mount path {GoText.Quote(mm.GuestPath)}");
            }
            if (mm.Ephemeral)
            {
                throw ManifestError($"{CM}: manifest mount {GoText.Quote(mm.GuestPath)} names an ephemeral volume");
            }
            if (mm.Type == MountKind.RPCFS)
            {
                rpc[mm.GuestPath] = mm;
            }
            else
            {
                other[mm.GuestPath] = mm;
            }
        }
        List<ManifestMount> want = SandboxManifestMounts(prepared) ?? [];
        var wantByPath = new Dictionary<string, ManifestMount>(StringComparer.Ordinal);
        for (int i = 0; i < want.Count; i++)
        {
            ManifestMount wm = want[i];
            wantByPath[wm.GuestPath] = wm;
            if (!other.TryGetValue(wm.GuestPath, out ManifestMount? bm))
            {
                throw ManifestError($"{CM}: mounts mismatch: config has unexpected mount {GoText.Quote(wm.GuestPath)} (bundle has {GoSyntax.VList(bundleMounts)})");
            }
            if (bm.Type != wm.Type || bm.GuestPath != wm.GuestPath || bm.ReadOnly != wm.ReadOnly || bm.Kind != wm.Kind ||
                bm.Scratch != wm.Scratch || !ManifestVolumeLimitEqual(bm.VolumeLimit, wm.VolumeLimit) ||
                !ManifestPermModeEqual(bm.PermMode, wm.PermMode) || !ManifestSymlinkModeEqual(bm.SymlinkMode, wm.SymlinkMode))
            {
                throw ManifestError($"{CM}: mounts mismatch at {GoText.Quote(wm.GuestPath)}: bundle has {GoSyntax.PlusV(bm)}, config has {GoSyntax.PlusV(wm)}");
            }
            if (bm.Dynamic)
            {
                prepared[i].Dynamic = true;
            }
        }
        var omitted = new List<PreparedMountInfo>();
        foreach (ManifestMount bm in bundleMounts ?? [])
        {
            if (bm.Type == MountKind.RPCFS || wantByPath.ContainsKey(bm.GuestPath))
            {
                continue;
            }
            if (bm.Dynamic && bm.Type == MountKind.Tmpfs)
            {
                omitted.Add(new PreparedMountInfo { Mount = new Mount { Kind = MountKind.Tmpfs, GuestPath = bm.GuestPath, ReadOnly = bm.ReadOnly }, Dynamic = true });
                continue;
            }
            throw ManifestError($"{CM}: mounts mismatch: bundle requires mount {GoText.Quote(bm.GuestPath)} ({bm.Type}, ro={(bm.ReadOnly ? "true" : "false")}, label={GoText.Quote(bm.Label)})");
        }
        foreach (ServeMount sm in serveMounts)
        {
            if (!rpc.TryGetValue(sm.GuestPath, out ManifestMount? bm))
            {
                throw ManifestError($"{CM}: serve mount {GoText.Quote(sm.GuestPath)} is not present in checkpoint bundle");
            }
            if (sm.SingleFile != bm.SingleFile)
            {
                throw ManifestError($"{CM}: serve mount {GoText.Quote(sm.GuestPath)} single-file mismatch: bundle has {(bm.SingleFile ? "true" : "false")}, config has {(sm.SingleFile ? "true" : "false")}");
            }
            if (!sm.ReadOnly && bm.ReadOnly)
            {
                throw ManifestError($"{CM}: serve mount {GoText.Quote(sm.GuestPath)} is read-only in checkpoint bundle and cannot be restored read-write");
            }
        }
        if (omitted.Count > 0)
        {
            prepared.AddRange(omitted);
            SortMountsByDepth(prepared);
        }
    }

    /// <summary>sortMountsByDepth: a stable sort by the number of slashes in the guest path.</summary>
    internal static void SortMountsByDepth(List<PreparedMountInfo> mounts)
    {
        PreparedMountInfo[] sorted = [.. mounts.OrderBy(static m => m.Mount.GuestPath.Count(static c => c == '/'))];
        mounts.Clear();
        mounts.AddRange(sorted);
    }
}
