// Port of pkg/gvx/mounts.go (Mount kinds and options, ParseVolume,
// ParseMount, ParseTmpfs, the validation of Config.Mounts and
// Config.RootVolume, and the host path helpers), the volume directory
// precedence of volume_dir.go, ParseServeMount of rpcfs_local.go, and
// ValidateMaxBytes of pkg/sentry/fsimpl/ext4lite/volume_api.go.

using System.Text.RegularExpressions;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Hostfs;

namespace Gvx.Sdk;

/// <summary>The backing store of a Mount (Go: MountKind).</summary>
public static class MountKind
{
    public const string Bind = "bind";
    public const string Volume = "volume";
    public const string Tmpfs = "tmpfs";
    public const string Overlay = "overlay";
    public const string RPCFS = "rpcfs";
}

/// <summary>The filesystem of a volume mount (Go: MountDriver).</summary>
public static class MountDriver
{
    public const string Ext4lite = "ext4lite";
    public const string Hostfs = "hostfs";
}

/// <summary>How hostfs stores guest-created symbolic links (Go: SymlinkMode).</summary>
public static class SymlinkMode
{
    public const string Virtual = "virtual";
    public const string Contained = "contained";
    public const string Host = "host";
}

/// <summary>How hostfs persists permissions and ownership (Go: HostPermMode).</summary>
public static class HostPermMode
{
    public const string Virtual = "virtual";
    public const string Host = "host";
}

/// <summary>One extra guest mount (Go: Mount). Go copies it by value; use <c>with</c>.</summary>
public sealed record Mount
{
    public string Kind { get; set; } = "";
    public string HostPath { get; set; } = "";
    public string VolumeName { get; set; } = "";
    public string ImagePath { get; set; } = "";
    public string UpperVolumeName { get; set; } = "";
    public string UpperImagePath { get; set; } = "";
    public string Driver { get; set; } = "";
    public string GuestPath { get; set; } = "";
    public bool ReadOnly { get; set; }
    public long TmpfsSizeBytes { get; set; }
    public long SizeBytes { get; set; }
    public bool Ephemeral { get; set; }
    public bool CreateHostPathIfMissing { get; set; }
    public string MetaDir { get; set; } = "";
    public string SymlinkMode { get; set; } = "";
    public string PermMode { get; set; } = "";
    public bool Scratch { get; set; }

    internal bool HasOverlayUpper => UpperVolumeName.Length != 0 || UpperImagePath.Length != 0;

    internal bool IsOverlayHostLower => Kind == MountKind.Overlay && HostPath.Length != 0;

    internal Mount OverlayUpperMount() => new()
    {
        Kind = MountKind.Volume,
        Driver = MountDriver.Ext4lite,
        VolumeName = UpperVolumeName,
        ImagePath = UpperImagePath,
    };

    /// <summary>volumeLabel: the quoted name, or the image path.</summary>
    internal string VolumeLabel()
    {
        if (Ephemeral)
        {
            return $"ephemeral volume at {GoText.Quote(GuestPath)}";
        }
        if (ImagePath.Length != 0)
        {
            return $"image {GoText.Quote(ImagePath)}";
        }
        return GoText.Quote(VolumeName);
    }
}

/// <summary>The type of a host path that a bind mount names (Go: hostPathKind).</summary>
internal enum HostPathType
{
    Missing,
    Dir,
    File,
}

/// <summary>
/// The ext4lite volume size limits of the SDK. The limits and the check come
/// from the ext4lite port (Ext4lite.ValidateMaxBytesErr, volume_api.go); the
/// SDK error wraps a GvxSentinel so errors.Is works on SDK errors.
/// </summary>
public static class Ext4liteLimits
{
    /// <summary>MinVolumeBytes: one 16 MiB group.</summary>
    public const long MinVolumeBytes = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.MinVolumeBytes;

    /// <summary>MaxVolumeBytes: 64 TiB.</summary>
    public const long MaxVolumeBytes = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.MaxVolumeBytes;

    /// <summary>ErrInvalidVolumeSize.</summary>
    public static readonly GvxSentinel ErrInvalidVolumeSize = new(Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.ErrInvalidVolumeSize.Message);

    /// <summary>ValidateMaxBytes: zero, or a 16 MiB multiple in [16 MiB, 64 TiB].</summary>
    public static void ValidateMaxBytes(long maxBytes)
    {
        Gvx.Sentry.Fsimpl.Ext4lite.Ext4Error? err = Gvx.Sentry.Fsimpl.Ext4lite.Ext4lite.ValidateMaxBytesErr(maxBytes);
        if (err is not null)
        {
            throw GvxErrors.Errorf(err.Message, ErrInvalidVolumeSize);
        }
    }
}

public static partial class GvxSdk
{
    /// <summary>The mount point of Config.WorkspacePath.</summary>
    internal const string WorkspaceGuestPath = "/workspace";

    /// <summary>The id of the internal ext4lite upper layer of the root filesystem.</summary>
    internal const string RootVolumeUniqueID = "/";

    /// <summary>VolumeDirEnv overrides the default directory of named volumes.</summary>
    public const string VolumeDirEnv = "GVX_VOLUME_DIR";

    internal static readonly Regex VolumeNamePattern = new("^[a-zA-Z0-9][a-zA-Z0-9_.-]*$", RegexOptions.CultureInvariant);

    private static readonly string[] s_reservedGuestDirs = ["/proc", "/sys", "/dev"];

    internal static string OverlayLowerUniqueID(string guestPath) => "overlay-lower:" + guestPath;

    internal static string OverlayUpperUniqueID(string guestPath) => "overlay-upper:" + guestPath;

    internal static string ParseSymlinkMode(string mode) => mode switch
    {
        "" or SymlinkMode.Virtual => SymlinkMode.Virtual,
        SymlinkMode.Contained => SymlinkMode.Contained,
        SymlinkMode.Host => SymlinkMode.Host,
        _ => throw new GvxException($"unsupported SymlinkMode {GoText.Quote(mode)} (use \"virtual\", \"contained\" or \"host\")"),
    };

    /// <summary>checkSymlinkModeHost rejects SymlinkHost on hosts other than Linux.</summary>
    internal static void CheckSymlinkModeHost(string mode, string goos)
    {
        if (mode == SymlinkMode.Host && goos != "linux")
        {
            throw new GvxException("SymlinkMode \"host\" is supported on Linux hosts only");
        }
    }

    internal static string ParseHostPermMode(string mode) => mode switch
    {
        "" or HostPermMode.Virtual => HostPermMode.Virtual,
        HostPermMode.Host => HostPermMode.Host,
        _ => throw new GvxException($"unsupported PermMode {GoText.Quote(mode)} (use \"virtual\" or \"host\")"),
    };

    /// <summary>
    /// ParseVolume parses the value of a -v flag: src:dst[:ro|rw]. A source
    /// without a path separator that is not absolute names a volume.
    /// </summary>
    public static Mount ParseVolume(string spec)
    {
        SplitVolumeSpec(spec, out string src, out string dst, out string mode);
        if (!dst.StartsWith('/'))
        {
            throw new GvxException($"gvx: volume {GoText.Quote(spec)}: the guest path {GoText.Quote(dst)} must be absolute");
        }
        var m = new Mount { GuestPath = dst };
        switch (mode)
        {
            case "":
            case "rw":
                break;
            case "ro":
                m.ReadOnly = true;
                break;
            default:
                throw new GvxException($"gvx: volume {GoText.Quote(spec)}: unsupported mode {GoText.Quote(mode)} (use ro or rw)");
        }
        if (!IsHostPathSource(src))
        {
            if (!VolumeNamePattern.IsMatch(src))
            {
                throw new GvxException($"gvx: volume {GoText.Quote(spec)}: invalid volume name {GoText.Quote(src)}");
            }
            m.Kind = MountKind.Volume;
            m.VolumeName = src;
            return m;
        }
        m.Kind = MountKind.Bind;
        m.HostPath = src;
        m.CreateHostPathIfMissing = true;
        return m;
    }

    /// <summary>splitVolumeSpec splits src:dst[:mode], keeping a drive letter colon in the source.</summary>
    internal static void SplitVolumeSpec(string spec, out string src, out string dst, out string mode)
    {
        List<string> parts = [.. spec.Split(':')];
        if (HasDrivePrefix(spec) && parts.Count >= 3 && !IsPlainVolumeSplit(parts))
        {
            parts = [parts[0] + ":" + parts[1], .. parts.Skip(2)];
        }
        mode = "";
        switch (parts.Count)
        {
            case 2:
                src = parts[0];
                dst = parts[1];
                break;
            case 3:
                src = parts[0];
                dst = parts[1];
                mode = parts[2];
                break;
            default:
                throw new GvxException($"gvx: invalid volume {GoText.Quote(spec)} (expected src:dst[:ro|rw])");
        }
        if (src.Length == 0 || dst.Length == 0)
        {
            throw new GvxException($"gvx: invalid volume {GoText.Quote(spec)}: source and destination must not be empty");
        }
    }

    private static bool IsPlainVolumeSplit(List<string> parts)
    {
        if (!parts[1].StartsWith('/'))
        {
            return false;
        }
        return parts.Count == 2 || (parts.Count == 3 && (parts[2] == "ro" || parts[2] == "rw"));
    }

    /// <summary>hasDrivePrefix: s starts with a Windows drive letter and a separator.</summary>
    internal static bool HasDrivePrefix(string s)
    {
        if (s.Length < 3 || s[1] != ':' || (s[2] != '\\' && s[2] != '/'))
        {
            return false;
        }
        int c = s[0] | 0x20;
        return c >= 'a' && c <= 'z';
    }

    internal static bool IsHostPathSource(string src) =>
        src.AsSpan().IndexOfAny('/', '\\') >= 0 || HostFiles.IsAbs(src) || HasDrivePrefix(src);

    private static bool EndsWithSep(string s) => s.EndsWith('/') || s.EndsWith('\\');

    /// <summary>ParseMount parses the value of a --mount flag.</summary>
    public static Mount ParseMount(string spec) => ParseMount(spec, HostFiles.Goos);

    internal static Mount ParseMount(string spec, string goos)
    {
        string[] fields;
        try
        {
            fields = GoCsv.ReadRecord(spec);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: invalid mount {GoText.Quote(spec)}: {e.Message}", e);
        }
        string q = GoText.Quote(spec);
        string kind = MountKind.Volume;
        string src = "", dst = "", upper = "", tmpfsSize = "", volSize = "", driver = "", symlinks = "", perms = "", metaDir = "";
        bool hasSrc = false, hasUpper = false, hasVolSize = false, ephemeral = false, seenEphemeral = false;
        bool hasSymlinks = false, hasPerms = false, hasMetaDir = false, readOnly = false, scratch = false;
        foreach (string field in fields)
        {
            int eq = field.IndexOf('=');
            bool hasValue = eq >= 0;
            string key = GoText.TrimSpace(hasValue ? field[..eq] : field).ToLowerInvariant();
            string value = hasValue ? field[(eq + 1)..] : "";
            switch (key)
            {
                case "type":
                    kind = GoText.TrimSpace(value).ToLowerInvariant();
                    break;
                case "src":
                case "source":
                    hasSrc = true;
                    src = value;
                    break;
                case "dst":
                case "destination":
                case "target":
                    dst = value;
                    break;
                case "upper":
                    hasUpper = true;
                    upper = value;
                    break;
                case "readonly":
                case "ro":
                    readOnly = true;
                    if (hasValue)
                    {
                        if (!GoText.TryParseBool(GoText.TrimSpace(value), out readOnly, out string? berr))
                        {
                            throw GvxErrors.Errorf($"gvx: invalid mount {q}: bad value for {key}: {berr}", new GvxException(berr!));
                        }
                    }
                    break;
                case "size":
                    if (hasVolSize)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate size option");
                    }
                    if (!hasValue || GoText.TrimSpace(value).Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: size requires a value");
                    }
                    hasVolSize = true;
                    volSize = value;
                    break;
                case "ephemeral":
                    if (seenEphemeral)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate ephemeral option");
                    }
                    if (hasValue)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: ephemeral takes no value");
                    }
                    seenEphemeral = true;
                    ephemeral = true;
                    break;
                case "tmpfs-size":
                    tmpfsSize = value;
                    break;
                case "driver":
                    driver = GoText.TrimSpace(value).ToLowerInvariant();
                    break;
                case "symlinks":
                {
                    if (hasSymlinks)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate symlinks option");
                    }
                    string val = GoText.TrimSpace(value).ToLowerInvariant();
                    if (!hasValue || val.Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: symlinks requires a value");
                    }
                    try
                    {
                        ParseSymlinkMode(val);
                        CheckSymlinkModeHost(val, goos);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
                    }
                    hasSymlinks = true;
                    symlinks = val;
                    break;
                }
                case "perms":
                {
                    if (hasPerms)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate perms option");
                    }
                    string val = GoText.TrimSpace(value).ToLowerInvariant();
                    if (!hasValue || val.Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: perms requires a value");
                    }
                    try
                    {
                        ParseHostPermMode(val);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
                    }
                    hasPerms = true;
                    perms = val;
                    break;
                }
                case "scratch":
                    if (scratch)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate scratch option");
                    }
                    if (hasValue)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: scratch takes no value");
                    }
                    scratch = true;
                    break;
                case "meta-dir":
                    if (hasMetaDir)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: duplicate meta-dir option");
                    }
                    if (!hasValue || GoText.TrimSpace(value).Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: meta-dir requires a value");
                    }
                    hasMetaDir = true;
                    metaDir = value;
                    break;
                default:
                    throw new GvxException($"gvx: invalid mount {q}: unsupported key {GoText.Quote(key)}");
            }
        }
        if (dst.Length == 0)
        {
            throw new GvxException($"gvx: invalid mount {q}: dst is required");
        }
        if (driver is not ("" or MountDriver.Ext4lite or MountDriver.Hostfs))
        {
            throw new GvxException($"gvx: invalid mount {q}: unsupported driver {GoText.Quote(driver)} (use ext4lite or hostfs)");
        }
        if (driver.Length != 0 && kind != MountKind.Volume && kind != MountKind.Overlay)
        {
            throw new GvxException($"gvx: invalid mount {q}: driver={driver} is unsupported for type={kind}");
        }
        if (hasUpper && kind != MountKind.Overlay)
        {
            throw new GvxException($"gvx: invalid mount {q}: upper needs type=overlay");
        }
        if (hasVolSize && kind != MountKind.Volume)
        {
            throw new GvxException($"gvx: invalid mount {q}: size needs type=volume");
        }
        if (ephemeral && kind != MountKind.Volume)
        {
            throw new GvxException($"gvx: invalid mount {q}: ephemeral needs type=volume");
        }
        if ((hasVolSize || ephemeral) && driver == MountDriver.Hostfs)
        {
            throw new GvxException($"gvx: invalid mount {q}: size and ephemeral require driver=ext4lite");
        }
        if (scratch && kind != MountKind.Overlay)
        {
            throw new GvxException($"gvx: invalid mount {q}: scratch needs type=overlay");
        }
        if (scratch && readOnly)
        {
            throw new GvxException($"gvx: invalid mount {q}: scratch cannot be combined with readonly");
        }
        const string onlyDirs = "symlinks, perms, and meta-dir apply to directory bind mounts and hostfs volumes only";
        if (hasSymlinks || hasPerms || hasMetaDir)
        {
            switch (kind)
            {
                case MountKind.Bind:
                    break;
                case MountKind.Volume:
                    if (ephemeral || hasVolSize || (driver.Length != 0 && driver != MountDriver.Hostfs))
                    {
                        throw new GvxException($"gvx: invalid mount {q}: {onlyDirs}");
                    }
                    break;
                case MountKind.Overlay:
                    if (hasMetaDir)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: meta-dir applies to directory bind mounts and hostfs volumes only");
                    }
                    break;
                default:
                    throw new GvxException($"gvx: invalid mount {q}: {onlyDirs}");
            }
        }
        if (perms == HostPermMode.Host)
        {
            if (hasMetaDir)
            {
                throw new GvxException($"gvx: invalid mount {q}: perms=host cannot be combined with meta-dir");
            }
            if (symlinks == SymlinkMode.Virtual)
            {
                throw new GvxException($"gvx: invalid mount {q}: perms=host cannot be combined with symlinks=virtual");
            }
        }
        var m = new Mount
        {
            Kind = kind,
            GuestPath = dst,
            ReadOnly = readOnly,
            Driver = driver,
            Ephemeral = ephemeral,
            MetaDir = metaDir,
            SymlinkMode = symlinks,
            Scratch = scratch,
            PermMode = perms,
        };
        if (hasVolSize)
        {
            try
            {
                m.SizeBytes = ParseVolumeSize(volSize);
            }
            catch (GvxException e)
            {
                throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
            }
        }
        switch (kind)
        {
            case MountKind.Bind:
            case MountKind.Volume:
                if (tmpfsSize.Length != 0)
                {
                    throw new GvxException($"gvx: invalid mount {q}: tmpfs-size needs type=tmpfs or type=overlay");
                }
                if (kind == MountKind.Bind)
                {
                    if (src.Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: src is required for type={kind}");
                    }
                    m.HostPath = src;
                    return m;
                }
                if (ephemeral)
                {
                    if (hasSrc || src.Length != 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: ephemeral cannot be combined with src");
                    }
                    if (readOnly)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: ephemeral cannot be combined with readonly");
                    }
                    return m;
                }
                if (src.Length == 0)
                {
                    throw new GvxException($"gvx: invalid mount {q}: src is required for type={kind}");
                }
                if (IsHostPathSource(src))
                {
                    if (m.Driver == MountDriver.Hostfs)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: driver=hostfs needs a volume name; use type=bind for a host directory");
                    }
                    if (hasSymlinks || hasPerms || hasMetaDir)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: {onlyDirs}");
                    }
                    m.ImagePath = src;
                    return m;
                }
                if (!VolumeNamePattern.IsMatch(src))
                {
                    throw new GvxException($"gvx: invalid mount {q}: invalid volume name {GoText.Quote(src)}");
                }
                m.VolumeName = src;
                break;
            case MountKind.Overlay:
                try
                {
                    ValidateGuestPath(dst);
                }
                catch (GvxException e)
                {
                    throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
                }
                if (src.Length == 0)
                {
                    throw new GvxException($"gvx: invalid mount {q}: src is required for type=overlay");
                }
                switch (m.Driver)
                {
                    case MountDriver.Hostfs:
                        if (!IsHostPathSource(src))
                        {
                            throw new GvxException($"gvx: invalid mount {q}: driver=hostfs on type=overlay requires a host directory path");
                        }
                        m.HostPath = src;
                        break;
                    case MountDriver.Ext4lite:
                        if (IsHostPathSource(src))
                        {
                            if (EndsWithSep(src))
                            {
                                throw new GvxException($"gvx: invalid mount {q}: lower image path {GoText.Quote(src)} must name a file");
                            }
                            m.ImagePath = src;
                        }
                        else
                        {
                            if (!VolumeNamePattern.IsMatch(src))
                            {
                                throw new GvxException($"gvx: invalid mount {q}: invalid volume name {GoText.Quote(src)}");
                            }
                            m.VolumeName = src;
                        }
                        break;
                    default:
                        if (IsHostPathSource(src))
                        {
                            if (EndsWithSep(src))
                            {
                                m.HostPath = src;
                            }
                            else if (HostFiles.TryStat(src, out HostStat st) == Errno.NOERRNO && st.IsDir)
                            {
                                m.HostPath = src;
                            }
                            else
                            {
                                m.ImagePath = src;
                            }
                        }
                        else
                        {
                            if (!VolumeNamePattern.IsMatch(src))
                            {
                                throw new GvxException($"gvx: invalid mount {q}: invalid volume name {GoText.Quote(src)}");
                            }
                            m.VolumeName = src;
                        }
                        break;
                }
                if ((hasSymlinks || hasPerms) && m.HostPath.Length == 0)
                {
                    throw new GvxException($"gvx: invalid mount {q}: symlinks and perms on type=overlay need a host directory lower");
                }
                if (hasUpper)
                {
                    if (upper.Length == 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: upper must not be empty");
                    }
                    if (readOnly)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: readonly cannot be combined with upper");
                    }
                    if (tmpfsSize.Length != 0)
                    {
                        throw new GvxException($"gvx: invalid mount {q}: tmpfs-size cannot be combined with upper");
                    }
                    if (IsHostPathSource(upper))
                    {
                        if (EndsWithSep(upper))
                        {
                            throw new GvxException($"gvx: invalid mount {q}: upper image path {GoText.Quote(upper)} must name a file");
                        }
                        m.UpperImagePath = upper;
                    }
                    else
                    {
                        if (!VolumeNamePattern.IsMatch(upper))
                        {
                            throw new GvxException($"gvx: invalid mount {q}: invalid upper volume name {GoText.Quote(upper)}");
                        }
                        m.UpperVolumeName = upper;
                    }
                    if ((m.VolumeName.Length != 0 && m.VolumeName == m.UpperVolumeName) ||
                        (m.ImagePath.Length != 0 && m.UpperImagePath.Length != 0 && HostFiles.Clean(m.ImagePath) == HostFiles.Clean(m.UpperImagePath)))
                    {
                        throw new GvxException($"gvx: invalid mount {q}: overlay lower and upper volumes must differ");
                    }
                }
                else if (tmpfsSize.Length != 0)
                {
                    try
                    {
                        m.TmpfsSizeBytes = ParseTmpfsSize(tmpfsSize);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
                    }
                }
                break;
            case MountKind.Tmpfs:
                if (src.Length != 0)
                {
                    throw new GvxException($"gvx: invalid mount {q}: type=tmpfs takes no src");
                }
                if (tmpfsSize.Length != 0)
                {
                    try
                    {
                        m.TmpfsSizeBytes = ParseTmpfsSize(tmpfsSize);
                    }
                    catch (GvxException e)
                    {
                        throw GvxErrors.Errorf($"gvx: invalid mount {q}: {e.Message}", e);
                    }
                }
                break;
            default:
                throw new GvxException($"gvx: invalid mount {q}: unsupported type {GoText.Quote(kind)} (use bind, volume, tmpfs, or overlay)");
        }
        return m;
    }

    /// <summary>ParseTmpfs parses the value of a --tmpfs flag: /path[:option,...].</summary>
    public static Mount ParseTmpfs(string spec)
    {
        int colon = spec.IndexOf(':');
        string dst = colon < 0 ? spec : spec[..colon];
        if (dst.Length == 0)
        {
            throw new GvxException($"gvx: invalid tmpfs {GoText.Quote(spec)}: the path is empty");
        }
        var m = new Mount { Kind = MountKind.Tmpfs, GuestPath = dst };
        if (colon < 0)
        {
            return m;
        }
        foreach (string opt in spec[(colon + 1)..].Split(','))
        {
            string t = GoText.TrimSpace(opt);
            int eq = t.IndexOf('=');
            bool hasValue = eq >= 0;
            string key = hasValue ? t[..eq] : t;
            string value = hasValue ? t[(eq + 1)..] : "";
            if (key == "ro" && !hasValue)
            {
                m.ReadOnly = true;
            }
            else if (key == "rw" && !hasValue)
            {
                m.ReadOnly = false;
            }
            else if (key == "size" && hasValue)
            {
                try
                {
                    m.TmpfsSizeBytes = ParseTmpfsSize(value);
                }
                catch (GvxException e)
                {
                    throw GvxErrors.Errorf($"gvx: invalid tmpfs {GoText.Quote(spec)}: {e.Message}", e);
                }
            }
            else
            {
                throw new GvxException($"gvx: invalid tmpfs {GoText.Quote(spec)}: unsupported option {GoText.Quote(opt)}");
            }
        }
        return m;
    }

    /// <summary>parseTmpfsSize: a positive byte count with an optional unit b, k, m, or g.</summary>
    internal static long ParseTmpfsSize(string s)
    {
        s = GoText.TrimSpace(s).ToLowerInvariant();
        long multiplier = 1;
        if (s.Length != 0)
        {
            switch (s[^1])
            {
                case 'b':
                    s = s[..^1];
                    break;
                case 'k':
                    multiplier = 1L << 10;
                    s = s[..^1];
                    break;
                case 'm':
                    multiplier = 1L << 20;
                    s = s[..^1];
                    break;
                case 'g':
                    multiplier = 1L << 30;
                    s = s[..^1];
                    break;
            }
        }
        if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(s), 10, 64, out long n, out _) || n <= 0)
        {
            throw new GvxException("the size must be a positive number with an optional unit b, k, m, or g");
        }
        if (n > long.MaxValue / multiplier)
        {
            throw new GvxException("the size is too large");
        }
        return n * multiplier;
    }

    /// <summary>parseVolumeSize: an ext4lite size limit with an optional binary unit.</summary>
    internal static long ParseVolumeSize(string s)
    {
        string raw = GoText.TrimSpace(s).ToLowerInvariant();
        if (raw.Length == 0)
        {
            throw new GvxException("volume size must not be empty");
        }
        int split = -1;
        for (int i = 0; i < raw.Length; i++)
        {
            if (raw[i] < '0' || raw[i] > '9')
            {
                split = i;
                break;
            }
        }
        string num = split >= 0 ? raw[..split] : raw;
        string unit = split >= 0 ? raw[split..] : "";
        long multiplier = unit switch
        {
            "" or "b" => 1,
            "k" or "kb" or "kib" => 1L << 10,
            "m" or "mb" or "mib" => 1L << 20,
            "g" or "gb" or "gib" => 1L << 30,
            "t" or "tb" or "tib" => 1L << 40,
            _ => throw new GvxException($"unknown unit {GoText.Quote(unit)} in volume size {GoText.Quote(s)} (use b, k, m, g, or t)"),
        };
        if (num.Length == 0)
        {
            throw new GvxException($"invalid volume size {GoText.Quote(s)}");
        }
        if (!GoText.TryParseInt(System.Text.Encoding.UTF8.GetBytes(num), 10, 64, out long n, out _) || n <= 0)
        {
            throw new GvxException($"volume size {GoText.Quote(s)} must be a positive integer");
        }
        if (n > long.MaxValue / multiplier)
        {
            throw new GvxException($"volume size {GoText.Quote(s)} is too large");
        }
        long total = n * multiplier;
        Ext4liteLimits.ValidateMaxBytes(total);
        return total;
    }

    /// <summary>ParseServeMount parses a HOST_PATH:GUEST_PATH[:ro|rw] serve mount spec.</summary>
    public static ServeMount ParseServeMount(string spec) => ParseHostGuestMountSpec(spec, "serve mount");

    internal static ServeMount ParseHostGuestMountSpec(string spec, string label)
    {
        const string IC = "gvx: invalid configuration";
        string s = GoText.TrimSpace(spec);
        if (s.Length == 0)
        {
            throw GvxErrors.Errorf($"{IC}: empty {label} specification (want HOST_PATH:GUEST_PATH[:ro|rw])", GvxErrors.ErrInvalidConfig);
        }
        string hostPath, guestPath, mode;
        try
        {
            SplitVolumeSpec(s, out hostPath, out guestPath, out mode);
        }
        catch (GvxException)
        {
            throw GvxErrors.Errorf($"{IC}: invalid {label} {GoText.Quote(spec)} (want HOST_PATH:GUEST_PATH[:ro|rw])", GvxErrors.ErrInvalidConfig);
        }
        hostPath = GoText.TrimSpace(hostPath);
        guestPath = GoText.TrimSpace(guestPath);
        if (hostPath.Length == 0 || guestPath.Length == 0)
        {
            throw GvxErrors.Errorf($"{IC}: invalid {label} {GoText.Quote(spec)} (want HOST_PATH:GUEST_PATH[:ro|rw])", GvxErrors.ErrInvalidConfig);
        }
        bool ro = false;
        if (mode.Length != 0)
        {
            switch (GoText.TrimSpace(mode).ToLowerInvariant())
            {
                case "ro":
                case "readonly":
                    ro = true;
                    break;
                case "rw":
                    ro = false;
                    break;
                default:
                    throw GvxErrors.Errorf($"{IC}: unsupported {label} option {GoText.Quote(mode)} (want ro or rw)", GvxErrors.ErrInvalidConfig);
            }
        }
        return new ServeMount { HostPath = hostPath, GuestPath = guestPath, ReadOnly = ro };
    }

    /// <summary>validateGuestPath: absolute, clean, not "/", and not owned by the kernel.</summary>
    internal static void ValidateGuestPath(string p)
    {
        if (!p.StartsWith('/'))
        {
            throw new GvxException("the guest path must be absolute");
        }
        if (GoPath.Clean(p) != p)
        {
            throw new GvxException("the guest path must be clean (no trailing slash, empty element, or dot element)");
        }
        if (p == "/")
        {
            throw new GvxException("the guest path must not be /");
        }
        if (p.StartsWith("/dev/shm/", StringComparison.Ordinal))
        {
            return;
        }
        foreach (string dir in s_reservedGuestDirs)
        {
            if (p == dir || p.StartsWith(dir + "/", StringComparison.Ordinal))
            {
                throw new GvxException($"the guest path must not be {dir} or below it");
            }
        }
    }

    /// <summary>classifyHostPath: a directory, a regular file, or missing, following links.</summary>
    internal static HostPathType ClassifyHostPath(string p)
    {
        Errno e = HostFiles.TryStat(p, out HostStat st);
        if (e == Errno.ENOENT)
        {
            return HostPathType.Missing;
        }
        if (e != Errno.NOERRNO)
        {
            throw new GoPathException("stat", p, e);
        }
        if (st.IsDir)
        {
            return HostPathType.Dir;
        }
        if (st.IsRegular)
        {
            return HostPathType.File;
        }
        throw new GvxException($"is neither a directory nor a regular file (mode {st.TypeString()})");
    }

    internal static void ValidateMetaDir(string metaDir)
    {
        string abs = HostFiles.Abs(metaDir);
        HostStat st;
        try
        {
            st = HostFiles.Stat(abs);
        }
        catch (GoPathException e)
        {
            throw GvxErrors.Errorf($"MetaDir {GoText.Quote(metaDir)}: {e.Message}", e);
        }
        if (!st.IsDir)
        {
            throw new GvxException($"MetaDir {GoText.Quote(metaDir)} must be a directory");
        }
        if (!HostFiles.EvalSymlinks(abs, out string real))
        {
            throw new GvxException($"resolve symlinks for MetaDir {GoText.Quote(metaDir)}: lstat {abs}: no such file or directory");
        }
        real = HostFiles.Clean(real);
        if (HostFiles.Dir(real) == real)
        {
            throw new GvxException($"MetaDir {GoText.Quote(metaDir)} must not be a filesystem root");
        }
    }

    internal static string StripWindowsExtendedPrefix(string p)
    {
        if (!HostFiles.Windows)
        {
            return p;
        }
        if (p.StartsWith(@"\\?\UNC\", StringComparison.Ordinal))
        {
            return @"\\" + p[8..];
        }
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return p[4..];
        }
        return p;
    }

    internal static string CanonicalHostPath(string p)
    {
        string resolved = StripWindowsExtendedPrefix(ResolveSymlinkPrefix(HostFiles.Clean(p)));
        return HostFiles.Windows ? resolved.ToLowerInvariant() : resolved;
    }

    internal static bool SameHostPath(string a, string b)
    {
        if (HostFiles.TryStat(a, out HostStat ai) == Errno.NOERRNO && HostFiles.TryStat(b, out HostStat bi) == Errno.NOERRNO)
        {
            return ai.SameFile(bi);
        }
        return CanonicalHostPath(a) == CanonicalHostPath(b);
    }

    /// <summary>hostPathContainsStrict: child lies strictly beneath parent.</summary>
    internal static bool HostPathContainsStrict(string parent, string child)
    {
        if (SameHostPath(parent, child))
        {
            return false;
        }
        string resolvedParent = ResolveSymlinkPrefix(HostFiles.Clean(parent));
        string resolvedChild = ResolveSymlinkPrefix(HostFiles.Clean(child));
        if (HostFiles.TryStat(resolvedParent, out HostStat parentInfo) == Errno.NOERRNO)
        {
            string cur = resolvedChild;
            while (true)
            {
                string next = HostFiles.Dir(cur);
                if (next == cur)
                {
                    break;
                }
                cur = next;
                if (HostFiles.TryStat(cur, out HostStat curInfo) == Errno.NOERRNO && parentInfo.SameFile(curInfo))
                {
                    return true;
                }
            }
        }
        string pc = CanonicalHostPath(resolvedParent);
        string cc = CanonicalHostPath(resolvedChild);
        if (pc == cc)
        {
            return false;
        }
        string? rel = HostFiles.Rel(pc, cc, out string? err);
        if (err is not null || rel is null || rel == "." || rel == "..")
        {
            return false;
        }
        return !rel.StartsWith(".." + HostFiles.Separator, StringComparison.Ordinal);
    }

    /// <summary>resolveSymlinkPrefix resolves links along the longest existing prefix of p.</summary>
    internal static string ResolveSymlinkPrefix(string p)
    {
        var tail = new List<string>();
        string cur = HostFiles.Clean(p);
        while (true)
        {
            if (HostFiles.EvalSymlinks(cur, out string resolved))
            {
                for (int i = tail.Count - 1; i >= 0; i--)
                {
                    resolved = HostFiles.Join(resolved, tail[i]);
                }
                return resolved;
            }
            string parent = HostFiles.Dir(cur);
            if (parent == cur)
            {
                return p;
            }
            tail.Add(HostFiles.Base(cur));
            cur = parent;
        }
    }

    /// <summary>
    /// defaultVolumeDirFor returns the default directory of the named volumes
    /// on goos: never inside the cache directory.
    /// </summary>
    internal static string DefaultVolumeDirFor(string goos, Func<string, string> getenv, Func<(string? Home, string? Err)> userHomeDir, Func<string[], string> join)
    {
        if (goos == "windows")
        {
            string localAppData = getenv("LOCALAPPDATA");
            if (localAppData.Length == 0)
            {
                throw new GvxException("gvx: %LOCALAPPDATA% is not set, so the volume directory is unknown");
            }
            return join([localAppData, "gvx", "volumes"]);
        }
        if (goos != "darwin" && goos != "ios")
        {
            string dataHome = getenv("XDG_DATA_HOME");
            if (dataHome.StartsWith('/'))
            {
                return join([dataHome, "gvx", "volumes"]);
            }
        }
        (string? home, string? err) = userHomeDir();
        if (home is null)
        {
            throw GvxErrors.Errorf($"gvx: locate the home directory for the volume directory: {err}", new GvxException(err!));
        }
        if (goos is "darwin" or "ios")
        {
            return join([home, "Library", "Application Support", "gvx", "volumes"]);
        }
        return join([home, ".local", "share", "gvx", "volumes"]);
    }

    /// <summary>existingVolumeRoot: where default named volumes reside, without migrating.</summary>
    internal static string ExistingVolumeRoot(string legacy, string root)
    {
        if (legacy == root)
        {
            return root;
        }
        if (HostFiles.TryStat(root, out _, follow: false) == Errno.NOERRNO)
        {
            return root;
        }
        if (HostFiles.TryStat(legacy, out HostStat st, follow: false) == Errno.NOERRNO && st.IsDir)
        {
            return legacy;
        }
        return root;
    }

    /// <summary>
    /// migrateVolumeRoot moves the volume directory of an earlier release to
    /// root when root does not exist yet, and leaves a link at legacy.
    /// </summary>
    internal static string MigrateVolumeRoot(string legacy, string root)
    {
        if (legacy == root)
        {
            return root;
        }
        if (HostFiles.TryStat(root, out _, follow: false) == Errno.NOERRNO)
        {
            return root;
        }
        if (HostFiles.TryStat(legacy, out HostStat st, follow: false) != Errno.NOERRNO || !st.IsDir)
        {
            return root;
        }
        try
        {
            Directory.CreateDirectory(HostFiles.Dir(root));
            try
            {
                Directory.Move(legacy, root);
                TryCreateLegacyVolumeLink(legacy, root);
                return root;
            }
            catch (IOException)
            {
                if (Directory.Exists(legacy) && !Directory.EnumerateFileSystemEntries(legacy).Any())
                {
                    try
                    {
                        Directory.CreateDirectory(root);
                        Directory.Delete(legacy);
                        TryCreateLegacyVolumeLink(legacy, root);
                        return root;
                    }
                    catch (IOException)
                    {
                    }
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
        if (HostFiles.TryStat(root, out _, follow: false) == Errno.NOERRNO)
        {
            return root;
        }
        return legacy;
    }

    // createLegacyVolumeLink: a symbolic link on Unix, a directory junction
    // on Windows (volume_dir_link_windows.go). .NET creates a symbolic link on
    // both; a missing link costs only an earlier release the volumes.
    private static void TryCreateLegacyVolumeLink(string legacy, string root)
    {
        try
        {
            Directory.CreateSymbolicLink(legacy, root);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
        }
    }
}

/// <summary>encoding/csv Reader.Read of one record with the default settings (Go reader.go).</summary>
internal static class GoCsv
{
    private const string ErrQuote = "extraneous or missing \" in quoted-field";
    private const string ErrBareQuote = "bare \" in non-quoted-field";

    /// <summary>csv.NewReader(strings.NewReader(s)).Read(): the first record, or a GvxException.</summary>
    public static string[] ReadRecord(string text)
    {
        byte[] input = System.Text.Encoding.UTF8.GetBytes(text);
        var r = new LineReader(input);
        byte[] line;
        bool eof;
        while (true)
        {
            eof = !r.ReadLine(out line);
            if (!eof && line.Length == LengthNL(line))
            {
                continue;
            }
            break;
        }
        if (eof)
        {
            throw new GvxException("EOF");
        }
        int recLine = r.NumLine;
        var buf = new List<byte>();
        var indexes = new List<int>();
        int posLine = r.NumLine, col = 1;
        string? err = null;
        ReadOnlySpan<byte> l = line;
        while (true)
        {
            if (l.Length == 0 || l[0] != '"')
            {
                int i = l.IndexOf((byte)',');
                ReadOnlySpan<byte> field = i >= 0 ? l[..i] : l[..(l.Length - LengthNL(l))];
                int j = field.IndexOf((byte)'"');
                if (j >= 0)
                {
                    err = Pe(recLine, r.NumLine, col + j, ErrBareQuote);
                    break;
                }
                buf.AddRange(field);
                indexes.Add(buf.Count);
                if (i >= 0)
                {
                    l = l[(i + 1)..];
                    col += i + 1;
                    continue;
                }
                break;
            }
            l = l[1..];
            col++;
            bool done = false;
            while (true)
            {
                int i = l.IndexOf((byte)'"');
                if (i >= 0)
                {
                    buf.AddRange(l[..i]);
                    l = l[(i + 1)..];
                    col += i + 1;
                    if (l.Length > 0 && l[0] == '"')
                    {
                        buf.Add((byte)'"');
                        l = l[1..];
                        col++;
                    }
                    else if (l.Length > 0 && l[0] == ',')
                    {
                        l = l[1..];
                        col++;
                        indexes.Add(buf.Count);
                        break;
                    }
                    else if (LengthNL(l) == l.Length)
                    {
                        indexes.Add(buf.Count);
                        done = true;
                        break;
                    }
                    else
                    {
                        err = Pe(recLine, r.NumLine, col - 1, ErrQuote);
                        done = true;
                        break;
                    }
                }
                else if (l.Length > 0)
                {
                    buf.AddRange(l);
                    if (eof)
                    {
                        done = true;
                        break;
                    }
                    col += l.Length;
                    eof = !r.ReadLine(out byte[] next);
                    l = next;
                    if (l.Length > 0)
                    {
                        posLine++;
                        col = 1;
                    }
                    eof = false;
                }
                else
                {
                    if (!eof)
                    {
                        err = Pe(recLine, posLine, col, ErrQuote);
                        done = true;
                        break;
                    }
                    indexes.Add(buf.Count);
                    done = true;
                    break;
                }
            }
            if (done)
            {
                break;
            }
        }
        if (err is not null)
        {
            throw new GvxException(err);
        }
        byte[] all = [.. buf];
        var outv = new string[indexes.Count];
        int pre = 0;
        for (int k = 0; k < indexes.Count; k++)
        {
            outv[k] = System.Text.Encoding.UTF8.GetString(all, pre, indexes[k] - pre);
            pre = indexes[k];
        }
        return outv;
    }

    private static string Pe(int startLine, int line, int column, string err) =>
        startLine != line
            ? $"record on line {startLine}; parse error on line {line}, column {column}: {err}"
            : $"parse error on line {line}, column {column}: {err}";

    private static int LengthNL(ReadOnlySpan<byte> b) => b.Length > 0 && b[^1] == '\n' ? 1 : 0;

    private sealed class LineReader(byte[] input)
    {
        private int _pos;

        public int NumLine;

        // readLine: false at io.EOF with no data. A final line without a
        // newline drops a trailing \r; \r\n becomes \n.
        public bool ReadLine(out byte[] line)
        {
            if (_pos >= input.Length)
            {
                line = [];
                return false;
            }
            int nl = Array.IndexOf(input, (byte)'\n', _pos);
            int end = nl < 0 ? input.Length : nl + 1;
            byte[] l = input[_pos..end];
            _pos = end;
            if (nl < 0 && l.Length > 0 && l[^1] == '\r')
            {
                l = l[..^1];
            }
            NumLine++;
            int n = l.Length;
            if (n >= 2 && l[n - 2] == '\r' && l[n - 1] == '\n')
            {
                l = [.. l[..(n - 2)], (byte)'\n'];
            }
            line = l;
            return true;
        }
    }
}
