// Port of runsc/boot/sentryapi/mount_hints.go: mount and rootfs hints that
// pod annotations provide.

using System.Globalization;
using Gvx.Specs;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>How a mount is shared (Go: sentryapi.ShareType).</summary>
public enum ShareType : long
{
    Invalid,
    Container,
    Pod,
    Shared,
}

/// <summary>Extra information about a mount from annotations (Go: sentryapi.MountHint).</summary>
[GoName("sentryapi.MountHint")]
public sealed class MountHint : GoStruct
{
    [Json("name")] public string Name = "";
    [Json("share"), GoType("sentryapi.ShareType")] public long Share;
    [Json("mount")] public Mount Mount = new();

    /// <summary>Suppresses the directfs gofer option for this mount.</summary>
    [Json("suppressDirectFS")] public bool SuppressDirectFS;

    /// <summary>The share type.</summary>
    public ShareType ShareType
    {
        get => (ShareType)Share;
        set => Share = (long)value;
    }

    internal void SetField(string key, string val)
    {
        switch (key)
        {
            case "source":
                if (val.Length == 0)
                {
                    throw new RunscException("source cannot be empty");
                }
                Mount.Source = val;
                break;
            case "type":
                if (val is not ("tmpfs" or "bind"))
                {
                    throw new RunscException($"invalid type {GoText.Quote(val)}");
                }
                Mount.Type = val;
                break;
            case "share":
                ShareType = val switch
                {
                    "container" => ShareType.Container,
                    "pod" => ShareType.Pod,
                    "shared" => ShareType.Shared,
                    _ => throw new RunscException($"invalid share value {GoText.Quote(val)}"),
                };
                break;
            case "options":
                Mount.Options = SU.FilterMountOptions([.. val.Split(',')]);
                break;
            case "directfs":
                SuppressDirectFS = val switch
                {
                    "default" => false,
                    "off" => true,
                    _ => throw new RunscException($"invalid directfs value {GoText.Quote(val)}, want \"default\" or \"off\""),
                };
                break;
            default:
                throw new RunscException($"invalid mount annotation: {key}={val}");
        }
    }

    /// <summary>Reports whether the mount is shared among the pod's containers (tmpfs only).</summary>
    public bool ShouldShareMount() => Mount.Type == "tmpfs" && ShareType is ShareType.Container or ShareType.Pod;

    /// <summary>Reports whether only the sandbox uses this mount.</summary>
    public bool IsSandboxLocal() => ShareType is ShareType.Container or ShareType.Pod;

    /// <summary>The file access type the mount needs.</summary>
    public FileAccessType FileAccessType()
    {
        if (ShareType == ShareType.Shared)
        {
            return Gvx.Runsc.FileAccessType.Shared;
        }
        if (ShouldShareMount() || ShareType == ShareType.Container)
        {
            return Gvx.Runsc.FileAccessType.Exclusive;
        }
        return Gvx.Runsc.FileAccessType.Shared;
    }

    /// <summary>Go's String of a ShareType.</summary>
    public static string ShareString(ShareType s) => s switch
    {
        ShareType.Invalid => "invalid",
        ShareType.Container => "container",
        ShareType.Pod => "pod",
        ShareType.Shared => "shared",
        _ => $"invalid share value {((long)s).ToString(CultureInfo.InvariantCulture)}",
    };
}

/// <summary>Mount hints that apply to the whole pod (Go: sentryapi.PodMountHints).</summary>
[GoName("sentryapi.PodMountHints")]
public sealed class PodMountHints : GoStruct
{
    [Json("mounts")] public Dictionary<string, MountHint?>? Mounts;

    static PodMountHints() =>
        GoTypes.RegisterCollection(typeof(Dictionary<string, MountHint?>), static () => new Dictionary<string, MountHint?>(StringComparer.Ordinal));

    /// <summary>The hint whose mount source is mountSrc, or null.</summary>
    public MountHint? FindMount(string mountSrc)
    {
        foreach (MountHint? m in Mounts?.Values ?? Enumerable.Empty<MountHint?>())
        {
            if (m is not null && m.Mount.Source == mountSrc)
            {
                return m;
            }
        }
        return null;
    }
}

/// <summary>Extra information about the rootfs from annotations (Go: sentryapi.RootfsHint).</summary>
public sealed class RootfsHint
{
    public Mount Mount { get; } = new();

    public OverlayMedium Overlay { get; set; }

    /// <summary>The size of the overlay tmpfs; empty uses the default.</summary>
    public string Size { get; set; } = "";

    public bool SuppressDirectFS { get; set; }

    internal void SetField(string key, string val)
    {
        switch (key)
        {
            case "source":
                if (!val.StartsWith('/'))
                {
                    throw new RunscException($"source should be an absolute path, got {GoText.Quote(val)}");
                }
                Mount.Source = val;
                break;
            case "type":
                if (val is not ("erofs" or "bind"))
                {
                    throw new RunscException($"invalid type {GoText.Quote(val)}");
                }
                Mount.Type = val;
                break;
            case "overlay":
                if (OverlayMedium.TryParse(val, out OverlayMedium m) is { } err)
                {
                    throw new RunscException(err);
                }
                Overlay = m;
                break;
            case "options":
                foreach (string option in val.Split(','))
                {
                    int eq = option.IndexOf('=', StringComparison.Ordinal);
                    if (eq < 0)
                    {
                        throw new RunscException($"rootfs options must be key=value: {option}");
                    }
                    string k = option[..eq], v = option[(eq + 1)..];
                    if (k != "size")
                    {
                        throw new RunscException($"invalid rootfs option: {k}={v}");
                    }
                    Size = v;
                }
                break;
            case "directfs":
                SuppressDirectFS = val switch
                {
                    "default" => false,
                    "off" => true,
                    _ => throw new RunscException($"invalid directfs value {GoText.Quote(val)}, want \"default\" or \"off\""),
                };
                break;
            default:
                throw new RunscException($"invalid rootfs annotation: {key}={val}");
        }
    }

    /// <summary>Go's %+v of the hint value.</summary>
    public string PlusV() =>
        $"{{Mount:{GoSyntax.PlusV(Mount)} Overlay:{Overlay.String()} Size:{Size} SuppressDirectFS:{(SuppressDirectFS ? "true" : "false")}}}";

    /// <summary>Go's %+v of a pointer to the hint.</summary>
    public override string ToString() => "&" + PlusV();
}

/// <summary>Annotation parsing (Go: package sentryapi).</summary>
public static class Sentryapi
{
    /// <summary>The annotation prefix of mount hints.</summary>
    public const string MountPrefix = "dev.gvisor.spec.mount.";

    /// <summary>The annotation prefix of rootfs hints.</summary>
    public const string RootfsPrefix = "dev.gvisor.spec.rootfs.";

    /// <summary>
    /// Builds pod mount hints from the spec's annotations. Annotations are
    /// visited in the spec's order; Go visits its map in random order (see
    /// docs/port/divergences.md).
    /// </summary>
    public static PodMountHints NewPodMountHints(Spec spec)
    {
        var mnts = new Dictionary<string, MountHint?>();
        foreach ((string k, string v) in spec.Annotations ?? [])
        {
            if (!k.StartsWith(MountPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            string[] parts = k[MountPrefix.Length..].Split('.');
            if (parts.Length != 2)
            {
                throw new RunscException($"invalid mount annotation: {k}={v}");
            }
            string name = parts[0];
            if (name.Length == 0)
            {
                throw new RunscException($"invalid mount name: {name}");
            }
            if (!mnts.TryGetValue(name, out MountHint? mnt) || mnt is null)
            {
                mnt = new MountHint { Name = name };
                mnts[name] = mnt;
            }
            try
            {
                mnt.SetField(parts[1], v);
            }
            catch (RunscException e)
            {
                Log.Warningf($"ignoring invalid mount annotation (name = {GoText.Quote(name)}, key = {GoText.Quote(parts[1])}, value = {GoText.Quote(v)}): {e.Message}");
            }
        }

        foreach (string name in mnts.Keys.ToList())
        {
            if (!mnts.TryGetValue(name, out MountHint? m) || m is null)
            {
                continue;
            }
            Log.Infof($"Mount annotation found, name: {name}, source: {GoText.Quote(m.Mount.Source)}, type: {m.Mount.Type}, share: {MountHint.ShareString(m.ShareType)}, suppress_directfs: {(m.SuppressDirectFS ? "true" : "false")}");
            if (m.ShareType == ShareType.Invalid || m.Mount.Source.Length == 0 || m.Mount.Type.Length == 0)
            {
                Log.Warningf($"ignoring mount annotations for {GoText.Quote(name)} because of missing required field(s)");
                mnts.Remove(name);
                continue;
            }
            foreach ((string name2, MountHint? m2) in mnts)
            {
                if (name != name2 && m2 is not null && m.Mount.Source == m2.Mount.Source)
                {
                    throw new RunscException($"mounts {GoText.Quote(m.Name)} and {GoText.Quote(m2.Name)} have the same mount source {GoText.Quote(m.Mount.Source)}");
                }
            }
        }
        return new PodMountHints { Mounts = mnts };
    }

    /// <summary>Builds the rootfs hint from the spec's annotations, or returns null if there is none.</summary>
    public static RootfsHint? NewRootfsHint(Spec spec)
    {
        RootfsHint? hint = null;
        foreach ((string key, string v) in spec.Annotations ?? [])
        {
            if (!key.StartsWith(RootfsPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            string k = key[RootfsPrefix.Length..];
            hint ??= new RootfsHint();
            try
            {
                hint.SetField(k, v);
            }
            catch (RunscException e)
            {
                throw new RunscException($"invalid rootfs annotation (key = {GoText.Quote(k)}, value = {GoText.Quote(v)}): {e.Message}", e);
            }
        }
        if (hint is not null)
        {
            Log.Infof($"Rootfs annotations found, source: {GoText.Quote(hint.Mount.Source)}, type: {GoText.Quote(hint.Mount.Type)}, overlay: {GoText.Quote(hint.Overlay.String())}, suppress_directfs: {(hint.SuppressDirectFS ? "true" : "false")}");
            if (hint.Mount.Source.Length == 0 || hint.Mount.Type.Length == 0)
            {
                throw new RunscException($"rootfs annotations missing required field(s): {hint}");
            }
        }
        return hint;
    }
}
