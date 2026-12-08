// Port of runsc/boot/sentryapi/mount_hints.go: pod mount hints and rootfs
// hints from spec annotations.
//
// Go walks spec.Annotations, a map, in random order. The port walks the
// annotations in insertion order; where the order changes a result (which
// of two duplicate sources an error names, which bad rootfs key fails first),
// it gives one of Go's possible results.

using System.Text.Json.Serialization;
using Gvx.Specs;
using SpecUtil = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Runsc.Boot.Sentryapi;

/// <summary>Who can access or mutate a volume (Go: ShareType).</summary>
public enum ShareType : long
{
    Invalid,

    /// <summary>Used by a single container, with no external observers.</summary>
    Container,

    /// <summary>Used by more than one container in the pod, with no external observers.</summary>
    Pod,

    /// <summary>Also shared with processes outside the pod, such as NFS.</summary>
    Shared,
}

/// <summary>Methods of ShareType.</summary>
public static class ShareTypeExtensions
{
    /// <summary>Go: ShareType.String.</summary>
    public static string String(this ShareType s) => s switch
    {
        ShareType.Invalid => "invalid",
        ShareType.Container => "container",
        ShareType.Pod => "pod",
        ShareType.Shared => "shared",
        _ => $"invalid share value {(long)s}",
    };
}

public static partial class Sentryapi
{
    /// <summary>The annotation prefix of pod-level mount hints.</summary>
    public const string MountPrefix = "dev.gvisor.spec.mount.";

    /// <summary>The annotation prefix of the container-level rootfs hint.</summary>
    public const string RootfsPrefix = "dev.gvisor.spec.rootfs.";
}

/// <summary>The mount hints of a pod (Go: PodMountHints).</summary>
public sealed class PodMountHints
{
    [JsonPropertyName("mounts")]
    public SortedDictionary<string, MountHint?>? Mounts { get; set; }

    /// <summary>
    /// Parses the "dev.gvisor.spec.mount.&lt;name&gt;.&lt;field&gt;" annotations of
    /// spec (Go: NewPodMountHints). Invalid fields are logged and ignored;
    /// hints that miss required fields are dropped. Throws for a malformed
    /// key or for two hints with the same source.
    /// </summary>
    public static PodMountHints NewPodMountHints(Spec spec)
    {
        var mnts = new Dictionary<string, MountHint>();
        foreach ((string k, string v) in spec.Annotations ?? [])
        {
            if (!k.StartsWith(Sentryapi.MountPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            string[] parts = k[Sentryapi.MountPrefix.Length..].Split('.');
            if (parts.Length != 2)
            {
                throw new InvalidOperationException($"invalid mount annotation: {k}={v}");
            }
            string name = parts[0];
            if (name.Length == 0)
            {
                throw new InvalidOperationException($"invalid mount name: {name}");
            }
            if (!mnts.TryGetValue(name, out MountHint? mnt))
            {
                mnt = new MountHint { Name = name };
                mnts[name] = mnt;
            }
            if (mnt.SetField(parts[1], v) is { } err)
            {
                Log.Warningf($"ignoring invalid mount annotation (name = {GoText.Quote(name)}, key = {GoText.Quote(parts[1])}, value = {GoText.Quote(v)}): {err}");
            }
        }

        // Validate all the parsed hints.
        foreach ((string name, MountHint m) in mnts.ToArray())
        {
            if (!mnts.ContainsKey(name))
            {
                continue;
            }
            Log.Infof($"Mount annotation found, name: {name}, source: {GoText.Quote(m.Mount.Source)}, type: {m.Mount.Type}, share: {m.Share.String()}, suppress_directfs: {(m.SuppressDirectFS ? "true" : "false")}");
            if (m.Share == ShareType.Invalid || m.Mount.Source.Length == 0 || m.Mount.Type.Length == 0)
            {
                Log.Warningf($"ignoring mount annotations for {GoText.Quote(name)} because of missing required field(s)");
                mnts.Remove(name);
                continue;
            }
            foreach ((string name2, MountHint m2) in mnts)
            {
                if (name != name2 && m.Mount.Source == m2.Mount.Source)
                {
                    throw new InvalidOperationException($"mounts {GoText.Quote(m.Name)} and {GoText.Quote(m2.Name)} have the same mount source {GoText.Quote(m.Mount.Source)}");
                }
            }
        }
        var result = new SortedDictionary<string, MountHint?>(StringComparer.Ordinal);
        foreach ((string name, MountHint m) in mnts)
        {
            result[name] = m;
        }
        return new PodMountHints { Mounts = result };
    }

    /// <summary>Returns the hint whose source is mountSrc, or null (Go: FindMount).</summary>
    public MountHint? FindMount(string mountSrc)
    {
        foreach (MountHint? m in Mounts?.Values ?? (IEnumerable<MountHint?>)[])
        {
            if (m is not null && m.Mount.Source == mountSrc)
            {
                return m;
            }
        }
        return null;
    }
}

/// <summary>
/// Extra information about a mount from annotations: its type, how it is
/// shared, and gofer tuning (Go: MountHint). It is part of the serialized
/// sandbox.
/// </summary>
public sealed class MountHint
{
    [JsonPropertyName("name")]
    public string Name { get; set; } = "";

    [JsonPropertyName("share")]
    public ShareType Share { get; set; }

    [JsonPropertyName("mount"), JsonConverter(typeof(MountJsonConverter))]
    public Mount Mount { get; set; } = new();

    /// <summary>
    /// Suppresses the directfs gofer option for this mount even when
    /// --directfs is on. It cannot enable directfs.
    /// </summary>
    [JsonPropertyName("suppressDirectFS")]
    public bool SuppressDirectFS { get; set; }

    // Returns Go's error text, or null.
    internal string? SetField(string key, string val)
    {
        switch (key)
        {
            case "source":
                if (val.Length == 0)
                {
                    return "source cannot be empty";
                }
                Mount.Source = val;
                return null;
            case "type":
                if (val is not ("tmpfs" or Sentryapi.Bind))
                {
                    return $"invalid type {GoText.Quote(val)}";
                }
                Mount.Type = val;
                return null;
            case "share":
                switch (val)
                {
                    case "container":
                        Share = ShareType.Container;
                        return null;
                    case "pod":
                        Share = ShareType.Pod;
                        return null;
                    case "shared":
                        Share = ShareType.Shared;
                        return null;
                    default:
                        return $"invalid share value {GoText.Quote(val)}";
                }
            case "options":
                Mount.Options = SpecUtil.FilterMountOptions([.. val.Split(',')]);
                return null;
            case "directfs":
                switch (val)
                {
                    case "default":
                        SuppressDirectFS = false;
                        return null;
                    case "off":
                        SuppressDirectFS = true;
                        return null;
                    default:
                        return $"invalid directfs value {GoText.Quote(val)}, want \"default\" or \"off\"";
                }
            default:
                return $"invalid mount annotation: {key}={val}";
        }
    }

    /// <summary>
    /// Reports whether the mount is shared among the pod's containers (Go:
    /// ShouldShareMount). Only tmpfs is supported, for share=container too.
    /// </summary>
    public bool ShouldShareMount() => Mount.Type == "tmpfs" && Share is ShareType.Container or ShareType.Pod;

    /// <summary>Reports whether only the sandbox uses the mount (Go: IsSandboxLocal).</summary>
    public bool IsSandboxLocal() => Share is ShareType.Container or ShareType.Pod;

    /// <summary>The file access type the mount needs (Go: FileAccessType).</summary>
    public FileAccessType FileAccessType()
    {
        if (Share == ShareType.Shared)
        {
            return Gvx.Runsc.FileAccessType.Shared;
        }
        if (ShouldShareMount() || Share == ShareType.Container)
        {
            return Gvx.Runsc.FileAccessType.Exclusive;
        }
        return Gvx.Runsc.FileAccessType.Shared;
    }
}

/// <summary>
/// Extra information about the rootfs from annotations: its source, type,
/// and overlay configuration (Go: RootfsHint).
/// </summary>
[GoName("sentryapi.RootfsHint")]
public sealed class RootfsHint : GoStruct
{
    // Go declares no JSON tags, so the names are the field names.
    [Gvx.Specs.Json("Mount")]
    public Mount Mount = new();

    /// <summary>The overlay medium, as config.OverlayMedium text.</summary>
    [Gvx.Specs.Json("Overlay"), GoType("config.OverlayMedium")]
    public string Overlay = "";

    /// <summary>The overlay tmpfs size, passed as size={Size}; empty means the default.</summary>
    [Gvx.Specs.Json("Size")]
    public string Size = "";

    [Gvx.Specs.Json("SuppressDirectFS")]
    public bool SuppressDirectFS;

    /// <summary>The overlay medium.</summary>
    public OverlayMedium OverlayMedium => new(Overlay);

    // Returns Go's error text, or null.
    private string? SetField(string key, string val)
    {
        switch (key)
        {
            case "source":
                if (!val.StartsWith('/'))
                {
                    return $"source should be an absolute path, got {GoText.Quote(val)}";
                }
                Mount.Source = val;
                return null;
            case "type":
                if (val is not ("erofs" or Sentryapi.Bind))
                {
                    return $"invalid type {GoText.Quote(val)}";
                }
                Mount.Type = val;
                return null;
            case "overlay":
                if (Gvx.Runsc.OverlayMedium.TryParse(val, out OverlayMedium m) is { } err)
                {
                    return err;
                }
                Overlay = m.Value;
                return null;
            case "options":
                foreach (string option in val.Split(','))
                {
                    string[] parts = option.Split('=', 2);
                    if (parts.Length != 2)
                    {
                        return $"rootfs options must be key=value: {option}";
                    }
                    if (parts[0] != "size")
                    {
                        return $"invalid rootfs option: {parts[0]}={parts[1]}";
                    }
                    Size = parts[1];
                }
                return null;
            case "directfs":
                switch (val)
                {
                    case "default":
                        SuppressDirectFS = false;
                        return null;
                    case "off":
                        SuppressDirectFS = true;
                        return null;
                    default:
                        return $"invalid directfs value {GoText.Quote(val)}, want \"default\" or \"off\"";
                }
            default:
                return $"invalid rootfs annotation: {key}={val}";
        }
    }

    /// <summary>
    /// Parses the "dev.gvisor.spec.rootfs.&lt;field&gt;" annotations of spec
    /// (Go: NewRootfsHint). Returns null without any. Throws for an invalid
    /// annotation or a hint without source and type.
    /// </summary>
    public static RootfsHint? NewRootfsHint(Spec spec)
    {
        RootfsHint? hint = null;
        foreach ((string key, string v) in spec.Annotations ?? [])
        {
            if (!key.StartsWith(Sentryapi.RootfsPrefix, StringComparison.Ordinal))
            {
                continue;
            }
            string k = key[Sentryapi.RootfsPrefix.Length..];
            hint ??= new RootfsHint();
            if (hint.SetField(k, v) is { } err)
            {
                throw new InvalidOperationException($"invalid rootfs annotation (key = {GoText.Quote(k)}, value = {GoText.Quote(v)}): {err}");
            }
        }
        if (hint is not null)
        {
            Log.Infof($"Rootfs annotations found, source: {GoText.Quote(hint.Mount.Source)}, type: {GoText.Quote(hint.Mount.Type)}, overlay: {GoText.Quote(hint.Overlay)}, suppress_directfs: {(hint.SuppressDirectFS ? "true" : "false")}");
            if (hint.Mount.Source.Length == 0 || hint.Mount.Type.Length == 0)
            {
                throw new InvalidOperationException($"rootfs annotations missing required field(s): {GoSyntax.PlusVPtr(hint)}");
            }
        }
        return hint;
    }
}
