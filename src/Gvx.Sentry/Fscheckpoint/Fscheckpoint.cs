// Port of pkg/sentry/fscheckpoint/fscheckpoint.go: filesystem checkpoint
// bundle parsing and the manifest that describes a checkpoint's files.

using System.Globalization;
using System.Text;
using System.Text.Json.Serialization;
using Gvx.Sentry.Checkpoint;
using Fspb = Gvx.Sentry.Fscheckpoint.Proto;

namespace Gvx.Sentry.Fscheckpoint;

/// <summary>
/// A group of checkpoint paths saved under one object-name prefix (Go
/// fscheckpoint.Bundle).
/// </summary>
public sealed class Bundle
{
    /// <summary>The object-name prefix; "" for the default bundle.</summary>
    [JsonPropertyName("prefix")]
    public string Prefix { get; set; } = "";

    /// <summary>The checkpointed paths, in the order given.</summary>
    [JsonPropertyName("paths")]
    public List<ResourceID> Paths { get; set; } = [];

    internal void AppendGoJson(StringBuilder sb)
    {
        sb.Append("{\"prefix\":");
        GoText.AppendJsonString(sb, Prefix);
        sb.Append(",\"paths\":");
        if (Paths is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append('[');
            for (int i = 0; i < Paths.Count; i++)
            {
                if (i > 0)
                {
                    sb.Append(',');
                }
                Fscheckpoint.AppendGoJson(sb, Paths[i]);
            }
            sb.Append(']');
        }
        sb.Append('}');
    }
}

/// <summary>Describes the files of a filesystem checkpoint (Go fscheckpoint.Manifest).</summary>
public sealed class Manifest
{
    /// <summary>The manifest format version.</summary>
    public ulong Version { get; set; }

    /// <summary>The runsc version that wrote the checkpoint.</summary>
    public string RunscVersion { get; set; } = "";

    /// <summary>The page size of the saved memory.</summary>
    public ulong PageSize { get; set; }

    /// <summary>The byte order of the saved memory.</summary>
    public string Endian { get; set; } = "";

    /// <summary>The saved memory files; null when there are none.</summary>
    public MemoryFile[]? MemoryFiles { get; set; }

    /// <summary>The saved tmpfs tar archives; null when there are none.</summary>
    public Tmpfs[]? Tmpfs { get; set; }

    /// <summary>The Go encoding/json form of the manifest.</summary>
    public string ToGoJson()
    {
        var sb = new StringBuilder("{");
        if (Version != 0)
        {
            sb.Append("\"version\":").Append(Version.ToString(CultureInfo.InvariantCulture)).Append(',');
        }
        if (RunscVersion.Length != 0)
        {
            sb.Append("\"runsc_version\":");
            GoText.AppendJsonString(sb, RunscVersion);
            sb.Append(',');
        }
        sb.Append("\"page_size\":").Append(PageSize.ToString(CultureInfo.InvariantCulture));
        sb.Append(",\"endian\":");
        GoText.AppendJsonString(sb, Endian);
        sb.Append(",\"memory_files\":");
        if (MemoryFiles is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append('[');
            for (int i = 0; i < MemoryFiles.Length; i++)
            {
                MemoryFile mf = MemoryFiles[i];
                sb.Append(i > 0 ? ",{" : "{").Append("\"resource_id\":");
                Fscheckpoint.AppendGoJson(sb, mf.ResourceID);
                sb.Append(",\"pages_metadata_start\":").Append(mf.PagesMetadataStart.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\"pages_metadata_end\":").Append(mf.PagesMetadataEnd.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\"pages_start\":").Append(mf.PagesStart.ToString(CultureInfo.InvariantCulture)).Append('}');
            }
            sb.Append(']');
        }
        sb.Append(",\"tmpfs\":");
        if (Tmpfs is null)
        {
            sb.Append("null");
        }
        else
        {
            sb.Append('[');
            for (int i = 0; i < Tmpfs.Length; i++)
            {
                Tmpfs t = Tmpfs[i];
                sb.Append(i > 0 ? ",{" : "{").Append("\"resource_id\":");
                Fscheckpoint.AppendGoJson(sb, t.ResourceID);
                sb.Append(",\"tar_start\":").Append(t.TarStart.ToString(CultureInfo.InvariantCulture));
                sb.Append(",\"tar_end\":").Append(t.TarEnd.ToString(CultureInfo.InvariantCulture)).Append('}');
            }
            sb.Append(']');
        }
        return sb.Append('}').ToString();
    }
}

/// <summary>A saved memory file (Go fscheckpoint.MemoryFile).</summary>
public readonly record struct MemoryFile(ResourceID ResourceID, ulong PagesMetadataStart, ulong PagesMetadataEnd, ulong PagesStart);

/// <summary>A saved tmpfs tar archive (Go fscheckpoint.Tmpfs).</summary>
public readonly record struct Tmpfs(ResourceID ResourceID, ulong TarStart, ulong TarEnd);

/// <summary>Package-level functions of fscheckpoint.</summary>
public static class Fscheckpoint
{
    /// <summary>The path value that selects every tmpfs mount.</summary>
    public const string AllTmpfsPath = "all-tmpfs";

    /// <summary>ParseBundlesWithDefaultPrefix with no default prefix.</summary>
    public static List<Bundle>? ParseBundles(IEnumerable<string>? vals) => ParseBundlesWithDefaultPrefix(vals, "");

    /// <summary>
    /// Parses "[prefix=][container:]path" values into bundles. Values without
    /// a prefix go to defaultPrefix. Returns null for no values, as Go's nil
    /// slice. Throws <see cref="FormatException"/> with Go's message.
    /// </summary>
    public static List<Bundle>? ParseBundlesWithDefaultPrefix(IEnumerable<string>? vals, string defaultPrefix)
    {
        if (defaultPrefix.Length != 0)
        {
            defaultPrefix = CleanPrefix(defaultPrefix);
            if (!ValidPrefix(defaultPrefix))
            {
                throw new FormatException($"invalid default prefix {GoText.Quote(defaultPrefix)}");
            }
        }
        var allPaths = new List<ResourceID>();
        List<Bundle>? bundles = null;
        var prefixIdx = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string val in vals ?? [])
        {
            string part = GoText.TrimSpace(val);
            if (part.Length == 0)
            {
                continue;
            }
            if (part.Contains(','))
            {
                throw new FormatException($"path {GoText.Quote(val)} must not contain commas; specify multiple values instead");
            }
            string prefix = defaultPrefix;
            string rest = part;
            int eq = part.IndexOf('=');
            if (eq >= 0)
            {
                prefix = CleanPrefix(GoText.TrimSpace(part[..eq]));
                rest = GoText.TrimSpace(part[(eq + 1)..]);
                if (!ValidPrefix(prefix))
                {
                    throw new FormatException($"invalid prefix {GoText.Quote(prefix)} in paths: {GoText.Quote(val)}");
                }
            }
            string c = "", p;
            int colon = rest.IndexOf(':');
            if (colon >= 0)
            {
                c = GoText.TrimSpace(rest[..colon]);
                p = GoText.TrimSpace(rest[(colon + 1)..]);
                if (c.Length == 0)
                {
                    throw new FormatException($"empty container name in paths: {GoText.Quote(val)}");
                }
            }
            else
            {
                p = GoText.TrimSpace(rest);
            }
            if (p.Length == 0 || (p != AllTmpfsPath && (!p.StartsWith('/') || GoPath.Clean(p) != p)))
            {
                throw new FormatException($"checkpoint path must be an absolute, clean path or {GoText.Quote(AllTmpfsPath)}, got: {GoText.Quote(p)}");
            }
            var rid = new ResourceID(c, p);
            foreach (ResourceID prev in allPaths)
            {
                if (TargetsOverlap(prev, rid))
                {
                    throw new FormatException($"overlapping targets {GoText.Quote(prev.ToString())} and {GoText.Quote(rid.ToString())}");
                }
            }
            allPaths.Add(rid);
            bundles ??= [];
            if (prefixIdx.TryGetValue(prefix, out int idx))
            {
                bundles[idx].Paths.Add(rid);
            }
            else
            {
                foreach (Bundle b in bundles)
                {
                    if (PrefixesConflict(b.Prefix, prefix))
                    {
                        throw new FormatException($"conflicting bundle prefixes {GoText.Quote(b.Prefix)} and {GoText.Quote(prefix)}");
                    }
                }
                prefixIdx[prefix] = bundles.Count;
                bundles.Add(new Bundle { Prefix = prefix, Paths = [rid] });
            }
        }
        return bundles;
    }

    /// <summary>Reports whether the bundles use named prefixes.</summary>
    public static bool HasPrefixes(IReadOnlyList<Bundle>? bundles) =>
        bundles is not null && (bundles.Count > 1 || (bundles.Count == 1 && bundles[0].Prefix.Length != 0));

    // Go: prefixesConflict. Distinct prefixes conflict when one is empty or
    // one names a directory that holds the other.
    private static bool PrefixesConflict(string a, string b)
    {
        if (a == b)
        {
            return false;
        }
        if (a.Length == 0 || b.Length == 0)
        {
            return true;
        }
        a = a.EndsWith('/') ? a[..^1] : a;
        b = b.EndsWith('/') ? b[..^1] : b;
        return a == b || a.StartsWith(b + "/", StringComparison.Ordinal) || b.StartsWith(a + "/", StringComparison.Ordinal);
    }

    // Go: targetsOverlap.
    private static bool TargetsOverlap(ResourceID a, ResourceID b)
    {
        if (!string.IsNullOrEmpty(a.ContainerName) && !string.IsNullOrEmpty(b.ContainerName) && a.ContainerName != b.ContainerName)
        {
            return false;
        }
        return a.Path == b.Path || a.Path == AllTmpfsPath || b.Path == AllTmpfsPath;
    }

    // Go: cleanPrefix. Cleans a relative prefix and keeps a trailing slash.
    private static string CleanPrefix(string p)
    {
        if (p.Length == 0 || p.StartsWith('/'))
        {
            return p;
        }
        string cleaned = GoPath.Clean(p);
        return p.EndsWith('/') ? cleaned + "/" : cleaned;
    }

    // Go: validPrefix.
    private static bool ValidPrefix(string p)
    {
        string trimmed = p.EndsWith('/') ? p[..^1] : p;
        if (trimmed.Length == 0)
        {
            return false;
        }
        foreach (string seg in trimmed.Split('/'))
        {
            if (seg.Length == 0 || seg == "." || seg == ".." || seg.Contains(':'))
            {
                return false;
            }
            foreach (Rune r in seg.EnumerateRunes())
            {
                if (GoText.IsSpace(r.Value) || GoText.IsControl(r.Value))
                {
                    return false;
                }
            }
        }
        return true;
    }

    /// <summary>Converts the proto form of a manifest (Go FromProto).</summary>
    public static Manifest FromProto(Fspb.Manifest pb)
    {
        var m = new Manifest
        {
            Version = pb.Version,
            RunscVersion = pb.RunscVersion,
            PageSize = pb.PageSize,
            Endian = pb.Endian,
        };
        if (pb.MemoryFiles.Count > 0)
        {
            m.MemoryFiles = new MemoryFile[pb.MemoryFiles.Count];
            for (int i = 0; i < m.MemoryFiles.Length; i++)
            {
                Fspb.MemoryFile mf = pb.MemoryFiles[i];
                m.MemoryFiles[i] = new MemoryFile(FromProtoResourceID(mf.ResourceId), mf.PagesMetadataStart, mf.PagesMetadataEnd, mf.PagesStart);
            }
        }
        if (pb.Tmpfs.Count > 0)
        {
            m.Tmpfs = new Tmpfs[pb.Tmpfs.Count];
            for (int i = 0; i < m.Tmpfs.Length; i++)
            {
                Fspb.Tmpfs t = pb.Tmpfs[i];
                m.Tmpfs[i] = new Tmpfs(FromProtoResourceID(t.ResourceId), t.TarStart, t.TarEnd);
            }
        }
        return m;
    }

    private static ResourceID FromProtoResourceID(Fspb.ResourceID? pb) =>
        pb is null ? new ResourceID("", "") : new ResourceID(pb.ContainerName, pb.Path);

    /// <summary>The Go encoding/json form of a bundle list; null gives "null".</summary>
    public static string BundlesToGoJson(IReadOnlyList<Bundle>? bundles)
    {
        if (bundles is null)
        {
            return "null";
        }
        var sb = new StringBuilder("[");
        for (int i = 0; i < bundles.Count; i++)
        {
            if (i > 0)
            {
                sb.Append(',');
            }
            bundles[i].AppendGoJson(sb);
        }
        return sb.Append(']').ToString();
    }

    /// <summary>The Go encoding/json form of a resource ID.</summary>
    public static string ToGoJson(ResourceID id)
    {
        var sb = new StringBuilder();
        AppendGoJson(sb, id);
        return sb.ToString();
    }

    internal static void AppendGoJson(StringBuilder sb, ResourceID id)
    {
        sb.Append("{\"container_name\":");
        GoText.AppendJsonString(sb, id.ContainerName ?? "");
        sb.Append(",\"path\":");
        GoText.AppendJsonString(sb, id.Path ?? "");
        sb.Append('}');
    }
}
