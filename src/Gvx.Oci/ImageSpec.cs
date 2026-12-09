// The github.com/opencontainers/image-spec v1.1.1 types that pkg/oci decodes
// and encodes (specs-go/v1: Descriptor, Platform, Manifest, Index, Image),
// with Go's JSON field names and omitempty rules.

using Gvx.Time;

namespace Gvx.Oci;

/// <summary>Media types of the OCI image spec (mediatype.go).</summary>
public static class MediaTypes
{
    public const string ImageIndex = "application/vnd.oci.image.index.v1+json";
    public const string ImageManifest = "application/vnd.oci.image.manifest.v1+json";
    public const string ImageConfig = "application/vnd.oci.image.config.v1+json";
    public const string ImageLayer = "application/vnd.oci.image.layer.v1.tar";
    public const string ImageLayerGzip = "application/vnd.oci.image.layer.v1.tar+gzip";
    public const string ImageLayerZstd = "application/vnd.oci.image.layer.v1.tar+zstd";
    public const string ImageLayout = "application/vnd.oci.layout.header.v1+json";
}

/// <summary>ocispec.Platform.</summary>
public sealed class Platform
{
    public string Architecture = "";
    public string OS = "";
    public string OSVersion = "";
    public List<string>? OSFeatures;
    public string Variant = "";

    private static readonly string[] Names = ["architecture", "os", "os.version", "os.features", "variant"];

    internal static Platform Decode(JBind b, JVal v, string path)
    {
        var p = new Platform();
        JBind.Fields(v, Names, (i, f) =>
        {
            string fp = path + "." + Names[i];
            switch (i)
            {
                case 0: p.Architecture = b.Str(f, fp, p.Architecture); break;
                case 1: p.OS = b.Str(f, fp, p.OS); break;
                case 2: p.OSVersion = b.Str(f, fp, p.OSVersion); break;
                case 3: p.OSFeatures = b.StrList(f, fp, p.OSFeatures); break;
                default: p.Variant = b.Str(f, fp, p.Variant); break;
            }
        });
        return p;
    }

    /// <summary>Writes the fields of an embedded or standalone platform (without braces).</summary>
    internal void EncodeFields(GoJsonWriter w)
    {
        w.Key("architecture").String(Architecture);
        w.Key("os").String(OS);
        if (OSVersion != "")
        {
            w.Key("os.version").String(OSVersion);
        }
        if (OSFeatures is { Count: > 0 })
        {
            w.Key("os.features").StrList(OSFeatures);
        }
        if (Variant != "")
        {
            w.Key("variant").String(Variant);
        }
    }
}

/// <summary>ocispec.Descriptor.</summary>
public sealed class Descriptor
{
    public string MediaType = "";
    public string Digest = "";
    public long Size;
    public List<string>? URLs;
    public Dictionary<string, string>? Annotations;
    public byte[]? Data;
    public Platform? Platform;
    public string ArtifactType = "";

    private static readonly string[] Names = ["mediaType", "digest", "size", "urls", "annotations", "data", "platform", "artifactType"];

    internal static Descriptor Decode(JBind b, JVal v, string path, Descriptor? into = null)
    {
        var d = into ?? new Descriptor();
        if (v.Kind == JVal.K.Null)
        {
            return d;
        }
        if (v.Kind != JVal.K.Object)
        {
            b.TypeError(v, path, "v1.Descriptor");
            return d;
        }
        JBind.Fields(v, Names, (i, f) =>
        {
            string fp = path == "" ? Names[i] : path + "." + Names[i];
            switch (i)
            {
                case 0: d.MediaType = b.Str(f, fp, d.MediaType); break;
                case 1: d.Digest = b.Str(f, fp, d.Digest, "digest.Digest"); break;
                case 2: d.Size = b.Int(f, fp, d.Size, "int64"); break;
                case 3: d.URLs = b.StrList(f, fp, d.URLs); break;
                case 4: d.Annotations = b.StrMap(f, fp, d.Annotations); break;
                case 5: d.Data = b.Bytes(f, fp, d.Data); break;
                case 6:
                    if (f.Kind == JVal.K.Null)
                    {
                        d.Platform = null;
                    }
                    else if (f.Kind == JVal.K.Object)
                    {
                        d.Platform = Platform.Decode(b, f, fp);
                    }
                    else
                    {
                        b.TypeError(f, fp, "v1.Platform");
                    }
                    break;
                default: d.ArtifactType = b.Str(f, fp, d.ArtifactType); break;
            }
        });
        return d;
    }

    internal static List<Descriptor>? DecodeList(JBind b, JVal v, string path, List<Descriptor>? cur)
    {
        switch (v.Kind)
        {
            case JVal.K.Null:
                return null;
            case JVal.K.Array:
                var list = new List<Descriptor>(v.Items!.Count);
                foreach (JVal item in v.Items)
                {
                    list.Add(Decode(b, item, path));
                }
                return list;
            default:
                b.TypeError(v, path, "[]v1.Descriptor");
                return cur;
        }
    }

    internal void Encode(GoJsonWriter w)
    {
        w.BeginObject();
        w.Key("mediaType").String(MediaType);
        w.Key("digest").String(Digest);
        w.Key("size").Int(Size);
        if (URLs is { Count: > 0 })
        {
            w.Key("urls").StrList(URLs);
        }
        if (Annotations is { Count: > 0 })
        {
            w.Key("annotations");
            EncodeMap(w, Annotations);
        }
        if (Data is { Length: > 0 })
        {
            w.Key("data").Bytes(Data);
        }
        if (Platform is not null)
        {
            w.Key("platform").BeginObject();
            Platform.EncodeFields(w);
            w.EndObject();
        }
        if (ArtifactType != "")
        {
            w.Key("artifactType").String(ArtifactType);
        }
        w.EndObject();
    }

    internal static void EncodeMap(GoJsonWriter w, Dictionary<string, string> m)
    {
        w.BeginObject();
        var keys = m.Keys.ToList();
        keys.Sort(StringComparer.Ordinal);
        foreach (string k in keys)
        {
            w.Key(k).String(m[k]);
        }
        w.EndObject();
    }
}

/// <summary>ocispec.Manifest (and, through Manifests, the fields of an Index).</summary>
public sealed class Manifest
{
    public long SchemaVersion;
    public string MediaType = "";
    public string ArtifactType = "";
    public Descriptor Config = new();
    public List<Descriptor>? Layers;
    public Descriptor? Subject;
    public Dictionary<string, string>? Annotations;

    private static readonly string[] Names = ["schemaVersion", "mediaType", "artifactType", "config", "layers", "subject", "annotations"];

    /// <summary>json.Unmarshal into ocispec.Manifest. Throws GoJsonException.</summary>
    public static Manifest Parse(ReadOnlyMemory<byte> body)
    {
        JVal v = JVal.Parse(body);
        var b = new JBind("Manifest");
        var m = new Manifest();
        if (v.Kind == JVal.K.Object)
        {
            JBind.Fields(v, Names, (i, f) =>
            {
                string fp = Names[i];
                switch (i)
                {
                    case 0: m.SchemaVersion = b.Int(f, fp, m.SchemaVersion, "int"); break;
                    case 1: m.MediaType = b.Str(f, fp, m.MediaType); break;
                    case 2: m.ArtifactType = b.Str(f, fp, m.ArtifactType); break;
                    case 3: m.Config = Descriptor.Decode(b, f, fp, m.Config); break;
                    case 4: m.Layers = Descriptor.DecodeList(b, f, fp, m.Layers); break;
                    case 5: m.Subject = f.Kind == JVal.K.Null ? null : Descriptor.Decode(b, f, fp); break;
                    default: m.Annotations = b.StrMap(f, fp, m.Annotations); break;
                }
            });
        }
        else if (v.Kind != JVal.K.Null)
        {
            b.TypeError(v, "", "v1.Manifest");
        }
        b.Finish();
        return m;
    }
}

/// <summary>
/// The probe struct of resolveManifestChain and rejectSchema1: schemaVersion,
/// mediaType, manifests, layers, and config.
/// </summary>
internal sealed class ManifestProbe
{
    public long SchemaVersion;
    public string MediaType = "";
    public List<Descriptor>? Manifests;
    public List<Descriptor>? Layers;
    public Descriptor? Config;

    private static readonly string[] Names = ["schemaVersion", "mediaType", "manifests", "layers", "config"];

    /// <summary>json.Unmarshal into the probe. Throws GoJsonException.</summary>
    public static ManifestProbe Parse(ReadOnlyMemory<byte> body, bool full)
    {
        JVal v = JVal.Parse(body);
        var b = new JBind("");
        var p = new ManifestProbe();
        if (v.Kind == JVal.K.Object)
        {
            JBind.Fields(v, full ? Names : Names.AsSpan(0, 2), (i, f) =>
            {
                string fp = Names[i];
                switch (i)
                {
                    case 0: p.SchemaVersion = b.Int(f, fp, p.SchemaVersion, "int"); break;
                    case 1: p.MediaType = b.Str(f, fp, p.MediaType); break;
                    case 2: p.Manifests = Descriptor.DecodeList(b, f, fp, p.Manifests); break;
                    case 3: p.Layers = Descriptor.DecodeList(b, f, fp, p.Layers); break;
                    default: p.Config = f.Kind == JVal.K.Null ? null : Descriptor.Decode(b, f, fp, p.Config); break;
                }
            });
        }
        else if (v.Kind != JVal.K.Null)
        {
            b.TypeError(v, "", full
                ? "struct { SchemaVersion int \"json:\\\"schemaVersion\\\"\"; MediaType string \"json:\\\"mediaType\\\"\"; Manifests []v1.Descriptor \"json:\\\"manifests\\\"\"; Layers []v1.Descriptor \"json:\\\"layers\\\"\"; Config *v1.Descriptor \"json:\\\"config\\\"\" }"
                : "struct { SchemaVersion int \"json:\\\"schemaVersion\\\"\"; MediaType string \"json:\\\"mediaType\\\"\" }");
        }
        b.Finish();
        return p;
    }
}

/// <summary>The fields of ocispec.Image that pkg/oci reads.</summary>
public sealed class ImageConfigFile
{
    public GoTime? Created;
    public string Author = "";
    public string Architecture = "";
    public string OS = "";
    public string OSVersion = "";
    public List<string>? OSFeatures;
    public string Variant = "";
    public string User = "";
    public HashSet<string>? ExposedPorts;
    public List<string>? Env;
    public List<string>? Entrypoint;
    public List<string>? Cmd;
    public HashSet<string>? Volumes;
    public string WorkingDir = "";
    public Dictionary<string, string>? Labels;
    public string StopSignal = "";
    public bool ArgsEscaped;
    public string RootFSType = "";
    public List<string>? DiffIDs;

    private static readonly string[] TopNames = ["created", "author", "architecture", "os", "os.version", "os.features", "variant", "config", "rootfs", "history"];
    private static readonly string[] ConfigNames = ["User", "ExposedPorts", "Env", "Entrypoint", "Cmd", "Volumes", "WorkingDir", "Labels", "StopSignal", "ArgsEscaped"];
    private static readonly string[] RootNames = ["type", "diff_ids"];
    private static readonly string[] HistoryNames = ["created", "created_by", "author", "comment", "empty_layer"];

    /// <summary>
    /// json.Unmarshal into ocispec.Image. With lenientCreated, "created" is a
    /// json.RawMessage (the lenientImage fallback). Throws GoJsonException.
    /// </summary>
    public static ImageConfigFile Parse(ReadOnlyMemory<byte> raw, bool lenientCreated)
    {
        JVal v = JVal.Parse(raw);
        var b = new JBind("Image");
        var img = new ImageConfigFile();
        if (v.Kind != JVal.K.Object)
        {
            if (v.Kind != JVal.K.Null)
            {
                b.TypeError(v, "", "v1.Image");
            }
            b.Finish();
            return img;
        }
        JBind.Fields(v, TopNames, (i, f) =>
        {
            string fp = TopNames[i];
            switch (i)
            {
                case 0:
                    if (lenientCreated || f.Kind == JVal.K.Null)
                    {
                        break;
                    }
                    if (f.Kind != JVal.K.String)
                    {
                        b.TypeError(f, fp, "time.Time");
                    }
                    else if (GoTime.TryParseRfc3339(f.Text, out GoTime t))
                    {
                        img.Created = t;
                    }
                    else
                    {
                        b.Error(TimeParseError(f.Text));
                    }
                    break;
                case 1: img.Author = b.Str(f, fp, img.Author); break;
                case 2: img.Architecture = b.Str(f, fp, img.Architecture); break;
                case 3: img.OS = b.Str(f, fp, img.OS); break;
                case 4: img.OSVersion = b.Str(f, fp, img.OSVersion); break;
                case 5: img.OSFeatures = b.StrList(f, fp, img.OSFeatures); break;
                case 6: img.Variant = b.Str(f, fp, img.Variant); break;
                case 7: img.DecodeConfig(b, f); break;
                case 8: img.DecodeRootFS(b, f); break;
                default: DecodeHistory(b, f, lenientCreated); break;
            }
        });
        b.Finish();
        return img;
    }

    /// <summary>
    /// The error text of time.Parse(time.RFC3339, v) for a value that does not
    /// parse: the layout element that failed and the rest of the value.
    /// </summary>
    internal static string TimeParseError(string v)
    {
        const string layout = "2006-01-02T15:04:05Z07:00";
        string head = $"parsing time {GoText.Quote(v)} as {GoText.Quote(layout)}: cannot parse ";
        (string prefix, string std, int digits, int max)[] chunks =
        [
            ("", "2006", 4, 9999), ("-", "01", 2, 12), ("-", "02", 2, 31), ("T", "15", 2, 23), (":", "04", 2, 59), (":", "05", 2, 59),
        ];
        string rest = v;
        string[] rangeNames = ["year", "month", "day", "hour", "minute", "second"];
        for (int c = 0; c < chunks.Length; c++)
        {
            (string prefix, string std, int digits, int max) = chunks[c];
            if (!rest.StartsWith(prefix, StringComparison.Ordinal))
            {
                return head + GoText.Quote(rest) + " as " + GoText.Quote(prefix);
            }
            rest = rest[prefix.Length..];
            if (rest.Length < digits || !rest[..digits].All(char.IsAsciiDigit))
            {
                return head + GoText.Quote(rest) + " as " + GoText.Quote(std);
            }
            int n = int.Parse(rest[..digits], System.Globalization.CultureInfo.InvariantCulture);
            if (c > 0 && (n > max || (c is 1 or 2 && n == 0)))
            {
                return $"parsing time {GoText.Quote(v)}: {rangeNames[c]} out of range";
            }
            rest = rest[digits..];
        }
        if (rest.StartsWith('.') || rest.StartsWith(','))
        {
            int i = 1;
            while (i < rest.Length && char.IsAsciiDigit(rest[i]))
            {
                i++;
            }
            rest = rest[i..];
        }
        if (rest.StartsWith('Z'))
        {
            rest = rest[1..];
        }
        else if (rest.Length >= 6 && (rest[0] == '+' || rest[0] == '-') && char.IsAsciiDigit(rest[1]) && char.IsAsciiDigit(rest[2]) && rest[3] == ':' && char.IsAsciiDigit(rest[4]) && char.IsAsciiDigit(rest[5]))
        {
            rest = rest[6..];
        }
        else
        {
            return head + GoText.Quote(rest) + " as \"Z07:00\"";
        }
        if (rest != "")
        {
            return $"parsing time {GoText.Quote(v)}: extra text: {GoText.Quote(rest)}";
        }
        return $"parsing time {GoText.Quote(v)}: cannot parse";
    }

    private void DecodeConfig(JBind b, JVal v)
    {
        if (v.Kind == JVal.K.Null)
        {
            return;
        }
        if (v.Kind != JVal.K.Object)
        {
            b.TypeError(v, "config", "v1.ImageConfig");
            return;
        }
        JBind.Fields(v, ConfigNames, (i, f) =>
        {
            string fp = "config." + ConfigNames[i];
            switch (i)
            {
                case 0: User = b.Str(f, fp, User); break;
                case 1: ExposedPorts = b.KeySet(f, fp, ExposedPorts); break;
                case 2: Env = b.StrList(f, fp, Env); break;
                case 3: Entrypoint = b.StrList(f, fp, Entrypoint); break;
                case 4: Cmd = b.StrList(f, fp, Cmd); break;
                case 5: Volumes = b.KeySet(f, fp, Volumes); break;
                case 6: WorkingDir = b.Str(f, fp, WorkingDir); break;
                case 7: Labels = b.StrMap(f, fp, Labels); break;
                case 8: StopSignal = b.Str(f, fp, StopSignal); break;
                default: ArgsEscaped = b.Bool(f, fp, ArgsEscaped); break;
            }
        });
    }

    private void DecodeRootFS(JBind b, JVal v)
    {
        if (v.Kind == JVal.K.Null)
        {
            return;
        }
        if (v.Kind != JVal.K.Object)
        {
            b.TypeError(v, "rootfs", "v1.RootFS");
            return;
        }
        JBind.Fields(v, RootNames, (i, f) =>
        {
            if (i == 0)
            {
                RootFSType = b.Str(f, "rootfs.type", RootFSType);
            }
            else
            {
                DiffIDs = b.StrList(f, "rootfs.diff_ids", DiffIDs, "digest.Digest");
            }
        });
    }

    private static void DecodeHistory(JBind b, JVal v, bool lenient)
    {
        if (v.Kind == JVal.K.Null)
        {
            return;
        }
        if (v.Kind != JVal.K.Array)
        {
            b.TypeError(v, "history", "[]v1.History");
            return;
        }
        foreach (JVal h in v.Items!)
        {
            if (h.Kind == JVal.K.Null)
            {
                continue;
            }
            if (h.Kind != JVal.K.Object)
            {
                b.TypeError(h, "history", "v1.History");
                continue;
            }
            JBind.Fields(h, HistoryNames, (i, f) =>
            {
                string fp = "history." + HistoryNames[i];
                switch (i)
                {
                    case 0:
                        if (f.Kind == JVal.K.Null)
                        {
                            break;
                        }
                        if (f.Kind != JVal.K.String)
                        {
                            b.TypeError(f, fp, "time.Time");
                        }
                        else if (!GoTime.TryParseRfc3339(f.Text, out _))
                        {
                            b.Error(TimeParseError(f.Text));
                        }
                        break;
                    case 4: b.Bool(f, fp, false); break;
                    default: b.Str(f, fp, ""); break;
                }
            });
        }
        _ = lenient;
    }
}
