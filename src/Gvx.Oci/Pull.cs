// Port of pkg/oci/pull.go.

using System.Runtime.InteropServices;
using Gvx.Time;

namespace Gvx.Oci;

/// <summary>
/// RuntimeConfig holds the container execution metadata parsed from an OCI
/// image configuration.
/// </summary>
public sealed record RuntimeConfig
{
    public List<string>? Entrypoint { get; init; }
    public List<string>? Cmd { get; init; }
    public List<string>? Env { get; init; }
    public string WorkingDir { get; init; } = "";
    public string User { get; init; } = "";

    /// <summary>The keys of the image ExposedPorts map, such as "80/tcp".</summary>
    public HashSet<string>? ExposedPorts { get; init; }

    /// <summary>The keys of the image Volumes map.</summary>
    public HashSet<string>? Volumes { get; init; }

    /// <summary>The image labels, or null when absent or empty.</summary>
    public Dictionary<string, string>? Labels { get; init; }

    /// <summary>ExposedPortList: the declared ports ordered by number, then protocol.</summary>
    public List<ExposedPort> ExposedPortList()
    {
        var ports = new List<ExposedPort>();
        if (ExposedPorts is null)
        {
            return ports;
        }
        foreach (string key in ExposedPorts)
        {
            int slash = key.IndexOf('/');
            string num = slash < 0 ? key : key[..slash];
            string proto = slash < 0 ? "" : key[(slash + 1)..];
            if (proto == "")
            {
                proto = "tcp";
            }
            if (!GoText.TryParseUint(num, 10, 16, out ulong n, out _) || n == 0 || (proto != "tcp" && proto != "udp"))
            {
                continue;
            }
            ports.Add(new ExposedPort((ushort)n, proto));
        }
        // Keys are distinct, so equal elements cannot occur and the order is total.
        ports.Sort((a, b) => a.Port != b.Port ? a.Port.CompareTo(b.Port) : string.CompareOrdinal(a.Protocol, b.Protocol));
        return ports;
    }

    /// <summary>VolumeList: cleaned absolute volume paths, by depth then lexicographically.</summary>
    public List<string>? VolumeList()
    {
        if (Volumes is null || Volumes.Count == 0)
        {
            return null;
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var vols = new List<string>(Volumes.Count);
        foreach (string raw0 in Volumes)
        {
            string raw = raw0.Trim(Reference.GoSpace);
            if (!raw.StartsWith('/') || raw.Contains('\0'))
            {
                continue;
            }
            string cleaned = GoPath.Clean(raw);
            if (cleaned == "/" || !seen.Add(cleaned))
            {
                continue;
            }
            vols.Add(cleaned);
        }
        vols.Sort((a, b) =>
        {
            int da = a.Count(c => c == '/'), db = b.Count(c => c == '/');
            return da != db ? da.CompareTo(db) : string.CompareOrdinal(a, b);
        });
        return vols;
    }

    /// <summary>CommandVector: Entrypoint plus Cmd, with userArgs replacing Cmd when given.</summary>
    public List<string> CommandVector(IReadOnlyList<string>? userArgs)
    {
        var argv = new List<string>();
        if (Entrypoint is not null)
        {
            argv.AddRange(Entrypoint);
        }
        if (userArgs is { Count: > 0 })
        {
            argv.AddRange(userArgs);
        }
        else if (Cmd is not null)
        {
            argv.AddRange(Cmd);
        }
        return argv;
    }

    /// <summary>json.Marshal(RuntimeConfig).</summary>
    internal void Encode(GoJsonWriter w)
    {
        w.BeginObject();
        w.Key("Entrypoint").StrList(Entrypoint);
        w.Key("Cmd").StrList(Cmd);
        w.Key("Env").StrList(Env);
        w.Key("WorkingDir").String(WorkingDir);
        w.Key("User").String(User);
        EncodeSet(w, "ExposedPorts", ExposedPorts);
        EncodeSet(w, "Volumes", Volumes);
        if (Labels is { Count: > 0 })
        {
            w.Key("Labels");
            Descriptor.EncodeMap(w, Labels);
        }
        w.EndObject();
    }

    private static void EncodeSet(GoJsonWriter w, string key, HashSet<string>? set)
    {
        if (set is not { Count: > 0 })
        {
            return;
        }
        w.Key(key).BeginObject();
        var keys = set.ToList();
        keys.Sort(StringComparer.Ordinal);
        foreach (string k in keys)
        {
            w.Key(k).BeginObject().EndObject();
        }
        w.EndObject();
    }

    /// <summary>The Go JSON text of the config.</summary>
    public string ToGoJson()
    {
        var w = new GoJsonWriter();
        Encode(w);
        return System.Text.Encoding.UTF8.GetString(w.Written);
    }
}

/// <summary>ExposedPort: one port that an image declares with EXPOSE.</summary>
public readonly record struct ExposedPort(ushort Port, string Protocol);

/// <summary>
/// ResolvedImage holds the runtime metadata, cached .erofs layer paths, and
/// pre-opened read-only layer handles.
/// </summary>
public sealed class ResolvedImage : IDisposable
{
    public string Architecture { get; init; } = "";
    public RuntimeConfig Config { get; init; } = new();
    public string ManifestDigest { get; init; } = "";
    public string ConfigDigest { get; init; } = "";
    public List<string> LayerDigests { get; init; } = [];
    public List<string> LayerPaths { get; init; } = [];
    public List<FileStream>? LayerFiles { get; set; }

    /// <summary>Close: closes all pre-opened layer handles.</summary>
    public void Dispose()
    {
        if (LayerFiles is not null)
        {
            LayerCache.CloseLayerFiles(LayerFiles);
        }
        LayerFiles = null;
    }
}

/// <summary>Package-level functions of pkg/oci/pull.go.</summary>
public static class Pull
{
    /// <summary>DefaultRegistryBaseURL: Docker Hub.</summary>
    public const string DefaultRegistryBaseURL = "https://registry-1.docker.io";

    internal const string MediaTypeDockerList = "application/vnd.docker.distribution.manifest.list.v2+json";
    internal const string MediaTypeDockerManifest = "application/vnd.docker.distribution.manifest.v2+json";
    internal const string MediaTypeDockerV1Prefix = "application/vnd.docker.distribution.manifest.v1";
    internal const string MediaTypeDockerConfig = "application/vnd.docker.container.image.v1+json";
    private const int MaxIndexDepth = 4;

    /// <summary>runtime.GOARCH of this process.</summary>
    public static string HostArch => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X64 => "amd64",
        Architecture.Arm64 => "arm64",
        Architecture.X86 => "386",
        Architecture.Arm => "arm",
        _ => RuntimeInformation.ProcessArchitecture.ToString().ToLowerInvariant(),
    };

    /// <summary>runtime.GOOS of this process.</summary>
    public static string HostOS => OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : "linux";

    /// <summary>rejectSchema1: throws ErrSchema1Unsupported for a Docker schema 1 manifest.</summary>
    internal static void RejectSchema1(ReadOnlyMemory<byte> body)
    {
        ManifestProbe probe;
        try
        {
            probe = ManifestProbe.Parse(body, full: false);
        }
        catch (GoJsonException)
        {
            return;
        }
        if (IsSchema1(probe.SchemaVersion, probe.MediaType))
        {
            throw OciErrors.ErrSchema1Unsupported;
        }
    }

    private static bool IsSchema1(long schemaVersion, string mediaType) =>
        schemaVersion == 1 || mediaType.StartsWith(MediaTypeDockerV1Prefix, StringComparison.Ordinal);

    /// <summary>SelectManifestForArch: the linux/targetArch descriptor of an index.</summary>
    public static Descriptor SelectManifestForArch(IReadOnlyList<Descriptor>? manifests, string targetArch)
    {
        if (targetArch == "")
        {
            targetArch = HostArch;
        }
        targetArch = NormalizeArch(targetArch);
        if (manifests is not null)
        {
            foreach (Descriptor m in manifests)
            {
                if (m.Platform is null)
                {
                    continue;
                }
                if (GoText.EqualFold(m.Platform.OS, "linux") && NormalizeArch(m.Platform.Architecture) == targetArch)
                {
                    return m;
                }
            }
        }
        throw new OciException($"oci: no linux/{targetArch} manifest found in image index");
    }

    internal static string NormalizeArch(string arch)
    {
        string a = arch.Trim(Reference.GoSpace).ToLowerInvariant();
        return a switch
        {
            "x86_64" or "amd64" => "amd64",
            "aarch64" or "arm64" => "arm64",
            _ => a,
        };
    }

    /// <summary>ParseRuntimeConfig: parses the runtime fields of an image config.</summary>
    public static RuntimeConfig ParseRuntimeConfig(byte[] configJSON) => ParseImageConfigFile(configJSON, "", -1).cfg;

    internal static RuntimeConfig ParseImageConfig(byte[] raw, string arch, int layers) => ParseImageConfigFile(raw, arch, layers).cfg;

    internal static (ImageConfigFile parsed, RuntimeConfig cfg) ParseImageConfigFile(byte[] raw, string arch, int layers)
    {
        ImageConfigFile parsed;
        try
        {
            parsed = ImageConfigFile.Parse(raw, lenientCreated: false);
        }
        catch (GoJsonException e)
        {
            try
            {
                parsed = ImageConfigFile.Parse(raw, lenientCreated: true);
            }
            catch (GoJsonException)
            {
                throw new OciException("oci: unmarshal image config JSON: " + e.Message, e);
            }
        }
        if (arch != "")
        {
            if (parsed.OS != "" && !GoText.EqualFold(parsed.OS, "linux"))
            {
                throw new OciException($"oci: image targets OS {GoText.Quote(parsed.OS)}, want linux");
            }
            if (parsed.Architecture != "" && NormalizeArch(parsed.Architecture) != arch)
            {
                throw new OciException($"oci: image targets architecture {GoText.Quote(parsed.Architecture)}, want {arch}");
            }
        }
        if (layers >= 0)
        {
            int n = parsed.DiffIDs?.Count ?? 0;
            if (n != 0 && n != layers)
            {
                throw new OciException($"oci: image config lists {n} diff IDs for {layers} layers");
            }
        }
        var cfg = new RuntimeConfig
        {
            Entrypoint = parsed.Entrypoint,
            Cmd = parsed.Cmd,
            Env = parsed.Env,
            WorkingDir = parsed.WorkingDir == "" ? "/" : parsed.WorkingDir,
            User = parsed.User,
            ExposedPorts = parsed.ExposedPorts,
            Volumes = parsed.Volumes is { Count: > 0 } ? new HashSet<string>(parsed.Volumes, StringComparer.Ordinal) : null,
            Labels = parsed.Labels is { Count: > 0 } ? new Dictionary<string, string>(parsed.Labels, StringComparer.Ordinal) : null,
        };
        return (parsed, cfg);
    }

    /// <summary>resolvedManifest: the manifest of one image and the blobs that led to it.</summary>
    internal sealed class ResolvedManifest
    {
        public List<byte[]> Chain = [];
        public Manifest Manifest = new();
    }

    /// <summary>
    /// resolveManifestChain: walks from a verified top-level body to the image
    /// manifest for arch. Every body that fetch returns is verified.
    /// </summary>
    internal static ResolvedManifest ResolveManifestChain(byte[] top, string arch, Func<Descriptor, byte[]> fetch)
    {
        var res = new ResolvedManifest();
        byte[] body = top;
        for (int depth = 0; depth < MaxIndexDepth; depth++)
        {
            res.Chain.Add(body);
            ManifestProbe probe;
            try
            {
                probe = ManifestProbe.Parse(body, full: true);
            }
            catch (GoJsonException e)
            {
                throw new OciException("oci: decode manifest: " + e.Message, e);
            }
            if (IsSchema1(probe.SchemaVersion, probe.MediaType))
            {
                throw OciErrors.ErrSchema1Unsupported;
            }
            bool isIndex = probe.MediaType == MediaTypes.ImageIndex || probe.MediaType == MediaTypeDockerList ||
                (probe.MediaType == "" && probe.Config is null && probe.Manifests is { Count: > 0 });
            if (!isIndex)
            {
                try
                {
                    res.Manifest = Manifest.Parse(body);
                }
                catch (GoJsonException e)
                {
                    throw new OciException("oci: decode image manifest: " + e.Message, e);
                }
                if (res.Manifest.Config.Digest == "")
                {
                    throw new OciException("oci: image manifest has no config descriptor");
                }
                string mt = res.Manifest.Config.MediaType;
                if (mt != "" && mt != MediaTypes.ImageConfig && mt != MediaTypeDockerConfig)
                {
                    throw new OciException($"oci: config media type {GoText.Quote(mt)} is not a container image");
                }
                return res;
            }
            Descriptor desc;
            try
            {
                desc = SelectManifestForArch(probe.Manifests, arch);
            }
            catch (OciException)
            {
                if (probe.Manifests is not { Count: 1 } || probe.Manifests[0].Platform is not null)
                {
                    throw;
                }
                desc = probe.Manifests[0];
            }
            body = fetch(desc);
            OciException? verr = Digest.VerifyBody(desc, body);
            if (verr is not null)
            {
                throw verr;
            }
        }
        throw new OciException("oci: image index nesting is too deep");
    }

    /// <summary>checkLayerDescriptor: rejects layers that the runner cannot compile.</summary>
    internal static void CheckLayerDescriptor(Descriptor l, Limits lim)
    {
        if (l.URLs is { Count: > 0 } || l.MediaType.Contains("foreign", StringComparison.Ordinal) || l.MediaType.Contains("nondistributable", StringComparison.Ordinal))
        {
            throw new OciException($"oci: layer {l.Digest} is a foreign layer, which is not supported");
        }
        string mt = l.MediaType;
        if (mt != "" && !mt.StartsWith("application/vnd.oci.image.layer.", StringComparison.Ordinal) &&
            !mt.StartsWith("application/vnd.docker.image.rootfs.diff.tar", StringComparison.Ordinal))
        {
            throw new OciException($"oci: layer {l.Digest} has unsupported media type {GoText.Quote(mt)}");
        }
        if (l.Size < 0 || l.Size > lim.MaxBlobBytes)
        {
            throw new LimitException($"size of layer {l.Digest}", lim.MaxBlobBytes);
        }
    }

    /// <summary>normalizePullArgs: the defaults that every entry point shares.</summary>
    internal static (string baseURL, string repository, string reference, string arch) NormalizePullArgs(string baseURL, string repository, string reference, string targetArch)
    {
        baseURL = baseURL.Trim(Reference.GoSpace).TrimEnd('/');
        if (baseURL == "")
        {
            baseURL = DefaultRegistryBaseURL;
        }
        repository = NormalizeRegistryRepo(baseURL, repository);
        if (reference == "")
        {
            reference = "latest";
        }
        if (targetArch == "")
        {
            targetArch = HostArch;
        }
        return (baseURL, repository, reference, NormalizeArch(targetArch));
    }

    /// <summary>NormalizeRegistryRepo: Docker Hub stores single-name images under "library/".</summary>
    public static string NormalizeRegistryRepo(string baseURL, string repo)
    {
        repo = repo.Trim('/');
        if (!repo.Contains('/') && baseURL.ToLowerInvariant().Contains("docker.io", StringComparison.Ordinal))
        {
            return "library/" + repo;
        }
        return repo;
    }

    /// <summary>
    /// PullRegistryImage fetches an image from a registry, compiles its layers
    /// into the cache, and opens read-only layer handles. A null client
    /// selects a default HTTP client.
    /// </summary>
    public static ResolvedImage PullRegistryImage(HttpMessageHandler? client, string baseURL, string repository, string reference, string targetArch, LayerCache? cache, CancellationToken ct = default)
    {
        cache ??= LayerCache.Create("");
        (baseURL, repository, reference, targetArch) = NormalizePullArgs(baseURL, repository, reference, targetArch);

        if (Digest.IsDigestRef(reference))
        {
            ResolvedImage? img = TryCached(cache, baseURL, repository, reference, targetArch, reference);
            if (img is not null)
            {
                return img;
            }
        }

        Limits limits = cache.GetLimits();
        using var rc = new RegistryClient(client, baseURL, repository, limits, cache.GetDNSServers());

        string dgstStr = reference;
        byte[]? topBody = null;
        if (!Digest.IsDigestRef(reference))
        {
            try
            {
                (dgstStr, topBody) = rc.ResolveTag(reference, ct);
            }
            catch (OciException e)
            {
                throw new OciException($"oci: resolve tag {GoText.Quote(reference)}: {e.Message}", e);
            }
            ResolvedImage? img = TryCached(cache, baseURL, repository, dgstStr, targetArch, reference);
            if (img is not null)
            {
                return img;
            }
        }
        topBody ??= rc.GetManifest(dgstStr, ct);
        RejectSchema1(topBody);
        OciException? verr = Digest.VerifyDigest(dgstStr, topBody);
        if (verr is not null)
        {
            throw new OciException($"oci: manifest {dgstStr}: {verr.Message}", verr);
        }

        ResolvedManifest res = ResolveManifestChain(topBody, targetArch, d => rc.GetManifest(d.Digest, ct));
        byte[] cfgBytes = rc.GetBlobBytes(res.Manifest.Config, ct);
        RuntimeConfig cfg = ParseImageConfig(cfgBytes, targetArch, res.Manifest.Layers?.Count ?? 0);

        var image = new ByteBudget("decompressed image size", limits.MaxImageBytes);
        var digests = new List<string>(res.Manifest.Layers?.Count ?? 0);
        foreach (Descriptor l in res.Manifest.Layers ?? [])
        {
            OciException? derr = Digest.ValidateSHA256(l.Digest);
            if (derr is not null)
            {
                throw derr;
            }
            string hexStr = Digest.Encoded(l.Digest);
            CheckLayerDescriptor(l, limits);
            bool hasLayer = cache.HasLayer(hexStr, out _);
            bool needBlob = cache.KeepBlobs && !cache.HasBlobWithSize(l.Digest, l.Size);
            if (!hasLayer)
            {
                Stream body = rc.OpenBlob(l.Digest, ct);
                try
                {
                    cache.CompileAndStoreSpec(new LayerSpec { Key = hexStr, BlobHex = hexStr, BlobSize = l.Size, KeepBlob = needBlob, Image = image }, body);
                }
                catch (OciException e)
                {
                    body.Dispose();
                    throw new OciException($"oci: compile layer {l.Digest}: {e.Message}", e);
                }
                body.Dispose();
            }
            else if (needBlob)
            {
                Stream body = rc.OpenBlob(l.Digest, ct);
                try
                {
                    cache.StoreBlobFromReader(l.Digest, l.Size, body);
                }
                catch (OciException e)
                {
                    body.Dispose();
                    throw new OciException($"oci: keep layer blob {l.Digest}: {e.Message}", e);
                }
                body.Dispose();
            }
            digests.Add(hexStr);
        }

        cache.StoreImage(new ImageRecord
        {
            BaseURL = baseURL,
            Repository = repository,
            Digest = dgstStr,
            Architecture = targetArch,
            Manifests = res.Chain,
            Config = cfgBytes,
        });
        cache.StoreTag(baseURL, repository, reference, targetArch, dgstStr);
        return cache.FinishImage(targetArch, cfg, dgstStr, res.Manifest.Config.Digest, digests);
    }

    /// <summary>
    /// The cached-image shortcut of PullRegistryImage: returns the image when the
    /// record loads and, with keep-blobs, every blob is present. Null sends the
    /// caller to the registry.
    /// </summary>
    private static ResolvedImage? TryCached(LayerCache cache, string baseURL, string repository, string dgst, string arch, string reference)
    {
        ResolvedImage img;
        try
        {
            img = cache.LoadImageByDigest(baseURL, repository, dgst, arch);
        }
        catch (Exception e) when (OciErrors.Is(e, OciErrors.ErrNotCached))
        {
            return null;
        }
        if (cache.KeepBlobs && !cache.HasAllLayerBlobsForRecord(baseURL, repository, dgst, arch))
        {
            img.Dispose();
            return null;
        }
        try
        {
            cache.StoreTag(baseURL, repository, reference, arch, dgst);
        }
        catch
        {
            img.Dispose();
            throw;
        }
        return img;
    }

    internal static int CompareTime(GoTime a, GoTime b)
    {
        int c = a.Unix().CompareTo(b.Unix());
        return c != 0 ? c : a.Nanosecond().CompareTo(b.Nanosecond());
    }
}
