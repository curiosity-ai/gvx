// Port of pkg/gvx/image.go (the layer cache constructors, initOCILayers,
// applyImageDefaults, elfLayerTar, verifySameLayerFile, and ResolveImage),
// pkg/gvx/image_pull.go (resolveRegistryImage, loadCachedReference,
// isRegistryDenied), and the digest helpers of pkg/gvx/erofs_restore.go.

using System.Net.Sockets;
using System.Text;
using Gvx.Oci;
using Gvx.Sentry.Checkpoint;
using TuningValues = Gvx.Tuning.Values;

namespace Gvx.Sdk;

/// <summary>Fetches one image from a registry into a cache (Go: registryPuller).</summary>
internal delegate ResolvedImage RegistryPuller(CancellationToken ct, string baseURL, string repo, string tag, string arch, LayerCache cache);

/// <summary>One image on one registry (Go: registryRequest).</summary>
internal sealed record RegistryRequest(string BaseURL, bool ExplicitRegistry, string Repo, string Tag, string Arch, string Image);

/// <summary>How resolveImage picks between the cache and a registry (Go: pullOrder).</summary>
internal sealed record PullOrder(string Policy, bool UseCacheWhenDenied = false, Stream? Warnings = null);

/// <summary>The layers that initOCILayers opened, lowest first.</summary>
internal sealed class PreparedLayers : IDisposable
{
    /// <summary>The cached .erofs paths.</summary>
    public List<string> Paths { get; } = [];

    /// <summary>The normalized SHA-256 hex digests.</summary>
    public List<string> Digests { get; } = [];

    /// <summary>One read-only handle per layer.</summary>
    public List<FileStream> Handles { get; } = [];

    /// <summary>The summed size of the layer files.</summary>
    public ulong Bytes { get; set; }

    /// <summary>The resolved image when Config.OCIImage named one.</summary>
    public ResolvedImage? Image { get; set; }

    public void Dispose()
    {
        foreach (FileStream f in Handles)
        {
            f.Dispose();
        }
        Handles.Clear();
        Image?.Dispose();
    }
}

public static partial class GvxSdk
{
    /// <summary>NewLayerCache opens the EROFS layer cache with the Sentry page size.</summary>
    public static LayerCache NewLayerCache(string dir) => NewLayerCacheWithTuning(dir, default);

    /// <summary>NewLayerCacheWithTuning: NewLayerCache with the oci.* tunables of t.</summary>
    public static LayerCache NewLayerCacheWithTuning(string dir, TuningValues t) => NewLayerCacheWithOptions(dir, new CacheOptions(), t);

    /// <summary>NewLayerCacheWithOptions: explicit options; zero fields take the gvx defaults.</summary>
    public static LayerCache NewLayerCacheWithOptions(string dir, CacheOptions opts, TuningValues t)
    {
        if (opts.BlockSize == 0)
        {
            opts = opts with { BlockSize = 4096 };
        }
        if (opts.Limits == default)
        {
            opts = opts with { Limits = LimitsFromTuning(t) };
        }
        return LayerCache.Create(dir, opts);
    }

    /// <summary>normalizeEROFSDigest strips an algorithm prefix and white space.</summary>
    internal static string NormalizeEROFSDigest(string digest)
    {
        string d = GoText.TrimSpace(digest).ToLowerInvariant();
        return d.StartsWith("sha256:", StringComparison.Ordinal) ? d[7..] : d;
    }

    /// <summary>digestFromLayerPath: the SHA-256 hex stem of an .erofs path.</summary>
    internal static string DigestFromLayerPath(string layerPath)
    {
        string b = HostFiles.Base(layerPath);
        if (b.EndsWith(".erofs", StringComparison.Ordinal))
        {
            b = b[..^6];
        }
        return NormalizeEROFSDigest(b);
    }

    /// <summary>EROFSUniqueID: the checkpoint resource ID of one EROFS layer.</summary>
    public static ResourceID EROFSUniqueID(string mountTarget, long layerIndex, string digest)
    {
        string cleanTarget = GoPath.Clean("/" + GoText.TrimSpace(mountTarget));
        string norm = NormalizeEROFSDigest(digest);
        return norm.Length != 0
            ? new ResourceID("", $"erofs:{cleanTarget}:layer-{layerIndex}:{norm}")
            : new ResourceID("", $"erofs:{cleanTarget}:layer-{layerIndex}");
    }

    /// <summary>
    /// elfLayerTar wraps one executable into a single-file layer tar at
    /// /bin/app, as Go's archive/tar writes it: one USTAR header, the data,
    /// zero padding to 512 bytes, and two zero blocks.
    /// </summary>
    internal static byte[] ElfLayerTar(ReadOnlySpan<byte> elfData)
    {
        int padded = (elfData.Length + 511) & ~511;
        byte[] tar = new byte[512 + padded + 1024];
        Span<byte> h = tar.AsSpan(0, 512);
        Encoding.ASCII.GetBytes("bin/app").CopyTo(h);
        Octal(h.Slice(100, 8), 0x1ED);
        Octal(h.Slice(108, 8), 0);
        Octal(h.Slice(116, 8), 0);
        Octal(h.Slice(124, 12), (ulong)elfData.Length);
        Octal(h.Slice(136, 12), 0);
        h[156] = (byte)'0';
        "ustar\0"u8.CopyTo(h[257..]);
        "00"u8.CopyTo(h[263..]);
        Octal(h.Slice(329, 8), 0);
        Octal(h.Slice(337, 8), 0);
        // The checksum counts its own field as spaces; Go writes six octal
        // digits, a NUL, and a space.
        h.Slice(148, 8).Fill((byte)' ');
        uint sum = 0;
        foreach (byte b in h)
        {
            sum += b;
        }
        string cs = Convert.ToString(sum, 8).PadLeft(6, '0');
        Encoding.ASCII.GetBytes(cs).CopyTo(h[148..]);
        h[154] = 0;
        h[155] = (byte)' ';
        elfData.CopyTo(tar.AsSpan(512));
        return tar;
    }

    // formatOctal: zero-padded octal digits and a NUL terminator.
    private static void Octal(Span<byte> field, ulong v)
    {
        string s = Convert.ToString((long)v, 8).PadLeft(field.Length - 1, '0');
        Encoding.ASCII.GetBytes(s).CopyTo(field);
        field[^1] = 0;
    }

    /// <summary>applyImageDefaults: the guest argv and environment from the image config.</summary>
    internal static (List<string> Argv, List<string>? Env) ApplyImageDefaults(Config cfg, RuntimeConfig img)
    {
        List<string> argv = ComposeCommand(img, cfg.Argv, cfg.Entrypoint, cfg.EntrypointSet, cfg.Cmd);
        List<string>? env;
        try
        {
            env = MergeEnv(img.Env, cfg.Envv);
        }
        catch (GvxException e)
        {
            throw GvxErrors.Errorf($"gvx: invalid configuration: {e.Message}", GvxErrors.ErrInvalidConfig, e);
        }
        cfg.Argv = argv;
        cfg.Envv = env;
        return (argv, env);
    }

    /// <summary>layerCache: Config.LayerCache, or a new cache with the Config options.</summary>
    internal static LayerCache ConfigLayerCache(Config cfg)
    {
        if (cfg.LayerCache is not null)
        {
            return cfg.LayerCache;
        }
        LayerCache cache = NewLayerCacheWithTuning(cfg.OCICacheDir, cfg.Tuning);
        if (cfg.OCIKeepBlobs)
        {
            cache.KeepBlobs = true;
        }
        string[] hostDNS = ParseHostDNSServers(cfg.HostDNSServers);
        cache.SetDNSServers([.. hostDNS.Select(static s => System.Net.IPEndPoint.Parse(s))]);
        return cache;
    }

    /// <summary>hasLayerSource: the Config names layer tars, an image, or an executable.</summary>
    internal static bool HasLayerSource(Config cfg) =>
        cfg.OCILayerTars is { Count: > 0 } || cfg.OCIImage.Length != 0 || cfg.ELFBytes is { Length: > 0 } || cfg.BinaryPath.Length != 0;

    /// <summary>
    /// initOCILayers: compiles every layer source into the cache and opens one
    /// read-only handle per layer, lowest first. It fills Config.Argv and
    /// Config.Envv from the image as Go does.
    /// </summary>
    internal static PreparedLayers InitOCILayers(Config cfg, CancellationToken ct, RegistryPuller? puller = null, Func<string?>? defaultCacheDir = null)
    {
        var prep = new PreparedLayers();
        if (!HasLayerSource(cfg))
        {
            if ((cfg.Argv is null || cfg.Argv.Count == 0) && (cfg.Cmd is { Count: > 0 } || cfg.EntrypointSet))
            {
                ApplyImageDefaults(cfg, new RuntimeConfig());
            }
            return prep;
        }
        LayerCache cache = ConfigLayerCache(cfg);
        var files = new List<FileStream>();
        var paths = new List<string>();
        var digests = new List<string>();
        try
        {
            if (cfg.OCILayerTars is { Count: > 0 })
            {
                var compiled = new List<string>();
                for (int i = 0; i < cfg.OCILayerTars.Count; i++)
                {
                    string p;
                    CompileStats stats;
                    try
                    {
                        (p, stats) = cache.CompileAndStore("", new MemoryStream(cfg.OCILayerTars[i], writable: false));
                    }
                    catch (Exception e) when (e is OciException or IOException)
                    {
                        throw GvxErrors.Errorf($"gvx: compile OCI layer {i}: {e.Message}", e);
                    }
                    compiled.Add(stats.SHA256Hex);
                    paths.Add(p);
                    digests.Add(stats.SHA256Hex);
                }
                files.AddRange(cache.OpenLayerHandles(compiled));
            }
            else if (cfg.OCIImage.Length != 0)
            {
                ResolvedImage img = ResolveImageWithPolicy(ct, cache, cfg.RegistryBaseURL, cfg.OCIImage, cfg.Architecture, cfg.PullPolicy, cfg.Warnings, puller, defaultCacheDir);
                prep.Image = img;
                files.AddRange(img.LayerFiles ?? []);
                img.LayerFiles = null;
                paths.AddRange(img.LayerPaths);
                for (int i = 0; i < img.LayerPaths.Count; i++)
                {
                    digests.Add(i < img.LayerDigests.Count && img.LayerDigests[i].Length != 0 ? img.LayerDigests[i] : DigestFromLayerPath(img.LayerPaths[i]));
                }
                ApplyImageDefaults(cfg, img.Config);
            }
            if (cfg.ELFBytes is { Length: > 0 } || cfg.BinaryPath.Length != 0)
            {
                byte[] elf = cfg.ELFBytes ?? [];
                if (elf.Length == 0)
                {
                    try
                    {
                        elf = File.ReadAllBytes(cfg.BinaryPath);
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                    {
                        Errors.Errno errno = HostFiles.TryStat(cfg.BinaryPath, out _) is var se && se != Errors.Errno.NOERRNO ? se : Errors.Errno.EIO;
                        var pe = new GoPathException("open", cfg.BinaryPath, errno);
                        throw GvxErrors.Errorf($"gvx: read binary {GoText.Quote(cfg.BinaryPath)}: {pe.Message}", pe);
                    }
                }
                ValidateELF64Arch(elf, cfg.Architecture);
                byte[] layer = ElfLayerTar(elf);
                string p;
                CompileStats stats;
                try
                {
                    (p, stats) = cache.CompileAndStore("", new MemoryStream(layer, writable: false));
                }
                catch (Exception e) when (e is OciException or IOException)
                {
                    throw GvxErrors.Errorf($"gvx: compile ELF layer: {e.Message}", e);
                }
                List<FileStream> fs = cache.OpenLayerHandles([stats.SHA256Hex]);
                paths.Add(p);
                digests.Add(stats.SHA256Hex);
                files.AddRange(fs);
                if (cfg.Argv is null || cfg.Argv.Count == 0)
                {
                    cfg.Argv = ["/bin/app"];
                }
                else if (cfg.BinaryPath.Length != 0 && cfg.Argv[0] != "/bin/app")
                {
                    cfg.Argv = ["/bin/app", .. cfg.Argv];
                }
            }
            if ((cfg.Argv is null || cfg.Argv.Count == 0) && (cfg.Cmd is { Count: > 0 } || cfg.EntrypointSet))
            {
                ApplyImageDefaults(cfg, new RuntimeConfig());
            }
            if (files.Count != paths.Count)
            {
                throw new GvxException($"gvx: {files.Count} opened EROFS layers but {paths.Count} layer paths");
            }
            for (int i = 0; i < files.Count; i++)
            {
                FileStream handle;
                try
                {
                    handle = new FileStream(paths[i], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    throw GvxErrors.Errorf($"gvx: open EROFS HostHandle {GoText.Quote(paths[i])}: {e.Message}", e);
                }
                prep.Handles.Add(handle);
                prep.Paths.Add(paths[i]);
                prep.Digests.Add(i < digests.Count ? NormalizeEROFSDigest(digests[i]) : DigestFromLayerPath(paths[i]));
                VerifySameLayerFile(files[i], paths[i]);
                prep.Bytes += (ulong)files[i].Length;
            }
            return prep;
        }
        catch
        {
            prep.Dispose();
            throw;
        }
        finally
        {
            LayerCache.CloseLayerFiles(files);
        }
    }

    /// <summary>verifySameLayerFile: path still names the file that the cache opened.</summary>
    internal static void VerifySameLayerFile(FileStream opened, string path)
    {
        if (HostFiles.TryStat(path, out HostStat now) != Errors.Errno.NOERRNO)
        {
            throw new GvxException($"gvx: stat EROFS layer path {GoText.Quote(path)}: no such file or directory");
        }
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        if (HostFiles.TryStat(opened.Name, out HostStat then) != Errors.Errno.NOERRNO || !then.SameFile(now))
        {
            throw new GvxException($"gvx: EROFS layer {GoText.Quote(path)} changed between verification and open");
        }
    }

    /// <summary>ResolveImage resolves an image into cached EROFS layers, pulling first.</summary>
    public static ResolvedImage ResolveImage(CancellationToken ct, LayerCache cache, string baseURL, string image, string arch) =>
        ResolveImageCore(ct, cache, baseURL, image, arch, new PullOrder(PullPolicy.Always), null, null);

    /// <summary>ResolveImageWithPolicy: ResolveImage with a pull policy.</summary>
    public static ResolvedImage ResolveImageWithPolicy(CancellationToken ct, LayerCache cache, string baseURL, string image, string arch, string policy, Stream? warnings) =>
        ResolveImageWithPolicy(ct, cache, baseURL, image, arch, policy, warnings, null, null);

    internal static ResolvedImage ResolveImageWithPolicy(CancellationToken ct, LayerCache cache, string baseURL, string image, string arch, string policy, Stream? warnings, RegistryPuller? puller, Func<string?>? defaultCacheDir)
    {
        policy = ParsePullPolicy(policy);
        return ResolveImageCore(ct, cache, baseURL, image, arch, new PullOrder(policy, true, warnings), puller, defaultCacheDir);
    }

    private static ResolvedImage ResolveImageCore(CancellationToken ct, LayerCache cache, string baseURL, string image, string arch, PullOrder order, RegistryPuller? puller, Func<string?>? defaultCacheDir)
    {
        if (arch.Length == 0)
        {
            arch = HostFiles.Goarch;
        }
        if (HostFiles.TryStat(image, out HostStat st) == Errors.Errno.NOERRNO && !st.IsDir)
        {
            FileStream f;
            try
            {
                f = new FileStream(image, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1, FileOptions.None);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw GvxErrors.Errorf($"gvx: open image archive {GoText.Quote(image)}: {OciErrors.PathError("open", image, e).Message}", e);
            }
            using (f)
            {
                return LayerCache.LoadArchiveTar(f, cache, arch);
            }
        }
        bool explicitRegistry = baseURL.Length != 0;
        Reference reference;
        try
        {
            if (explicitRegistry)
            {
                baseURL = baseURL.TrimEnd('/');
                reference = Reference.ParseAt(image, baseURL);
            }
            else
            {
                reference = Reference.Parse(image);
                baseURL = reference.BaseURL();
            }
        }
        catch (OciException e)
        {
            throw GvxErrors.Errorf($"gvx: {GoText.Quote(image)} is neither an image archive file nor a valid image reference: {e.Message}", e);
        }
        var req = new RegistryRequest(baseURL, explicitRegistry, reference.Repository, reference.ManifestReference(), arch, image);
        return ResolveRegistryImage(ct, cache, req, order, puller ?? DefaultPuller, defaultCacheDir ?? DefaultCacheDirOrNull);
    }

    private static ResolvedImage DefaultPuller(CancellationToken ct, string baseURL, string repo, string tag, string arch, LayerCache cache) =>
        Pull.PullRegistryImage(null, baseURL, repo, tag, arch, cache, ct);

    private static string? DefaultCacheDirOrNull()
    {
        try
        {
            return LayerCache.DefaultCacheDir();
        }
        catch (Exception e) when (e is OciException or IOException or InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>resolveRegistryImage picks the image of one reference as order says.</summary>
    internal static ResolvedImage ResolveRegistryImage(CancellationToken ct, LayerCache cache, RegistryRequest req, PullOrder order, RegistryPuller pull, Func<string?> defaultCacheDir)
    {
        switch (order.Policy)
        {
            case PullPolicy.Never:
                try
                {
                    return LoadCachedReference(cache, req, defaultCacheDir);
                }
                catch (Exception e) when (OciErrors.Is(e, OciErrors.ErrNotCached))
                {
                    throw GvxErrors.Errorf($"gvx: image {GoText.Quote(req.Image)} is not in the local cache and the pull policy is \"never\": {e.Message}", e);
                }
            case PullPolicy.Missing:
                try
                {
                    return LoadCachedReference(cache, req, defaultCacheDir);
                }
                catch (Exception e) when (OciErrors.Is(e, OciErrors.ErrNotCached))
                {
                }
                break;
        }
        Exception pullErr;
        try
        {
            return pull(ct, req.BaseURL, req.Repo, req.Tag, req.Arch, cache);
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            pullErr = e;
        }
        if (ct.IsCancellationRequested)
        {
            throw pullErr;
        }
        bool denied = order.UseCacheWhenDenied && IsRegistryDenied(pullErr);
        if (!IsNetworkError(pullErr) && !denied)
        {
            throw pullErr;
        }
        try
        {
            ResolvedImage cached = LoadCachedReference(cache, req, defaultCacheDir);
            if (denied && order.Warnings is not null)
            {
                order.Warnings.Write(Encoding.UTF8.GetBytes($"gvx: warning: the registry did not give access to {req.Image} ({pullErr.Message}); using the cached image\n"));
            }
            return cached;
        }
        catch (Exception cacheErr) when (OciErrors.Is(cacheErr, OciErrors.ErrNotCached))
        {
            throw pullErr;
        }
        catch (Exception cacheErr) when (cacheErr is OciException or IOException)
        {
            throw GvxErrors.Join(pullErr, cacheErr)!;
        }
    }

    /// <summary>
    /// loadCachedReference: the cached image without network access, from
    /// cache or, without a registry override, from the default host cache.
    /// </summary>
    internal static ResolvedImage LoadCachedReference(LayerCache cache, RegistryRequest req, Func<string?> defaultCacheDir)
    {
        try
        {
            return cache.LoadCachedImage(req.BaseURL, req.Repo, req.Tag, req.Arch);
        }
        catch (Exception e) when (OciErrors.Is(e, OciErrors.ErrNotCached) && !req.ExplicitRegistry)
        {
        }
        string? defaultDir = defaultCacheDir();
        if (defaultDir is null || HostFiles.TryStat(defaultDir, out HostStat dst) != Errors.Errno.NOERRNO || !dst.IsDir)
        {
            throw OciErrors.ErrNotCached;
        }
        if (HostFiles.TryStat(cache.Dir, out HostStat cst) == Errors.Errno.NOERRNO && cst.SameFile(dst))
        {
            throw OciErrors.ErrNotCached;
        }
        LayerCache defaultCache;
        try
        {
            defaultCache = NewLayerCacheWithOptions(defaultDir, new CacheOptions { BlockSize = cache.BlockSize, AlwaysVerify = cache.AlwaysVerify }, default);
        }
        catch (Exception e) when (e is OciException or IOException or UnauthorizedAccessException)
        {
            throw OciErrors.ErrNotCached;
        }
        if (defaultCache.Dir == cache.Dir)
        {
            throw OciErrors.ErrNotCached;
        }
        try
        {
            defaultCache.LoadCachedImage(req.BaseURL, req.Repo, req.Tag, req.Arch).Dispose();
        }
        catch (Exception e) when (OciErrors.Is(e, OciErrors.ErrNotCached) || e is UnauthorizedAccessException || (e is OciPathException pe && pe.InnerException is UnauthorizedAccessException))
        {
            throw OciErrors.ErrNotCached;
        }
        return cache.ImportCachedImage(defaultCache, req.BaseURL, req.Repo, req.Tag, req.Arch);
    }

    /// <summary>isRegistryDenied: HTTP 401, 403, or 404, or ErrAuthRequired.</summary>
    internal static bool IsRegistryDenied(Exception err)
    {
        if (OciErrors.Is(err, OciErrors.ErrAuthRequired))
        {
            return true;
        }
        StatusException? status = OciErrors.AsStatus(err);
        return status is { StatusCode: 401 or 403 or 404 };
    }

    /// <summary>isNetworkError: the registry was unreachable (Go: errors.As(err, *net.Error)).</summary>
    internal static bool IsNetworkError(Exception? e)
    {
        for (; e is not null; e = e.InnerException)
        {
            if (e is HttpRequestException or SocketException or TimeoutException or GoNetException)
            {
                return true;
            }
            if (e is GvxException g)
            {
                return g.Wrapped.Any(IsNetworkError);
            }
        }
        return false;
    }
}

/// <summary>A Go net.Error value (a dial or timeout failure) carried as an exception.</summary>
public sealed class GoNetException(string message, Exception? inner = null) : IOException(message, inner);
