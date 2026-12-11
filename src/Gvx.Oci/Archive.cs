// Port of pkg/oci/archive.go, load.go, save.go, and the save helpers of
// blobs.go (checkLocalBlobs, copyLocalBlob): image archives in the OCI image
// layout and docker save formats.

using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Oci;

/// <summary>LoadedImage: one image that LoadArchive registered.</summary>
public sealed record LoadedImage(string ID, string Digest, List<Reference> Names);

/// <summary>SaveTarget: one image to write and the names it carries in the archive.</summary>
public sealed record SaveTarget(Image Image, List<Reference> Names);

/// <summary>archive: an indexed tar archive on a random-access file.</summary>
internal sealed class OciArchive
{
    internal const string AnnotationImageName = "io.containerd.image.name";
    internal const string AnnotationRefName = "org.opencontainers.image.ref.name";
    internal const string ImageLayoutFile = "oci-layout";

    private readonly SafeFileHandle _ra;
    private readonly long _size;
    private readonly LayerCache _cache;
    private Dictionary<string, (long Off, long Size)> _members = [];

    private OciArchive(SafeFileHandle ra, long size, LayerCache cache)
    {
        _ra = ra;
        _size = size;
        _cache = cache;
    }

    /// <summary>A Go reader over [pos, size) of the file that tracks its position.</summary>
    private sealed class PosReader(SafeFileHandle ra, long size) : IGoReader
    {
        public long Pos;

        public int Read(Span<byte> p, out Exception? err)
        {
            err = null;
            if (Pos >= size)
            {
                err = GoIO.EOF;
                return 0;
            }
            long rest = size - Pos;
            if (p.Length > rest)
            {
                p = p[..(int)rest];
            }
            int n = RandomAccess.Read(ra, p, Pos);
            Pos += n;
            if (n == 0)
            {
                err = GoIO.EOF;
            }
            return n;
        }
    }

    /// <summary>A read-only stream over one member (Go: io.SectionReader).</summary>
    private sealed class Section(SafeFileHandle ra, long off, long n) : Stream
    {
        private long _pos;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => n;

        public override long Position { get => _pos; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            long left = n - _pos;
            if (left <= 0)
            {
                return 0;
            }
            if (buffer.Length > left)
            {
                buffer = buffer[..(int)left];
            }
            int got = RandomAccess.Read(ra, buffer, off + _pos);
            _pos += got;
            return got;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>openArchive: indexes r directly when it is an uncompressed regular file, else spools it.</summary>
    internal static (OciArchive Archive, Action Cleanup) Open(LayerCache cache, Stream r)
    {
        if (r is FileStream f && f.CanSeek)
        {
            long size;
            try
            {
                size = f.Length;
            }
            catch (IOException e)
            {
                throw new OciException("oci: stat archive: " + e.Message, e);
            }
            Span<byte> head = stackalloc byte[Decompress.MagicPeekLen];
            int n = RandomAccess.Read(f.SafeFileHandle, head, 0);
            if (Decompress.Detect(head[..n]) == Compression.None)
            {
                return (new OciArchive(f.SafeFileHandle, size, cache), static () => { });
            }
            r = new Section(f.SafeFileHandle, 0, size);
        }
        Limits limits = cache.GetLimits();
        IGoReader dec = Decompress.Open(r, limits, out IDisposable? owned);
        try
        {
            FileStream tmp;
            string tmpPath;
            try
            {
                (tmp, tmpPath) = FileOps.CreateTemp(cache.Dir);
            }
            catch (OciException e)
            {
                throw new OciException("oci: create temp archive file: " + e.Message, e);
            }
            void Cleanup()
            {
                tmp.Dispose();
                try
                {
                    File.Delete(tmpPath);
                }
                catch (IOException e)
                {
                    throw new OciException("oci: remove temp archive file: " + e.Message, e);
                }
            }
            long total = 0;
            var bounded = new BoundedReader(dec, "decompressed archive size", limits.MaxImageBytes, null);
            byte[] buf = new byte[1 << 16];
            try
            {
                while (true)
                {
                    int got = bounded.Read(buf, out Exception? err);
                    if (got > 0)
                    {
                        tmp.Write(buf, 0, got);
                        total += got;
                    }
                    if (err is not null)
                    {
                        if (ReferenceEquals(err, GoIO.EOF))
                        {
                            break;
                        }
                        throw err;
                    }
                }
                tmp.Flush();
            }
            catch (Exception e) when (e is OciException or IOException or GoError)
            {
                try
                {
                    Cleanup();
                }
                catch (OciException)
                {
                }
                throw new OciException("oci: spool archive: " + e.Message, e);
            }
            return (new OciArchive(tmp.SafeFileHandle, total, cache), Cleanup);
        }
        finally
        {
            owned?.Dispose();
        }
    }

    private void Index()
    {
        Limits limits = _cache.GetLimits();
        _members = [];
        var pr = new PosReader(_ra, _size);
        var tr = new TarReader(pr);
        long entries = 0;
        while (true)
        {
            TarHeader? hdr = tr.Next(out Exception? err);
            if (err is not null && ReferenceEquals(err, GoIO.EOF))
            {
                return;
            }
            if (err is not null)
            {
                throw new OciException("oci: read archive tar: " + err.Message, err);
            }
            if (++entries > limits.MaxArchiveEntries)
            {
                throw new LimitException("archive member count", limits.MaxArchiveEntries);
            }
            if (hdr!.Typeflag != TarHeader.TypeReg && hdr.Typeflag != TarHeader.TypeRegA)
            {
                continue;
            }
            string name = Encoding.UTF8.GetString(Compiler.CleanTarPath(hdr.Name));
            if (hdr.Size < 0 || pr.Pos + hdr.Size > _size)
            {
                throw new OciException($"oci: archive member {GoText.Quote(hdr.Name)} is truncated");
            }
            _members[name] = (pr.Pos, hdr.Size);
        }
    }

    private Stream? Reader(string name) =>
        _members.TryGetValue(name, out (long Off, long Size) m) ? new Section(_ra, m.Off, m.Size) : null;

    private byte[] ReadJSON(string name)
    {
        Stream? sr = Reader(name) ?? throw new OciException($"oci: {GoText.Quote(name)} is missing from the archive");
        return RegistryClient.ReadAllBounded(sr, "size of " + name, _cache.GetLimits().MaxJSONBytes);
    }

    private static string BlobMemberName(string d)
    {
        OciException? err = Digest.ValidateSHA256(d);
        if (err is not null)
        {
            throw err;
        }
        return "blobs/sha256/" + Digest.Encoded(d);
    }

    private static string CleanName(string name) => Encoding.UTF8.GetString(Compiler.CleanTarPath(Encoding.UTF8.GetBytes(name)));

    /// <summary>LoadArchiveTar: loads the archive image of targetArch into the cache.</summary>
    public static ResolvedImage LoadArchiveTar(Stream r, LayerCache? cache, string targetArch)
    {
        cache ??= LayerCache.Create("");
        targetArch = Pull.NormalizePullArgs("", "", "", targetArch).arch;
        (OciArchive a, Action cleanup) = Open(cache, r);
        ResolvedImage img;
        try
        {
            img = a.Load(targetArch);
        }
        catch
        {
            try
            {
                cleanup();
            }
            catch (OciException)
            {
            }
            throw;
        }
        try
        {
            cleanup();
        }
        catch (OciException)
        {
            img.Dispose();
            throw;
        }
        return img;
    }

    // readIndexManifests: the index.json bytes when it lists manifests.
    private (byte[]? Raw, List<Descriptor>? Manifests) ReadIndexManifests()
    {
        if (!_members.ContainsKey("index.json"))
        {
            return (null, null);
        }
        byte[] raw = ReadJSON("index.json");
        List<Descriptor>? manifests = null;
        try
        {
            manifests = ManifestProbe.Parse(raw, true).Manifests;
        }
        catch (OciException)
        {
            manifests = null;
        }
        if (manifests is { Count: > 0 })
        {
            return (raw, manifests);
        }
        if (_members.ContainsKey(ImageLayoutFile))
        {
            throw new OciException("oci: archive has an oci-layout marker but index.json lists no manifests");
        }
        return (null, null);
    }

    private ResolvedImage Load(string targetArch)
    {
        Index();
        (byte[]? raw, _) = ReadIndexManifests();
        if (raw is not null)
        {
            return LoadOCILayout(raw, targetArch);
        }
        if (_members.ContainsKey("manifest.json"))
        {
            return LoadDockerSave(targetArch);
        }
        return LoadRootfs(targetArch);
    }

    private ResolvedImage LoadOCILayout(byte[] indexJSON, string targetArch)
    {
        Pull.ResolvedManifest res = Pull.ResolveManifestChain(indexJSON, targetArch, d => ReadJSON(BlobMemberName(d.Digest)));
        byte[] cfgBytes = ReadJSON(BlobMemberName(res.Manifest.Config.Digest));
        if (Digest.VerifyBody(res.Manifest.Config, cfgBytes) is { } verr)
        {
            throw new OciException($"oci: config {res.Manifest.Config.Digest}: {verr.Message}", verr);
        }
        RuntimeConfig cfg = Pull.ParseImageConfig(cfgBytes, targetArch, res.Manifest.Layers?.Count ?? 0);
        List<string> digests = CompileOCILayers(res.Manifest.Layers ?? []);
        return _cache.FinishImage(targetArch, cfg, "", res.Manifest.Config.Digest, digests);
    }

    private List<string> CompileOCILayers(List<Descriptor> layers)
    {
        Limits limits = _cache.GetLimits();
        var image = new ByteBudget("decompressed image size", limits.MaxImageBytes);
        var digests = new List<string>(layers.Count);
        foreach (Descriptor l in layers)
        {
            Pull.CheckLayerDescriptor(l, limits);
            string name = BlobMemberName(l.Digest);
            string hexStr = Digest.Encoded(l.Digest);
            bool hasLayer = _cache.HasLayer(hexStr, out _);
            bool needBlob = _cache.KeepBlobs && !_cache.HasBlobWithSize(l.Digest, l.Size);
            if (!hasLayer)
            {
                Stream sr = Reader(name) ?? throw new OciException($"oci: layer blob {l.Digest} is missing from the archive");
                var spec = new LayerSpec { Key = hexStr, BlobHex = hexStr, BlobSize = l.Size, Image = image, KeepBlob = needBlob };
                try
                {
                    _cache.CompileAndStoreSpec(spec, sr);
                }
                catch (OciException e)
                {
                    throw Wrap($"oci: compile layer {l.Digest}: ", e);
                }
            }
            else if (needBlob)
            {
                Stream sr = Reader(name) ?? throw new OciException($"oci: layer blob {l.Digest} is missing from the archive");
                try
                {
                    _cache.StoreBlobFromReader(l.Digest, l.Size, sr);
                }
                catch (OciException e)
                {
                    throw Wrap($"oci: store layer blob {l.Digest}: ", e);
                }
            }
            digests.Add(hexStr);
        }
        return digests;
    }

    // fmt.Errorf("...: %w", err): keeps the wrapped error's kind for errors.Is.
    private static OciException Wrap(string prefix, OciException e) => new(prefix + e.Message, e);

    private sealed record DockerSaveEntry(string Config, List<string>? RepoTags, List<string>? Layers);

    private ResolvedImage LoadDockerSave(string targetArch)
    {
        List<DockerSaveEntry> entries = DockerSaveEntries();
        Exception? firstErr = null;
        foreach (DockerSaveEntry e in entries)
        {
            (DockerSaveImage? img, bool skip, Exception? err) = CompileDockerSaveEntry(e, targetArch);
            if (skip)
            {
                firstErr ??= err;
                continue;
            }
            return _cache.FinishImage(targetArch, img!.Cfg, "", Digest.FromBytes(img.CfgBytes), img.Digests);
        }
        if (firstErr is not null)
        {
            throw firstErr;
        }
        throw new OciException("oci: manifest.json lists no images");
    }

    private List<DockerSaveEntry> DockerSaveEntries()
    {
        byte[] raw = ReadJSON("manifest.json");
        try
        {
            return ParseDockerManifest(raw);
        }
        catch (OciException e)
        {
            throw new OciException("oci: parse manifest.json: " + e.Message, e);
        }
    }

    // json.Unmarshal into []dockerSaveEntry.
    private static List<DockerSaveEntry> ParseDockerManifest(byte[] raw)
    {
        JVal root = JVal.Parse(raw);
        var b = new JBind("[]oci.dockerSaveEntry");
        var outv = new List<DockerSaveEntry>();
        if (root.Kind == JVal.K.Null)
        {
            return outv;
        }
        if (root.Kind != JVal.K.Array)
        {
            b.TypeError(root, "", "[]oci.dockerSaveEntry");
            b.Finish();
            return outv;
        }
        for (int i = 0; i < root.Items!.Count; i++)
        {
            JVal item = root.Items[i];
            string path = "[" + i.ToString(System.Globalization.CultureInfo.InvariantCulture) + "]";
            string config = "";
            List<string>? tags = null, layers = null;
            if (item.Kind == JVal.K.Object)
            {
                JBind.Fields(item, ["Config", "RepoTags", "Layers"], (k, v) =>
                {
                    switch (k)
                    {
                        case 0: config = b.Str(v, JBind.KeyPath(path, "Config"), config); break;
                        case 1: tags = b.StrList(v, JBind.KeyPath(path, "RepoTags"), tags); break;
                        case 2: layers = b.StrList(v, JBind.KeyPath(path, "Layers"), layers); break;
                    }
                });
            }
            else if (item.Kind != JVal.K.Null)
            {
                b.TypeError(item, path, "oci.dockerSaveEntry");
            }
            outv.Add(new DockerSaveEntry(config, tags, layers));
        }
        b.Finish();
        return outv;
    }

    private sealed class DockerSaveImage
    {
        public byte[] CfgBytes = [];
        public RuntimeConfig Cfg = new();
        public List<string> Digests = [];
        public List<string> LayerDigests = [];
        public List<string> LayerMediaTypes = [];
        public List<long> LayerSizes = [];
    }

    private (string Digest, string MediaType, long Size) DockerSaveLayerDescriptor(string name, string diffID)
    {
        if (!_members.TryGetValue(name, out (long Off, long Size) member))
        {
            throw new OciException($"oci: layer {GoText.Quote(name)} is missing from the archive");
        }
        Span<byte> head = stackalloc byte[Decompress.MagicPeekLen];
        int n = RandomAccess.Read(_ra, head[..(int)Math.Min(head.Length, member.Size)], member.Off);
        string mediaType;
        switch (Decompress.Detect(head[..n]))
        {
            case Compression.None:
                return (diffID, MediaTypes.ImageLayer, member.Size);
            case Compression.Gzip:
                mediaType = MediaTypes.ImageLayerGzip;
                break;
            case Compression.Zstd:
                mediaType = MediaTypes.ImageLayerZstd;
                break;
            default:
                throw new OciException($"oci: layer {GoText.Quote(name)} uses an unsupported compression format");
        }
        var bounded = new BoundedReader(new StreamGoReader(new Section(_ra, member.Off, member.Size)), $"layer {GoText.Quote(name)} size", _cache.GetLimits().MaxBlobBytes, null);
        string sum = HashAll(bounded, e => new OciException($"oci: hash compressed layer {GoText.Quote(name)}: {e.Message}", e));
        return ("sha256:" + sum, mediaType, member.Size);
    }

    private static string HashAll(IGoReader r, Func<Exception, Exception> wrap)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[1 << 16];
        while (true)
        {
            int got = r.Read(buf, out Exception? err);
            if (got > 0)
            {
                h.AppendData(buf, 0, got);
            }
            if (err is not null)
            {
                if (ReferenceEquals(err, GoIO.EOF))
                {
                    break;
                }
                throw wrap(err);
            }
        }
        return Convert.ToHexStringLower(h.GetHashAndReset());
    }

    private void VerifyCompressedDiffID(string name, string diffID, ByteBudget image)
    {
        Stream sr = Reader(name) ?? throw new OciException($"oci: layer {GoText.Quote(name)} is missing from the archive");
        Limits limits = _cache.GetLimits();
        IGoReader dec = Decompress.Open(sr, limits, out IDisposable? owned);
        try
        {
            var bounded = new BoundedReader(dec, $"decompressed layer {GoText.Quote(name)} size", limits.MaxLayerBytes, image);
            string got = "sha256:" + HashAll(bounded, e => new OciException($"oci: verify decompressed layer {GoText.Quote(name)}: {e.Message}", e));
            if (got != diffID)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: layer {GoText.Quote(name)} diff ID is {got}, want {diffID}");
            }
        }
        finally
        {
            owned?.Dispose();
        }
    }

    private (DockerSaveImage? Img, bool Skip, Exception? Err) CompileDockerSaveEntry(DockerSaveEntry e, string targetArch)
    {
        string cfgName = CleanName(e.Config);
        byte[] cfgBytes = ReadJSON(cfgName);
        int nlayers = e.Layers?.Count ?? 0;
        ImageConfigFile parsed;
        RuntimeConfig cfg;
        try
        {
            (parsed, cfg) = Pull.ParseImageConfigFile(cfgBytes, targetArch, nlayers);
        }
        catch (OciException err)
        {
            return (null, true, err);
        }
        int ndiff = parsed.DiffIDs?.Count ?? 0;
        if (ndiff != nlayers)
        {
            throw new OciException($"oci: image config lists {ndiff} diff IDs for {nlayers} layers");
        }
        var image = new ByteBudget("decompressed image size", _cache.GetLimits().MaxImageBytes);
        var outv = new DockerSaveImage { CfgBytes = cfgBytes, Cfg = cfg };
        for (int i = 0; i < nlayers; i++)
        {
            string layer = e.Layers![i];
            string diffID = parsed.DiffIDs![i];
            if (Digest.ValidateSHA256(diffID) is { } verr)
            {
                throw verr;
            }
            string diffHex = Digest.Encoded(diffID);
            string name = CleanName(layer);
            (string blobDigest, string mediaType, long memberSize) = DockerSaveLayerDescriptor(name, diffID);
            string blobHex = Digest.Encoded(blobDigest);
            bool hasLayer = _cache.HasLayer(blobHex, out _);
            bool needBlob = _cache.KeepBlobs && !_cache.HasBlobWithSize(blobDigest, memberSize);
            if (!hasLayer)
            {
                Stream sr = Reader(name) ?? throw new OciException($"oci: layer {GoText.Quote(layer)} is missing from the archive");
                var spec = new LayerSpec { Key = blobHex, BlobHex = blobHex, BlobSize = memberSize, DiffID = diffHex, Image = image, KeepBlob = needBlob };
                try
                {
                    _cache.CompileAndStoreSpec(spec, sr);
                }
                catch (OciException ex)
                {
                    throw Wrap($"oci: compile layer {GoText.Quote(layer)}: ", ex);
                }
            }
            else if (needBlob)
            {
                if (blobDigest != diffID)
                {
                    VerifyCompressedDiffID(name, diffID, image);
                }
                Stream sr = Reader(name) ?? throw new OciException($"oci: layer {GoText.Quote(layer)} is missing from the archive");
                try
                {
                    _cache.StoreBlobFromReader(blobDigest, memberSize, sr);
                }
                catch (OciException ex)
                {
                    throw Wrap($"oci: store layer blob {GoText.Quote(layer)}: ", ex);
                }
            }
            outv.Digests.Add(blobHex);
            outv.LayerDigests.Add(blobDigest);
            outv.LayerMediaTypes.Add(mediaType);
            outv.LayerSizes.Add(memberSize);
        }
        return (outv, false, null);
    }

    private ResolvedImage LoadRootfs(string targetArch)
    {
        var image = new ByteBudget("decompressed image size", _cache.GetLimits().MaxImageBytes);
        (_, CompileStats stats) = _cache.CompileAndStoreSpec(new LayerSpec { BlobSize = -1, Image = image }, new Section(_ra, 0, _size));
        return _cache.FinishImage(targetArch, new RuntimeConfig { WorkingDir = "/" }, "", "", [stats.SHA256Hex]);
    }

    // ------------------------------------------------------------- load.go

    /// <summary>LoadArchive: registers every image of the archive under its names.</summary>
    public static List<LoadedImage> LoadArchive(Stream r, LayerCache? cache, string targetArch)
    {
        cache ??= LayerCache.Create("");
        targetArch = Pull.NormalizePullArgs("", "", "", targetArch).arch;
        (OciArchive a, Action cleanup) = Open(cache, r);
        List<LoadedImage>? images = null;
        Exception? loadErr = null;
        try
        {
            images = a.Register(targetArch);
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            loadErr = e;
        }
        try
        {
            cleanup();
        }
        catch (OciException e)
        {
            loadErr = loadErr is null ? e : new OciException(loadErr.Message + "\n" + e.Message, loadErr);
        }
        if (loadErr is not null)
        {
            throw loadErr;
        }
        return images!;
    }

    private List<LoadedImage> Register(string arch)
    {
        Index();
        (byte[]? raw, List<Descriptor>? manifests) = ReadIndexManifests();
        if (raw is not null)
        {
            return RegisterOCILayout(manifests!, arch);
        }
        if (_members.ContainsKey("manifest.json"))
        {
            return RegisterDockerSave(arch);
        }
        throw new OciException("oci: the archive is neither an OCI image layout nor a docker save archive");
    }

    private static bool IsManifestMediaType(string mt) =>
        mt is "" or MediaTypes.ImageManifest or Pull.MediaTypeDockerManifest or MediaTypes.ImageIndex or Pull.MediaTypeDockerList;

    private List<LoadedImage> RegisterOCILayout(List<Descriptor> manifests, string arch)
    {
        Dictionary<string, List<string>> configNames = DockerSaveNames();
        var outv = new List<LoadedImage>();
        var byDigest = new Dictionary<string, int>();
        Exception? firstErr = null;
        foreach (Descriptor desc in manifests)
        {
            if (!IsManifestMediaType(desc.MediaType))
            {
                continue;
            }
            byte[] body = ReadJSON(BlobMemberName(desc.Digest));
            if (Digest.VerifyBody(desc, body) is { } verr)
            {
                throw new OciException($"oci: manifest {desc.Digest}: {verr.Message}", verr);
            }
            Pull.ResolvedManifest res;
            try
            {
                res = Pull.ResolveManifestChain(body, arch, d => ReadJSON(BlobMemberName(d.Digest)));
            }
            catch (OciException e)
            {
                firstErr ??= e;
                continue;
            }
            byte[] cfgBytes = ReadJSON(BlobMemberName(res.Manifest.Config.Digest));
            if (Digest.VerifyBody(res.Manifest.Config, cfgBytes) is { } cerr)
            {
                throw new OciException($"oci: config {res.Manifest.Config.Digest}: {cerr.Message}", cerr);
            }
            try
            {
                Pull.ParseImageConfig(cfgBytes, arch, res.Manifest.Layers?.Count ?? 0);
            }
            catch (OciException e)
            {
                firstErr ??= e;
                continue;
            }
            CompileOCILayers(res.Manifest.Layers ?? []);
            string cfgDigestStr = res.Manifest.Config.Digest;
            string descDigestStr = desc.Digest;
            List<string> raw = ArchiveNames(desc.Annotations);
            if (configNames.TryGetValue(cfgDigestStr, out List<string>? more))
            {
                raw.AddRange(more);
            }
            List<Reference> names = ParseArchiveNames(raw);
            _cache.RegisterLoaded(new ImageRecord
            {
                Digest = descDigestStr,
                Architecture = arch,
                Manifests = res.Chain,
                Config = cfgBytes,
            }, names);
            if (byDigest.TryGetValue(descDigestStr, out int i))
            {
                outv[i] = outv[i] with { Names = MergeNames(outv[i].Names, names) };
                continue;
            }
            byDigest[descDigestStr] = outv.Count;
            outv.Add(new LoadedImage(cfgDigestStr, descDigestStr, names));
        }
        if (outv.Count == 0)
        {
            throw firstErr ?? new OciException("oci: index.json lists no image manifest");
        }
        return outv;
    }

    private List<LoadedImage> RegisterDockerSave(string arch)
    {
        List<DockerSaveEntry> entries = DockerSaveEntries();
        var outv = new List<LoadedImage>();
        Exception? firstErr = null;
        foreach (DockerSaveEntry e in entries)
        {
            List<Reference> names = ParseRepoTags(e.RepoTags);
            (DockerSaveImage? img, bool skip, Exception? err) = CompileDockerSaveEntry(e, arch);
            if (skip)
            {
                firstErr ??= err;
                continue;
            }
            string cfgDigest = Digest.FromBytes(img!.CfgBytes);
            var w = new GoJsonWriter();
            w.BeginObject();
            w.Key("schemaVersion").Int(2);
            w.Key("mediaType").String(MediaTypes.ImageManifest);
            w.Key("config");
            new Descriptor { MediaType = MediaTypes.ImageConfig, Digest = cfgDigest, Size = img.CfgBytes.Length }.Encode(w);
            w.Key("layers");
            if (img.LayerDigests.Count == 0)
            {
                w.Null();
            }
            else
            {
                w.BeginArray();
                for (int i = 0; i < img.LayerDigests.Count; i++)
                {
                    new Descriptor { MediaType = img.LayerMediaTypes[i], Digest = img.LayerDigests[i], Size = img.LayerSizes[i] }.Encode(w);
                }
                w.EndArray();
            }
            w.EndObject();
            byte[] body = w.ToArray();
            string dgstStr = Digest.FromBytes(body);
            _cache.RegisterLoaded(new ImageRecord
            {
                Digest = dgstStr,
                Architecture = arch,
                Manifests = [body],
                Config = img.CfgBytes,
            }, names);
            outv.Add(new LoadedImage(cfgDigest, dgstStr, names));
        }
        if (outv.Count == 0)
        {
            throw firstErr ?? new OciException("oci: manifest.json lists no images");
        }
        return outv;
    }

    private static List<string> ArchiveNames(Dictionary<string, string>? annotations)
    {
        var names = new List<string>();
        if (annotations is not null && annotations.TryGetValue(AnnotationImageName, out string? n) && n.Length != 0)
        {
            names.Add(n);
        }
        if (annotations is not null && annotations.TryGetValue(AnnotationRefName, out string? r) && r.IndexOfAny([':', '/', '@']) >= 0)
        {
            names.Add(r);
        }
        return names;
    }

    private static List<Reference> ParseArchiveNames(List<string> raw)
    {
        var refs = new List<Reference>();
        foreach (string s in raw)
        {
            Reference r;
            try
            {
                r = Reference.Parse(s);
            }
            catch (OciException)
            {
                continue;
            }
            if (r.Tag.Length == 0)
            {
                continue;
            }
            refs = MergeNames(refs, [r with { Digest = "" }]);
        }
        return refs;
    }

    private static List<Reference> ParseRepoTags(List<string>? tags)
    {
        var refs = new List<Reference>();
        foreach (string s in tags ?? [])
        {
            Reference r;
            try
            {
                r = Reference.Parse(s);
            }
            catch (OciException e)
            {
                throw new OciException("oci: invalid RepoTags entry in manifest.json: " + e.Message, e);
            }
            if (r.Tag.Length == 0)
            {
                continue;
            }
            refs = MergeNames(refs, [r with { Digest = "" }]);
        }
        return refs;
    }

    internal static List<Reference> MergeNames(List<Reference> have, List<Reference> more)
    {
        var outv = new List<Reference>(have);
        foreach (Reference m in more)
        {
            if (!outv.Contains(m))
            {
                outv.Add(m);
            }
        }
        return outv;
    }

    private Dictionary<string, List<string>> DockerSaveNames()
    {
        var names = new Dictionary<string, List<string>>();
        if (!_members.ContainsKey("manifest.json"))
        {
            return names;
        }
        List<DockerSaveEntry> entries;
        try
        {
            entries = DockerSaveEntries();
        }
        catch (OciException)
        {
            return names;
        }
        foreach (DockerSaveEntry e in entries)
        {
            byte[] cfgBytes;
            try
            {
                cfgBytes = ReadJSON(CleanName(e.Config));
            }
            catch (OciException)
            {
                continue;
            }
            string id = Digest.FromBytes(cfgBytes);
            if (!names.TryGetValue(id, out List<string>? l))
            {
                names[id] = l = [];
            }
            l.AddRange(e.RepoTags ?? []);
        }
        return names;
    }
}

public sealed partial class LayerCache
{
    /// <summary>LoadArchive (pkg/oci/load.go).</summary>
    public static List<LoadedImage> LoadArchive(Stream r, LayerCache? cache, string targetArch) => OciArchive.LoadArchive(r, cache, targetArch);

    /// <summary>LoadArchiveTar (pkg/oci/archive.go).</summary>
    public static ResolvedImage LoadArchiveTar(Stream r, LayerCache? cache, string targetArch) => OciArchive.LoadArchiveTar(r, cache, targetArch);

    /// <summary>registerLoaded: stores the record under every repository of names and tags it.</summary>
    internal void RegisterLoaded(ImageRecord rec, List<Reference> names)
    {
        rec.Source = SourceArchive;
        var order = new List<(string BaseURL, string Repository)>();
        var tags = new Dictionary<(string, string), List<string>>();
        foreach (Reference n in names)
        {
            (string, string) k = (n.BaseURL(), n.Repository);
            if (!tags.TryGetValue(k, out List<string>? l))
            {
                order.Add(k);
                tags[k] = l = [];
            }
            l.Add(n.Tag);
        }
        if (order.Count == 0)
        {
            order.Add(("", ""));
        }
        foreach ((string baseURL, string repo) in order)
        {
            rec.BaseURL = baseURL;
            rec.Repository = repo;
            StoreImageIfAbsent(rec);
            if (tags.TryGetValue((baseURL, repo), out List<string>? tl))
            {
                foreach (string tag in tl)
                {
                    StoreTag(baseURL, repo, tag, rec.Architecture, rec.Digest);
                }
            }
        }
    }

    private void StoreImageIfAbsent(ImageRecord rec)
    {
        string p = ImageRecordPath(rec.BaseURL, rec.Repository, rec.Digest, rec.Architecture);
        try
        {
            byte[] raw = FileOps.ReadFileShared(p);
            try
            {
                DecodeRecord(raw, rec.Digest, rec.Architecture);
                return;
            }
            catch (OciException)
            {
            }
        }
        catch (Exception e) when (e is IOException or OciException)
        {
            if (!OciErrors.IsNotExist(e))
            {
                throw new OciException($"oci: read image record {Path.GetFileName(p)}: {e.Message}", e);
            }
        }
        StoreImage(rec);
    }

    // ------------------------------------------------------------- save.go

    private static string SaveBlobPath(string d) => "blobs/sha256/" + Digest.Encoded(d);

    private sealed class PreparedSave
    {
        public Image Img = null!;
        public DecodedRecord Dec = null!;
        public List<Reference> Names = [];
        public string BaseURL = "";
        public string Repo = "";
    }

    /// <summary>SaveImages: writes targets as one archive that is both an OCI layout and a docker save archive.</summary>
    public void SaveImages(Stream w, HttpMessageHandler? client, List<SaveTarget> targets, CancellationToken ct = default)
    {
        List<PreparedSave> prepared = PrepareSave(targets);
        var clients = new Dictionary<string, RegistryClient>();
        try
        {
            RegistryClient ClientFor(PreparedSave p)
            {
                string key = p.BaseURL + "\0" + p.Repo;
                if (!clients.TryGetValue(key, out RegistryClient? rc))
                {
                    rc = new RegistryClient(client, p.BaseURL, p.Repo, GetLimits(), GetDNSServers());
                    clients[key] = rc;
                }
                return rc;
            }
            var tw = new GoTarWriter(w);
            var written = new HashSet<string>();
            void WriteBlob(string d, byte[] data)
            {
                if (written.Add(d))
                {
                    WriteTarFile(tw, SaveBlobPath(d), data);
                }
            }
            WriteTarFile(tw, OciArchive.ImageLayoutFile, "{\"imageLayoutVersion\":\"1.0.0\"}"u8.ToArray());
            var indexManifests = new List<Descriptor>();
            var manifestJSON = new List<(string Config, List<string>? RepoTags, List<string>? Layers)>();
            foreach (PreparedSave p in prepared)
            {
                string manifestDigest = Digest.FromBytes(p.Dec.ManifestBody);
                WriteBlob(manifestDigest, p.Dec.ManifestBody);
                WriteBlob(p.Dec.Manifest.Config.Digest, p.Dec.Config);
                string config = SaveBlobPath(p.Dec.Manifest.Config.Digest);
                List<string>? layers = null;
                List<string>? repoTags = null;
                foreach (Descriptor l in p.Dec.Manifest.Layers ?? [])
                {
                    if (!written.Contains(l.Digest))
                    {
                        if (!CopyLocalBlob(tw, l))
                        {
                            if (p.BaseURL.Length == 0)
                            {
                                throw new OciException($"oci: cached blob {l.Digest} disappeared during save: {OciErrors.ErrNoRegistrySource.Message}", OciErrors.ErrNoRegistrySource);
                            }
                            CopyRegistryBlob(tw, ClientFor(p), l, ct);
                        }
                        written.Add(l.Digest);
                    }
                    (layers ??= []).Add(SaveBlobPath(l.Digest));
                }
                string mediaType = p.Dec.Manifest.MediaType.Length == 0 ? MediaTypes.ImageManifest : p.Dec.Manifest.MediaType;
                Descriptor NewDesc() => new()
                {
                    MediaType = mediaType,
                    Digest = manifestDigest,
                    Size = p.Dec.ManifestBody.Length,
                    Platform = new Platform { OS = "linux", Architecture = p.Img.Architecture },
                };
                if (p.Names.Count == 0)
                {
                    indexManifests.Add(NewDesc());
                }
                foreach (Reference n in p.Names)
                {
                    Descriptor named = NewDesc();
                    named.Annotations = new Dictionary<string, string>
                    {
                        [OciArchive.AnnotationRefName] = n.Familiar(),
                        [OciArchive.AnnotationImageName] = n.ToString(),
                    };
                    indexManifests.Add(named);
                    (repoTags ??= []).Add(n.Familiar());
                }
                manifestJSON.Add((config, repoTags, layers));
            }
            var iw = new GoJsonWriter();
            iw.BeginObject();
            iw.Key("schemaVersion").Int(2);
            iw.Key("mediaType").String(MediaTypes.ImageIndex);
            iw.Key("manifests");
            iw.BeginArray();
            foreach (Descriptor d in indexManifests)
            {
                d.Encode(iw);
            }
            iw.EndArray();
            iw.EndObject();
            var mw = new GoJsonWriter();
            mw.BeginArray();
            foreach ((string cfg, List<string>? tags, List<string>? layers) in manifestJSON)
            {
                mw.BeginObject();
                mw.Key("Config").String(cfg);
                mw.Key("RepoTags").StrList(tags);
                mw.Key("Layers").StrList(layers);
                mw.EndObject();
            }
            mw.EndArray();
            WriteTarFile(tw, "index.json", iw.ToArray());
            WriteTarFile(tw, "manifest.json", mw.ToArray());
            try
            {
                tw.Close();
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw new OciException("oci: finish archive: " + e.Message, e);
            }
        }
        finally
        {
            foreach (RegistryClient rc in clients.Values)
            {
                rc.Dispose();
            }
        }
    }

    private List<PreparedSave> PrepareSave(List<SaveTarget> targets)
    {
        if (targets.Count == 0)
        {
            throw new OciException("oci: no image to save");
        }
        var outv = new List<PreparedSave>();
        foreach (SaveTarget t in targets)
        {
            int i = outv.FindIndex(p => p.Img.Key == t.Image.Key && p.Img.Architecture == t.Image.Architecture);
            if (i >= 0)
            {
                outv[i].Names = OciArchive.MergeNames(outv[i].Names, t.Names);
                continue;
            }
            string label = t.Image.Named ? t.Image.Name : t.Image.ID;
            DecodedRecord dec;
            bool allLocal;
            string baseURL = "", repo = "";
            try
            {
                dec = VerifyRecord(t.Image.Record);
                Limits limits = GetLimits();
                foreach (Descriptor l in dec.Manifest.Layers ?? [])
                {
                    Pull.CheckLayerDescriptor(l, limits);
                }
                allLocal = CheckLocalBlobs(dec.Manifest.Layers ?? []);
                if (!allLocal)
                {
                    (baseURL, repo) = t.Image.BlobSource();
                }
            }
            catch (OciException e)
            {
                throw new OciException($"oci: cannot save {label}: {e.Message}", e);
            }
            outv.Add(new PreparedSave { Img = t.Image, Dec = dec, Names = [.. t.Names], BaseURL = baseURL, Repo = repo });
        }
        return outv;
    }

    private static void WriteTarFile(GoTarWriter tw, string name, byte[] data)
    {
        try
        {
            tw.WriteHeader(new GoTarHeader { Name = name, Mode = 0x1A4 /* 0644 */, Size = data.Length, Typeflag = GoTarHeader.TypeReg, ModSec = 0, ModNsec = 0 });
            tw.Write(data);
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new OciException($"oci: write archive member {name}: {e.Message}", e);
        }
    }

    /// <summary>checkLocalBlobs: whether every layer blob is kept; a corrupt one throws.</summary>
    internal bool CheckLocalBlobs(List<Descriptor> layers)
    {
        bool allLocal = true;
        foreach (Descriptor l in layers)
        {
            try
            {
                OpenVerifiedBlob(l.Digest, l.Size).f.Dispose();
            }
            catch (Exception e) when (OciErrors.IsNotExist(e))
            {
                allLocal = false;
            }
        }
        return allLocal;
    }

    private bool CopyLocalBlob(GoTarWriter tw, Descriptor l)
    {
        FileStream f;
        long size;
        try
        {
            (f, size) = OpenVerifiedBlob(l.Digest, l.Size);
        }
        catch (Exception e) when (OciErrors.IsNotExist(e))
        {
            return false;
        }
        using (f)
        {
            string name = SaveBlobPath(l.Digest);
            try
            {
                tw.WriteHeader(new GoTarHeader { Name = name, Mode = 0x1A4, Size = size, Typeflag = GoTarHeader.TypeReg, ModSec = 0, ModNsec = 0 });
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw new OciException($"oci: write archive member {name}: {e.Message}", e);
            }
            using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buf = new byte[1 << 16];
            long off = 0;
            try
            {
                while (off < size)
                {
                    int n = RandomAccess.Read(f.SafeFileHandle, buf.AsSpan(0, (int)Math.Min(buf.Length, size - off)), off);
                    if (n == 0)
                    {
                        throw new IOException("EOF");
                    }
                    tw.Write(buf.AsSpan(0, n));
                    h.AppendData(buf, 0, n);
                    off += n;
                }
            }
            catch (Exception e) when (e is IOException or InvalidOperationException)
            {
                throw new OciException($"oci: copy cached blob {l.Digest}: {e.Message}", e);
            }
            string got = Convert.ToHexStringLower(h.GetHashAndReset());
            if ("sha256:" + got != l.Digest)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: cached blob {l.Digest} has sha256 {got}");
            }
            return true;
        }
    }

    private static void CopyRegistryBlob(GoTarWriter tw, RegistryClient rc, Descriptor l, CancellationToken ct)
    {
        if (Digest.ValidateSHA256(l.Digest) is { } verr)
        {
            throw verr;
        }
        using Stream body = rc.OpenBlob(l.Digest, ct);
        string name = SaveBlobPath(l.Digest);
        try
        {
            tw.WriteHeader(new GoTarHeader { Name = name, Mode = 0x1A4, Size = l.Size, Typeflag = GoTarHeader.TypeReg, ModSec = 0, ModNsec = 0 });
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new OciException($"oci: write archive member {name}: {e.Message}", e);
        }
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[1 << 16];
        long left = l.Size;
        try
        {
            while (left > 0)
            {
                int n = body.Read(buf, 0, (int)Math.Min(buf.Length, left));
                if (n == 0)
                {
                    throw new DigestMismatchException($"oci: content digest mismatch: blob {l.Digest} is shorter than the {l.Size} bytes of its descriptor");
                }
                tw.Write(buf.AsSpan(0, n));
                h.AppendData(buf, 0, n);
                left -= n;
            }
        }
        catch (Exception e) when (e is IOException or InvalidOperationException)
        {
            throw new OciException($"oci: copy blob {l.Digest}: {e.Message}", e);
        }
        if (body.Read(buf, 0, 1) > 0)
        {
            throw new DigestMismatchException($"oci: content digest mismatch: blob {l.Digest} is longer than the {l.Size} bytes of its descriptor");
        }
        string got = Convert.ToHexStringLower(h.GetHashAndReset());
        if ("sha256:" + got != l.Digest)
        {
            throw new DigestMismatchException($"oci: content digest mismatch: blob sha256 is {got}, want {Digest.Encoded(l.Digest)}");
        }
    }
}
