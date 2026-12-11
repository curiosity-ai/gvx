// Port of pkg/oci/cache.go and pkg/oci/blobs.go.

using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Gvx.Time;
using SyncLock = System.Threading.Lock;

namespace Gvx.Oci;

/// <summary>CacheOptions configures a LayerCache. Zero fields select the defaults.</summary>
public sealed record CacheOptions
{
    /// <summary>The EROFS block size of the cached layers.</summary>
    public int BlockSize { get; init; }

    /// <summary>Retain original layer blobs under blobs/sha256/&lt;hex&gt;.</summary>
    public bool KeepBlobs { get; init; }

    /// <summary>Disable the file-identity fast path and hash each layer once per instance.</summary>
    public bool AlwaysVerify { get; init; }

    /// <summary>Parsing and decompression caps. Zero selects Limits.Default().</summary>
    public Limits Limits { get; init; }

    /// <summary>Custom DNS resolvers for registry requests.</summary>
    public IReadOnlyList<IPEndPoint>? DNSServers { get; init; }
}

/// <summary>imageRecord: the on-disk form of a resolved image.</summary>
internal sealed class ImageRecord
{
    public long Version;
    public string BaseURL = "";
    public string Repository = "";
    public string Digest = "";
    public string Architecture = "";
    public string Format = "";
    public List<byte[]>? Manifests;
    public byte[]? Config;
    public string Source = "";
    public string OriginBaseURL = "";
    public string OriginRepository = "";

    public ImageRecord Clone()
    {
        var r = (ImageRecord)MemberwiseClone();
        r.Manifests = Manifests is null ? null : [.. Manifests];
        return r;
    }

    public byte[] Marshal()
    {
        var w = new GoJsonWriter();
        w.BeginObject();
        w.Key("version").Int(Version);
        w.Key("baseURL").String(BaseURL);
        w.Key("repository").String(Repository);
        w.Key("digest").String(Digest);
        w.Key("architecture").String(Architecture);
        w.Key("format").String(Format);
        w.Key("manifests");
        if (Manifests is null)
        {
            w.Null();
        }
        else
        {
            w.BeginArray();
            foreach (byte[] m in Manifests)
            {
                w.Bytes(m);
            }
            w.EndArray();
        }
        w.Key("config").Bytes(Config);
        if (Source != "")
        {
            w.Key("source").String(Source);
        }
        if (OriginBaseURL != "")
        {
            w.Key("originBaseURL").String(OriginBaseURL);
        }
        if (OriginRepository != "")
        {
            w.Key("originRepository").String(OriginRepository);
        }
        w.EndObject();
        return w.ToArray();
    }

    private static readonly string[] Names = ["version", "baseURL", "repository", "digest", "architecture", "format", "manifests", "config", "source", "originBaseURL", "originRepository"];

    /// <summary>json.Unmarshal into imageRecord. Throws GoJsonException.</summary>
    public static ImageRecord Parse(byte[] raw)
    {
        JVal v = JVal.Parse(raw);
        var b = new JBind("imageRecord");
        var r = new ImageRecord();
        if (v.Kind == JVal.K.Object)
        {
            JBind.Fields(v, Names, (i, f) =>
            {
                string p = Names[i];
                switch (i)
                {
                    case 0: r.Version = b.Int(f, p, r.Version, "int"); break;
                    case 1: r.BaseURL = b.Str(f, p, r.BaseURL); break;
                    case 2: r.Repository = b.Str(f, p, r.Repository); break;
                    case 3: r.Digest = b.Str(f, p, r.Digest); break;
                    case 4: r.Architecture = b.Str(f, p, r.Architecture); break;
                    case 5: r.Format = b.Str(f, p, r.Format); break;
                    case 6:
                        if (f.Kind == JVal.K.Null)
                        {
                            r.Manifests = null;
                        }
                        else if (f.Kind != JVal.K.Array)
                        {
                            b.TypeError(f, p, "[][]uint8");
                        }
                        else
                        {
                            r.Manifests = [];
                            foreach (JVal item in f.Items!)
                            {
                                r.Manifests.Add(b.Bytes(item, p, []) ?? []);
                            }
                        }
                        break;
                    case 7: r.Config = b.Bytes(f, p, r.Config); break;
                    case 8: r.Source = b.Str(f, p, r.Source); break;
                    case 9: r.OriginBaseURL = b.Str(f, p, r.OriginBaseURL); break;
                    default: r.OriginRepository = b.Str(f, p, r.OriginRepository); break;
                }
            });
        }
        else if (v.Kind != JVal.K.Null)
        {
            b.TypeError(v, "", "oci.imageRecord");
        }
        b.Finish();
        return r;
    }
}

/// <summary>tagRecord maps a tag, or a digest reference, to a manifest digest.</summary>
internal sealed class TagRecord
{
    public string Digest = "";
    public long Version;
    public string BaseURL = "";
    public string Repository = "";
    public string Architecture = "";
    public string Tag = "";

    public byte[] Marshal()
    {
        var w = new GoJsonWriter();
        w.BeginObject();
        w.Key("digest").String(Digest);
        if (Version != 0)
        {
            w.Key("version").Int(Version);
        }
        if (BaseURL != "")
        {
            w.Key("baseURL").String(BaseURL);
        }
        if (Repository != "")
        {
            w.Key("repository").String(Repository);
        }
        if (Architecture != "")
        {
            w.Key("architecture").String(Architecture);
        }
        if (Tag != "")
        {
            w.Key("tag").String(Tag);
        }
        w.EndObject();
        return w.ToArray();
    }

    private static readonly string[] Names = ["digest", "version", "baseURL", "repository", "architecture", "tag"];

    public static TagRecord Parse(byte[] raw)
    {
        JVal v = JVal.Parse(raw);
        var b = new JBind("tagRecord");
        var r = new TagRecord();
        if (v.Kind == JVal.K.Object)
        {
            JBind.Fields(v, Names, (i, f) =>
            {
                string p = Names[i];
                switch (i)
                {
                    case 0: r.Digest = b.Str(f, p, r.Digest); break;
                    case 1: r.Version = b.Int(f, p, r.Version, "int"); break;
                    case 2: r.BaseURL = b.Str(f, p, r.BaseURL); break;
                    case 3: r.Repository = b.Str(f, p, r.Repository); break;
                    case 4: r.Architecture = b.Str(f, p, r.Architecture); break;
                    default: r.Tag = b.Str(f, p, r.Tag); break;
                }
            });
        }
        else if (v.Kind != JVal.K.Null)
        {
            b.TypeError(v, "", "oci.tagRecord");
        }
        b.Finish();
        return r;
    }

    /// <summary>named: whether the record carries the names of its reference.</summary>
    public bool Named => Version >= LayerCache.TagRecordVersion && Repository != "" && Tag != "" && global::Gvx.Oci.Digest.IsDigestRef(Digest);
}

/// <summary>layerSpec: what a layer stream must satisfy and how to name its image.</summary>
internal sealed class LayerSpec
{
    public string Key = "";
    public string BlobHex = "";
    public long BlobSize = -1;
    public string DiffID = "";
    public bool KeepBlob;
    public ByteBudget? Image;
}

/// <summary>hashingReader: hashes, counts, and optionally tees the bytes that pass through it.</summary>
internal sealed class HashingGoReader(IGoReader r, Stream? tee) : IGoReader, IDisposable
{
    private readonly IncrementalHash _h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
    public long N;

    public int Read(Span<byte> p, out Exception? err)
    {
        int n = r.Read(p, out err);
        if (n > 0)
        {
            _h.AppendData(p[..n]);
            N += n;
            if (tee is not null)
            {
                try
                {
                    tee.Write(p[..n]);
                }
                catch (IOException e)
                {
                    err = e;
                }
            }
        }
        return n;
    }

    public string HexDigest() => Convert.ToHexStringLower(_h.GetHashAndReset());

    public void Dispose() => _h.Dispose();
}

/// <summary>verifiedLayer: a layer or blob that passed integrity verification in this instance.</summary>
internal readonly record struct VerifiedLayer(long Size, DateTime ModTime, string IdToken);

/// <summary>
/// LayerCache stores compiled layer images in a host cache directory. It is
/// safe for concurrent use.
/// </summary>
public sealed partial class LayerCache
{
    internal const string CompilerVersion = "gvx-erofs-v3";
    internal const string ImagePrefix = "image-";
    internal const string TagPrefix = "tag-";
    internal const string CacheJSONSuffix = ".json";
    private const int MaxVerifiedCacheEntries = 4096;
    internal const int ImageRecordVersion = 2;
    internal const string SourceArchive = "archive";
    internal const int TagRecordVersion = 2;
    private const string BlobsSubdir = "blobs";
    private const string Sha256Subdir = "sha256";

    private readonly string _dir;
    private readonly int _blockSize;
    private readonly bool _alwaysVerify;
    private readonly SyncLock _mu = new();
    private Limits _limits;
    private bool _keepBlobs;
    private List<IPEndPoint> _dnsServers;
    private readonly Dictionary<string, VerifiedLayer> _verified = new(StringComparer.Ordinal);
    private readonly Dictionary<string, VerifiedLayer> _verifiedBlobs = new(StringComparer.Ordinal);

    private LayerCache(string dir, int blockSize, bool alwaysVerify, Limits limits, bool keepBlobs, List<IPEndPoint> dns)
    {
        _dir = dir;
        _blockSize = blockSize;
        _alwaysVerify = alwaysVerify;
        _limits = limits;
        _keepBlobs = keepBlobs;
        _dnsServers = dns;
    }

    /// <summary>DefaultCacheDir: the platform-native layer cache directory.</summary>
    public static string DefaultCacheDir() =>
        DefaultCacheDirFor(Pull.HostOS, Environment.GetEnvironmentVariable, UserCacheDir);

    /// <summary>defaultCacheDirFor: DefaultCacheDir for goos.</summary>
    internal static string DefaultCacheDirFor(string goos, Func<string, string?> getenv, Func<string> userCacheDir) =>
        DefaultCacheDirFor(goos, getenv, userCacheDir, JoinFor);

    /// <summary>
    /// defaultCacheDirFor with filepath.Join given: goldens recorded on Linux
    /// pass the Unix join, which the Go oracle's filepath used.
    /// </summary>
    internal static string DefaultCacheDirFor(string goos, Func<string, string?> getenv, Func<string> userCacheDir, Func<string[], string> join)
    {
        if (goos == "windows")
        {
            string local = getenv("LOCALAPPDATA") ?? "";
            if (local == "")
            {
                throw new OciException("oci: %LOCALAPPDATA% is not set, so the layer cache directory is unknown");
            }
            return join([local, "gvx", "cache", "layers"]);
        }
        string bas;
        try
        {
            bas = userCacheDir();
        }
        catch (OciException e)
        {
            throw new OciException("oci: locate the user cache directory: " + e.Message, e);
        }
        return join([bas, "gvx", "layers"]);
    }

    /// <summary>filepath.Join of the host, whatever goos the caller names.</summary>
    private static string JoinFor(string[] parts)
    {
        return OperatingSystem.IsWindows() ? GoPathWindows.Join(parts) : GoPath.Join(parts);
    }

    /// <summary>os.UserCacheDir.</summary>
    internal static string UserCacheDir()
    {
        if (OperatingSystem.IsWindows())
        {
            string d = Environment.GetEnvironmentVariable("LocalAppData") ?? "";
            return d != "" ? d : throw new OciException("%LocalAppData% is not defined");
        }
        if (OperatingSystem.IsMacOS())
        {
            string home = Environment.GetEnvironmentVariable("HOME") ?? "";
            return home != "" ? home + "/Library/Caches" : throw new OciException("$HOME is not defined");
        }
        string xdg = Environment.GetEnvironmentVariable("XDG_CACHE_HOME") ?? "";
        if (xdg == "")
        {
            string home = Environment.GetEnvironmentVariable("HOME") ?? "";
            if (home == "")
            {
                throw new OciException("neither $XDG_CACHE_HOME nor $HOME are defined");
            }
            return home + "/.cache";
        }
        if (!xdg.StartsWith('/'))
        {
            throw new OciException("path in $XDG_CACHE_HOME is relative");
        }
        return xdg;
    }

    /// <summary>NewLayerCache: creates or opens a cache at dir (DefaultCacheDir when empty).</summary>
    public static LayerCache Create(string dir) => Create(dir, new CacheOptions());

    /// <summary>NewLayerCacheWithOptions.</summary>
    public static LayerCache Create(string dir, CacheOptions opts)
    {
        int bs = Oci.ResolveBlockSize(opts.BlockSize);
        Limits limits = Limits.Default();
        if (opts.Limits != default)
        {
            opts.Limits.Validate();
            limits = opts.Limits;
        }
        if (dir.Trim(Reference.GoSpace) == "")
        {
            dir = DefaultCacheDir();
        }
        try
        {
            FileOps.MkdirAll(dir, 0x1ED /* 0755 */);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: create layer cache dir {GoText.Quote(dir)}: {e.Message}", e);
        }
        return new LayerCache(dir, bs, opts.AlwaysVerify, limits, opts.KeepBlobs, opts.DNSServers is null ? [] : [.. opts.DNSServers]);
    }

    /// <summary>KeepBlobs: whether the cache retains original layer blobs.</summary>
    public bool KeepBlobs
    {
        get
        {
            lock (_mu)
            {
                return _keepBlobs;
            }
        }
        set
        {
            lock (_mu)
            {
                _keepBlobs = value;
            }
        }
    }

    /// <summary>AlwaysVerify.</summary>
    public bool AlwaysVerify => _alwaysVerify;

    /// <summary>BlockSize: the EROFS block size of the layers.</summary>
    public int BlockSize => _blockSize;

    /// <summary>Dir: the backing directory.</summary>
    public string Dir => _dir;

    internal string Format() => CompilerVersion + "-b" + _blockSize.ToString(System.Globalization.CultureInfo.InvariantCulture);

    internal string LayerSuffix() => "." + Format() + ".erofs";

    internal string SumSuffix() => LayerSuffix() + ".sum";

    internal string IdSuffix() => LayerSuffix() + ".id";

    /// <summary>SetLimits: replaces the size budgets.</summary>
    public void SetLimits(Limits l)
    {
        l.Validate();
        lock (_mu)
        {
            _limits = l;
        }
    }

    internal Limits GetLimits()
    {
        lock (_mu)
        {
            return _limits;
        }
    }

    /// <summary>SetDNSServers: resolvers for registry requests; empty selects the host's.</summary>
    public void SetDNSServers(IReadOnlyList<IPEndPoint> servers)
    {
        lock (_mu)
        {
            _dnsServers = [.. servers];
        }
    }

    internal List<IPEndPoint> GetDNSServers()
    {
        lock (_mu)
        {
            return [.. _dnsServers];
        }
    }

    /// <summary>LayerPath: the host path of a cached layer.</summary>
    public string LayerPath(string dgst)
    {
        string hex = NormalizeDigestHex(dgst);
        if (hex == "")
        {
            throw new OciException($"oci: invalid layer digest {GoText.Quote(dgst)}");
        }
        return Path.Join(_dir, hex + LayerSuffix());
    }

    private string SumPath(string hex) => Path.Join(_dir, hex + SumSuffix());

    private string IdPath(string hex) => Path.Join(_dir, hex + IdSuffix());

    /// <summary>HasLayer: whether the compiled layer exists and matches its integrity record.</summary>
    public bool HasLayer(string dgst, out string path)
    {
        path = "";
        string hex = NormalizeDigestHex(dgst);
        if (hex == "")
        {
            return false;
        }
        try
        {
            OpenVerifiedLayer(hex).Dispose();
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            return false;
        }
        path = Path.Join(_dir, hex + LayerSuffix());
        return true;
    }

    /// <summary>openVerifiedLayer: opens a cached layer and verifies it against its integrity record.</summary>
    internal FileStream OpenVerifiedLayer(string hex)
    {
        string p = Path.Join(_dir, hex + LayerSuffix());
        FileStream f;
        try
        {
            f = FileOps.OpenShared(p);
        }
        catch (IOException e)
        {
            ForgetVerified(hex);
            throw new OciException($"oci: open cached EROFS layer {GoText.Quote(p)}: {e.Message}", e);
        }
        try
        {
            FileStat info = FileOps.Stat(f);
            if (!info.IsRegular || info.Size < _blockSize)
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: {GoText.Quote(p)} is not a layer image", OciErrors.ErrCacheCorrupt);
            }
            bool hasID = FileOps.FileIdentity(f, out FileId id);
            GoTime now = GoTime.Now();
            VerifiedLayer v;
            bool ok;
            lock (_mu)
            {
                ok = _verified.TryGetValue(hex, out v);
            }
            if (ok && v.Size == info.Size)
            {
                if (hasID && v.IdToken != "")
                {
                    if (v.IdToken == id.Token && id.TrustableAt(now))
                    {
                        return f;
                    }
                }
                else if (!hasID && v.IdToken == "" && v.ModTime == info.ModTime)
                {
                    return f;
                }
            }
            byte[] record;
            try
            {
                record = FileOps.ReadFileShared(SumPath(hex));
            }
            catch (IOException e)
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: read integrity record of {GoText.Quote(p)}: {e.Message}", OciErrors.ErrCacheCorrupt, e);
            }
            long wantSize;
            string wantSum;
            try
            {
                (wantSize, wantSum) = ParseSumRecord(record);
            }
            catch (OciException e)
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: {GoText.Quote(p)}: {e.Message}", OciErrors.ErrCacheCorrupt, e);
            }
            if (wantSize != info.Size)
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: {GoText.Quote(p)} has {info.Size} bytes, want {wantSize}", OciErrors.ErrCacheCorrupt);
            }
            if (!_alwaysVerify && hasID && id.TrustableAt(now))
            {
                try
                {
                    byte[] idRaw = FileOps.ReadFileShared(IdPath(hex));
                    if (TryParseIDRecord(idRaw, out long idSize, out string idSum, out string idToken) &&
                        idSize == wantSize && idSum == wantSum && idToken == id.Token)
                    {
                        RecordVerified(hex, info.Size, info.ModTime, id);
                        return f;
                    }
                }
                catch (IOException)
                {
                }
            }
            Span<byte> sum = stackalloc byte[32];
            try
            {
                HashFile(f, info.Size, sum);
            }
            catch (IOException e)
            {
                throw new OciException($"oci: hash cached EROFS layer {GoText.Quote(p)}: {e.Message}", e);
            }
            if (!SumEqualsHex(sum, wantSum))
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: {GoText.Quote(p)} has sha256 {Convert.ToHexStringLower(sum)}, want {wantSum}", OciErrors.ErrCacheCorrupt);
            }
            RecordVerified(hex, info.Size, info.ModTime, id);
            if (hasID)
            {
                WriteIDBestEffort(hex, info.Size, wantSum, id);
            }
            return f;
        }
        catch
        {
            f.Dispose();
            ForgetVerified(hex);
            throw;
        }
    }

    [ThreadStatic]
    private static IncrementalHash? t_hash;

    /// <summary>The lowercase hex SHA-256 of the first size bytes of f, read with positional reads.</summary>
    internal static string HashFile(FileStream f, long size)
    {
        Span<byte> sum = stackalloc byte[32];
        HashFile(f, size, sum);
        return Convert.ToHexStringLower(sum);
    }

    /// <summary>
    /// Writes the SHA-256 of the first size bytes of f to sum. It allocates
    /// nothing: the hash state is per thread and the buffer is pooled.
    /// </summary>
    internal static void HashFile(FileStream f, long size, Span<byte> sum)
    {
        IncrementalHash h = t_hash ??= IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = ArrayPool<byte>.Shared.Rent(128 << 10);
        try
        {
            long off = 0;
            while (off < size)
            {
                int want = (int)Math.Min(buf.Length, size - off);
                int n = RandomAccess.Read(f.SafeFileHandle, buf.AsSpan(0, want), off);
                if (n == 0)
                {
                    throw new IOException("unexpected EOF");
                }
                h.AppendData(buf, 0, n);
                off += n;
            }
            h.GetHashAndReset(sum);
        }
        catch
        {
            h.GetHashAndReset(sum);
            throw;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>Reports whether sum is the 32-byte value of the lowercase hex string hex.</summary>
    internal static bool SumEqualsHex(ReadOnlySpan<byte> sum, ReadOnlySpan<char> hex)
    {
        if (hex.Length != sum.Length * 2)
        {
            return false;
        }
        const string digits = "0123456789abcdef";
        for (int i = 0; i < sum.Length; i++)
        {
            if (hex[2 * i] != digits[sum[i] >> 4] || hex[(2 * i) + 1] != digits[sum[i] & 15])
            {
                return false;
            }
        }
        return true;
    }

    internal byte[] FormatSumRecord(long size, string sum) => Encoding.UTF8.GetBytes(Format() + " " + size.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + sum + "\n");

    private static string[] Fields(byte[] raw) =>
        Encoding.UTF8.GetString(raw).Split([' ', '\t', '\n', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries);

    internal (long size, string sum) ParseSumRecord(byte[] raw)
    {
        string[] f = Fields(raw);
        if (f.Length != 3 || f[0] != Format())
        {
            throw new OciException($"integrity record is not in format {Format()}");
        }
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(f[1]), 10, 64, out long size, out _) || size < 0)
        {
            throw new OciException("integrity record has an invalid size");
        }
        if (!Digest.IsSHA256Hex(f[2]))
        {
            throw new OciException("integrity record has an invalid digest");
        }
        return (size, f[2]);
    }

    internal byte[] FormatIDRecord(long size, string sum, string token) =>
        Encoding.UTF8.GetBytes(Format() + " " + size.ToString(System.Globalization.CultureInfo.InvariantCulture) + " " + sum + " " + token + "\n");

    internal bool TryParseIDRecord(byte[] raw, out long size, out string sum, out string token)
    {
        size = 0;
        sum = token = "";
        string[] f = Fields(raw);
        if (f.Length != 4 || f[0] != Format())
        {
            return false;
        }
        if (!GoText.TryParseInt(Encoding.UTF8.GetBytes(f[1]), 10, 64, out size, out _) || size < 0 || !Digest.IsSHA256Hex(f[2]) || f[3] == "")
        {
            return false;
        }
        sum = f[2];
        token = f[3];
        return true;
    }

    private void WriteIDBestEffort(string hex, long size, string sum, FileId id)
    {
        if (id.Token == "")
        {
            return;
        }
        try
        {
            FileOps.WriteFileAtomic(_dir, hex + IdSuffix(), FormatIDRecord(size, sum, id.Token));
        }
        catch (OciException)
        {
        }
    }

    /// <summary>
    /// CompileAndStore compiles a raw, gzip, or zstd layer stream into the
    /// cache. A non-empty digest is the sha256 of the stream bytes; an empty
    /// one names the image by the sha256 of the compiled image.
    /// </summary>
    public (string path, CompileStats stats) CompileAndStore(string dgst, Stream tarStream)
    {
        string hex = "";
        if (dgst.Trim(Reference.GoSpace) != "")
        {
            hex = NormalizeDigestHex(dgst);
            if (hex == "")
            {
                throw new OciException($"oci: invalid layer digest {GoText.Quote(dgst)}");
            }
        }
        return CompileAndStoreSpec(new LayerSpec { Key = hex, BlobHex = hex, BlobSize = -1 }, tarStream);
    }

    /// <summary>compileAndStore: compiles src into the cache and verifies it against spec.</summary>
    internal (string path, CompileStats stats) CompileAndStoreSpec(LayerSpec spec, Stream src)
    {
        string hexKey = spec.Key;
        FileStream? tmp;
        string tmpPath;
        try
        {
            (tmp, tmpPath) = FileOps.CreateTemp(_dir);
        }
        catch (IOException e)
        {
            throw new OciException("oci: create temp layer file: " + e.Message, e);
        }
        bool committed = false;
        FileStream? blobTmp = null;
        string blobTmpPath = "";
        bool blobCommitted = false;
        try
        {
            if (spec.KeepBlob)
            {
                string blobDir = BlobsDir();
                try
                {
                    FileOps.MkdirAll(blobDir, 0x1ED);
                }
                catch (IOException e)
                {
                    throw new OciException($"oci: create blob cache dir {GoText.Quote(blobDir)}: {e.Message}", e);
                }
                try
                {
                    (blobTmp, blobTmpPath) = FileOps.CreateTemp(blobDir);
                }
                catch (IOException e)
                {
                    throw new OciException("oci: create temp blob file: " + e.Message, e);
                }
            }
            Limits limits = GetLimits();
            using var input = new HashingGoReader(new BoundedReader(new StreamGoReader(src), "compressed layer size", limits.MaxBlobBytes, null), blobTmp);
            CompileStats stats = Oci.CompileLayer(input, new FileImageFile(tmp.SafeFileHandle), limits, _blockSize, spec.Image, spec.DiffID == "" ? null : spec.DiffID);
            Exception? derr = Drain(input);
            if (derr is not null)
            {
                throw new OciException("oci: read layer trailer: " + derr.Message, derr);
            }
            if (spec.BlobSize >= 0 && input.N != spec.BlobSize)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: layer has {input.N} bytes, descriptor says {spec.BlobSize}");
            }
            string gotBlobHex = input.HexDigest();
            if (spec.BlobHex != "" && gotBlobHex != spec.BlobHex)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: layer sha256 is {gotBlobHex}, want {spec.BlobHex}");
            }
            if (hexKey == "")
            {
                hexKey = stats.SHA256Hex;
            }
            if (blobTmp is not null)
            {
                FileStat blobInfo;
                try
                {
                    FileOps.Sync(blobTmp);
                    blobInfo = FileOps.Stat(blobTmp);
                }
                catch (IOException e)
                {
                    throw new OciException("oci: sync blob file: " + e.Message, e);
                }
                blobTmp.Dispose();
                PublishBlobFile(blobTmpPath, gotBlobHex, blobInfo, ref blobCommitted);
            }
            FileStat info;
            try
            {
                FileOps.Sync(tmp);
                info = FileOps.Stat(tmp);
            }
            catch (IOException e)
            {
                throw new OciException("oci: sync layer file: " + e.Message, e);
            }
            string target = PublishCompiledLayer(ref tmp, tmpPath, hexKey, info, stats.TotalBytes, stats.SHA256Hex, ref committed);
            return (target, stats);
        }
        finally
        {
            tmp?.Dispose();
            if (!committed)
            {
                FileOps.RemoveQuiet(tmpPath);
            }
            if (blobTmp is not null && !blobCommitted)
            {
                blobTmp.Dispose();
                FileOps.RemoveQuiet(blobTmpPath);
            }
        }
    }

    private static Exception? Drain(IGoReader r)
    {
        byte[] buf = ArrayPool<byte>.Shared.Rent(32 << 10);
        try
        {
            while (true)
            {
                r.Read(buf, out Exception? err);
                if (err is not null)
                {
                    return ReferenceEquals(err, GoIO.EOF) ? null : err;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    /// <summary>
    /// publishCompiledLayer: publishes tmpPath at the cache path for hexKey
    /// without replacing an already-valid layer, then stamps the identity record.
    /// </summary>
    private string PublishCompiledLayer(ref FileStream? tmp, string tmpPath, string hexKey, FileStat tmpInfo, long wantSize, string wantSum, ref bool committed)
    {
        string target = Path.Join(_dir, hexKey + LayerSuffix());
        if (VerifyLayerOnDisk(hexKey, wantSize, wantSum, out FileStat existing, out FileId existingID))
        {
            RecordVerified(hexKey, existing.Size, existing.ModTime, existingID);
            WriteIDBestEffort(hexKey, existing.Size, wantSum, existingID);
            return target;
        }
        bool preHasID = FileOps.FileIdentity(tmp!, out FileId preID);
        if (!FileOps.PublishViaOpenTempHandle)
        {
            tmp!.Dispose();
            tmp = null;
        }
        FileOps.WriteFileAtomic(_dir, hexKey + SumSuffix(), FormatSumRecord(wantSize, wantSum));

        if (FileOps.Link(tmpPath, target))
        {
            FileOps.RemoveQuiet(tmpPath);
            committed = true;
            return FinishPublished(ref tmp, target, hexKey, tmpInfo, wantSize, wantSum, preID, preHasID);
        }
        if (VerifyLayerOnDisk(hexKey, wantSize, wantSum, out existing, out existingID))
        {
            RecordVerified(hexKey, existing.Size, existing.ModTime, existingID);
            WriteIDBestEffort(hexKey, existing.Size, wantSum, existingID);
            return target;
        }
        try
        {
            FileOps.ReplaceFile(tmpPath, target);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: rename cached layer {GoText.Quote(target)}: {e.Message}", e);
        }
        committed = true;
        return FinishPublished(ref tmp, target, hexKey, tmpInfo, wantSize, wantSum, preID, preHasID);
    }

    private string FinishPublished(ref FileStream? tmp, string target, string hexKey, FileStat tmpInfo, long wantSize, string wantSum, FileId preID, bool preHasID)
    {
        if (FileOps.PublishViaOpenTempHandle)
        {
            FileStream f = tmp!;
            tmp = null;
            FileStat? postInfo = null;
            try
            {
                postInfo = FileOps.Stat(f);
            }
            catch (IOException)
            {
            }
            bool postOK = FileOps.FileIdentity(f, out FileId postID);
            f.Dispose();
            if (postInfo is { IsRegular: true } pi && pi.Size == wantSize)
            {
                if (postOK)
                {
                    if (preHasID && postID.HandleKey == preID.HandleKey && postID.WriteStamp == preID.WriteStamp)
                    {
                        RecordVerified(hexKey, pi.Size, pi.ModTime, postID);
                        WriteIDBestEffort(hexKey, pi.Size, wantSum, postID);
                    }
                }
                else if (!preHasID && pi.ModTime == tmpInfo.ModTime)
                {
                    RecordVerified(hexKey, pi.Size, pi.ModTime, default);
                }
            }
            return target;
        }
        StampPublishedTarget(target, hexKey, wantSize, wantSum, preID, preHasID);
        return target;
    }

    private void StampPublishedTarget(string target, string hexKey, long wantSize, string wantSum, FileId preID, bool preHasID)
    {
        if (!preHasID)
        {
            return;
        }
        FileStream f;
        try
        {
            f = FileOps.OpenShared(target);
        }
        catch (IOException)
        {
            return;
        }
        FileStat post;
        bool postOK;
        FileId postID;
        using (f)
        {
            post = FileOps.Stat(f);
            postOK = FileOps.FileIdentity(f, out postID);
        }
        if (!postOK || !post.IsRegular || post.Size != wantSize || postID.HandleKey != preID.HandleKey || postID.WriteStamp != preID.WriteStamp)
        {
            return;
        }
        RecordVerified(hexKey, post.Size, post.ModTime, postID);
        WriteIDBestEffort(hexKey, post.Size, wantSum, postID);
    }

    private void RecordVerified(string hexKey, long size, DateTime modTime, FileId id)
    {
        lock (_mu)
        {
            if (_verified.Count >= MaxVerifiedCacheEntries)
            {
                _verified.Clear();
            }
            _verified[hexKey] = new VerifiedLayer(size, modTime, id.Token ?? "");
        }
    }

    private void ForgetVerified(string hexKey)
    {
        lock (_mu)
        {
            _verified.Remove(hexKey);
        }
    }

    /// <summary>verifyLayerOnDisk: whether the layer and record for hexKey already exist and match.</summary>
    private bool VerifyLayerOnDisk(string hexKey, long wantSize, string wantSum, out FileStat info, out FileId id)
    {
        info = default;
        id = default;
        try
        {
            (long recSize, string recSum) = ParseSumRecord(FileOps.ReadFileShared(SumPath(hexKey)));
            if (recSize != wantSize || recSum != wantSum)
            {
                return false;
            }
            using FileStream f = FileOps.OpenShared(Path.Join(_dir, hexKey + LayerSuffix()));
            info = FileOps.Stat(f);
            if (!info.IsRegular || info.Size != wantSize)
            {
                return false;
            }
            FileOps.FileIdentity(f, out id);
            Span<byte> sum = stackalloc byte[32];
            HashFile(f, info.Size, sum);
            return SumEqualsHex(sum, wantSum);
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            return false;
        }
    }

    /// <summary>OpenLayerHandles: opens verified read-only handles for the layers.</summary>
    public List<FileStream> OpenLayerHandles(IReadOnlyList<string> digests)
    {
        var files = new List<FileStream>(digests.Count);
        foreach (string d in digests)
        {
            string hex = NormalizeDigestHex(d);
            if (hex == "")
            {
                CloseLayerFiles(files);
                throw new OciException($"oci: invalid layer digest {GoText.Quote(d)}");
            }
            try
            {
                files.Add(OpenVerifiedLayer(hex));
            }
            catch
            {
                CloseLayerFiles(files);
                throw;
            }
        }
        return files;
    }

    internal static string NormalizeDigestHex(string s)
    {
        s = s.Trim(Reference.GoSpace);
        if (s.StartsWith("sha256:", StringComparison.Ordinal))
        {
            s = s[7..];
        }
        s = s.ToLowerInvariant();
        return Digest.IsSHA256Hex(s) ? s : "";
    }

    /// <summary>CloseLayerFiles: closes pre-opened layer handles.</summary>
    public static void CloseLayerFiles(IEnumerable<FileStream?> files)
    {
        foreach (FileStream? f in files)
        {
            f?.Dispose();
        }
    }

    internal static string CacheKey(string format, params string[] parts)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        h.AppendData(Encoding.UTF8.GetBytes(format));
        h.AppendData([0]);
        foreach (string p in parts)
        {
            h.AppendData(Encoding.UTF8.GetBytes(p));
            h.AppendData([0]);
        }
        return Convert.ToHexStringLower(h.GetHashAndReset())[..32];
    }

    internal string ImageRecordPath(string baseURL, string repository, string dgst, string arch) =>
        Path.Join(_dir, ImagePrefix + CacheKey(Format(), baseURL.ToLowerInvariant(), repository, dgst, arch) + CacheJSONSuffix);

    internal string TagRecordPath(string baseURL, string repository, string tag, string arch) =>
        Path.Join(_dir, TagPrefix + CacheKey(Format(), baseURL.ToLowerInvariant(), repository, tag, arch) + CacheJSONSuffix);

    private static void WriteAtPath(string p, byte[] raw) =>
        FileOps.WriteFileAtomic(Path.GetDirectoryName(p)!, Path.GetFileName(p), raw);

    /// <summary>storeImage: records a resolved image under its manifest digest.</summary>
    internal void StoreImage(ImageRecord rec)
    {
        rec.Version = ImageRecordVersion;
        rec.Format = Format();
        WriteAtPath(ImageRecordPath(rec.BaseURL, rec.Repository, rec.Digest, rec.Architecture), rec.Marshal());
    }

    /// <summary>storeTag: records the manifest digest that a tag pointed to.</summary>
    internal void StoreTag(string baseURL, string repository, string tag, string arch, string dgst)
    {
        var rec = new TagRecord { Digest = dgst, Version = TagRecordVersion, BaseURL = baseURL, Repository = repository, Tag = tag, Architecture = arch };
        WriteAtPath(TagRecordPath(baseURL, repository, tag, arch), rec.Marshal());
    }

    internal string ResolveTagDigest(string baseURL, string repository, string reference, string arch)
    {
        if (Digest.IsDigestRef(reference))
        {
            return reference;
        }
        byte[] raw;
        try
        {
            raw = FileOps.ReadFileShared(TagRecordPath(baseURL, repository, reference, arch));
        }
        catch (IOException e) when (OciErrors.IsNotExist(e))
        {
            throw OciErrors.ErrNotCached;
        }
        catch (IOException e)
        {
            throw new OciException("oci: read tag record: " + e.Message, e);
        }
        try
        {
            TagRecord tr = TagRecord.Parse(raw);
            if (Digest.IsDigestRef(tr.Digest))
            {
                return tr.Digest;
            }
        }
        catch (GoJsonException)
        {
        }
        throw OciErrors.ErrNotCached;
    }

    /// <summary>LoadCachedImage: the image an earlier pull stored for reference, offline.</summary>
    public ResolvedImage LoadCachedImage(string baseURL, string repository, string reference, string targetArch)
    {
        (baseURL, repository, reference, targetArch) = Pull.NormalizePullArgs(baseURL, repository, reference, targetArch);
        string dgst = ResolveTagDigest(baseURL, repository, reference, targetArch);
        return LoadImageByDigest(baseURL, repository, dgst, targetArch);
    }

    /// <summary>decodedRecord: the verified content of an image record.</summary>
    internal sealed class DecodedRecord
    {
        public Manifest Manifest = new();
        public byte[] ManifestBody = [];
        public byte[] Config = [];
        public RuntimeConfig Cfg = new();
        public List<string> LayerHex = [];
    }

    /// <summary>decodeRecord: parses and re-verifies an image record. Throws ErrNotCached for stale records.</summary>
    internal (ImageRecord rec, DecodedRecord dec) DecodeRecord(byte[] raw, string dgst, string arch)
    {
        ImageRecord rec;
        try
        {
            rec = ImageRecord.Parse(raw);
        }
        catch (GoJsonException)
        {
            throw OciErrors.ErrNotCached;
        }
        if (rec.Version != ImageRecordVersion || rec.Manifests is not { Count: > 0 } ||
            (dgst != "" && rec.Digest != dgst) || (arch != "" && rec.Architecture != arch) || rec.Format != Format())
        {
            throw OciErrors.ErrNotCached;
        }
        return (rec, VerifyRecord(rec));
    }

    /// <summary>verifyRecord: re-derives the image from the verbatim blobs of rec.</summary>
    internal DecodedRecord VerifyRecord(ImageRecord rec)
    {
        string dgst = rec.Digest, arch = rec.Architecture;
        var byDigest = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (byte[] m in rec.Manifests ?? [])
        {
            byDigest[Digest.FromBytes(m)] = m;
        }
        if (!byDigest.TryGetValue(dgst, out byte[]? top))
        {
            throw OciErrors.ErrNotCached;
        }
        Pull.ResolvedManifest res;
        try
        {
            res = Pull.ResolveManifestChain(top, arch, d => byDigest.TryGetValue(d.Digest, out byte[]? b) ? b : throw OciErrors.ErrNotCached);
        }
        catch (OciException e)
        {
            if (OciErrors.Is(e, OciErrors.ErrNotCached))
            {
                throw OciErrors.ErrNotCached;
            }
            throw new OciException("oci: cached image record is invalid: " + e.Message, e);
        }
        if (Digest.VerifyBody(res.Manifest.Config, rec.Config ?? []) is not null)
        {
            throw OciErrors.ErrNotCached;
        }
        RuntimeConfig cfg;
        try
        {
            cfg = Pull.ParseImageConfig(rec.Config ?? [], arch, res.Manifest.Layers?.Count ?? 0);
        }
        catch (OciException e)
        {
            throw new OciException("oci: cached image record is invalid: " + e.Message, e);
        }
        var layerHex = new List<string>(res.Manifest.Layers?.Count ?? 0);
        foreach (Descriptor l in res.Manifest.Layers ?? [])
        {
            OciException? err = Digest.ValidateSHA256(l.Digest);
            if (err is not null)
            {
                throw new OciException("oci: cached image record is invalid: " + err.Message, err);
            }
            layerHex.Add(Digest.Encoded(l.Digest));
        }
        return new DecodedRecord
        {
            Manifest = res.Manifest,
            ManifestBody = res.Chain[^1],
            Config = rec.Config ?? [],
            Cfg = cfg,
            LayerHex = layerHex,
        };
    }

    /// <summary>loadImageByDigest: loads and re-verifies the record of a manifest digest.</summary>
    internal ResolvedImage LoadImageByDigest(string baseURL, string repository, string dgst, string arch)
    {
        byte[] raw;
        try
        {
            raw = FileOps.ReadFileShared(ImageRecordPath(baseURL, repository, dgst, arch));
        }
        catch (IOException e) when (OciErrors.IsNotExist(e))
        {
            throw OciErrors.ErrNotCached;
        }
        catch (IOException e)
        {
            throw new OciException("oci: read image record: " + e.Message, e);
        }
        (_, DecodedRecord dec) = DecodeRecord(raw, dgst, arch);
        try
        {
            return FinishImage(arch, dec.Cfg, dgst, dec.Manifest.Config.Digest, dec.LayerHex);
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            throw OciErrors.ErrNotCached;
        }
    }

    /// <summary>finishImage: opens the verified layer handles of a finished image.</summary>
    internal ResolvedImage FinishImage(string arch, RuntimeConfig cfg, string manifestDigest, string configDigest, List<string> digests)
    {
        var paths = new List<string>(digests.Count);
        foreach (string d in digests)
        {
            paths.Add(LayerPath(d));
        }
        List<FileStream> handles = OpenLayerHandles(digests);
        return new ResolvedImage
        {
            Architecture = arch,
            Config = cfg,
            ManifestDigest = manifestDigest,
            ConfigDigest = configDigest,
            LayerDigests = digests,
            LayerPaths = paths,
            LayerFiles = handles,
        };
    }

    /// <summary>ImportCachedImage: copies the cached image of reference from src into this cache.</summary>
    public ResolvedImage ImportCachedImage(LayerCache src, string baseURL, string repository, string reference, string targetArch)
    {
        if (src._blockSize != _blockSize)
        {
            throw new OciException($"oci: cannot import layers with block size {src._blockSize} into a cache with block size {_blockSize}");
        }
        (baseURL, repository, reference, targetArch) = Pull.NormalizePullArgs(baseURL, repository, reference, targetArch);
        using ResolvedImage img = src.LoadCachedImage(baseURL, repository, reference, targetArch);
        foreach (string d in img.LayerDigests)
        {
            if (!HasLayer(d, out _))
            {
                ImportLayer(src, d);
            }
            if (KeepBlobs)
            {
                string dgst = "sha256:" + d;
                FileStream f;
                long sz;
                try
                {
                    (f, sz) = src.OpenVerifiedBlob(dgst, -1);
                }
                catch (Exception e) when (OciErrors.IsNotExist(e))
                {
                    continue;
                }
                using (f)
                {
                    StoreBlobFromReader(dgst, sz, new SectionStream(f, 0, sz));
                }
            }
        }
        byte[] rawRec;
        try
        {
            rawRec = FileOps.ReadFileShared(src.ImageRecordPath(baseURL, repository, img.ManifestDigest, targetArch));
        }
        catch (IOException e)
        {
            throw new OciException("oci: read source image record: " + e.Message, e);
        }
        WriteAtPath(ImageRecordPath(baseURL, repository, img.ManifestDigest, targetArch), rawRec);
        StoreTag(baseURL, repository, reference, targetArch, img.ManifestDigest);
        return LoadCachedImage(baseURL, repository, reference, targetArch);
    }

    private void ImportLayer(LayerCache src, string hex)
    {
        using FileStream input = src.OpenVerifiedLayer(hex);
        byte[] record;
        try
        {
            record = FileOps.ReadFileShared(src.SumPath(hex));
        }
        catch (IOException e)
        {
            throw new OciException($"oci: read integrity record of {hex}: {e.Message}", e);
        }
        long size;
        string sum;
        try
        {
            (size, sum) = ParseSumRecord(record);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: integrity record of {hex}: {e.Message}", e);
        }
        FileStream? tmp;
        string tmpPath;
        try
        {
            (tmp, tmpPath) = FileOps.CreateTemp(_dir);
        }
        catch (IOException e)
        {
            throw new OciException("oci: create temp layer file: " + e.Message, e);
        }
        bool committed = false;
        try
        {
            using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long n = 0;
            byte[] buf = new byte[128 << 10];
            try
            {
                while (n < size)
                {
                    int got = RandomAccess.Read(input.SafeFileHandle, buf.AsSpan(0, (int)Math.Min(buf.Length, size - n)), n);
                    if (got == 0)
                    {
                        break;
                    }
                    tmp.Write(buf, 0, got);
                    h.AppendData(buf, 0, got);
                    n += got;
                }
            }
            catch (IOException e)
            {
                throw new OciException($"oci: copy layer {hex}: {e.Message}", e);
            }
            if (n != size || Convert.ToHexStringLower(h.GetHashAndReset()) != sum)
            {
                throw OciErrors.Wrap($"oci: cached layer failed its integrity check: layer {hex} changed while it was copied", OciErrors.ErrCacheCorrupt);
            }
            FileStat info;
            try
            {
                FileOps.Sync(tmp);
                info = FileOps.Stat(tmp);
            }
            catch (IOException e)
            {
                throw new OciException("oci: sync layer file: " + e.Message, e);
            }
            try
            {
                PublishCompiledLayer(ref tmp, tmpPath, hex, info, size, sum, ref committed);
            }
            catch (OciException e)
            {
                throw new OciException($"oci: publish layer {hex}: {e.Message}", e);
            }
        }
        finally
        {
            tmp?.Dispose();
            if (!committed)
            {
                FileOps.RemoveQuiet(tmpPath);
            }
        }
    }

    // ------------------------------------------------------------------ blobs

    private string BlobsDir() => Path.Join(_dir, BlobsSubdir, Sha256Subdir);

    /// <summary>BlobPath: the host path of a kept original blob.</summary>
    public string BlobPath(string dgst)
    {
        string hex = NormalizeDigestHex(dgst);
        if (hex == "")
        {
            throw new OciException($"oci: invalid blob digest {GoText.Quote(dgst)}");
        }
        return Path.Join(BlobsDir(), hex);
    }

    /// <summary>HasBlob: whether the kept blob exists and matches its digest.</summary>
    public bool HasBlob(string dgst, out string path)
    {
        path = "";
        string hex = NormalizeDigestHex(dgst);
        if (hex == "")
        {
            return false;
        }
        try
        {
            OpenVerifiedBlob("sha256:" + hex, -1).f.Dispose();
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            return false;
        }
        path = Path.Join(BlobsDir(), hex);
        return true;
    }

    internal bool HasBlobWithSize(string d, long wantSize)
    {
        try
        {
            OpenVerifiedBlob(d, wantSize).f.Dispose();
            return true;
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// openVerifiedBlob: opens a kept blob and verifies its size and digest. A
    /// missing blob throws an error for which OciErrors.IsNotExist holds.
    /// </summary>
    internal (FileStream f, long size) OpenVerifiedBlob(string d, long wantSize)
    {
        OciException? verr = Digest.ValidateSHA256(d);
        if (verr is not null)
        {
            throw verr;
        }
        string hex = Digest.Encoded(d);
        string p = Path.Join(BlobsDir(), hex);
        FileStream f;
        try
        {
            f = FileOps.OpenShared(p);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: open cached blob {d}: {e.Message}", e);
        }
        try
        {
            FileStat info = FileOps.Stat(f);
            if (!info.IsRegular)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: cached blob {GoText.Quote(p)} is not a regular file");
            }
            if (wantSize >= 0 && info.Size != wantSize)
            {
                ForgetVerifiedBlob(hex);
                throw new DigestMismatchException($"oci: content digest mismatch: cached blob {d} has {info.Size} bytes, want {wantSize}");
            }
            VerifiedLayer v;
            bool ok;
            lock (_mu)
            {
                ok = _verifiedBlobs.TryGetValue(hex, out v);
            }
            if (ok && v.Size == info.Size && v.ModTime == info.ModTime)
            {
                return (f, info.Size);
            }
            Span<byte> sum = stackalloc byte[32];
            try
            {
                HashFile(f, info.Size, sum);
            }
            catch (IOException e)
            {
                throw new OciException($"oci: hash cached blob {d}: {e.Message}", e);
            }
            if (!SumEqualsHex(sum, hex))
            {
                ForgetVerifiedBlob(hex);
                throw BlobMismatch(d, sum);
            }
            RecordVerifiedBlob(hex, info);
            return (f, info.Size);
        }
        catch
        {
            f.Dispose();
            throw;
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static DigestMismatchException BlobMismatch(string d, ReadOnlySpan<byte> sum) =>
        new($"oci: content digest mismatch: cached blob {d} has sha256 {Convert.ToHexStringLower(sum)}");

    private void RecordVerifiedBlob(string hex, FileStat info)
    {
        lock (_mu)
        {
            if (_verifiedBlobs.Count >= MaxVerifiedCacheEntries)
            {
                _verifiedBlobs.Clear();
            }
            _verifiedBlobs[hex] = new VerifiedLayer(info.Size, info.ModTime, "");
        }
    }

    private void ForgetVerifiedBlob(string hex)
    {
        lock (_mu)
        {
            _verifiedBlobs.Remove(hex);
        }
    }

    /// <summary>storeBlobFromReader: streams src into blobs/sha256 after verifying size and digest.</summary>
    internal (string path, long size) StoreBlobFromReader(string d, long wantSize, Stream src)
    {
        OciException? verr = Digest.ValidateSHA256(d);
        if (verr is not null)
        {
            throw verr;
        }
        string hex = Digest.Encoded(d);
        try
        {
            (FileStream f0, long size0) = OpenVerifiedBlob(d, wantSize);
            f0.Dispose();
            return (Path.Join(BlobsDir(), hex), size0);
        }
        catch (Exception e) when (e is OciException or IOException)
        {
        }
        string blobDir = BlobsDir();
        try
        {
            FileOps.MkdirAll(blobDir, 0x1ED);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: create blob cache dir {GoText.Quote(blobDir)}: {e.Message}", e);
        }
        FileStream tmp;
        string tmpPath;
        try
        {
            (tmp, tmpPath) = FileOps.CreateTemp(blobDir);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: create temp blob file for {d}: {e.Message}", e);
        }
        bool committed = false;
        try
        {
            var bounded = new BoundedReader(new StreamGoReader(src), $"blob {d} size", GetLimits().MaxBlobBytes, null);
            using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long n = 0;
            byte[] buf = ArrayPool<byte>.Shared.Rent(32 << 10);
            try
            {
                while (true)
                {
                    int got = bounded.Read(buf, out Exception? err);
                    if (got > 0)
                    {
                        tmp.Write(buf, 0, got);
                        h.AppendData(buf, 0, got);
                        n += got;
                    }
                    if (err is not null)
                    {
                        if (ReferenceEquals(err, GoIO.EOF))
                        {
                            break;
                        }
                        throw new OciException($"oci: store blob {d}: {err.Message}", err);
                    }
                }
            }
            catch (IOException e)
            {
                throw new OciException($"oci: store blob {d}: {e.Message}", e);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
            if (wantSize >= 0 && n != wantSize)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: blob {d} has {n} bytes, descriptor says {wantSize}");
            }
            string gotHex = Convert.ToHexStringLower(h.GetHashAndReset());
            if (gotHex != hex)
            {
                throw new DigestMismatchException($"oci: content digest mismatch: blob sha256 is {gotHex}, want {hex}");
            }
            FileStat info;
            try
            {
                FileOps.Sync(tmp);
                info = FileOps.Stat(tmp);
            }
            catch (IOException e)
            {
                throw new OciException($"oci: sync blob {d}: {e.Message}", e);
            }
            tmp.Dispose();
            string target = PublishBlobFile(tmpPath, hex, info, ref committed);
            return (target, n);
        }
        finally
        {
            if (!committed)
            {
                tmp.Dispose();
                FileOps.RemoveQuiet(tmpPath);
            }
        }
    }

    private string PublishBlobFile(string tmpPath, string hexKey, FileStat tmpInfo, ref bool committed)
    {
        string target = Path.Join(BlobsDir(), hexKey);
        string want = "sha256:" + hexKey;
        if (HasBlobWithSize(want, tmpInfo.Size))
        {
            return target;
        }
        if (FileOps.Link(tmpPath, target))
        {
            RecordVerifiedBlob(hexKey, tmpInfo);
            return target;
        }
        if (HasBlobWithSize(want, tmpInfo.Size))
        {
            return target;
        }
        try
        {
            FileOps.ReplaceFile(tmpPath, target);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: publish cached blob {GoText.Quote(target)}: {e.Message}", e);
        }
        committed = true;
        RecordVerifiedBlob(hexKey, tmpInfo);
        return target;
    }

    internal bool HasAllManifestBlobs(IReadOnlyList<Descriptor>? layers)
    {
        foreach (Descriptor l in layers ?? [])
        {
            if (!HasBlobWithSize(l.Digest, l.Size))
            {
                return false;
            }
        }
        return true;
    }

    internal bool HasAllLayerBlobsForRecord(string baseURL, string repository, string dgst, string arch)
    {
        try
        {
            byte[] raw = FileOps.ReadFileShared(ImageRecordPath(baseURL, repository, dgst, arch));
            (_, DecodedRecord dec) = DecodeRecord(raw, dgst, arch);
            return HasAllManifestBlobs(dec.Manifest.Layers);
        }
        catch (Exception e) when (e is OciException or IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// checkLocalBlobs: verifies every kept layer blob on disk and reports
    /// whether all are present. A corrupt blob throws.
    /// </summary>
    internal bool CheckLocalBlobs(IReadOnlyList<Descriptor>? layers)
    {
        bool allLocal = true;
        foreach (Descriptor l in layers ?? [])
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

    /// <summary>The image records of the cache directory: (file name, raw bytes), in name order.</summary>
    private IEnumerable<(string name, byte[] raw)> ImageRecordFiles()
    {
        foreach (string name in ReadDirNames(_dir))
        {
            if (!name.StartsWith(ImagePrefix, StringComparison.Ordinal) || !name.EndsWith(CacheJSONSuffix, StringComparison.Ordinal))
            {
                continue;
            }
            byte[] raw;
            try
            {
                raw = FileOps.ReadFileShared(Path.Join(_dir, name));
            }
            catch (IOException)
            {
                continue;
            }
            yield return (name, raw);
        }
    }

    /// <summary>
    /// os.ReadDir names, sorted. Throws DirectoryNotFoundException when dir is missing.
    /// </summary>
    internal static List<string> ReadDirNames(string dir)
    {
        var names = new List<string>();
        foreach (string p in Directory.EnumerateFileSystemEntries(dir))
        {
            names.Add(Path.GetFileName(p));
        }
        names.Sort(StringComparer.Ordinal);
        return names;
    }

    private HashSet<string> UsedBlobs(bool skipCurrentFormat)
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        if (!Directory.Exists(_dir))
        {
            return used;
        }
        string curFmt = Format();
        foreach ((_, byte[] raw) in ImageRecordFiles())
        {
            ImageRecord rec;
            try
            {
                rec = ImageRecord.Parse(raw);
            }
            catch (GoJsonException)
            {
                continue;
            }
            if (rec.Version != ImageRecordVersion || rec.Manifests is not { Count: > 0 })
            {
                continue;
            }
            if (skipCurrentFormat && rec.Format == curFmt)
            {
                continue;
            }
            DecodedRecord dec;
            try
            {
                dec = VerifyRecord(rec);
            }
            catch (OciException)
            {
                continue;
            }
            used.UnionWith(dec.LayerHex);
        }
        return used;
    }

    internal Exception? RemoveUnusedBlobs(IReadOnlyList<string> candidates)
    {
        if (candidates.Count == 0)
        {
            return null;
        }
        string blobDir = BlobsDir();
        if (!Directory.Exists(blobDir))
        {
            return null;
        }
        HashSet<string> used = UsedBlobs(false);
        var errs = new List<Exception?>();
        foreach (string dgst in candidates)
        {
            string hex = NormalizeDigestHex(dgst);
            if (hex == "" || used.Contains(hex))
            {
                continue;
            }
            ForgetVerifiedBlob(hex);
            errs.Add(RemoveIgnoringMissing(Path.Join(blobDir, hex), "oci: remove unused blob " + hex + ": "));
        }
        return OciErrors.Join(errs);
    }

    private static Exception? RemoveIgnoringMissing(string path, string prefix)
    {
        try
        {
            FileOps.Remove(path);
            return null;
        }
        catch (OciPathException e) when (e.NotExist)
        {
            return null;
        }
        catch (IOException e)
        {
            return new OciException(prefix + e.Message, e);
        }
    }

    internal Exception? SweepOrphanedBlobs()
    {
        string blobDir = BlobsDir();
        if (!Directory.Exists(blobDir))
        {
            return null;
        }
        List<string> names = ReadDirNames(blobDir);
        HashSet<string> used = UsedBlobs(false);
        var errs = new List<Exception?>();
        foreach (string name in names)
        {
            if (Directory.Exists(Path.Join(blobDir, name)) || !Digest.IsSHA256Hex(name))
            {
                continue;
            }
            if (!used.Contains(name))
            {
                ForgetVerifiedBlob(name);
                errs.Add(RemoveIgnoringMissing(Path.Join(blobDir, name), "oci: remove orphaned blob " + name + ": "));
            }
        }
        return OciErrors.Join(errs);
    }

    internal long BlobCacheBytes()
    {
        string blobDir = BlobsDir();
        if (!Directory.Exists(blobDir))
        {
            return 0;
        }
        long total = 0;
        foreach (string name in ReadDirNames(blobDir))
        {
            if (!Digest.IsSHA256Hex(name))
            {
                continue;
            }
            FileStat? st = FileOps.StatPath(Path.Join(blobDir, name));
            if (st is { IsRegular: true } s)
            {
                total += s.Size;
            }
        }
        return total;
    }

    internal HashSet<string> ActiveBlobDigests(HashSet<string> activeCurrent)
    {
        var active = new HashSet<string>(activeCurrent, StringComparer.Ordinal);
        active.UnionWith(UsedBlobs(skipCurrentFormat: true));
        return active;
    }

    internal (long total, long reclaimable) BlobDiskUsage(HashSet<string> activeBlobs)
    {
        string blobDir = BlobsDir();
        if (!Directory.Exists(blobDir))
        {
            return (0, 0);
        }
        long total = 0, reclaimable = 0;
        foreach (string name in ReadDirNames(blobDir))
        {
            if (!Digest.IsSHA256Hex(name))
            {
                continue;
            }
            FileStat? st = FileOps.StatPath(Path.Join(blobDir, name));
            if (st is not { IsRegular: true } s)
            {
                continue;
            }
            total += s.Size;
            if (!activeBlobs.Contains(name))
            {
                reclaimable += s.Size;
            }
        }
        return (total, reclaimable);
    }
}

/// <summary>io.NewSectionReader over a file as a forward-only stream.</summary>
internal sealed class SectionStream(FileStream f, long off, long n) : Stream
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
        int got = RandomAccess.Read(f.SafeFileHandle, buffer, off + _pos);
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
