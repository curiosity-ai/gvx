// Port of pkg/oci/push.go: PushImage (blob existence checks,
// cross-repository mounts, monolithic blob uploads, the source registry
// fallback, and the manifest PUT) and ParseAuthConfig.

using System.Security.Cryptography;
using System.Text;

namespace Gvx.Oci;

/// <summary>PushOptions configures LayerCache.PushImage.</summary>
public sealed class PushOptions
{
    public HttpMessageHandler? Client;
    public string BaseURL = "";
    public Credentials? Credentials;
    public Credentials? SourceCredentials;
    public CredentialStore Store = new();
    public Action<PushEvent>? Progress;
}

/// <summary>PushEvent describes one completed step of PushImage.</summary>
public sealed record PushEvent(string Kind, string Digest, long Size, string Status);

/// <summary>PushResult summarizes the outcome of PushImage.</summary>
public sealed record PushResult(string Digest, string ConfigDigest, int PushedBlobs, int MountedBlobs, int SkippedBlobs, long UploadedBytes);

public sealed partial class LayerCache
{
    /// <summary>
    /// PushImage uploads img to target using the OCI Distribution Spec v1.1.
    /// It checks each blob with HEAD and skips blobs the target has; for an
    /// image from another repository of the same registry it tries a
    /// cross-repository mount first. Layer bytes come from the kept-blob
    /// cache, else from the source registry of the image.
    /// </summary>
    public PushResult PushImage(Image img, Reference target, PushOptions opts, CancellationToken ct = default)
    {
        if (target.Repository == "")
        {
            throw OciErrors.Wrap($"{OciErrors.ErrInvalidReference.Message}: push target must name a repository", OciErrors.ErrInvalidReference);
        }
        string manifestRef = target.ManifestReference();
        if (manifestRef == "")
        {
            throw OciErrors.Wrap($"{OciErrors.ErrInvalidReference.Message}: push target must have a tag or digest", OciErrors.ErrInvalidReference);
        }
        string label = img.Named ? img.Name : img.ID;

        DecodedRecord dec;
        try
        {
            dec = VerifyRecord(img.Record);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: cannot push {label}: {e.Message}", e);
        }
        Limits limits = GetLimits();
        var dnsServers = GetDNSServers();
        foreach (Descriptor l in dec.Manifest.Layers ?? [])
        {
            try
            {
                Pull.CheckLayerDescriptor(l, limits);
            }
            catch (OciException e)
            {
                throw new OciException($"oci: cannot push {label}: {e.Message}", e);
            }
        }
        if (Digest.ValidateSHA256(dec.Manifest.Config.Digest) is { } cerr)
        {
            throw new OciException($"oci: cannot push {label}: invalid config digest: {cerr.Message}", cerr);
        }
        if (dec.Config.Length != dec.Manifest.Config.Size)
        {
            throw new OciException($"oci: cannot push {label}: {OciErrors.ErrDigestMismatch.Message}: config size is {dec.Config.Length}, descriptor says {dec.Manifest.Config.Size}", new DigestMismatchException(OciErrors.ErrDigestMismatch.Message));
        }

        string manifestDigest = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(dec.ManifestBody));
        if (target.Digest != "" && target.Digest != manifestDigest)
        {
            throw new OciException($"oci: cannot push {label} to {target.Familiar()}: target digest does not match manifest digest {manifestDigest}");
        }

        bool allLocal;
        try
        {
            allLocal = CheckLocalBlobs((IReadOnlyList<Descriptor>?)dec.Manifest.Layers);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: cannot push {label}: {e.Message}", e);
        }
        string srcBaseURL = "", srcRepo = "";
        OciException? srcErr = null;
        try
        {
            (srcBaseURL, srcRepo) = img.BlobSource();
        }
        catch (OciException e)
        {
            srcErr = e;
        }
        if (!allLocal && srcErr is not null)
        {
            throw new OciException($"oci: cannot push {label}: original layer blobs are not kept in the cache (pull or load with -keep-blobs): {srcErr.Message}", srcErr);
        }

        string targetBaseURL = opts.BaseURL.Trim(Reference.GoSpace).TrimEnd('/');
        if (targetBaseURL == "")
        {
            targetBaseURL = target.BaseURL();
        }
        using var dstRC = new RegistryClient(opts.Client, targetBaseURL, target.Repository, limits, dnsServers)
        {
            Store = opts.Store,
            Fixed = opts.Credentials,
        };
        RegistryClient? srcRC = null;
        try
        {
            string mountFrom = "";
            if (srcErr is null && SameRegistry(targetBaseURL, srcBaseURL) && srcRepo != "" && srcRepo != target.Repository)
            {
                mountFrom = srcRepo;
            }
            var res = new Counters();
            var done = new HashSet<string>(StringComparer.Ordinal);

            RegistryClient SourceClient()
            {
                if (srcRC is not null)
                {
                    return srcRC;
                }
                if (srcErr is not null)
                {
                    throw new OciException($"oci: cannot push {label}: {srcErr.Message}", srcErr);
                }
                srcRC = new RegistryClient(opts.Client, srcBaseURL, srcRepo, limits, dnsServers)
                {
                    Store = opts.Store,
                    Fixed = opts.SourceCredentials,
                };
                return srcRC;
            }

            foreach (Descriptor l in dec.Manifest.Layers ?? [])
            {
                PushBlob(dstRC, "layer", l, mountFrom, done, res, opts, ct, () => OpenLocalLayer(l), SourceClient);
            }
            byte[] config = dec.Config;
            PushBlob(dstRC, "config", dec.Manifest.Config, mountFrom, done, res, opts, ct, () => (() => new MemoryStream(config, false), null, true), SourceClient);

            string mediaType = dec.Manifest.MediaType;
            if (mediaType == "")
            {
                mediaType = MediaTypes.ImageManifest;
            }
            PutManifest(dstRC, manifestRef, mediaType, dec.ManifestBody, manifestDigest, ct);
            opts.Progress?.Invoke(new PushEvent("manifest", manifestDigest, dec.ManifestBody.Length, "pushed"));
            return new PushResult(manifestDigest, dec.Manifest.Config.Digest, res.Pushed, res.Mounted, res.Skipped, res.Uploaded);
        }
        finally
        {
            srcRC?.Dispose();
        }
    }

    // The local opener of a layer blob: kept bytes, or none when the cache
    // does not keep the blob.
    private (Func<Stream>? open, IDisposable? cleanup, bool haveLocal) OpenLocalLayer(Descriptor l)
    {
        FileStream f;
        long size;
        try
        {
            (f, size) = OpenVerifiedBlob(l.Digest, l.Size);
        }
        catch (Exception e) when (OciErrors.IsNotExist(e))
        {
            return (null, null, false);
        }
        return (() => new PushSection(f, size), f, true);
    }

    private sealed class Counters
    {
        public int Pushed;
        public int Mounted;
        public int Skipped;
        public long Uploaded;
    }

    // The pushBlob closure of PushImage. openLocal returns the opener of the
    // local bytes, the handle to close afterwards, and whether the bytes are
    // local.
    private void PushBlob(RegistryClient dst, string kind, Descriptor desc, string mountFrom, HashSet<string> done, Counters res, PushOptions opts, CancellationToken ct,
        Func<(Func<Stream>? open, IDisposable? cleanup, bool haveLocal)> openLocal, Func<RegistryClient> sourceClient)
    {
        if (done.Contains(desc.Digest))
        {
            return;
        }
        if (BlobExists(dst, desc.Digest, ct))
        {
            done.Add(desc.Digest);
            res.Skipped++;
            opts.Progress?.Invoke(new PushEvent(kind, desc.Digest, desc.Size, "exists"));
            return;
        }
        (bool mounted, string location) = StartOrMountUpload(dst, desc.Digest, mountFrom, ct);
        if (mounted)
        {
            done.Add(desc.Digest);
            res.Mounted++;
            opts.Progress?.Invoke(new PushEvent(kind, desc.Digest, desc.Size, "mounted"));
            return;
        }
        (Func<Stream>? open, IDisposable? cleanup, bool haveLocal) = openLocal();
        string? spoolPath = null;
        try
        {
            if (!haveLocal)
            {
                RegistryClient rc = sourceClient();
                spoolPath = SpoolSourceBlob(rc, desc, ct);
                string sp = spoolPath;
                open = () => FileOps.OpenShared(sp);
            }
            PutBlob(dst, location, desc.Digest, desc.Size, open!, ct);
        }
        finally
        {
            cleanup?.Dispose();
            if (spoolPath is not null)
            {
                try
                {
                    File.Delete(spoolPath);
                }
                catch (IOException)
                {
                }
            }
        }
        done.Add(desc.Digest);
        res.Pushed++;
        res.Uploaded += desc.Size;
        opts.Progress?.Invoke(new PushEvent(kind, desc.Digest, desc.Size, "pushed"));
    }

    // Reads the status and one header of resp, drains up to 64 KiB of its body, and closes it.
    private static (int status, string header) Finish(GoResponse resp, string header)
    {
        using (resp)
        {
            int status = resp.StatusCode;
            string h = header == "" ? "" : resp.Get(header);
            try
            {
                byte[] buf = new byte[4096];
                int left = 1 << 16;
                while (left > 0)
                {
                    int n = resp.Body.Read(buf, 0, Math.Min(buf.Length, left));
                    if (n == 0)
                    {
                        break;
                    }
                    left -= n;
                }
            }
            catch (IOException)
            {
            }
            return (status, h);
        }
    }

    // Go: registryClient.blobExists.
    private static bool BlobExists(RegistryClient rc, string d, CancellationToken ct)
    {
        string u = rc.BlobURL(d);
        GoResponse resp;
        try
        {
            resp = rc.DoRequest("HEAD", u, null, null, ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: check blob {d} at {u}: {e.Message}", e);
        }
        (int status, _) = Finish(resp, "");
        return status switch
        {
            200 => true,
            404 => false,
            _ => throw new StatusException(u, status),
        };
    }

    /// <summary>resolveUploadLocation: the absolute upload URL of a Location header.</summary>
    internal static string ResolveUploadLocation(string baseRaw, string locHeader)
    {
        locHeader = locHeader.Trim(Reference.GoSpace);
        if (locHeader == "")
        {
            throw new OciException("oci: registry upload response omitted Location header");
        }
        GoUrl baseURL, locURL;
        try
        {
            baseURL = GoUrl.Parse(baseRaw);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse upload base URL: {e.Message}", e);
        }
        try
        {
            locURL = GoUrl.Parse(locHeader);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse upload Location {GoText.Quote(locHeader)}: {e.Message}", e);
        }
        GoUrl resolved = baseURL.ResolveReference(locURL);
        if (baseURL.Scheme == "https" && resolved.Scheme != "https")
        {
            throw new OciException($"oci: upload Location {resolved.Redacted()} downgrades https");
        }
        if ((resolved.Scheme != "https" && resolved.Scheme != "http") || resolved.Host == "")
        {
            throw new OciException($"oci: invalid upload Location {GoText.Quote(resolved.Redacted())}");
        }
        return resolved.ToString();
    }

    /// <summary>appendDigestQuery: adds or replaces the digest query parameter.</summary>
    internal static string AppendDigestQuery(string rawURL, string d)
    {
        GoUrl u;
        try
        {
            u = GoUrl.Parse(rawURL);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse upload URL: {e.Message}", e);
        }
        GoValues q = u.Query();
        if (!q.Has("digest"))
        {
            string param = "digest=" + GoUrl.QueryEscape(d);
            u.RawQuery = u.RawQuery == "" ? param : u.RawQuery + "&" + param;
            return u.ToString();
        }
        q.Set("digest", d);
        u.RawQuery = q.Encode();
        return u.ToString();
    }

    /// <summary>sameRegistry: equal schemes (ignoring case) and canonical hosts.</summary>
    internal static bool SameRegistry(string baseA, string baseB)
    {
        if (!GoUrl.TryParse(baseA, out GoUrl uA, out _) || !GoUrl.TryParse(baseB, out GoUrl uB, out _))
        {
            return false;
        }
        return GoText.EqualFold(uA.Scheme, uB.Scheme) && RegistryClient.CanonicalHost(uA) == RegistryClient.CanonicalHost(uB);
    }

    // Go: registryClient.startOrMountUpload.
    private static (bool mounted, string location) StartOrMountUpload(RegistryClient rc, string d, string fromRepo, CancellationToken ct)
    {
        string startBase = rc.UploadStartURL();
        if (fromRepo != "")
        {
            var q = new GoValues();
            q.Set("mount", d);
            q.Set("from", fromRepo);
            string mountURL = startBase + "?" + q.Encode();
            GoResponse? resp = null;
            try
            {
                resp = rc.DoRequest("POST", mountURL, null, new RequestBody { ContentLength = 0 }, ct);
            }
            catch (OciException e) when (e is StatusException { StatusCode: 401 or 403 })
            {
                // The token server refused the mount scope; fall back to a plain upload.
            }
            catch (OciException e)
            {
                throw new OciException($"oci: mount blob {d} from {fromRepo}: {e.Message}", e);
            }
            if (resp is not null)
            {
                (int status, string locHeader) = Finish(resp, "Location");
                switch (status)
                {
                    case 201:
                        return (true, "");
                    case 202:
                        return (false, ResolveUploadLocation(mountURL, locHeader));
                    case 400 or 401 or 403 or 404 or 405:
                        break;
                    default:
                        throw new StatusException(mountURL, status);
                }
            }
        }
        GoResponse r;
        try
        {
            r = rc.DoRequest("POST", startBase, null, new RequestBody { ContentLength = 0 }, ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: start upload for blob {d}: {e.Message}", e);
        }
        (int st, string loc) = Finish(r, "Location");
        if (st != 202)
        {
            throw new StatusException(startBase, st);
        }
        return (false, ResolveUploadLocation(startBase, loc));
    }

    // Go: registryClient.putBlob.
    private static void PutBlob(RegistryClient rc, string uploadLocation, string d, long size, Func<Stream> open, CancellationToken ct)
    {
        string putURL = AppendDigestQuery(uploadLocation, d);
        GoResponse resp;
        try
        {
            resp = rc.DoRequest("PUT", putURL, null, new RequestBody { ContentLength = size, ContentType = "application/octet-stream", Open = open }, ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: upload blob {d}: {e.Message}", e);
        }
        (int status, string got) = Finish(resp, "Docker-Content-Digest");
        got = got.Trim(Reference.GoSpace);
        if (status != 201 && status != 200)
        {
            throw new StatusException(putURL, status);
        }
        if (got != "" && got != d)
        {
            throw new DigestMismatchException($"{OciErrors.ErrDigestMismatch.Message}: registry reported blob digest {got}, want {d}");
        }
    }

    // Go: registryClient.putManifest.
    private static void PutManifest(RegistryClient rc, string reference, string mediaType, byte[] body, string wantDigest, CancellationToken ct)
    {
        string u = rc.ManifestURL(reference);
        GoResponse resp;
        try
        {
            resp = rc.DoRequest("PUT", u, null, new RequestBody { ContentLength = body.Length, ContentType = mediaType, Open = () => new MemoryStream(body, false) }, ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: push manifest {u}: {e.Message}", e);
        }
        (int status, string got) = Finish(resp, "Docker-Content-Digest");
        got = got.Trim(Reference.GoSpace);
        if (status != 201 && status != 200)
        {
            throw new StatusException(u, status);
        }
        if (got != "" && got != wantDigest)
        {
            throw new DigestMismatchException($"{OciErrors.ErrDigestMismatch.Message}: registry reported manifest digest {got}, want {wantDigest}");
        }
    }

    // Go: spoolSourceBlob. Downloads a missing layer blob into a temporary
    // file of the cache directory and checks its size and digest.
    private string SpoolSourceBlob(RegistryClient src, Descriptor l, CancellationToken ct)
    {
        if (Digest.ValidateSHA256(l.Digest) is { } verr)
        {
            throw verr;
        }
        using Stream body = src.OpenBlob(l.Digest, ct);
        FileStream tmp;
        string tmpPath;
        try
        {
            (tmp, tmpPath) = FileOps.CreateTemp(_dir);
        }
        catch (IOException e)
        {
            throw new OciException($"oci: create temp upload spool for {l.Digest}: {e.Message}", e);
        }
        bool ok = false;
        try
        {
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
                        throw new DigestMismatchException($"{OciErrors.ErrDigestMismatch.Message}: blob {l.Digest} is shorter than the {l.Size} bytes of its descriptor");
                    }
                    tmp.Write(buf, 0, n);
                    h.AppendData(buf, 0, n);
                    left -= n;
                }
            }
            catch (IOException e)
            {
                throw new OciException($"oci: read source blob {l.Digest}: {e.Message}", e);
            }
            int extra;
            try
            {
                extra = body.Read(buf, 0, 1);
            }
            catch (IOException)
            {
                extra = 0;
            }
            if (extra > 0)
            {
                throw new DigestMismatchException($"{OciErrors.ErrDigestMismatch.Message}: blob {l.Digest} is longer than the {l.Size} bytes of its descriptor");
            }
            string got = Convert.ToHexStringLower(h.GetHashAndReset());
            if ("sha256:" + got != l.Digest)
            {
                throw new DigestMismatchException($"{OciErrors.ErrDigestMismatch.Message}: source blob sha256 is {got}, want {Digest.Encoded(l.Digest)}");
            }
            try
            {
                tmp.Dispose();
            }
            catch (IOException e)
            {
                throw new OciException($"oci: close temp upload spool for {l.Digest}: {e.Message}", e);
            }
            ok = true;
            return tmpPath;
        }
        finally
        {
            if (!ok)
            {
                tmp.Dispose();
                try
                {
                    File.Delete(tmpPath);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    // io.NewSectionReader(f, 0, size) as a read-only stream.
    private sealed class PushSection(FileStream f, long size) : Stream
    {
        private long _pos;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => size;

        public override long Position { get => _pos; set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            if (_pos >= size)
            {
                return 0;
            }
            int want = (int)Math.Min(buffer.Length, size - _pos);
            int n = RandomAccess.Read(f.SafeFileHandle, buffer[..want], _pos);
            _pos += n;
            return n;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>
    /// ParseAuthConfig parses Docker X-Registry-Auth credentials from raw
    /// JSON or base64-encoded JSON (standard or URL-safe, padded or not).
    /// </summary>
    public static Credentials ParseAuthConfig(byte[] raw)
    {
        ReadOnlySpan<byte> trimmed = raw.AsSpan().Trim(" \t\n\v\f\r"u8);
        if (trimmed.IsEmpty)
        {
            throw new OciException("oci: registry auth payload is empty");
        }
        byte[] payload = trimmed.ToArray();
        if (payload[0] != '{')
        {
            byte[]? decoded = DecodeBase64Flexible(Encoding.UTF8.GetString(trimmed));
            if (decoded is null)
            {
                throw new OciException("oci: decode registry auth payload: invalid base64 data");
            }
            payload = decoded.AsSpan().Trim(" \t\n\v\f\r"u8).ToArray();
        }
        string user = "", pass = "", auth = "", token = "";
        try
        {
            JVal v = JVal.Parse(payload);
            var b = new JBind("authEntry");
            if (v.Kind == JVal.K.Object)
            {
                JBind.Fields(v, ["auth", "username", "password", "identitytoken"], (j, g) =>
                {
                    switch (j)
                    {
                        case 0: auth = b.Str(g, "auth", auth); break;
                        case 1: user = b.Str(g, "username", user); break;
                        case 2: pass = b.Str(g, "password", pass); break;
                        default: token = b.Str(g, "identitytoken", token); break;
                    }
                });
            }
            else if (v.Kind != JVal.K.Null)
            {
                b.TypeError(v, "", "oci.authEntry");
            }
            b.Finish();
        }
        catch (OciException e)
        {
            throw new OciException("oci: parse registry auth JSON: " + e.Message, e);
        }
        if (user.Length != 0 || pass.Length != 0)
        {
            return new Credentials(user, pass, token);
        }
        if (auth.Length != 0)
        {
            byte[]? decoded = DecodeBase64Flexible(GoText.TrimSpace(auth));
            if (decoded is null)
            {
                throw new OciException("oci: decode auth field in registry auth JSON: invalid base64 data");
            }
            string s = Encoding.UTF8.GetString(decoded);
            int colon = s.IndexOf(':');
            if (colon < 0)
            {
                throw new OciException("oci: auth field in registry auth JSON must decode to username:password");
            }
            return new Credentials(s[..colon], s[(colon + 1)..], token);
        }
        if (token.Length != 0)
        {
            return new Credentials("", "", token);
        }
        throw new OciException("oci: registry auth JSON contains no username, password, auth, or identitytoken");
    }

    // decodeBase64Flexible: standard, URL-safe, then the unpadded forms.
    private static byte[]? DecodeBase64Flexible(string s)
    {
        foreach ((bool url, bool padded) in new[] { (false, true), (true, true), (false, false), (true, false) })
        {
            if (TryDecode(s, url, padded, out byte[] outv))
            {
                return outv;
            }
        }
        return null;
    }

    // encoding/base64 DecodeString: rejects characters of the other alphabet,
    // wrong padding, and (strict decoding is off) ignores \r and \n.
    private static bool TryDecode(string s, bool url, bool padded, out byte[] result)
    {
        result = [];
        var clean = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c is '\r' or '\n')
            {
                continue;
            }
            if (url ? c is '+' or '/' : c is '-' or '_')
            {
                return false;
            }
            clean.Append(c);
        }
        string t = clean.ToString();
        if (padded)
        {
            if (t.Length % 4 != 0)
            {
                return false;
            }
        }
        else
        {
            if (t.Contains('='))
            {
                return false;
            }
            if (t.Length % 4 == 1)
            {
                return false;
            }
            t += new string('=', (4 - (t.Length % 4)) % 4);
        }
        if (url)
        {
            t = t.Replace('-', '+').Replace('_', '/');
        }
        try
        {
            result = Convert.FromBase64String(t);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
