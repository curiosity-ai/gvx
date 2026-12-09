// Port of the subset of cloud.google.com/go/storage v1.62.1 (HTTP client,
// JSON reads) and google.golang.org/api v0.274.0 (storage/v1, gensupport,
// googleapi) that runsc/checkpointgofer/gcs uses: bucket metadata, ranged
// media reads, multipart and resumable uploads, compose, move, rewrite, and
// delete. Requests carry the headers, query parameters, and bodies the Go
// client sends; tests/golden/gcs records them against a fake server.

using System.Buffers.Binary;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Gvx.Errors;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>A non-2xx answer of the JSON API (Go: googleapi.Error).</summary>
public sealed class GoogleApiException : Exception
{
    /// <summary>The HTTP status code.</summary>
    public int Code { get; }

    /// <summary>The raw response body.</summary>
    public string Body { get; }

    /// <summary>The message of the error JSON.</summary>
    public string ApiMessage { get; }

    /// <summary>The (message, reason) pairs of the error JSON.</summary>
    public IReadOnlyList<(string Message, string Reason)> Errors { get; }

    internal GoogleApiException(int code, string body, string apiMessage, IReadOnlyList<(string, string)> errors)
        : base(Format(code, body, apiMessage, errors))
    {
        Code = code;
        Body = body;
        ApiMessage = apiMessage;
        Errors = errors;
    }

    // Go: (*googleapi.Error).Error, without Details.
    private static string Format(int code, string body, string message, IReadOnlyList<(string Message, string Reason)> errors)
    {
        if (errors.Count == 0 && message.Length == 0)
        {
            return $"googleapi: got HTTP response code {code} with body: {body}";
        }
        var sb = new StringBuilder();
        sb.Append($"googleapi: Error {code}: ");
        sb.Append(message);
        if (errors.Count == 1 && errors[0].Message == message)
        {
            sb.Append(", ").Append(errors[0].Reason);
            return sb.ToString();
        }
        sb.Append('\n');
        foreach ((string m, string r) in errors)
        {
            sb.Append($"Error {code}: {m}, {r}\n");
        }
        return sb.ToString();
    }

    // Go: googleapi.CheckResponse.
    internal static GoogleApiException FromResponse(int code, string body)
    {
        string message = "";
        var errors = new List<(string, string)>();
        try
        {
            using JsonDocument doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("error", out JsonElement e) && e.ValueKind == JsonValueKind.Object)
            {
                if (e.TryGetProperty("message", out JsonElement m) && m.ValueKind == JsonValueKind.String)
                {
                    message = m.GetString()!;
                }
                if (e.TryGetProperty("errors", out JsonElement es) && es.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement x in es.EnumerateArray())
                    {
                        string xm = x.TryGetProperty("message", out JsonElement v1) && v1.ValueKind == JsonValueKind.String ? v1.GetString()! : "";
                        string xr = x.TryGetProperty("reason", out JsonElement v2) && v2.ValueKind == JsonValueKind.String ? v2.GetString()! : "";
                        errors.Add((xm, xr));
                    }
                }
            }
        }
        catch (JsonException)
        {
        }
        return new GoogleApiException(code, body, message, errors);
    }
}

/// <summary>A storage client error without an HTTP status (Go: errors.New in package storage).</summary>
public sealed class StorageException(string message, Exception? inner = null) : Exception(message, inner)
{
    /// <summary>storage.ErrObjectNotExist.</summary>
    public static readonly StorageException ObjectNotExist = new("storage: object doesn't exist");

    /// <summary>storage.ErrBucketNotExist.</summary>
    public static readonly StorageException BucketNotExist = new("storage: bucket doesn't exist");
}

/// <summary>A canceled operation (Go: context.Canceled).</summary>
public sealed class ContextCanceledException() : OperationCanceledException("context canceled");

/// <summary>Supplies the Authorization header of each request (Go: oauth2.TokenSource behind oauth2.Transport).</summary>
public interface ITokenSource
{
    /// <summary>Returns the Authorization header value. Throws on failure.</summary>
    string AuthorizationHeader();
}

/// <summary>A source that always returns one token (Go: oauth2.StaticTokenSource).</summary>
public sealed class StaticTokenSource(string accessToken, string tokenType = "") : ITokenSource
{
    /// <inheritdoc/>
    public string AuthorizationHeader() => TokenTypeName(tokenType) + " " + accessToken;

    // Go: (*oauth2.Token).Type.
    internal static string TokenTypeName(string t)
    {
        if (t.Equals("bearer", StringComparison.OrdinalIgnoreCase))
        {
            return "Bearer";
        }
        if (t.Equals("mac", StringComparison.OrdinalIgnoreCase))
        {
            return "MAC";
        }
        if (t.Equals("basic", StringComparison.OrdinalIgnoreCase))
        {
            return "Basic";
        }
        return t.Length != 0 ? t : "Bearer";
    }
}

/// <summary>Bucket metadata (Go: storage.BucketAttrs), the fields gcs reads.</summary>
public sealed class BucketAttrs
{
    /// <summary>The default storage class.</summary>
    public string StorageClass { get; init; } = "";

    /// <summary>Whether the bucket has a retention policy.</summary>
    public bool HasRetentionPolicy { get; init; }

    /// <summary>The default event-based hold.</summary>
    public bool DefaultEventBasedHold { get; init; }

    /// <summary>Whether the bucket has a soft delete policy.</summary>
    public bool HasSoftDeletePolicy { get; init; }

    /// <summary>The soft delete retention in nanoseconds.</summary>
    public long SoftDeleteRetentionDuration { get; init; }
}

/// <summary>Object metadata (Go: storage.ObjectAttrs), the fields gcs reads.</summary>
public sealed class ObjectAttrs
{
    /// <summary>The object name.</summary>
    public string Name { get; init; } = "";

    /// <summary>The generation.</summary>
    public long Generation { get; init; }

    /// <summary>The size in bytes.</summary>
    public long Size { get; init; }

    /// <summary>The CRC32C checksum.</summary>
    public uint CRC32C { get; init; }

    /// <summary>Whether the server sent a checksum.</summary>
    public bool HasCRC32C { get; init; }
}

/// <summary>A storage client over HTTP (Go: storage.Client with the HTTP transport).</summary>
public sealed class StorageClient : IDisposable
{
    internal const string GoVersion = "1.27.4";
    internal const string GdclVersion = "0.274.0";
    internal const string GcclVersion = "1.62.1";
    internal const string UserAgent = "google-api-go-client/0.5";
    internal const string XGoogDefault = "gl-go/" + GoVersion + " gccl/" + GcclVersion;
    internal const string XGoogGdcl = "gl-go/" + GoVersion + " gdcl/" + GdclVersion;

    private readonly HttpMessageInvoker _http;
    private readonly bool _ownsHttp;
    private readonly ITokenSource? _tokens;

    /// <summary>The JSON API base, ending in "/storage/v1/".</summary>
    internal string BasePath { get; }

    /// <summary>The scheme and authority of the base path.</summary>
    internal string Origin { get; }

    /// <summary>
    /// Returns a client. STORAGE_EMULATOR_HOST overrides the endpoint, as
    /// in Go; otherwise requests go to storage.&lt;universeDomain&gt;.
    /// </summary>
    public StorageClient(HttpMessageHandler handler, ITokenSource? tokens, string universeDomain = "googleapis.com", bool ownsHandler = true)
    {
        _http = new HttpMessageInvoker(handler, ownsHandler);
        _ownsHttp = true;
        _tokens = tokens;
        string? host = Environment.GetEnvironmentVariable("STORAGE_EMULATOR_HOST");
        if (string.IsNullOrEmpty(host))
        {
            BasePath = $"https://storage.{universeDomain}/storage/v1/";
        }
        else
        {
            string h = host.Contains("://", StringComparison.Ordinal) ? host : "http://" + host;
            var u = new Uri(h);
            BasePath = u.GetLeftPart(UriPartial.Authority) + "/storage/v1/";
        }
        var b = new Uri(BasePath);
        Origin = b.GetLeftPart(UriPartial.Authority);
    }

    /// <summary>Returns a handle for a bucket (Go: Client.Bucket).</summary>
    public BucketHandle Bucket(string name) => new(this, name);

    /// <inheritdoc/>
    public void Dispose()
    {
        if (_ownsHttp)
        {
            _http.Dispose();
        }
    }

    // Go: googleapi.Expand with escape(s, false): everything but unreserved
    // characters is percent-encoded.
    internal static string PathEscape(string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        var sb = new StringBuilder(b.Length);
        foreach (byte c in b)
        {
            if (c is >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z' or >= (byte)'0' and <= (byte)'9' or (byte)'-' or (byte)'.' or (byte)'_' or (byte)'~')
            {
                sb.Append((char)c);
            }
            else
            {
                sb.Append('%').Append("0123456789ABCDEF"[c >> 4]).Append("0123456789ABCDEF"[c & 15]);
            }
        }
        return sb.ToString();
    }

    // Go: url.Values.Encode (keys sorted, QueryEscape).
    internal static string Query(SortedDictionary<string, string> q)
    {
        var sb = new StringBuilder();
        foreach ((string k, string v) in q)
        {
            if (sb.Length != 0)
            {
                sb.Append('&');
            }
            sb.Append(Gvx.Oci.GoUrl.QueryEscape(k)).Append('=').Append(Gvx.Oci.GoUrl.QueryEscape(v));
        }
        return sb.ToString();
    }

    /// <summary>
    /// Sends a request with the transport's Authorization header. Adds
    /// "Accept-Encoding: gzip" when no Range header is set and undoes the
    /// encoding of a gzip response, as Go's http.Transport does.
    /// </summary>
    internal HttpResponseMessage Send(HttpRequestMessage req, CancellationToken ct)
    {
        if (ct.IsCancellationRequested)
        {
            throw new ContextCanceledException();
        }
        if (_tokens is not null)
        {
            req.Headers.TryAddWithoutValidation("Authorization", _tokens.AuthorizationHeader());
        }
        bool addedGzip = false;
        if (req.Headers.Range is null && !req.Headers.Contains("Range") && !req.Headers.Contains("Accept-Encoding"))
        {
            req.Headers.TryAddWithoutValidation("Accept-Encoding", "gzip");
            addedGzip = true;
        }
        HttpResponseMessage resp;
        try
        {
            resp = _http.Send(req, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw new ContextCanceledException();
        }
        if (addedGzip && resp.Content.Headers.ContentEncoding.Count == 1 &&
            resp.Content.Headers.ContentEncoding.First().Equals("gzip", StringComparison.OrdinalIgnoreCase))
        {
            var inner = resp.Content;
            var unzipped = new StreamContent(new GZipStream(inner.ReadAsStream(ct), CompressionMode.Decompress));
            foreach (var h in inner.Headers)
            {
                if (!h.Key.Equals("Content-Encoding", StringComparison.OrdinalIgnoreCase) &&
                    !h.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    unzipped.Headers.TryAddWithoutValidation(h.Key, h.Value);
                }
            }
            resp.Content = unzipped;
        }
        return resp;
    }

    internal static string ReadBody(HttpResponseMessage resp, CancellationToken ct)
    {
        using Stream s = resp.Content.ReadAsStream(ct);
        using var r = new StreamReader(s, new UTF8Encoding(false));
        return r.ReadToEnd();
    }

    /// <summary>
    /// Runs one JSON API call with the invocation headers and the retry
    /// rule of package storage (Go: run).
    /// </summary>
    internal T Run<T>(bool idempotent, CancellationToken ct, Func<string, int, T> call)
    {
        int attempts = 1;
        string invocationID = Guid.NewGuid().ToString();
        if (!idempotent)
        {
            return call(invocationID, attempts);
        }
        var bo = new GaxBackoff();
        while (true)
        {
            try
            {
                return call(invocationID, attempts);
            }
            catch (Exception e) when (ShouldRetry(e) && !ct.IsCancellationRequested)
            {
                attempts++;
                long pause = bo.Pause();
                if (ct.WaitHandle.WaitOne(TimeSpan.FromTicks(pause / 100)))
                {
                    throw new ContextCanceledException();
                }
            }
        }
    }

    // Go: storage.ShouldRetry, for HTTP clients.
    internal static bool ShouldRetry(Exception? e)
    {
        switch (e)
        {
            case null:
                return false;
            case OperationCanceledException:
                return false;
            case GoogleApiException g:
                return g.Code is 408 or 429 or 500 or 502 or 503 or 504;
            case HttpRequestException or IOException:
                return true;
        }
        return ShouldRetry(e.InnerException);
    }

    // The headers that setInvocationHeaders adds and the generated code merges.
    internal static void SetCallHeaders(HttpRequestMessage req, string invocationID, int attempts)
    {
        req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        req.Headers.TryAddWithoutValidation("X-Goog-Api-Client", $"{XGoogGdcl} gccl-invocation-id/{invocationID} gccl-attempt-count/{attempts} {XGoogDefault}");
        req.Headers.TryAddWithoutValidation("X-Goog-Gcs-Idempotency-Token", invocationID);
    }

    /// <summary>Sends a JSON API call and returns the body of a 2xx answer; throws GoogleApiException otherwise.</summary>
    internal string DoJson(HttpMethod method, string url, string? jsonBody, string invocationID, int attempts, CancellationToken ct, out int status)
    {
        using var req = new HttpRequestMessage(method, new Uri(url));
        SetCallHeaders(req, invocationID, attempts);
        if (jsonBody is not null)
        {
            req.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(jsonBody));
            req.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
        }
        using HttpResponseMessage resp = Send(req, ct);
        string body = ReadBody(resp, ct);
        status = (int)resp.StatusCode;
        if (status is < 200 or > 299)
        {
            throw GoogleApiException.FromResponse(status, body);
        }
        return body;
    }

    // Go: formatObjectErr.
    internal static Exception FormatObjectErr(Exception e) =>
        e is GoogleApiException { Code: 404 } ? StorageException.ObjectNotExist : e;

    // Go: formatBucketError.
    internal static Exception FormatBucketErr(Exception e) =>
        e is GoogleApiException { Code: 404 } ? StorageException.BucketNotExist : e;

    internal static ObjectAttrs ParseObject(JsonElement o)
    {
        long gen = 0, size = 0;
        uint crc = 0;
        bool hasCRC = false;
        string name = "";
        if (o.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String)
        {
            name = n.GetString()!;
        }
        if (o.TryGetProperty("generation", out JsonElement g))
        {
            gen = JsonInt64(g);
        }
        if (o.TryGetProperty("size", out JsonElement s))
        {
            size = JsonInt64(s);
        }
        if (o.TryGetProperty("crc32c", out JsonElement c) && c.ValueKind == JsonValueKind.String && c.GetString() is { Length: > 0 } cs)
        {
            byte[] b = Convert.FromBase64String(cs);
            if (b.Length == 4)
            {
                crc = BinaryPrimitives.ReadUInt32BigEndian(b);
                hasCRC = true;
            }
        }
        return new ObjectAttrs { Name = name, Generation = gen, Size = size, CRC32C = crc, HasCRC32C = hasCRC };
    }

    // Go: json ",string" int64 fields.
    internal static long JsonInt64(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => long.Parse(e.GetString()!, System.Globalization.CultureInfo.InvariantCulture),
        JsonValueKind.Number => e.GetInt64(),
        _ => 0,
    };

    // Go: json.Marshal of a string.
    internal static string JsonString(string s)
    {
        var sb = new StringBuilder(s.Length + 2);
        GoText.AppendJsonString(sb, s);
        return sb.ToString();
    }
}

/// <summary>gax.Backoff with Max 30s and Multiplier 2; Initial defaults to 1s.</summary>
internal sealed class GaxBackoff(long initial = 1_000_000_000)
{
    private long _cur;

    /// <summary>Returns the next pause in nanoseconds (Go: Backoff.Pause).</summary>
    public long Pause()
    {
        const long max = 30_000_000_000;
        if (_cur == 0)
        {
            _cur = initial;
        }
        long d = 1 + Random.Shared.NextInt64(_cur);
        _cur = Math.Min((long)(_cur * 2.0), max);
        return d;
    }
}

/// <summary>A bucket (Go: storage.BucketHandle).</summary>
public sealed class BucketHandle
{
    internal StorageClient Client { get; }

    /// <summary>The bucket name.</summary>
    public string Name { get; }

    internal BucketHandle(StorageClient c, string name)
    {
        Client = c;
        Name = name;
    }

    /// <summary>Returns the bucket name (Go: BucketName).</summary>
    public string BucketName() => Name;

    /// <summary>Returns a handle for an object (Go: Object).</summary>
    public ObjectHandle Object(string name) => new(this, name, -1);

    /// <summary>Reads the bucket metadata (Go: Attrs). Throws on failure.</summary>
    public BucketAttrs Attrs(CancellationToken ct)
    {
        string url = Client.BasePath + "b/" + StorageClient.PathEscape(Name) + "?" +
            StorageClient.Query(new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "json", ["prettyPrint"] = "false", ["projection"] = "full" });
        string body;
        try
        {
            body = Client.Run(true, ct, (id, n) => Client.DoJson(HttpMethod.Get, url, null, id, n, ct, out _));
        }
        catch (GoogleApiException e)
        {
            throw StorageClient.FormatBucketErr(e);
        }
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement r = doc.RootElement;
        string sclass = r.TryGetProperty("storageClass", out JsonElement sc) && sc.ValueKind == JsonValueKind.String ? sc.GetString()! : "";
        bool hold = r.TryGetProperty("defaultEventBasedHold", out JsonElement h) && h.ValueKind == JsonValueKind.True;
        bool retention = r.TryGetProperty("retentionPolicy", out JsonElement rp) && rp.ValueKind == JsonValueKind.Object;
        bool softDelete = false;
        long sdDur = 0;
        if (r.TryGetProperty("softDeletePolicy", out JsonElement sd) && sd.ValueKind == JsonValueKind.Object)
        {
            softDelete = true;
            if (sd.TryGetProperty("retentionDurationSeconds", out JsonElement s))
            {
                sdDur = StorageClient.JsonInt64(s) * 1_000_000_000;
            }
        }
        return new BucketAttrs
        {
            StorageClass = sclass,
            HasRetentionPolicy = retention,
            DefaultEventBasedHold = hold,
            HasSoftDeletePolicy = softDelete,
            SoftDeleteRetentionDuration = sdDur,
        };
    }
}

/// <summary>An object (Go: storage.ObjectHandle). Handles are immutable.</summary>
public sealed class ObjectHandle
{
    internal BucketHandle BucketHandle { get; }

    /// <summary>The generation, or -1 for the live one.</summary>
    public long Gen { get; }

    private readonly string _name;

    internal ObjectHandle(BucketHandle b, string name, long gen)
    {
        BucketHandle = b;
        _name = name;
        Gen = gen;
    }

    private StorageClient Client => BucketHandle.Client;

    /// <summary>Returns the bucket name (Go: BucketName).</summary>
    public string BucketName() => BucketHandle.Name;

    /// <summary>Returns the object name (Go: ObjectName).</summary>
    public string ObjectName() => _name;

    /// <summary>Returns a handle for one generation (Go: Generation).</summary>
    public ObjectHandle Generation(long gen) => new(BucketHandle, _name, gen);

    private string ObjectUrl() =>
        Client.BasePath + "b/" + StorageClient.PathEscape(BucketHandle.Name) + "/o/" + StorageClient.PathEscape(_name);

    /// <summary>Opens a reader of length bytes at offset (Go: NewRangeReader, JSON reads). Throws on failure.</summary>
    public RangeReader NewRangeReader(long offset, long length, CancellationToken ct) => RangeReader.Open(this, offset, length, ct);

    internal HttpResponseMessage Download(long start, long end, long gen, string invocationID, int attempts, CancellationToken ct)
    {
        var q = new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "media", ["prettyPrint"] = "false", ["projection"] = "full" };
        if (gen >= 0)
        {
            q["generation"] = gen.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(ObjectUrl() + "?" + StorageClient.Query(q)));
        StorageClient.SetCallHeaders(req, invocationID, attempts);
        req.Headers.TryAddWithoutValidation("Range", $"bytes={start}-{end}");
        return Client.Send(req, ct);
    }

    /// <summary>Returns a writer that creates the object (Go: NewWriter).</summary>
    public StorageWriter NewWriter(CancellationToken ct) => new(this, ct);

    /// <summary>Deletes this object generation (Go: Delete). Throws on failure.</summary>
    public void Delete(CancellationToken ct)
    {
        var q = new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "json", ["prettyPrint"] = "false" };
        if (Gen >= 0)
        {
            q["generation"] = Gen.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        string url = ObjectUrl() + "?" + StorageClient.Query(q);
        try
        {
            Client.Run(Gen >= 0, ct, (id, n) => Client.DoJson(HttpMethod.Delete, url, null, id, n, ct, out _));
        }
        catch (GoogleApiException e)
        {
            throw StorageClient.FormatObjectErr(e);
        }
    }

    /// <summary>
    /// Composes srcs into this object (Go: ComposerFrom(...).Run with
    /// ContentType set). Throws on failure.
    /// </summary>
    public ObjectAttrs Compose(IReadOnlyList<ObjectHandle> srcs, string contentType, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.Append("{\"destination\":{\"bucket\":").Append(StorageClient.JsonString(BucketHandle.Name));
        if (contentType.Length != 0)
        {
            sb.Append(",\"contentType\":").Append(StorageClient.JsonString(contentType));
        }
        sb.Append("},\"sourceObjects\":[");
        for (int i = 0; i < srcs.Count; i++)
        {
            if (i != 0)
            {
                sb.Append(',');
            }
            sb.Append('{');
            if (srcs[i].Gen > 0)
            {
                sb.Append("\"generation\":\"").Append(srcs[i].Gen.ToString(System.Globalization.CultureInfo.InvariantCulture)).Append("\",");
            }
            sb.Append("\"name\":").Append(StorageClient.JsonString(srcs[i]._name)).Append('}');
        }
        sb.Append("]}\n");
        string url = ObjectUrl() + "/compose?" + StorageClient.Query(new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "json", ["prettyPrint"] = "false" });
        string body;
        try
        {
            body = Client.Run(false, ct, (id, n) => Client.DoJson(HttpMethod.Post, url, sb.ToString(), id, n, ct, out _));
        }
        catch (GoogleApiException e)
        {
            throw StorageClient.FormatObjectErr(e);
        }
        using JsonDocument doc = JsonDocument.Parse(body);
        return StorageClient.ParseObject(doc.RootElement);
    }

    /// <summary>Renames this object to dst in the same bucket (Go: Move). Throws on failure.</summary>
    public ObjectAttrs Move(string dst, CancellationToken ct)
    {
        string url = ObjectUrl() + "/moveTo/o/" + StorageClient.PathEscape(dst) + "?" +
            StorageClient.Query(new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "json", ["prettyPrint"] = "false" });
        string body;
        try
        {
            body = Client.Run(false, ct, (id, n) => Client.DoJson(HttpMethod.Post, url, null, id, n, ct, out _));
        }
        catch (GoogleApiException e)
        {
            throw StorageClient.FormatObjectErr(e);
        }
        using JsonDocument doc = JsonDocument.Parse(body);
        return StorageClient.ParseObject(doc.RootElement);
    }

    /// <summary>
    /// Copies src into this object (Go: CopierFrom(src).Run with
    /// ContentType and StorageClass set), rewriting until done. Throws on
    /// failure.
    /// </summary>
    public ObjectAttrs CopyFrom(ObjectHandle src, string contentType, string storageClass, CancellationToken ct)
    {
        var sb = new StringBuilder("{");
        if (contentType.Length != 0)
        {
            sb.Append("\"contentType\":").Append(StorageClient.JsonString(contentType));
        }
        if (storageClass.Length != 0)
        {
            if (sb.Length > 1)
            {
                sb.Append(',');
            }
            sb.Append("\"storageClass\":").Append(StorageClient.JsonString(storageClass));
        }
        sb.Append("}\n");
        string token = "";
        while (true)
        {
            var q = new SortedDictionary<string, string>(StringComparer.Ordinal) { ["alt"] = "json", ["prettyPrint"] = "false", ["projection"] = "full" };
            if (token.Length != 0)
            {
                q["rewriteToken"] = token;
            }
            if (src.Gen >= 0)
            {
                q["sourceGeneration"] = src.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture);
            }
            string url = src.ObjectUrl() + "/rewriteTo/b/" + StorageClient.PathEscape(BucketHandle.Name) + "/o/" + StorageClient.PathEscape(_name) + "?" + StorageClient.Query(q);
            string body;
            try
            {
                body = Client.Run(false, ct, (id, n) => Client.DoJson(HttpMethod.Post, url, sb.ToString(), id, n, ct, out _));
            }
            catch (GoogleApiException e)
            {
                throw StorageClient.FormatObjectErr(e);
            }
            using JsonDocument doc = JsonDocument.Parse(body);
            JsonElement r = doc.RootElement;
            bool done = r.TryGetProperty("done", out JsonElement d) && d.ValueKind == JsonValueKind.True;
            if (done)
            {
                return r.TryGetProperty("resource", out JsonElement res) ? StorageClient.ParseObject(res) : new ObjectAttrs();
            }
            token = r.TryGetProperty("rewriteToken", out JsonElement t) && t.ValueKind == JsonValueKind.String ? t.GetString()! : "";
        }
    }

    internal string UploadUrl(string uploadType)
    {
        var q = new SortedDictionary<string, string>(StringComparer.Ordinal)
        {
            ["alt"] = "json",
            ["name"] = _name,
            ["prettyPrint"] = "false",
            ["projection"] = "full",
            ["uploadType"] = uploadType,
        };
        return Client.Origin + "/upload/storage/v1/b/" + StorageClient.PathEscape(BucketHandle.Name) + "/o?" + StorageClient.Query(q);
    }
}

/// <summary>A ranged media read (Go: storage.Reader over httpReader).</summary>
public sealed class RangeReader : IDisposable
{
    private readonly ObjectHandle _obj;
    private readonly long _offset;
    private readonly long _length;
    private long _gen;
    private readonly CancellationToken _ct;
    private Stream _body;
    private long _seen;
    private long _remain;

    private RangeReader(ObjectHandle obj, long offset, long length, CancellationToken ct)
    {
        _obj = obj;
        _offset = offset;
        _length = length;
        _gen = obj.Gen;
        _ct = ct;
        _body = Stream.Null;
    }

    internal static RangeReader Open(ObjectHandle obj, long offset, long length, CancellationToken ct)
    {
        var r = new RangeReader(obj, offset, length, ct);
        HttpResponseMessage res = r.Reopen(0);
        try
        {
            r._remain = res.Content.Headers.ContentLength ?? -1;
            if ((int)res.StatusCode == 206)
            {
                string cr = res.Content.Headers.ContentRange?.ToString() ?? "";
                if (!cr.StartsWith("bytes ", StringComparison.Ordinal) || !cr.Contains('/'))
                {
                    throw new StorageException($"storage: invalid Content-Range {GoText.Quote(cr)}");
                }
            }
            r._body = res.Content.ReadAsStream(ct);
        }
        catch
        {
            res.Dispose();
            throw;
        }
        return r;
    }

    // Go: readerReopen.
    private HttpResponseMessage Reopen(long seen)
    {
        if (_ct.IsCancellationRequested)
        {
            throw new ContextCanceledException();
        }
        long start = _offset + seen;
        long end = _offset + _length - 1;
        StorageClient c = _obj.BucketHandle.Client;
        try
        {
            return c.Run(true, _ct, (id, n) =>
            {
                HttpResponseMessage res = _obj.Download(start, end, _gen, id, n, _ct);
                int status = (int)res.StatusCode;
                if (status == 404)
                {
                    res.Dispose();
                    throw StorageException.ObjectNotExist;
                }
                if (status is < 200 or > 299)
                {
                    string body = StorageClient.ReadBody(res, _ct);
                    res.Dispose();
                    throw GoogleApiException.FromResponse(status, body);
                }
                if (start > 0 && _length != 0 && status != 206 && !Decompressive(res))
                {
                    res.Dispose();
                    throw new StorageException("storage: partial request not satisfied");
                }
                if (_gen < 0 && res.Headers.TryGetValues("X-Goog-Generation", out IEnumerable<string>? gv))
                {
                    _gen = long.Parse(gv.First(), System.Globalization.CultureInfo.InvariantCulture);
                }
                return res;
            });
        }
        catch (GoogleApiException e)
        {
            throw StorageClient.FormatObjectErr(e);
        }
    }

    private static bool Decompressive(HttpResponseMessage res) =>
        res.Headers.TryGetValues("X-Goog-Stored-Content-Encoding", out IEnumerable<string>? v) && v.First() == "gzip";

    /// <summary>
    /// Fills dst; returns the bytes read. Throws EndOfStreamException with
    /// the count when the object ends first (Go: io.ReadFull's EOF and
    /// ErrUnexpectedEOF).
    /// </summary>
    public int ReadFull(Span<byte> dst)
    {
        int n = 0;
        while (n < dst.Length)
        {
            if (_remain == 0)
            {
                return n;
            }
            int m;
            try
            {
                m = _body.Read(dst[n..]);
            }
            catch (IOException) when (!_ct.IsCancellationRequested)
            {
                // Go: httpReader.Read reopens after a failed read.
                _body.Dispose();
                HttpResponseMessage res = Reopen(_seen);
                _body = res.Content.ReadAsStream(_ct);
                continue;
            }
            if (m == 0)
            {
                return n;
            }
            n += m;
            _seen += m;
            if (_remain > 0)
            {
                _remain -= m;
            }
        }
        return n;
    }

    /// <inheritdoc/>
    public void Dispose() => _body.Dispose();
}
