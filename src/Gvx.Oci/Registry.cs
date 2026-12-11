// Port of pkg/oci/registry.go.

using System.Net;
using System.Text;
using Gvx.Time;

namespace Gvx.Oci;

/// <summary>A parsed RFC 9110 WWW-Authenticate challenge.</summary>
internal sealed record Challenge(string Scheme, string Token68, Dictionary<string, string> Params);

/// <summary>requestBody: a replayable HTTP request payload.</summary>
internal sealed class RequestBody
{
    public long ContentLength;
    public string ContentType = "";
    public Func<Stream>? Open;
}

/// <summary>registryClient: talks to one repository of one registry.</summary>
internal sealed class RegistryClient : IDisposable
{
    private const int MaxRedirects = 10;
    private const long MaxTokenBytes = 1 << 20;
    private const string OciClientProtocolVersion = "v1.0";
    private const string OauthClientID = "gvx-oci";

    /// <summary>The User-Agent header of every registry request.</summary>
    internal static readonly string UserAgent = "gvx-oci/" + OciClientProtocolVersion + " (gvisor-everywhere; not-a-whale; " + Pull.HostOS + "/" + Pull.HostArch + "; +https://z.gfire.dev/gvx; plz-no-429)";

    internal static readonly string ManifestAccept = string.Join(", ", MediaTypes.ImageIndex, Pull.MediaTypeDockerList, MediaTypes.ImageManifest, Pull.MediaTypeDockerManifest);

    /// <summary>dockerHubHosts: the hosts of Docker Hub's registry and token service.</summary>
    internal static readonly HashSet<string> DockerHubHosts = new(StringComparer.Ordinal)
    {
        "registry-1.docker.io", "index.docker.io", "registry.docker.io", "docker.io", "auth.docker.io",
    };

    private readonly GoHttpClient _http;
    internal readonly GoUrl BaseUrl;
    private readonly string _repo;
    private readonly Limits _lim;
    private readonly TimeSpan _idle;
    private string _authz = "";

    /// <summary>The credential store of the registry.</summary>
    public CredentialStore Store = new();

    /// <summary>Credentials that replace the store (login).</summary>
    public Credentials? Fixed;

    private bool _credsLoaded;
    private Credentials _cred = new();
    private bool _haveCred;
    private Exception? _credErr;

    /// <summary>newRegistryClient. A null handler selects the default transport.</summary>
    public RegistryClient(HttpMessageHandler? client, string baseURL, string repo, Limits lim, IReadOnlyList<IPEndPoint>? dns)
    {
        GoUrl u;
        try
        {
            u = GoUrl.Parse(baseURL);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse registry URL {GoText.Quote(baseURL)}: {e.Message}", e);
        }
        if ((u.Scheme != "https" && u.Scheme != "http") || u.Host == "")
        {
            throw new OciException($"oci: registry URL {GoText.Quote(baseURL)} must be an http or https URL with a host");
        }
        _idle = lim.RegistryIdleTimeout == TimeSpan.Zero ? Limits.DefaultIdleTimeout : lim.RegistryIdleTimeout;
        BaseUrl = u;
        _repo = repo;
        _lim = lim;
        bool owned = client is null;
        _http = new GoHttpClient(client ?? GoHttpClient.NewDefaultHandler(dns), disposeHandler: owned)
        {
            CheckRedirect = (req, via) =>
            {
                if (via.Count >= MaxRedirects)
                {
                    return new OciException($"oci: stopped after {MaxRedirects} redirects");
                }
                GoRequest prev = via[^1];
                if (prev.Url.Scheme == "https" && req.Url.Scheme != "https")
                {
                    return new OciException($"oci: redirect from {prev.Url.Redacted()} to {req.Url.Redacted()} downgrades https");
                }
                if (CanonicalHost(req.Url) != CanonicalHost(prev.Url))
                {
                    req.Del("Authorization");
                }
                return null;
            },
        };
    }

    /// <summary>close: releases the connections of a default client.</summary>
    public void Dispose() => _http.Dispose();

    /// <summary>canonicalHost: the lowercase host without a default port.</summary>
    internal static string CanonicalHost(GoUrl u)
    {
        string host = u.Host.ToLowerInvariant();
        if (u.Scheme == "https" && host.EndsWith(":443", StringComparison.Ordinal))
        {
            host = host[..^4];
        }
        else if (u.Scheme == "http" && host.EndsWith(":80", StringComparison.Ordinal))
        {
            host = host[..^3];
        }
        return host;
    }

    private static string GoDuration(TimeSpan d) => new Duration(d.Ticks * 100).ToString();

    /// <summary>onceRequest: sends one request with the current credentials.</summary>
    public GoResponse OnceRequest(string method, string rawURL, List<KeyValuePair<string, string>>? headers, RequestBody? body, CancellationToken ct)
    {
        GoUrl reqURL;
        try
        {
            reqURL = GoUrl.Parse(rawURL);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse request URL {GoText.Quote(rawURL)}: {e.Message}", e);
        }
        if (BaseUrl.Scheme == "https" && reqURL.Scheme != "https")
        {
            throw new OciException($"oci: request URL {reqURL.Redacted()} downgrades https");
        }
        var idle = new IdleTimer(_idle, ct);
        var req = new GoRequest { Method = method, Url = reqURL };
        bool hasNonEmptyBody = body is { Open: not null } && body.ContentLength != 0;
        if (body is not null)
        {
            req.ContentLength = body.ContentLength >= 0 ? body.ContentLength : -1;
            if (hasNonEmptyBody)
            {
                Func<Stream> open = body.Open!;
                req.GetBody = () => new IdleStream(open(), idle, null);
            }
        }
        if (headers is not null)
        {
            foreach (KeyValuePair<string, string> kv in headers)
            {
                req.Add(kv.Key, kv.Value);
            }
        }
        req.Set("User-Agent", UserAgent);
        if (body is not null && body.ContentType != "")
        {
            req.Set("Content-Type", body.ContentType);
        }
        if (_authz != "" && CanonicalHost(reqURL) == CanonicalHost(BaseUrl))
        {
            req.Set("Authorization", _authz);
        }
        GoResponse resp;
        try
        {
            resp = _http.Do(req, idle.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested && idle.Fired)
        {
            idle.Dispose();
            throw new OciException($"oci: request {reqURL.Redacted()} received no data for {GoDuration(_idle)}");
        }
        catch (OperationCanceledException)
        {
            idle.Dispose();
            throw new OciException($"oci: request {reqURL.Redacted()}: context canceled");
        }
        catch (Exception e) when (e is GoUrlException or HttpRequestException or IOException)
        {
            idle.Dispose();
            throw new OciException($"oci: request {reqURL.Redacted()}: {e.Message}", e);
        }
        idle.Reset();
        resp.Body = new IdleStream(resp.Body, idle, ct);
        return resp;
    }

    /// <summary>doRequest: sends a request and answers one authentication challenge.</summary>
    public GoResponse DoRequest(string method, string rawURL, List<KeyValuePair<string, string>>? headers, RequestBody? body, CancellationToken ct)
    {
        GoResponse resp = OnceRequest(method, rawURL, headers, body, ct);
        if (resp.StatusCode != 401)
        {
            return resp;
        }
        if (!GoUrl.TryParse(rawURL, out GoUrl reqURL, out _) || CanonicalHost(reqURL) != CanonicalHost(BaseUrl))
        {
            return resp;
        }
        if (CanonicalHost(resp.RequestUrl) != CanonicalHost(BaseUrl))
        {
            return resp;
        }
        List<string> authHeaders = resp.Values("WWW-Authenticate");
        if (authHeaders.Count == 0)
        {
            return resp;
        }
        DrainLimited(resp.Body, 1 << 16);
        resp.Dispose();
        Authorize(authHeaders, ct);
        return OnceRequest(method, rawURL, headers, body, ct);
    }

    private static void DrainLimited(Stream s, int limit)
    {
        byte[] buf = new byte[4096];
        try
        {
            while (limit > 0)
            {
                int n = s.Read(buf, 0, Math.Min(buf.Length, limit));
                if (n == 0)
                {
                    break;
                }
                limit -= n;
            }
        }
        catch (IOException)
        {
        }
    }

    private static List<KeyValuePair<string, string>>? AcceptHeaders(string accept) =>
        accept == "" ? null : [new("Accept", accept)];

    /// <summary>once: one request with the current credentials.</summary>
    public GoResponse Once(string method, string rawURL, string accept, CancellationToken ct) => OnceRequest(method, rawURL, AcceptHeaders(accept), null, ct);

    /// <summary>do: a request that answers one challenge.</summary>
    public GoResponse Do(string method, string rawURL, string accept, CancellationToken ct) => DoRequest(method, rawURL, AcceptHeaders(accept), null, ct);

    /// <summary>get: a GET whose status must be 200.</summary>
    public GoResponse Get(string rawURL, string accept, CancellationToken ct)
    {
        GoResponse resp = Do("GET", rawURL, accept, ct);
        if (resp.StatusCode != 200)
        {
            resp.Dispose();
            throw new StatusException(rawURL, resp.StatusCode);
        }
        return resp;
    }

    public string ManifestURL(string reference) => $"{BaseUrl.ToString().TrimEnd('/')}/v2/{_repo}/manifests/{reference}";

    public string BlobURL(string dgst) => $"{BaseUrl.ToString().TrimEnd('/')}/v2/{_repo}/blobs/{dgst}";

    /// <summary>uploadStartURL: the URL that starts a blob upload session.</summary>
    public string UploadStartURL() => $"{BaseUrl.ToString().TrimEnd('/')}/v2/{_repo}/blobs/uploads/";

    /// <summary>getManifest: the body of a manifest or index.</summary>
    public byte[] GetManifest(string reference, CancellationToken ct)
    {
        string u = ManifestURL(reference);
        GoResponse resp;
        try
        {
            resp = Get(u, ManifestAccept, ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: fetch manifest {u}: {e.Message}", e);
        }
        using (resp)
        {
            try
            {
                return ReadAllBounded(resp.Body, "manifest size", _lim.MaxJSONBytes);
            }
            catch (Exception e) when (e is OciException or IOException)
            {
                throw new OciException($"oci: read manifest {u}: {e.Message}", e);
            }
        }
    }

    /// <summary>resolveTag: the manifest digest that tag names now, and the body when a GET was needed.</summary>
    public (string dgst, byte[]? body) ResolveTag(string tag, CancellationToken ct)
    {
        string u = ManifestURL(tag);
        GoResponse resp = Do("HEAD", u, ManifestAccept, ct);
        int status = resp.StatusCode;
        string header = resp.Get("Docker-Content-Digest");
        resp.Dispose();
        if (status == 200 && Digest.IsDigestRef(header))
        {
            return (header, null);
        }
        if (status is 200 or 405 or 501)
        {
            byte[] body = GetManifest(tag, ct);
            return (Digest.FromBytes(body), body);
        }
        throw new StatusException(u, status);
    }

    /// <summary>getBlobBytes: fetches and verifies a small blob such as an image config.</summary>
    public byte[] GetBlobBytes(Descriptor desc, CancellationToken ct)
    {
        if (desc.Size < 0 || desc.Size > _lim.MaxJSONBytes)
        {
            throw new LimitException($"size of blob {desc.Digest}", _lim.MaxJSONBytes);
        }
        OciException? verr = Digest.ValidateSHA256(desc.Digest);
        if (verr is not null)
        {
            throw verr;
        }
        string u = BlobURL(desc.Digest);
        GoResponse resp;
        try
        {
            resp = Get(u, "", ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: fetch blob {u}: {e.Message}", e);
        }
        byte[] body;
        using (resp)
        {
            try
            {
                body = ReadAllBounded(resp.Body, "blob size", _lim.MaxJSONBytes);
            }
            catch (Exception e) when (e is OciException or IOException)
            {
                throw new OciException($"oci: read blob {u}: {e.Message}", e);
            }
        }
        verr = Digest.VerifyBody(desc, body);
        if (verr is not null)
        {
            throw new OciException($"oci: blob {desc.Digest}: {verr.Message}", verr);
        }
        return body;
    }

    /// <summary>openBlob: streams a blob; the caller verifies it.</summary>
    public Stream OpenBlob(string dgst, CancellationToken ct)
    {
        string u = BlobURL(dgst);
        GoResponse resp;
        try
        {
            resp = Get(u, "", ct);
        }
        catch (OciException e)
        {
            throw new OciException($"oci: fetch blob {u}: {e.Message}", e);
        }
        return new ResponseStream(resp);
    }

    /// <summary>readAllBounded: reads r to the end, failing past limit bytes.</summary>
    internal static byte[] ReadAllBounded(Stream r, string what, long limit)
    {
        var ms = new MemoryStream();
        byte[] buf = new byte[32 << 10];
        while (true)
        {
            int n = r.Read(buf, 0, buf.Length);
            if (n == 0)
            {
                break;
            }
            ms.Write(buf, 0, n);
            if (ms.Length > limit)
            {
                throw new LimitException(what, limit);
            }
        }
        return ms.ToArray();
    }

    // ------------------------------------------------------------ challenges

    /// <summary>parseChallenges: every challenge across all WWW-Authenticate lines.</summary>
    internal static List<Challenge> ParseChallenges(IEnumerable<string> headers)
    {
        var res = new List<Challenge>();
        foreach (string h in headers)
        {
            res.AddRange(ParseHeaderChallenges(h));
        }
        return res;
    }

    private static string SkipRest(string v)
    {
        int i = v.IndexOf(',');
        return i >= 0 ? v[i..] : "";
    }

    private static string TrimLeft(string s, string cutset)
    {
        int i = 0;
        while (i < s.Length && cutset.Contains(s[i]))
        {
            i++;
        }
        return s[i..];
    }

    internal static List<Challenge> ParseHeaderChallenges(string s)
    {
        var res = new List<Challenge>();
        for (s = TrimLeft(s, " \t,"); s != ""; s = TrimLeft(s, " \t,"))
        {
            (string scheme, string rest) = ScanToken(s);
            if (scheme == "")
            {
                s = s[1..];
                continue;
            }
            var ch = new Challenge(scheme.ToLowerInvariant(), "", new Dictionary<string, string>(StringComparer.Ordinal));
            if (rest == "" || rest[0] == ',')
            {
                res.Add(ch);
                s = rest;
                continue;
            }
            if (rest[0] != ' ' && rest[0] != '\t')
            {
                s = SkipRest(rest);
                continue;
            }
            s = TrimLeft(rest, " \t");
            if (s == "" || s[0] == ',')
            {
                res.Add(ch);
                continue;
            }
            if (!LooksLikeAuthParam(s))
            {
                if (ScanToken68(s, out string tok68, out string after))
                {
                    res.Add(ch with { Token68 = tok68 });
                    s = after;
                    continue;
                }
                s = SkipRest(s);
                continue;
            }
            while (s != "" && LooksLikeAuthParam(s))
            {
                (string key, string r) = ScanToken(s);
                r = TrimLeft(TrimLeft(r, " \t")[1..], " \t");
                string val;
                if (r.StartsWith('"'))
                {
                    (val, r) = ConsumeQuotedString(r);
                }
                else
                {
                    int i = r.AsSpan().IndexOfAny(", \t");
                    if (i < 0)
                    {
                        i = r.Length;
                    }
                    val = r[..i];
                    r = r[i..];
                }
                ch.Params[key.ToLowerInvariant()] = val;
                r = TrimLeft(r, " \t");
                if (!r.StartsWith(','))
                {
                    s = SkipRest(r);
                    break;
                }
                s = TrimLeft(r, " \t,");
            }
            res.Add(ch);
        }
        return res;
    }

    private static bool IsTokenChar(char c) =>
        c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') || "!#$%&'*+-.^_`|~".Contains(c);

    private static (string tok, string rest) ScanToken(string s)
    {
        int i = 0;
        while (i < s.Length && IsTokenChar(s[i]))
        {
            i++;
        }
        return (s[..i], s[i..]);
    }

    private static bool ScanToken68(string s, out string tok, out string after)
    {
        int i = 0;
        while (i < s.Length && (s[i] is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') || "-._~+/".Contains(s[i])))
        {
            i++;
        }
        tok = "";
        after = s;
        if (i == 0)
        {
            return false;
        }
        while (i < s.Length && s[i] == '=')
        {
            i++;
        }
        string a = TrimLeft(s[i..], " \t");
        if (a != "" && a[0] != ',')
        {
            return false;
        }
        tok = s[..i];
        after = a;
        return true;
    }

    private static (string val, string rest) ConsumeQuotedString(string s)
    {
        var sb = new StringBuilder();
        int i = 1;
        for (; i < s.Length && s[i] != '"'; i++)
        {
            if (s[i] == '\\' && i + 1 < s.Length)
            {
                i++;
            }
            sb.Append(s[i]);
        }
        return (sb.ToString(), s[Math.Min(i + 1, s.Length)..]);
    }

    private static bool LooksLikeAuthParam(string s)
    {
        (string tok, string rest) = ScanToken(s);
        rest = TrimLeft(rest, " \t");
        if (tok == "" || !rest.StartsWith('='))
        {
            return false;
        }
        rest = TrimLeft(rest[1..], " \t");
        return rest != "" && rest[0] != '=' && rest[0] != ',';
    }

    /// <summary>selectChallenge: Bearer when present, else Basic.</summary>
    internal static Challenge? SelectChallenge(List<Challenge> challenges)
    {
        Challenge? basic = null;
        foreach (Challenge ch in challenges)
        {
            switch (ch.Scheme)
            {
                case "bearer":
                    return ch;
                case "basic":
                    basic ??= ch;
                    break;
            }
        }
        return basic;
    }

    /// <summary>realmMayReceiveCredentials.</summary>
    internal static bool RealmMayReceiveCredentials(GoUrl registry, GoUrl realm)
    {
        if (registry.Scheme == "https" && realm.Scheme != "https")
        {
            return false;
        }
        if (CanonicalHost(registry) == CanonicalHost(realm))
        {
            return true;
        }
        return DockerHubHosts.Contains(registry.Hostname().ToLowerInvariant()) && DockerHubHosts.Contains(realm.Hostname().ToLowerInvariant());
    }

    private (Credentials cred, bool have) LoadCredentials(CancellationToken ct)
    {
        if (Fixed is { } f)
        {
            return (f, true);
        }
        if (!_credsLoaded)
        {
            try
            {
                (_cred, _haveCred) = Store.Lookup(BaseUrl.ToString(), ct);
            }
            catch (Exception e) when (e is OciException)
            {
                _credErr = e;
            }
            _credsLoaded = true;
        }
        if (_credErr is not null)
        {
            throw _credErr;
        }
        return (_cred, _haveCred);
    }

    /// <summary>authorize: answers a 401 challenge.</summary>
    private void Authorize(List<string> headers, CancellationToken ct)
    {
        Challenge? ch = SelectChallenge(ParseChallenges(headers));
        if (ch is null)
        {
            throw new OciException($"oci: unsupported WWW-Authenticate challenge {GoText.Quote(string.Join(", ", headers))}");
        }
        (Credentials cred, bool haveCred) = LoadCredentials(ct);
        switch (ch.Scheme)
        {
            case "basic":
                if (!haveCred || (cred.Username == "" && cred.Password == ""))
                {
                    throw OciErrors.Wrap($"oci: registry requires authentication: {BaseUrl.Host} needs basic authentication and the docker config has no credentials for it", OciErrors.ErrAuthRequired);
                }
                _authz = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(cred.Username + ":" + cred.Password));
                return;
            default:
                _authz = "Bearer " + FetchBearerToken(ch, cred, haveCred, ct);
                return;
        }
    }

    private string FetchBearerToken(Challenge ch, Credentials cred, bool haveCred, CancellationToken ct)
    {
        string realm = ch.Params.GetValueOrDefault("realm", "");
        if (realm == "")
        {
            throw new OciException("oci: missing realm in WWW-Authenticate challenge");
        }
        GoUrl u;
        try
        {
            u = GoUrl.Parse(realm);
        }
        catch (GoUrlException e)
        {
            throw new OciException($"oci: parse auth realm {GoText.Quote(realm)}: {e.Message}", e);
        }
        if ((u.Scheme != "https" && u.Scheme != "http") || u.Host == "")
        {
            throw new OciException($"oci: auth realm {GoText.Quote(realm)} must be an http or https URL");
        }
        bool useCred = haveCred && RealmMayReceiveCredentials(BaseUrl, u);
        string service = ch.Params.GetValueOrDefault("service", "");
        string scope = ch.Params.GetValueOrDefault("scope", "");
        GoRequest req;
        if (useCred && cred.Username == "" && cred.Password == "" && cred.IdentityToken != "")
        {
            var form = new GoValues();
            form.Set("grant_type", "refresh_token");
            form.Set("refresh_token", cred.IdentityToken);
            form.Set("client_id", OauthClientID);
            if (service != "")
            {
                form.Set("service", service);
            }
            foreach (string sc in scope.Split([' ', '\t', '\n', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries))
            {
                form.Add("scope", sc);
            }
            byte[] payload = Encoding.UTF8.GetBytes(form.Encode());
            req = new GoRequest { Method = "POST", Url = u, ContentLength = payload.Length, GetBody = () => new MemoryStream(payload, writable: false) };
            req.Set("Content-Type", "application/x-www-form-urlencoded");
        }
        else
        {
            GoValues q = u.Query();
            if (service != "")
            {
                q.Set("service", service);
            }
            foreach (string sc in scope.Split([' ', '\t', '\n', '\r', '\v', '\f'], StringSplitOptions.RemoveEmptyEntries))
            {
                q.Add("scope", sc);
            }
            u.RawQuery = q.Encode();
            req = new GoRequest { Method = "GET", Url = u };
            if (useCred && (cred.Username != "" || cred.Password != ""))
            {
                req.Set("Authorization", "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes(cred.Username + ":" + cred.Password)));
            }
        }
        req.Set("User-Agent", UserAgent);
        GoResponse resp;
        try
        {
            resp = _http.Do(req, ct);
        }
        catch (Exception e) when (e is GoUrlException or HttpRequestException or IOException)
        {
            throw new OciException("oci: fetch bearer token: " + e.Message, e);
        }
        using (resp)
        {
            if (resp.StatusCode != 200)
            {
                throw new StatusException(u.Redacted(), resp.StatusCode);
            }
            byte[] body;
            try
            {
                body = ReadAllBounded(resp.Body, "token response size", MaxTokenBytes);
            }
            catch (Exception e) when (e is OciException or IOException)
            {
                throw new OciException("oci: read bearer token: " + e.Message, e);
            }
            string token = "", access = "";
            try
            {
                JVal v = JVal.Parse(body);
                var b = new JBind("bearerTokenResponse");
                if (v.Kind == JVal.K.Object)
                {
                    JBind.Fields(v, ["token", "access_token"], (i, f) =>
                    {
                        if (i == 0)
                        {
                            token = b.Str(f, "token", token);
                        }
                        else
                        {
                            access = b.Str(f, "access_token", access);
                        }
                    });
                }
                else if (v.Kind != JVal.K.Null)
                {
                    b.TypeError(v, "", "oci.bearerTokenResponse");
                }
                b.Finish();
            }
            catch (GoJsonException e)
            {
                throw new OciException("oci: decode bearer token JSON: " + e.Message, e);
            }
            if (token != "")
            {
                return token;
            }
            if (access != "")
            {
                return access;
            }
            throw new OciException("oci: empty bearer token in auth response");
        }
    }
}

/// <summary>
/// The idle timer of one request: it cancels the request when no byte
/// arrives within the idle timeout. Progress on the body resets it.
/// </summary>
internal sealed class IdleTimer : IDisposable
{
    private readonly CancellationTokenSource _cts;
    private readonly TimeSpan _idle;
    private readonly Timer _timer;
    private volatile bool _stopped;

    public IdleTimer(TimeSpan idle, CancellationToken parent)
    {
        _idle = idle;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(parent);
        _timer = new Timer(_ => Fire(), null, idle, Timeout.InfiniteTimeSpan);
    }

    public bool Fired { get; private set; }

    public CancellationToken Token => _cts.Token;

    private void Fire()
    {
        if (_stopped)
        {
            return;
        }
        Fired = true;
        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public void Reset()
    {
        if (!_stopped)
        {
            _timer.Change(_idle, Timeout.InfiniteTimeSpan);
        }
    }

    public void Dispose()
    {
        _stopped = true;
        _timer.Dispose();
        _cts.Cancel();
        _cts.Dispose();
    }
}

/// <summary>idleBody and idleReader: a stream whose reads reset the idle timer.</summary>
internal sealed class IdleStream(Stream inner, IdleTimer timer, CancellationToken? parent) : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> buffer)
    {
        int n;
        try
        {
            // A synchronous read of a socket response ignores cancellation, so
            // read asynchronously with the idle token, which the timer cancels.
            byte[] tmp = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
            try
            {
                n = inner.ReadAsync(tmp.AsMemory(0, buffer.Length), timer.Token).AsTask().GetAwaiter().GetResult();
                tmp.AsSpan(0, n).CopyTo(buffer);
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(tmp);
            }
        }
        catch (Exception e) when (parent is { } p && !p.IsCancellationRequested && e is IOException or OperationCanceledException or HttpRequestException)
        {
            string text = timer.Fired || e is OperationCanceledException ? "context canceled" : e.Message;
            throw new IOException("oci: registry transfer stalled or failed: " + text, e);
        }
        if (n > 0)
        {
            timer.Reset();
        }
        return n;
    }

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            inner.Dispose();
            if (parent is not null)
            {
                timer.Dispose();
            }
        }
        base.Dispose(disposing);
    }
}

/// <summary>The body of a response that owns the response.</summary>
internal sealed class ResponseStream(GoResponse resp) : Stream
{
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => false;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

    public override int Read(byte[] buffer, int offset, int count) => resp.Body.Read(buffer, offset, count);

    public override int Read(Span<byte> buffer) => resp.Body.Read(buffer);

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            resp.Dispose();
        }
        base.Dispose(disposing);
    }
}
