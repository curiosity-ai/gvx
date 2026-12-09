// The parts of Go's net/http client that pkg/oci/registry.go depends on:
// http.Client.Do with its redirect rules (client.go: redirectBehavior,
// makeHeadersCopier, shouldCopyHeaderOnRedirect, refererForURL) over an
// HttpMessageHandler that never redirects by itself.

using System.Net;
using System.Net.Http.Headers;

namespace Gvx.Oci;

/// <summary>A request in Go's terms: method, URL, headers, and a replayable body.</summary>
internal sealed class GoRequest
{
    public string Method = "GET";
    public GoUrl Url = new();

    /// <summary>Header lines with canonical keys, in insertion order.</summary>
    public List<KeyValuePair<string, string>> Header = [];

    /// <summary>The body length, or -1 when unknown. Zero means no body.</summary>
    public long ContentLength;

    /// <summary>Opens the body, or null when there is none.</summary>
    public Func<Stream>? GetBody;

    public string? Get(string key)
    {
        foreach (KeyValuePair<string, string> kv in Header)
        {
            if (kv.Key == key)
            {
                return kv.Value;
            }
        }
        return null;
    }

    public void Set(string key, string value)
    {
        Del(key);
        Header.Add(new KeyValuePair<string, string>(key, value));
    }

    public void Add(string key, string value) => Header.Add(new KeyValuePair<string, string>(key, value));

    public void Del(string key) => Header.RemoveAll(kv => kv.Key == key);
}

/// <summary>A response: status, headers, the URL of the request that produced it, and the body.</summary>
internal sealed class GoResponse(HttpResponseMessage msg, GoUrl requestUrl, Stream body) : IDisposable
{
    public HttpResponseMessage Message { get; } = msg;

    public int StatusCode => (int)Message.StatusCode;

    public GoUrl RequestUrl { get; } = requestUrl;

    public Stream Body { get; set; } = body;

    /// <summary>Header.Values: every raw value of a header, response and content headers both.</summary>
    public List<string> Values(string name)
    {
        var list = new List<string>();
        if (Message.Headers.NonValidated.TryGetValues(name, out HeaderStringValues v))
        {
            list.AddRange(v);
        }
        if (Message.Content.Headers.NonValidated.TryGetValues(name, out HeaderStringValues c))
        {
            list.AddRange(c);
        }
        return list;
    }

    /// <summary>Header.Get: the first value, or "".</summary>
    public string Get(string name)
    {
        List<string> v = Values(name);
        return v.Count > 0 ? v[0] : "";
    }

    public void Dispose()
    {
        Body.Dispose();
        Message.Dispose();
    }
}

/// <summary>http.Client.Do over an HttpMessageHandler.</summary>
internal sealed class GoHttpClient(HttpMessageHandler handler, bool disposeHandler)
{
    private readonly HttpMessageInvoker _invoker = new(handler, disposeHandler);

    /// <summary>CheckRedirect: returns an error to stop following, or null.</summary>
    public Func<GoRequest, List<GoRequest>, Exception?>? CheckRedirect;

    public void Dispose() => _invoker.Dispose();

    /// <summary>Sends one request without following redirects.</summary>
    private GoResponse Send(GoRequest req, CancellationToken ct)
    {
        var msg = new HttpRequestMessage(new HttpMethod(req.Method), new Uri(req.Url.ToString()));
        string? contentType = null;
        foreach (KeyValuePair<string, string> kv in req.Header)
        {
            if (kv.Key == "Content-Type")
            {
                contentType = kv.Value;
                continue;
            }
            msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }
        if (req.GetBody is not null && req.ContentLength != 0)
        {
            msg.Content = new StreamContent(req.GetBody());
        }
        else if (req.Method is "POST" or "PUT" or "PATCH" && req.GetBody is not null)
        {
            msg.Content = new ByteArrayContent([]);
        }
        if (msg.Content is not null)
        {
            if (req.ContentLength >= 0)
            {
                msg.Content.Headers.ContentLength = req.ContentLength;
            }
            if (contentType is not null)
            {
                msg.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
            }
        }
        HttpResponseMessage resp = _invoker.Send(msg, ct);
        Stream body = resp.Content.ReadAsStream(ct);
        return new GoResponse(resp, req.Url, body);
    }

    /// <summary>The Op of a *url.Error: the method with only its first letter upper case.</summary>
    private static string Op(string method) => method[..1] + method[1..].ToLowerInvariant();

    /// <summary>client.go stripPassword: a URL with its password replaced by "***".</summary>
    private static string StripPassword(GoUrl u)
    {
        if (u.Password is null)
        {
            return u.ToString();
        }
        GoUrl c = u.Clone();
        c.Password = "\u0001";
        return c.ToString().Replace("%01", "***", StringComparison.Ordinal);
    }

    private static GoUrlException UrlError(string method, string url, string err) =>
        new($"{Op(method)} {GoText.Quote(url)}: {err}");

    /// <summary>
    /// http.Client.Do. Transport failures and redirect refusals throw a
    /// GoUrlException with the *url.Error text; an OperationCanceledException
    /// passes through for the caller to classify.
    /// </summary>
    public GoResponse Do(GoRequest ireq, CancellationToken ct)
    {
        var reqs = new List<GoRequest>();
        GoRequest req = ireq;
        bool stripSensitive = false;
        GoResponse? resp = null;
        bool includeBody = true;
        string redirectMethod = ireq.Method;
        while (true)
        {
            if (reqs.Count > 0)
            {
                string loc = resp!.Get("Location");
                GoUrl u;
                try
                {
                    u = req.Url.ParseRef(loc);
                }
                catch (GoUrlException e)
                {
                    resp.Dispose();
                    throw UrlError(reqs[0].Method, StripPassword(resp.RequestUrl), $"failed to parse Location header {GoText.Quote(loc)}: {e.Message}");
                }
                GoRequest prev = req;
                req = new GoRequest { Method = redirectMethod, Url = u };
                if (includeBody && ireq.GetBody is not null)
                {
                    req.GetBody = ireq.GetBody;
                    req.ContentLength = ireq.ContentLength;
                }
                if (!stripSensitive && reqs[0].Url.Host != req.Url.Host && !ShouldCopyHeaderOnRedirect(reqs[0].Url, req.Url))
                {
                    stripSensitive = true;
                }
                foreach (KeyValuePair<string, string> kv in ireq.Header)
                {
                    bool sensitive = kv.Key is "Authorization" or "Www-Authenticate" or "Cookie" or "Cookie2" or "Proxy-Authorization" or "Proxy-Authenticate";
                    if (!(sensitive && stripSensitive))
                    {
                        req.Header.Add(kv);
                    }
                }
                string referer = RefererForURL(prev.Url, req.Url, req.Get("Referer") ?? "");
                if (referer != "")
                {
                    req.Set("Referer", referer);
                }
                Exception? err = CheckRedirect?.Invoke(req, reqs);
                if (err is not null)
                {
                    resp.Dispose();
                    throw UrlError(reqs[0].Method, loc, err.Message);
                }
                resp.Dispose();
            }
            reqs.Add(req);
            try
            {
                resp = Send(req, ct);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (HttpRequestException e)
            {
                throw UrlError(reqs[0].Method, StripPassword(resp is not null ? resp.RequestUrl : req.Url), e.Message);
            }
            (redirectMethod, bool shouldRedirect, includeBody) = RedirectBehavior(req.Method, resp, ireq);
            if (!shouldRedirect || resp.Get("Location") == "")
            {
                return resp;
            }
        }
    }

    private static (string method, bool redirect, bool includeBody) RedirectBehavior(string reqMethod, GoResponse resp, GoRequest ireq)
    {
        switch (resp.StatusCode)
        {
            case 301 or 302 or 303:
                return (reqMethod is "GET" or "HEAD" ? reqMethod : "GET", true, false);
            case 307 or 308:
                // A body is always replayable here: requests carry it as GetBody.
                return (reqMethod, true, true);
            default:
                return (reqMethod, false, false);
        }
    }

    private static bool ShouldCopyHeaderOnRedirect(GoUrl initial, GoUrl dest)
    {
        string ihost = initial.Hostname().ToLowerInvariant();
        string dhost = dest.Hostname().ToLowerInvariant();
        if (dhost == ihost)
        {
            return true;
        }
        // isDomainOrSubdomain(sub=dhost, parent=ihost).
        return dhost.EndsWith(ihost, StringComparison.Ordinal) && dhost.Length > ihost.Length && dhost[dhost.Length - ihost.Length - 1] == '.';
    }

    private static string RefererForURL(GoUrl lastReq, GoUrl newReq, string explicitRef)
    {
        if (lastReq.Scheme == "https" && newReq.Scheme == "http")
        {
            return "";
        }
        if (explicitRef != "")
        {
            return explicitRef;
        }
        GoUrl r = lastReq.Clone();
        r.User = null;
        r.Password = null;
        return r.ToString();
    }

    /// <summary>The default transport: proxy from the environment, Go's pool and timeouts, no redirects.</summary>
    public static SocketsHttpHandler NewDefaultHandler(IReadOnlyList<IPEndPoint>? dns)
    {
        var h = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseProxy = true,
            Proxy = HttpClient.DefaultProxy,
            ConnectTimeout = TimeSpan.FromSeconds(30),
            PooledConnectionIdleTimeout = TimeSpan.FromSeconds(30),
            Expect100ContinueTimeout = TimeSpan.FromSeconds(1),
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            KeepAlivePingDelay = TimeSpan.FromSeconds(30),
        };
        if (dns is { Count: > 0 })
        {
            var resolver = new ServerResolver(dns);
            h.ConnectCallback = resolver.ConnectAsync;
        }
        return h;
    }
}
