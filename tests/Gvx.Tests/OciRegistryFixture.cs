using System.Net;
using System.Text;
using Gvx.Oci;

namespace Gvx.Tests;

/// <summary>
/// The C# twin of the fixture registry in oracle/ocishadow/emit.go: an
/// in-memory registry (localhost:5000), token service (auth.localhost:6000),
/// and blob CDN (cdn.localhost:7000) that logs every request. It must answer
/// exactly as the Go fixture does.
/// </summary>
internal sealed class OciRegistryFixture : HttpMessageHandler
{
    public const string RegistryHost = "localhost:5000";
    public const string AuthHost = "auth.localhost:6000";
    public const string CdnHost = "cdn.localhost:7000";
    public const string Repo = "app";

    public readonly Dictionary<string, byte[]> Manifests = new(StringComparer.Ordinal);
    public readonly Dictionary<string, byte[]> Blobs = new(StringComparer.Ordinal);
    public readonly Dictionary<string, string> Tags = new(StringComparer.Ordinal);
    public readonly Dictionary<string, string> Flags = new(StringComparer.Ordinal);
    public readonly List<string> Log = [];

    private string Flag(string k) => Flags.GetValueOrDefault(k, "");

    private static string Header(HttpRequestMessage req, string name)
    {
        if (req.Headers.NonValidated.TryGetValues(name, out var v))
        {
            return string.Join(", ", v);
        }
        if (req.Content is not null && req.Content.Headers.NonValidated.TryGetValues(name, out var c))
        {
            return string.Join(", ", c);
        }
        return "";
    }

    private sealed class Reply
    {
        public int Status = 200;
        public readonly List<KeyValuePair<string, string>> Headers = [];
        public byte[] Body = [];

        public void Set(string k, string v)
        {
            Headers.RemoveAll(kv => kv.Key == k);
            Headers.Add(new(k, v));
        }
    }

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        byte[] body = [];
        if (request.Content is not null)
        {
            using var ms = new MemoryStream();
            request.Content.ReadAsStream(cancellationToken).CopyTo(ms);
            body = ms.ToArray();
        }
        string accept = Header(request, "Accept");
        if (accept == RegistryClient.ManifestAccept)
        {
            accept = "M";
        }
        string ua = Header(request, "User-Agent").Replace(Pull.HostOS + "/" + Pull.HostArch, "$OS/$ARCH", StringComparison.Ordinal);
        Log.Add($"> {request.Method.Method} {request.RequestUri!.AbsoluteUri} accept={GoText.Quote(accept)} auth={GoText.Quote(Header(request, "Authorization"))} " +
            $"ctype={GoText.Quote(Header(request, "Content-Type"))} referer={GoText.Quote(Header(request, "Referer"))} ua={GoText.Quote(ua)} body={GoText.Quote(Encoding.UTF8.GetString(body))}");
        var reply = new Reply();
        Serve(reply, request);
        Log.Add($"< {reply.Status}");
        var resp = new HttpResponseMessage((HttpStatusCode)reply.Status)
        {
            Content = new ByteArrayContent(request.Method == HttpMethod.Head ? [] : reply.Body),
            RequestMessage = request,
        };
        foreach (KeyValuePair<string, string> kv in reply.Headers)
        {
            if (kv.Key is "Content-Type" or "Content-Length")
            {
                resp.Content.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
            else
            {
                resp.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }
        }
        return resp;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(Send(request, cancellationToken));

    private static void NotFound(Reply w)
    {
        w.Status = 404;
        w.Body = "404 page not found\n"u8.ToArray();
    }

    private static bool BasicAuth(HttpRequestMessage req, out string user, out string pass)
    {
        user = pass = "";
        string auth = Header(req, "Authorization");
        if (auth.Length < 6 || !auth[..6].Equals("Basic ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        string decoded;
        try
        {
            decoded = Encoding.UTF8.GetString(Convert.FromBase64String(auth[6..]));
        }
        catch (FormatException)
        {
            return false;
        }
        int colon = decoded.IndexOf(':');
        if (colon < 0)
        {
            return false;
        }
        user = decoded[..colon];
        pass = decoded[(colon + 1)..];
        return true;
    }

    private void Serve(Reply w, HttpRequestMessage req)
    {
        Uri u = req.RequestUri!;
        string host = u.IsDefaultPort ? u.Host : u.Host + ":" + u.Port;
        string path = u.AbsolutePath;
        switch (host)
        {
            case AuthHost:
                ServeToken(w);
                return;
            case CdnHost:
                {
                    string d = path.StartsWith("/blob/", StringComparison.Ordinal) ? path[6..] : path;
                    if (!Blobs.TryGetValue(d, out byte[]? b))
                    {
                        NotFound(w);
                        return;
                    }
                    w.Body = b;
                    return;
                }
            case RegistryHost:
                break;
            default:
                NotFound(w);
                return;
        }
        if (path == "/token")
        {
            ServeToken(w);
            return;
        }
        if (Flag("basicUser") != "")
        {
            if (!BasicAuth(req, out string user, out string pass) || user != Flag("basicUser") || pass != Flag("basicPass"))
            {
                w.Headers.Add(new("Www-Authenticate", "Basic realm=\"reg\""));
                w.Status = 401;
                return;
            }
        }
        string tok = Flag("requireToken");
        if (tok != "" && Header(req, "Authorization") != "Bearer " + tok)
        {
            foreach (string line in Flag("challenge").Split('\n'))
            {
                w.Headers.Add(new("Www-Authenticate", line));
            }
            w.Status = 401;
            return;
        }
        if (path == "/v2/")
        {
            return;
        }
        string prefix = "/v2/" + Repo + "/";
        if (!path.StartsWith(prefix, StringComparison.Ordinal))
        {
            NotFound(w);
            return;
        }
        string rest = path[prefix.Length..];
        int slash = rest.IndexOf('/');
        string kind = slash < 0 ? rest : rest[..slash];
        string reference = slash < 0 ? "" : rest[(slash + 1)..];
        bool head = req.Method == HttpMethod.Head;
        switch (kind)
        {
            case "manifests":
                {
                    if (Flag("manifestStatus") != "")
                    {
                        w.Status = int.Parse(Flag("manifestStatus"));
                        return;
                    }
                    string d = Tags.TryGetValue(reference, out string? t) ? t : reference;
                    bool found = Manifests.TryGetValue(d, out byte[]? b);
                    if (head && Flag("headStatus") != "")
                    {
                        w.Status = int.Parse(Flag("headStatus"));
                        return;
                    }
                    if (!found)
                    {
                        NotFound(w);
                        return;
                    }
                    w.Set("Content-Type", MediaTypes.ImageManifest);
                    if (Flag("noDigestHeader") == "" || req.Method == HttpMethod.Get)
                    {
                        w.Set("Docker-Content-Digest", d);
                    }
                    if (head)
                    {
                        w.Set("Content-Length", b!.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
                        return;
                    }
                    w.Body = b!;
                    return;
                }
            case "blobs":
                {
                    bool found = Blobs.TryGetValue(reference, out byte[]? b);
                    if (Flags.TryGetValue("tamper:" + reference, out string? tamper))
                    {
                        b = Encoding.UTF8.GetBytes(tamper);
                    }
                    if (!found)
                    {
                        NotFound(w);
                        return;
                    }
                    if (Flag("redirectBlobs") != "")
                    {
                        w.Set("Location", "http://" + CdnHost + "/blob/" + reference);
                        w.Status = 307;
                        return;
                    }
                    if (Flag("redirectLoop") != "")
                    {
                        w.Set("Location", "/v2/" + Repo + "/blobs/" + reference);
                        w.Status = 302;
                        return;
                    }
                    w.Body = b!;
                    return;
                }
            default:
                NotFound(w);
                return;
        }
    }

    private void ServeToken(Reply w)
    {
        if (Flag("tokenStatus") != "")
        {
            w.Status = int.Parse(Flag("tokenStatus"));
            return;
        }
        w.Body = Encoding.UTF8.GetBytes(Flag("tokenBody"));
    }
}
