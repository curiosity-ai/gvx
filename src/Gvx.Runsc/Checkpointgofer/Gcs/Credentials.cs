// A subset of cloud.google.com/go/auth/credentials DetectDefault (v0.20.0):
// application default credentials from GOOGLE_APPLICATION_CREDENTIALS or the
// gcloud well-known file (service_account and authorized_user files), or
// from the GCE metadata server. Tokens are cached until shortly before they
// expire. External account and impersonated credentials are not ported.

using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Gvx.Runsc.Checkpointgofer.Gcs;

/// <summary>Application default credentials (Go: credentials.DetectDefault and its token provider).</summary>
public sealed class DefaultCredentials : ITokenSource
{
    private const string DefaultUniverse = "googleapis.com";
    private const string DefaultTokenUri = "https://oauth2.googleapis.com/token";

    private readonly Lock _mu = new();
    private readonly Func<(string Token, string Type, long ExpiresInSeconds)> _fetch;
    private string _token = "";
    private string _type = "";
    private long _expiry; // Environment.TickCount64 milliseconds

    /// <summary>The universe domain of the credentials.</summary>
    public string UniverseDomain { get; }

    private DefaultCredentials(string universe, Func<(string, string, long)> fetch)
    {
        UniverseDomain = universe;
        _fetch = fetch;
    }

    /// <inheritdoc/>
    public string AuthorizationHeader()
    {
        lock (_mu)
        {
            // Refresh 225 seconds before expiry, as the auth library does.
            if (_token.Length == 0 || Environment.TickCount64 >= _expiry - 225_000)
            {
                (string t, string ty, long exp) = _fetch();
                _token = t;
                _type = ty;
                _expiry = Environment.TickCount64 + (exp > 0 ? exp * 1000 : 3600_000);
            }
            return StaticTokenSource.TokenTypeName(_type) + " " + _token;
        }
    }

    /// <summary>Finds application default credentials for scope. Throws if there are none.</summary>
    public static DefaultCredentials Detect(string scope, HttpMessageHandler? handler)
    {
        var http = new HttpClient(handler ?? new SocketsHttpHandler(), disposeHandler: handler is null) { Timeout = TimeSpan.FromSeconds(30) };
        string? file = Environment.GetEnvironmentVariable("GOOGLE_APPLICATION_CREDENTIALS");
        if (string.IsNullOrEmpty(file))
        {
            string home = Environment.GetEnvironmentVariable("HOME") ?? "";
            string wk = Path.Combine(home, ".config", "gcloud", "application_default_credentials.json");
            if (File.Exists(wk))
            {
                file = wk;
            }
        }
        if (!string.IsNullOrEmpty(file))
        {
            return FromFile(File.ReadAllBytes(file), scope, http);
        }
        if (OnGCE(http))
        {
            return FromMetadata(scope, http);
        }
        throw new InvalidOperationException("credentials: could not find default credentials. See https://cloud.google.com/docs/authentication/external/set-up-adc for more information");
    }

    private static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    private static DefaultCredentials FromFile(byte[] json, string scope, HttpClient http)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement r = doc.RootElement;
        string type = Str(r, "type");
        string universe = Str(r, "universe_domain");
        if (universe.Length == 0)
        {
            universe = DefaultUniverse;
        }
        switch (type)
        {
            case "service_account":
            {
                string email = Str(r, "client_email");
                string key = Str(r, "private_key");
                string keyID = Str(r, "private_key_id");
                string tokenUri = Str(r, "token_uri");
                if (tokenUri.Length == 0)
                {
                    tokenUri = DefaultTokenUri;
                }
                return new DefaultCredentials(universe, () =>
                {
                    string assertion = SignJwt(email, keyID, key, scope, tokenUri);
                    return PostToken(http, tokenUri, $"grant_type={Uri.EscapeDataString("urn:ietf:params:oauth:grant-type:jwt-bearer")}&assertion={Uri.EscapeDataString(assertion)}");
                });
            }
            case "authorized_user":
            {
                string id = Str(r, "client_id"), secret = Str(r, "client_secret"), refresh = Str(r, "refresh_token");
                string tokenUri = Str(r, "token_uri");
                if (tokenUri.Length == 0)
                {
                    tokenUri = DefaultTokenUri;
                }
                return new DefaultCredentials(universe, () => PostToken(http, tokenUri,
                    $"client_id={Uri.EscapeDataString(id)}&client_secret={Uri.EscapeDataString(secret)}&grant_type=refresh_token&refresh_token={Uri.EscapeDataString(refresh)}"));
            }
            default:
                throw new InvalidOperationException($"credentials: unsupported filetype {GoText.Quote(type)}");
        }
    }

    private static (string, string, long) PostToken(HttpClient http, string uri, string form)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded"),
        };
        using HttpResponseMessage resp = http.Send(req);
        string body = new StreamReader(resp.Content.ReadAsStream()).ReadToEnd();
        if (!resp.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"auth: cannot fetch token: {(int)resp.StatusCode}\nResponse: {body}");
        }
        return ParseToken(body);
    }

    private static (string, string, long) ParseToken(string body)
    {
        using JsonDocument doc = JsonDocument.Parse(body);
        JsonElement r = doc.RootElement;
        long exp = r.TryGetProperty("expires_in", out JsonElement e) && e.ValueKind == JsonValueKind.Number ? e.GetInt64() : 0;
        return (Str(r, "access_token"), Str(r, "token_type"), exp);
    }

    // RS256 JWT for the two-legged OAuth flow.
    private static string SignJwt(string email, string keyID, string pem, string scope, string aud)
    {
        static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string header = keyID.Length != 0
            ? $"{{\"alg\":\"RS256\",\"kid\":{GoText.Quote(keyID)},\"typ\":\"JWT\"}}"
            : "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        string claims = $"{{\"iss\":{GoText.Quote(email)},\"scope\":{GoText.Quote(scope)},\"aud\":{GoText.Quote(aud)},\"exp\":{now + 3600},\"iat\":{now}}}";
        string signing = B64(Encoding.UTF8.GetBytes(header)) + "." + B64(Encoding.UTF8.GetBytes(claims));
        using RSA rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        byte[] sig = rsa.SignData(Encoding.ASCII.GetBytes(signing), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return signing + "." + B64(sig);
    }

    private static string MetadataHost() =>
        Environment.GetEnvironmentVariable("GCE_METADATA_HOST") is { Length: > 0 } h ? h : "169.254.169.254";

    private static string? MetadataGet(HttpClient http, string path, out int status)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"http://{MetadataHost()}/computeMetadata/v1/{path}");
        req.Headers.TryAddWithoutValidation("Metadata-Flavor", "Google");
        using HttpResponseMessage resp = http.Send(req);
        status = (int)resp.StatusCode;
        return new StreamReader(resp.Content.ReadAsStream()).ReadToEnd();
    }

    private static bool OnGCE(HttpClient http)
    {
        if (Environment.GetEnvironmentVariable("GCE_METADATA_HOST") is { Length: > 0 })
        {
            return true;
        }
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            using var req = new HttpRequestMessage(HttpMethod.Get, $"http://{MetadataHost()}");
            req.Headers.TryAddWithoutValidation("Metadata-Flavor", "Google");
            using HttpResponseMessage resp = http.Send(req, cts.Token);
            return resp.Headers.TryGetValues("Metadata-Flavor", out IEnumerable<string>? v) && v.First() == "Google";
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException)
        {
            return false;
        }
    }

    private static DefaultCredentials FromMetadata(string scope, HttpClient http)
    {
        string universe = DefaultUniverse;
        try
        {
            string? u = MetadataGet(http, "universe/universe-domain", out int st);
            if (st == 200 && !string.IsNullOrWhiteSpace(u))
            {
                universe = u.Trim();
            }
        }
        catch (HttpRequestException)
        {
        }
        return new DefaultCredentials(universe, () =>
        {
            string? body = MetadataGet(http, "instance/service-accounts/default/token?scopes=" + Uri.EscapeDataString(scope), out int st);
            if (st != 200)
            {
                throw new InvalidOperationException($"credentials: cannot fetch token: {st}\nResponse: {body}");
            }
            return ParseToken(body!);
        });
    }
}
