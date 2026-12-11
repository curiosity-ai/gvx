// The subset of k8s.io/client-go the webhook reaches: rest.InClusterConfig
// (rest/config.go), a typed client's Create (rest/request.go: the protobuf
// request, transformResponse, Result.Error, and the Retry-After retries),
// and the error text of apimachinery's NewGenericServerResponse
// (pkg/api/errors/errors.go). Requests carry the protobuf body Go's
// clientset sends; responses decode metav1.Status from JSON or protobuf.

using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gvx.Runsc;

namespace Gvx.Webhook;

/// <summary>A client for the Kubernetes API server (Go: rest.Config with a clientset).</summary>
internal sealed class KubeClient : IDisposable
{
    /// <summary>Go: rest.InClusterConfig's token file.</summary>
    public static string TokenFile { get; set; } = "/var/run/secrets/kubernetes.io/serviceaccount/token";

    /// <summary>Go: rest.InClusterConfig's root CA file.</summary>
    public static string RootCAFile { get; set; } = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";

    private const int MaxUnstructuredResponseTextBytes = 2048;

    private readonly HttpClient _http;

    public KubeClient(string host, string bearerToken, X509Certificate2Collection? roots = null)
    {
        Host = host.TrimEnd('/');
        BearerToken = bearerToken;
        var handler = new SocketsHttpHandler { UseProxy = false, AutomaticDecompression = DecompressionMethods.GZip };
        if (roots is not null)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert is null)
                    {
                        return false;
                    }
                    using var chain = new X509Chain();
                    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                    chain.ChainPolicy.CustomTrustStore.AddRange(roots);
                    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                    return chain.Build(new X509Certificate2(cert)) && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0;
                },
            };
        }
        _http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>The server URL, such as https://10.0.0.1:443.</summary>
    public string Host { get; }

    public string BearerToken { get; }

    /// <summary>Go: rest.DefaultKubernetesUserAgent for this binary.</summary>
    public string UserAgent { get; set; } = DefaultUserAgent();

    /// <summary>
    /// Go: rest.InClusterConfig. Returns null and Go's error text when the
    /// service environment or the token is missing.
    /// </summary>
    public static KubeClient? InClusterConfig(out string? err)
    {
        err = null;
        string host = Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_HOST") ?? "";
        string port = Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_PORT") ?? "";
        if (host.Length == 0 || port.Length == 0)
        {
            err = "unable to load in-cluster configuration, KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT must be defined";
            return null;
        }
        byte[] token;
        try
        {
            token = GoOs.ReadFile(TokenFile);
        }
        catch (Exception e) when (e is GoPathError or RunscException)
        {
            err = e.Message;
            return null;
        }
        X509Certificate2Collection? roots = null;
        try
        {
            roots = [];
            roots.ImportFromPem(Encoding.ASCII.GetString(GoOs.ReadFile(RootCAFile)));
            if (roots.Count == 0)
            {
                throw new RunscException($"data does not contain any valid RSA or ECDSA certificates");
            }
        }
        catch (Exception e) when (e is GoPathError or RunscException or System.Security.Cryptography.CryptographicException)
        {
            Log.Warningf($"Expected to load root CA config from {RootCAFile}, but got err: {e.Message}");
            roots = null;
        }
        string hostPort = host.Contains(':', StringComparison.Ordinal) ? $"[{host}]:{port}" : $"{host}:{port}";
        return new KubeClient("https://" + hostPort, Encoding.UTF8.GetString(token), roots);
    }

    // Go: buildUserAgent(adjustCommand(os.Args[0]), "v0.0.0", GOOS, GOARCH, "$Format").
    private static string DefaultUserAgent()
    {
        string[] args = GoProcess.Args;
        string cmd = args.Length > 0 ? GoPath.Base(args[0]) : "";
        if (cmd.Length == 0)
        {
            cmd = "unknown";
        }
        string arch = RuntimeInformation.ProcessArchitecture == Architecture.Arm64 ? "arm64" : "amd64";
        string os = OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : "linux";
        return $"{cmd}/v0.0.0 ({os}/{arch}) kubernetes/$Format";
    }

    /// <summary>
    /// POSTs a protobuf object to /apis/group/version/resource. Returns Go's
    /// error text, or null; alreadyExists reports errors.IsAlreadyExists.
    /// </summary>
    public string? Create(string group, string version, string resource, byte[] body, out bool alreadyExists)
    {
        alreadyExists = false;
        string url = $"{Host}/apis/{group}/{version}/{resource}";
        for (int attempt = 0; ; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, url);
            req.Content = new ByteArrayContent(body);
            req.Content.Headers.ContentType = MediaTypeHeaderValue.Parse("application/vnd.kubernetes.protobuf");
            req.Headers.TryAddWithoutValidation("Accept", "application/vnd.kubernetes.protobuf,application/json");
            req.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
            if (BearerToken.Length > 0)
            {
                req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + BearerToken);
            }
            HttpResponseMessage resp;
            try
            {
                resp = _http.Send(req);
            }
            catch (HttpRequestException e)
            {
                return $"Post {GoText.Quote(url)}: {TransportError(e, url)}";
            }
            using (resp)
            {
                int code = (int)resp.StatusCode;
                byte[] data = resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();
                // Go: checkWait retries 429 and 5xx replies that carry Retry-After, ten times at most.
                if (attempt < 10 && (code == 429 || (code >= 500 && code <= 599)) && RetryAfter(resp) is int secs)
                {
                    Thread.Sleep(TimeSpan.FromSeconds(secs));
                    continue;
                }
                return Transform(resp, code, data, group, resource, out alreadyExists);
            }
        }
    }

    private static int? RetryAfter(HttpResponseMessage resp)
    {
        if (!resp.Headers.TryGetValues("Retry-After", out IEnumerable<string>? vs))
        {
            return null;
        }
        string v = vs.First();
        return int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out int s) ? s : null;
    }

    private static string TransportError(HttpRequestException e, string url)
    {
        var uri = new Uri(url);
        string hostPort = $"{uri.Host}:{uri.Port}";
        if (e.InnerException is SocketException se)
        {
            return se.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => $"dial tcp {hostPort}: connect: connection refused",
                SocketError.HostUnreachable => $"dial tcp {hostPort}: connect: no route to host",
                SocketError.NetworkUnreachable => $"dial tcp {hostPort}: connect: network is unreachable",
                SocketError.TimedOut => $"dial tcp {hostPort}: i/o timeout",
                _ => $"dial tcp {hostPort}: {se.Message}",
            };
        }
        return e.Message;
    }

    // Go: Request.transformResponse followed by Result.Into's error.
    private static string? Transform(HttpResponseMessage resp, int code, byte[] body, string group, string resource, out bool alreadyExists)
    {
        alreadyExists = false;
        string contentType = resp.Content.Headers.ContentType?.ToString() ?? "";
        if (contentType.Length == 0)
        {
            contentType = "application/vnd.kubernetes.protobuf";
        }
        string media = contentType.Split(';')[0].Trim().ToLowerInvariant();
        bool known = media is "application/json" or "application/vnd.kubernetes.protobuf" or "application/yaml";
        bool failed = code < 200 || code > 206;
        if (!failed)
        {
            if (!known)
            {
                return $"serializer for {contentType} doesn't exist";
            }
            if (body.Length == 0)
            {
                return $"0-length response with status code: {code} and content type: {contentType}";
            }
            return null;
        }
        string message = "unknown";
        if (media.StartsWith("text/", StringComparison.Ordinal))
        {
            message = Encoding.UTF8.GetString(body.AsSpan(0, Math.Min(body.Length, MaxUnstructuredResponseTextBytes))).Trim();
        }
        (string reason, string text) = GenericServerResponse(code, "POST", group, resource, message);
        // Result.Error: a Status body with status Failure replaces the generic error.
        if (known && body.Length > 0 && KubeProto.DecodeStatus(body, media, out string? status, out string? statusMessage, out string? statusReason) && status == "Failure")
        {
            alreadyExists = statusReason == "AlreadyExists";
            return statusMessage ?? "";
        }
        alreadyExists = reason == "AlreadyExists";
        return text;
    }

    // Go: errors.NewGenericServerResponse; returns the reason and the message.
    private static (string Reason, string Message) GenericServerResponse(int code, string verb, string group, string resource, string serverMessage)
    {
        string reason = "";
        string message = $"the server responded with the status code {code} but did not return more information";
        switch (code)
        {
            case 409:
                reason = verb == "POST" ? "AlreadyExists" : "Conflict";
                message = "the server reported a conflict";
                break;
            case 404:
                reason = "NotFound";
                message = "the server could not find the requested resource";
                break;
            case 400:
                reason = "BadRequest";
                message = "the server rejected our request for an unknown reason";
                break;
            case 401:
                reason = "Unauthorized";
                message = "the server has asked for the client to provide credentials";
                break;
            case 403:
                reason = "Forbidden";
                message = serverMessage;
                break;
            case 406:
                reason = "NotAcceptable";
                message = serverMessage.Length == 0 || serverMessage == "unknown" ? "the server was unable to respond with a content type that the client supports" : serverMessage;
                break;
            case 415:
                reason = "UnsupportedMediaType";
                message = serverMessage;
                break;
            case 405:
                reason = "MethodNotAllowed";
                message = "the server does not allow this method on the requested resource";
                break;
            case 422:
                reason = "Invalid";
                message = "the server rejected our request due to an error in our request";
                break;
            case 503:
                reason = "ServiceUnavailable";
                message = "the server is currently unable to handle the request";
                break;
            case 504:
                reason = "Timeout";
                message = "the server was unable to return a response in the time allotted, but may still be processing the request";
                break;
            case 429:
                reason = "TooManyRequests";
                message = "the server has received too many requests and has asked us to try again later";
                break;
            default:
                if (code >= 500)
                {
                    reason = "InternalError";
                    message = $"an error on the server ({GoText.Quote(serverMessage)}) has prevented the request from succeeding";
                }
                break;
        }
        string qualified = group.Length == 0 ? resource : $"{resource}.{group}";
        if (resource.Length > 0)
        {
            message = $"{message} ({verb.ToLowerInvariant()} {qualified})";
        }
        return (reason, message);
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>The Kubernetes protobuf wire forms the webhook sends and reads.</summary>
internal static class KubeProto
{
    private static readonly byte[] Magic = [(byte)'k', (byte)'8', (byte)'s', 0];

    /// <summary>
    /// The protobuf body client-go sends for the injector's
    /// MutatingWebhookConfiguration: the k8s magic and a runtime.Unknown
    /// holding the gogo-encoded object, which writes empty strings.
    /// </summary>
    public static byte[] MutatingWebhookConfiguration(string name, string webhookName, string serviceName, string serviceNamespace, byte[] caBundle, GoStruct selector)
    {
        var meta = new ProtoWriter();
        meta.String(1, name);
        for (int f = 2; f <= 6; f++)
        {
            meta.String(f, "");
        }
        meta.Varint(7, 0);
        meta.Message(8, new ProtoWriter());

        var service = new ProtoWriter();
        service.String(1, serviceNamespace);
        service.String(2, serviceName);
        var clientConfig = new ProtoWriter();
        clientConfig.Message(1, service);
        clientConfig.Bytes(2, caBundle);

        var rule = new ProtoWriter();
        rule.String(1, "*");
        rule.String(2, "*");
        rule.String(3, "pods");
        var rwo = new ProtoWriter();
        rwo.String(1, "CREATE");
        rwo.Message(2, rule);

        var sel = new ProtoWriter();
        if (selector["MatchLabels"] is Dictionary<string, object?> labels)
        {
            foreach (string k in GoJsonEncode.SortedKeys(labels))
            {
                var e = new ProtoWriter();
                e.String(1, k);
                e.String(2, labels[k] as string ?? "");
                sel.Message(1, e);
            }
        }
        if (selector["MatchExpressions"] is List<object?> exprs)
        {
            foreach (object? o in exprs)
            {
                var r = o as GoStruct;
                var e = new ProtoWriter();
                e.String(1, r?.Str("Key") ?? "");
                e.String(2, r?.Str("Operator") ?? "");
                if (r?["Values"] is List<object?> values)
                {
                    foreach (object? v in values)
                    {
                        e.String(3, v as string ?? "");
                    }
                }
                sel.Message(2, e);
            }
        }

        var hook = new ProtoWriter();
        hook.String(1, webhookName);
        hook.Message(2, clientConfig);
        hook.Message(3, rwo);
        hook.String(4, "Fail");
        hook.Message(5, sel);

        var cfg = new ProtoWriter();
        cfg.Message(1, meta);
        cfg.Message(2, hook);

        var typeMeta = new ProtoWriter();
        typeMeta.String(1, "admissionregistration.k8s.io/v1beta1");
        typeMeta.String(2, "MutatingWebhookConfiguration");
        var unknown = new ProtoWriter();
        unknown.Message(1, typeMeta);
        unknown.Bytes(2, cfg.ToArray());
        unknown.String(3, "");
        unknown.String(4, "");
        return [.. Magic, .. unknown.ToArray()];
    }

    /// <summary>
    /// Decodes a metav1.Status of API version v1 from a JSON or protobuf
    /// body. Returns false when the body holds another kind or does not
    /// decode.
    /// </summary>
    public static bool DecodeStatus(byte[] body, string media, out string? status, out string? message, out string? reason)
    {
        status = message = reason = null;
        if (media == "application/vnd.kubernetes.protobuf")
        {
            if (body.Length < 4 || !body.AsSpan(0, 4).SequenceEqual(Magic))
            {
                return false;
            }
            string apiVersion = "";
            string kind = "";
            byte[] raw = [];
            if (!ProtoReader.Fields(body.AsSpan(4).ToArray(), (f, v) =>
            {
                if (f == 1)
                {
                    ProtoReader.Fields(v, (g, w) =>
                    {
                        if (g == 1)
                        {
                            apiVersion = Encoding.UTF8.GetString(w);
                        }
                        else if (g == 2)
                        {
                            kind = Encoding.UTF8.GetString(w);
                        }
                    });
                }
                else if (f == 2)
                {
                    raw = v;
                }
            }))
            {
                return false;
            }
            if (kind != "Status" || (apiVersion != "v1" && apiVersion.Length != 0))
            {
                return false;
            }
            string? s = null, m = null, r = null;
            if (!ProtoReader.Fields(raw, (f, v) =>
            {
                switch (f)
                {
                    case 2:
                        s = Encoding.UTF8.GetString(v);
                        break;
                    case 3:
                        m = Encoding.UTF8.GetString(v);
                        break;
                    case 4:
                        r = Encoding.UTF8.GetString(v);
                        break;
                }
            }))
            {
                return false;
            }
            status = s;
            message = m;
            reason = r;
            return true;
        }
        object? obj = null;
        if (!GoJsonDecode.Unmarshal(body, K8sTypes.Status, ref obj) || obj is not GoStruct st)
        {
            return false;
        }
        string k2 = st.Str("TypeMeta.Kind");
        string v2 = st.Str("TypeMeta.APIVersion");
        if (k2 != "Status" || (v2 != "v1" && v2.Length != 0))
        {
            return false;
        }
        status = st.Str("Status");
        message = st.Str("Message");
        reason = st.Str("Reason");
        return true;
    }
}

/// <summary>A protobuf encoder for the few messages the webhook writes.</summary>
internal sealed class ProtoWriter
{
    private readonly MemoryStream _buf = new();

    private void Raw(ulong v)
    {
        while (v >= 0x80)
        {
            _buf.WriteByte((byte)(v | 0x80));
            v >>= 7;
        }
        _buf.WriteByte((byte)v);
    }

    public void Varint(int field, ulong v)
    {
        Raw((ulong)(field << 3));
        Raw(v);
    }

    public void Bytes(int field, ReadOnlySpan<byte> b)
    {
        Raw((ulong)((field << 3) | 2));
        Raw((ulong)b.Length);
        _buf.Write(b);
    }

    public void String(int field, string s) => Bytes(field, Encoding.UTF8.GetBytes(s));

    public void Message(int field, ProtoWriter m) => Bytes(field, m.ToArray());

    public byte[] ToArray() => _buf.ToArray();
}

/// <summary>A protobuf decoder that visits the length-delimited fields of a message.</summary>
internal static class ProtoReader
{
    /// <summary>Calls visit for every length-delimited field; false on malformed input.</summary>
    public static bool Fields(byte[] b, Action<int, byte[]> visit)
    {
        int p = 0;
        while (p < b.Length)
        {
            if (!Varint(b, ref p, out ulong key))
            {
                return false;
            }
            int field = (int)(key >> 3);
            switch ((int)(key & 7))
            {
                case 0:
                    if (!Varint(b, ref p, out _))
                    {
                        return false;
                    }
                    break;
                case 1:
                    p += 8;
                    break;
                case 2:
                    if (!Varint(b, ref p, out ulong len) || len > (ulong)(b.Length - p))
                    {
                        return false;
                    }
                    visit(field, b.AsSpan(p, (int)len).ToArray());
                    p += (int)len;
                    break;
                case 5:
                    p += 4;
                    break;
                default:
                    return false;
            }
        }
        return p == b.Length;
    }

    private static bool Varint(byte[] b, ref int p, out ulong v)
    {
        v = 0;
        for (int shift = 0; shift < 64; shift += 7)
        {
            if (p >= b.Length)
            {
                return false;
            }
            byte c = b[p++];
            v |= (ulong)(c & 0x7f) << shift;
            if (c < 0x80)
            {
                return true;
            }
        }
        return false;
    }
}
