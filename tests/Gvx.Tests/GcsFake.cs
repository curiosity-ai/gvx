// C# twin of oracle/gcsshadow/fake.go: a scripted in-memory Google Cloud
// Storage JSON API server, as an HttpMessageHandler. It must answer and log
// every request exactly as the Go fake does.

using System.Buffers.Binary;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc.Checkpointgofer.Gcs;

namespace Gvx.Tests;

internal sealed partial class GcsFake : HttpMessageHandler
{
    [GeneratedRegex("_[0-9a-f]{16}_part_")]
    private static partial Regex RandPart();

    [GeneratedRegex("gl-go/[^ ]+")]
    private static partial Regex GoVersionRe();

    [GeneratedRegex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")]
    private static partial Regex UuidRe();

    public static string Norm(string s) => RandPart().Replace(s, "_R_part_");

    public static string Crc(ReadOnlySpan<byte> b)
    {
        Span<byte> x = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(x, StorageWriter.Crc32CUpdate(0, b));
        return Convert.ToBase64String(x);
    }

    private sealed class Obj
    {
        public byte[] Data = [];
        public long Gen;
        public string CType = "";
        public string SClass = "";

        public string Json(string bucket, string name) =>
            $"{{\"kind\":\"storage#object\",\"name\":{Quote(name)},\"bucket\":{Quote(bucket)},\"generation\":\"{Gen}\",\"metageneration\":\"1\",\"contentType\":{Quote(CType)},\"storageClass\":{Quote(SClass)},\"size\":\"{Data.Length}\",\"crc32c\":\"{Crc(Data)}\"}}";
    }

    private sealed class Upload
    {
        public string Name = "";
        public string CType = "";
        public List<byte> Data = [];
    }

    private sealed class Fault
    {
        public string Op = "";
        public string Sub = "";
        public int Status;
        public int Count;
    }

    private readonly Lock _mu = new();
    private readonly string _bucket;
    private string _battrs;
    private Dictionary<string, Obj> _objs = [];
    private Dictionary<string, Upload> _uploads = [];
    private List<Fault> _faults = [];
    private List<string> _log = [];
    private int _nup;

    public GcsFake(string bucket)
    {
        _bucket = bucket;
        _battrs = $"{{\"kind\":\"storage#bucket\",\"name\":\"{bucket}\",\"storageClass\":\"STANDARD\"}}";
    }

    public void Reset()
    {
        lock (_mu)
        {
            _objs = [];
            _uploads = [];
            _faults = [];
            _nup = 0;
            _battrs = "{\"kind\":\"storage#bucket\",\"name\":\"bkt\",\"storageClass\":\"STANDARD\"}";
        }
    }

    public void SetBucketAttrs(string json)
    {
        lock (_mu)
        {
            _battrs = json;
        }
    }

    private static readonly uint[] s_ieee = MakeIeee();

    private static uint[] MakeIeee()
    {
        var t = new uint[256];
        for (uint i = 0; i < 256; i++)
        {
            uint c = i;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            }
            t[i] = c;
        }
        return t;
    }

    private static uint Ieee(uint crc, ReadOnlySpan<byte> p)
    {
        crc = ~crc;
        foreach (byte b in p)
        {
            crc = s_ieee[(byte)crc ^ b] ^ (crc >> 8);
        }
        return ~crc;
    }

    // Go: gcsGen.
    private static long Gen(string name, byte[] data)
    {
        uint h = Ieee(0, Encoding.UTF8.GetBytes(Norm(name)));
        h = Ieee(h, [0]);
        h = Ieee(h, data);
        return (long)(h % 1000000000) + 1;
    }

    public void Put(string name, byte[] data)
    {
        lock (_mu)
        {
            _objs[name] = new Obj { Data = data, Gen = Gen(name, data), CType = "application/octet-stream", SClass = "STANDARD" };
        }
    }

    public void AddFault(string op, string sub, int status, int count)
    {
        lock (_mu)
        {
            _faults.Add(new Fault { Op = op, Sub = sub, Status = status, Count = count });
        }
    }

    public bool HasLogged(string prefix)
    {
        lock (_mu)
        {
            return _log.Any(l => l.StartsWith(prefix, StringComparison.Ordinal));
        }
    }

    public List<string> TakeLog()
    {
        lock (_mu)
        {
            List<string> l = _log;
            _log = [];
            l.Sort(StringComparer.Ordinal);
            return l;
        }
    }

    public List<string> Objects()
    {
        lock (_mu)
        {
            var o = _objs.Select(kv => $"{Norm(kv.Key)} {kv.Value.Data.Length} {Crc(kv.Value.Data)} {kv.Value.Gen} {kv.Value.SClass}").ToList();
            o.Sort(StringComparer.Ordinal);
            return o;
        }
    }

    private static string Quote(string s)
    {
        var sb = new StringBuilder();
        GoText.AppendJsonString(sb, s);
        return sb.ToString();
    }

    private static string StatusText(int status) => status switch
    {
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        416 => "Requested Range Not Satisfiable",
        _ => status.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };

    private static string ErrBody(int status)
    {
        string msg = StatusText(status);
        return $"{{\"error\":{{\"code\":{status},\"message\":{Quote(msg)},\"errors\":[{{\"message\":{Quote(msg)},\"domain\":\"global\",\"reason\":\"fake\"}}]}}}}";
    }

    // Go: url.ParseQuery.
    private static SortedDictionary<string, List<string>> ParseQuery(string raw)
    {
        var q = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (string part in raw.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            string k = Unescape(eq < 0 ? part : part[..eq], query: true);
            string v = eq < 0 ? "" : Unescape(part[(eq + 1)..], query: true);
            if (!q.TryGetValue(k, out List<string>? l))
            {
                q[k] = l = [];
            }
            l.Add(v);
        }
        return q;
    }

    private static string Unescape(string s, bool query)
    {
        var b = new List<byte>();
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '%' && i + 2 < s.Length + 0 && i + 2 <= s.Length - 1)
            {
                b.Add(Convert.ToByte(s.Substring(i + 1, 2), 16));
                i += 2;
            }
            else if (query && s[i] == '+')
            {
                b.Add((byte)' ');
            }
            else
            {
                b.AddRange(Encoding.UTF8.GetBytes(s[i].ToString()));
            }
        }
        return Encoding.UTF8.GetString(b.ToArray());
    }

    private static string Get(SortedDictionary<string, List<string>> q, string k) => q.TryGetValue(k, out List<string>? l) && l.Count > 0 ? l[0] : "";

    private static Dictionary<string, string> Headers(HttpRequestMessage req)
    {
        var h = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var kv in req.Headers.NonValidated)
        {
            h[kv.Key] = string.Join(",", kv.Value);
        }
        if (req.Content is not null)
        {
            foreach (var kv in req.Content.Headers.NonValidated)
            {
                h[kv.Key] = string.Join(",", kv.Value);
            }
        }
        return h;
    }

    private static readonly string[] s_logged =
    [
        "authorization", "content-range", "range", "content-type", "x-upload-content-type",
        "x-goog-api-client", "x-goog-gcs-idempotency-token", "x-guploader-no-308", "x-goog-hash", "user-agent",
        "x-goog-user-project", "accept-encoding",
    ];

    // Go: gcsHeaders.
    private static string HeaderDesc(Dictionary<string, string> h)
    {
        var keys = h.Keys.Select(k => k.ToLowerInvariant()).Where(k => s_logged.Contains(k)).ToList();
        keys.Sort(StringComparer.Ordinal);
        var parts = new List<string>();
        foreach (string k in keys)
        {
            string v = h[k];
            if (k == "content-type" && v.StartsWith("multipart/", StringComparison.Ordinal))
            {
                v = "multipart/related";
            }
            v = GoVersionRe().Replace(v, "gl-go/V");
            v = UuidRe().Replace(v, "UUID");
            parts.Add(k + "=" + v);
        }
        return string.Join("|", parts);
    }

    private static string QueryDesc(SortedDictionary<string, List<string>> q) =>
        string.Join("&", q.SelectMany(kv => kv.Value.Select(v => kv.Key + "=" + Norm(v))));

    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        byte[] body = request.Content is null ? [] : ReadAll(request.Content, cancellationToken);
        Uri u = request.RequestUri!;
        string path = u.AbsolutePath;
        SortedDictionary<string, List<string>> q = ParseQuery(u.Query);
        Dictionary<string, string> h = Headers(request);
        string method = request.Method.Method;
        string op, name = "", name2 = "";
        const string sp = "/storage/v1/b/";
        const string up = "/upload/storage/v1/b/";
        if (path.StartsWith(up, StringComparison.Ordinal))
        {
            string rest = path[up.Length..];
            if (rest != _bucket + "/o")
            {
                op = "bad";
            }
            else if (Get(q, "upload_id") != "")
            {
                op = "chunk";
            }
            else if (Get(q, "uploadType") == "multipart")
            {
                op = "multipart";
            }
            else if (Get(q, "uploadType") == "resumable")
            {
                op = "resumable";
            }
            else
            {
                op = "bad";
            }
            name = Get(q, "name");
        }
        else if (path.StartsWith(sp, StringComparison.Ordinal))
        {
            string[] segs = path[sp.Length..].Split('/').Select(s => Unescape(s, query: false)).ToArray();
            if (segs.Length == 1 && method == "GET")
            {
                op = "bucket";
            }
            else if (segs.Length == 3 && segs[1] == "o" && method == "GET" && Get(q, "alt") == "media")
            {
                (op, name) = ("media", segs[2]);
            }
            else if (segs.Length == 3 && segs[1] == "o" && method == "DELETE")
            {
                (op, name) = ("delete", segs[2]);
            }
            else if (segs.Length == 4 && segs[1] == "o" && segs[3] == "compose" && method == "POST")
            {
                (op, name) = ("compose", segs[2]);
            }
            else if (segs.Length == 6 && segs[1] == "o" && segs[3] == "moveTo" && segs[4] == "o" && method == "POST")
            {
                (op, name, name2) = ("move", segs[2], segs[5]);
            }
            else if (segs.Length == 8 && segs[1] == "o" && segs[3] == "rewriteTo" && segs[4] == "b" && segs[6] == "o" && method == "POST")
            {
                (op, name, name2) = ("rewrite", segs[2], segs[7]);
            }
            else
            {
                op = "bad";
            }
            if (segs[0] != _bucket)
            {
                op = "nobucket";
            }
        }
        else
        {
            op = "bad";
        }

        lock (_mu)
        {
            string line = $"{op} {method} {Norm(name)} {Norm(name2)} q={QueryDesc(q)} h={HeaderDesc(h)}";
            (int status, byte[] rbody, Dictionary<string, string>? rh, string bdesc) = Serve(op, name, name2, q, h, body);
            string rdesc = Norm(Encoding.UTF8.GetString(rbody));
            if (op == "media" && status / 100 == 2)
            {
                rdesc = $"len={rbody.Length};crc={Crc(rbody)}";
            }
            var rhk = (rh ?? []).Where(kv => kv.Key != "Location").Select(kv => kv.Key + "=" + kv.Value).ToList();
            rhk.Sort(StringComparer.Ordinal);
            _log.Add($"{line} b={bdesc} -> {status} {string.Join("|", rhk)} {rdesc}");
            var resp = new HttpResponseMessage((HttpStatusCode)status) { RequestMessage = request };
            resp.Content = new ByteArrayContent(rbody);
            foreach ((string k, string v) in rh ?? [])
            {
                string val = k == "Location" ? $"{u.Scheme}://{u.Authority}{v}" : v;
                if (k == "Content-Range")
                {
                    resp.Content.Headers.TryAddWithoutValidation(k, val);
                }
                else
                {
                    resp.Headers.TryAddWithoutValidation(k, val);
                }
            }
            if (rbody.Length != 0)
            {
                resp.Content.Headers.TryAddWithoutValidation("Content-Type", op == "media" && status / 100 == 2 ? "application/octet-stream" : "application/json; charset=UTF-8");
            }
            resp.Content.Headers.ContentLength = rbody.Length;
            return resp;
        }
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(Send(request, cancellationToken));

    private static byte[] ReadAll(HttpContent c, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        c.CopyTo(ms, null, ct);
        return ms.ToArray();
    }

    private int TakeFault(string op, string name)
    {
        foreach (Fault f in _faults)
        {
            if (f.Op == op && Norm(name).Contains(f.Sub, StringComparison.Ordinal) && f.Count != 0)
            {
                if (f.Count > 0)
                {
                    f.Count--;
                }
                return f.Status;
            }
        }
        return 0;
    }

    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    private (int, byte[], Dictionary<string, string>?, string) Serve(string op, string name, string name2, SortedDictionary<string, List<string>> q, Dictionary<string, string> h, byte[] body)
    {
        string bdesc = BodyDesc(h, body);
        int st = TakeFault(op, name);
        if (st != 0)
        {
            return (st, B(ErrBody(st)), null, bdesc);
        }
        switch (op)
        {
            case "bucket":
                return (200, B(_battrs), null, bdesc);
            case "media":
            {
                if (!_objs.TryGetValue(name, out Obj? o))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                if (Get(q, "generation") is { Length: > 0 } g && g != o.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                var rh = new Dictionary<string, string> { ["X-Goog-Generation"] = o.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture), ["X-Goog-Metageneration"] = "1" };
                if (!h.TryGetValue("Range", out string? rg))
                {
                    rh["X-Goog-Hash"] = "crc32c=" + Crc(o.Data);
                    return (200, o.Data, rh, bdesc);
                }
                Match m = Regex.Match(rg, "^bytes=([0-9]+)-([0-9]+)$");
                if (!m.Success)
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                long start = long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                long end = long.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
                long size = o.Data.Length;
                if (start >= size)
                {
                    return (416, B(ErrBody(416)), null, bdesc);
                }
                end = Math.Min(end, size - 1);
                rh["Content-Range"] = $"bytes {start}-{end}/{size}";
                return (206, o.Data[(int)start..(int)(end + 1)], rh, bdesc);
            }
            case "delete":
            {
                if (!_objs.TryGetValue(name, out Obj? o) || (Get(q, "generation") != "" && Get(q, "generation") != o.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                _objs.Remove(name);
                return (204, [], null, bdesc);
            }
            case "multipart":
            {
                if (!Multipart(h, body, out string meta, out string ctype, out byte[] media))
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                return Create(name, meta, ctype, media, bdesc);
            }
            case "resumable":
            {
                _nup++;
                string id = $"U{_nup}";
                _uploads[id] = new Upload { Name = name, CType = h.GetValueOrDefault("X-Upload-Content-Type", "") };
                return (200, [], new Dictionary<string, string> { ["Location"] = $"/upload/storage/v1/b/{Uri.EscapeDataString(_bucket)}/o?name={Gvx.Oci.GoUrl.QueryEscape(name)}&uploadType=resumable&upload_id={id}" }, bdesc);
            }
            case "chunk":
            {
                if (!_uploads.TryGetValue(Get(q, "upload_id"), out Upload? up))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                string cr = h.GetValueOrDefault("Content-Range", "");
                long a, b, total = 0;
                bool final = false;
                Match m;
                if ((m = Regex.Match(cr, @"^bytes \*/([0-9]+)$")).Success)
                {
                    total = long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                    (a, b) = (total, total - 1);
                    final = true;
                }
                else if ((m = Regex.Match(cr, @"^bytes ([0-9]+)-([0-9]+)/\*$")).Success)
                {
                    a = long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                    b = long.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
                }
                else if ((m = Regex.Match(cr, @"^bytes ([0-9]+)-([0-9]+)/([0-9]+)$")).Success)
                {
                    a = long.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                    b = long.Parse(m.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture);
                    total = long.Parse(m.Groups[3].Value, System.Globalization.CultureInfo.InvariantCulture);
                    final = true;
                }
                else
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                if (a != up.Data.Count || b - a + 1 != body.Length)
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                up.Data.AddRange(body);
                if (!final)
                {
                    return (200, [], new Dictionary<string, string> { ["X-Http-Status-Code-Override"] = "308", ["Range"] = $"bytes=0-{up.Data.Count - 1}" }, bdesc);
                }
                if (total != up.Data.Count)
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                _uploads.Remove(Get(q, "upload_id"));
                return Create(up.Name, "", up.CType, [.. up.Data], bdesc);
            }
            case "compose":
            {
                byte[]? data = [];
                string sclass = "STANDARD";
                string ctype = "";
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(body);
                    JsonElement r = doc.RootElement;
                    if (r.TryGetProperty("destination", out JsonElement d) && d.TryGetProperty("contentType", out JsonElement ct))
                    {
                        ctype = ct.GetString() ?? "";
                    }
                    int i = 0;
                    var acc = new List<byte>();
                    foreach (JsonElement s in r.GetProperty("sourceObjects").EnumerateArray())
                    {
                        string sn = s.GetProperty("name").GetString()!;
                        string sg = s.TryGetProperty("generation", out JsonElement gv) ? gv.GetString()! : "";
                        if (!_objs.TryGetValue(sn, out Obj? o) || (sg != "" && sg != o.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                        {
                            return (404, B(ErrBody(404)), null, bdesc);
                        }
                        if (i == 0)
                        {
                            sclass = o.SClass;
                        }
                        acc.AddRange(o.Data);
                        i++;
                    }
                    data = [.. acc];
                }
                catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
                {
                    return (400, B(ErrBody(400)), null, bdesc);
                }
                var no = new Obj { Data = data, Gen = Gen(name, data), CType = ctype, SClass = sclass };
                _objs[name] = no;
                return (200, B(no.Json(_bucket, name)), null, bdesc);
            }
            case "move":
            {
                if (!_objs.TryGetValue(name, out Obj? o))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                _objs.Remove(name);
                var n = new Obj { Data = o.Data, Gen = Gen(name2, o.Data), CType = o.CType, SClass = o.SClass };
                _objs[name2] = n;
                return (200, B(n.Json(_bucket, name2)), null, bdesc);
            }
            case "rewrite":
            {
                if (!_objs.TryGetValue(name, out Obj? o) || (Get(q, "sourceGeneration") != "" && Get(q, "sourceGeneration") != o.Gen.ToString(System.Globalization.CultureInfo.InvariantCulture)))
                {
                    return (404, B(ErrBody(404)), null, bdesc);
                }
                string ctype = "", sclass = "";
                if (body.Length > 0)
                {
                    try
                    {
                        using JsonDocument doc = JsonDocument.Parse(body);
                        if (doc.RootElement.TryGetProperty("contentType", out JsonElement c))
                        {
                            ctype = c.GetString() ?? "";
                        }
                        if (doc.RootElement.TryGetProperty("storageClass", out JsonElement s))
                        {
                            sclass = s.GetString() ?? "";
                        }
                    }
                    catch (JsonException)
                    {
                        return (400, B(ErrBody(400)), null, bdesc);
                    }
                }
                var n = new Obj { Data = o.Data, Gen = Gen(name2, o.Data), CType = ctype, SClass = sclass.Length != 0 ? sclass : o.SClass };
                _objs[name2] = n;
                return (200, B($"{{\"kind\":\"storage#rewriteResponse\",\"totalBytesRewritten\":\"{o.Data.Length}\",\"objectSize\":\"{o.Data.Length}\",\"done\":true,\"resource\":{n.Json(_bucket, name2)}}}"), null, bdesc);
            }
            case "nobucket":
                return (404, B(ErrBody(404)), null, bdesc);
        }
        return (400, B(ErrBody(400)), null, bdesc);
    }

    private (int, byte[], Dictionary<string, string>?, string) Create(string name, string meta, string ctype, byte[] data, string bdesc)
    {
        string sclass = "STANDARD";
        if (meta != "")
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(meta);
                if (doc.RootElement.TryGetProperty("storageClass", out JsonElement s) && s.GetString() is { Length: > 0 } sc)
                {
                    sclass = sc;
                }
            }
            catch (JsonException)
            {
            }
        }
        var o = new Obj { Data = data, Gen = Gen(name, data), CType = ctype, SClass = sclass };
        _objs[name] = o;
        return (200, B(o.Json(_bucket, name)), null, bdesc);
    }

    // Go: gcsMultipart, for the framing mime/multipart writes.
    private static bool Multipart(Dictionary<string, string> h, byte[] body, out string meta, out string ctype, out byte[] media)
    {
        meta = ctype = "";
        media = [];
        string ct = h.GetValueOrDefault("Content-Type", "");
        int bi = ct.IndexOf("boundary=", StringComparison.Ordinal);
        if (bi < 0)
        {
            return false;
        }
        byte[] delim = Encoding.ASCII.GetBytes("--" + ct[(bi + 9)..]);
        var parts = new List<(string Headers, byte[] Body)>();
        ReadOnlySpan<byte> s = body;
        if (!s.StartsWith(delim))
        {
            return false;
        }
        s = s[delim.Length..];
        while (true)
        {
            if (s.StartsWith("--"u8))
            {
                break;
            }
            if (!s.StartsWith("\r\n"u8))
            {
                return false;
            }
            s = s[2..];
            int he = s.IndexOf("\r\n\r\n"u8);
            if (he < 0)
            {
                return false;
            }
            string headers = Encoding.ASCII.GetString(s[..he]);
            s = s[(he + 4)..];
            byte[] next = [.. "\r\n"u8, .. delim];
            int pe = s.IndexOf(next);
            if (pe < 0)
            {
                return false;
            }
            parts.Add((headers, s[..pe].ToArray()));
            s = s[(pe + next.Length)..];
        }
        if (parts.Count != 2)
        {
            return false;
        }
        meta = Encoding.UTF8.GetString(parts[0].Body);
        foreach (string l in parts[1].Headers.Split("\r\n"))
        {
            if (l.StartsWith("Content-Type: ", StringComparison.OrdinalIgnoreCase))
            {
                ctype = l[14..];
            }
        }
        media = parts[1].Body;
        return true;
    }

    // Go: gcsBodyDesc.
    private static string BodyDesc(Dictionary<string, string> h, byte[] body)
    {
        string ct = h.GetValueOrDefault("Content-Type", "");
        if (ct.StartsWith("multipart/", StringComparison.Ordinal))
        {
            if (!Multipart(h, body, out string meta, out string mct, out byte[] media))
            {
                return "badmultipart";
            }
            return $"meta={Norm(meta.Trim())};type={mct};len={media.Length};crc={Crc(media)}";
        }
        if (ct.StartsWith("application/json", StringComparison.Ordinal))
        {
            return "json=" + Norm(Encoding.UTF8.GetString(body).Trim());
        }
        if (body.Length == 0)
        {
            return "-";
        }
        return $"len={body.Length};crc={Crc(body)}";
    }
}
