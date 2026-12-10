// HTTP egress proxy: the policy document, its parser, and the compiled rule
// set. This is a C#-only feature with no Go source; see
// docs/port/http-proxy.md for the format.
//
// The policy is the "http" member of a NAT policy document. Go's
// ParseNATPolicy rejects that member as an unknown field; ParseDocument
// accepts it only when a caller enables the proxy, and hands the "egress"
// and "ingress" members to the unchanged NAT parser, so their errors keep
// Go's text.

using System.Text;
using System.Text.Json;
using Gvx.Errors;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>What a rule or the default does with a request.</summary>
public enum HttpAction : byte
{
    /// <summary>Forward the request upstream.</summary>
    Allow,

    /// <summary>Answer the request with a deny response.</summary>
    Deny,
}

/// <summary>How a rule matches the path.</summary>
public enum HttpPathKind : byte
{
    /// <summary>Any path.</summary>
    Any,

    /// <summary>The path starts with the pattern.</summary>
    Prefix,

    /// <summary>The path equals the pattern.</summary>
    Exact,

    /// <summary>The path matches the glob.</summary>
    Glob,
}

/// <summary>Which decisions the proxy reports through the event stream.</summary>
public enum HttpAuditMode : byte
{
    /// <summary>Every decision.</summary>
    All,

    /// <summary>Only denials and errors.</summary>
    Deny,

    /// <summary>None.</summary>
    None,
}

/// <summary>A header condition of a rule.</summary>
public sealed class HttpHeaderCondition
{
    /// <summary>The field name, compared without case.</summary>
    public byte[] Name = [];

    /// <summary>The exact value, or null.</summary>
    public byte[]? Value;

    /// <summary>The value prefix, or null.</summary>
    public byte[]? Prefix;

    /// <summary>True when the field must be absent.</summary>
    public bool Absent;

    /// <summary>Whether headers satisfy the condition.</summary>
    public bool Matches(in HttpHeaderView headers)
    {
        int i = headers.IndexOf(Name);
        if (Absent)
        {
            return i < 0;
        }
        for (; i >= 0; i = headers.IndexOf(Name, i + 1))
        {
            ReadOnlySpan<byte> v = headers.Value(i);
            if (Value is not null ? v.SequenceEqual(Value) : Prefix is null || v.StartsWith(Prefix))
            {
                return true;
            }
        }
        return false;
    }
}

/// <summary>A header that a rule sets or adds.</summary>
public sealed class HttpHeaderEdit
{
    /// <summary>The field name, as written in the policy.</summary>
    public byte[] Name = [];

    /// <summary>The complete field line, "Name: value\r\n", with any secret already in place.</summary>
    internal byte[] Line = [];

    /// <summary>The secret name, or "".</summary>
    public string Secret = "";
}

/// <summary>One compiled rule.</summary>
public sealed class HttpRule
{
    /// <summary>The rule name for audit records (rule-N when the policy names none).</summary>
    public string Name = "";

    /// <summary>The action.</summary>
    public HttpAction Action;

    /// <summary>The scheme constraint.</summary>
    public HttpScheme Scheme;

    /// <summary>The port constraint, or -1.</summary>
    public int Port = -1;

    /// <summary>True when any host matches.</summary>
    public bool AnyHost = true;

    /// <summary>The exact host in lower case, or null.</summary>
    public byte[]? Host;

    /// <summary>The suffix that a wildcard host matches (".example.com"), or null.</summary>
    public byte[]? HostSuffix;

    /// <summary>The allowed methods, or null for any.</summary>
    public byte[][]? Methods;

    /// <summary>How the path matches.</summary>
    public HttpPathKind PathKind;

    /// <summary>The path pattern for Prefix and Exact.</summary>
    public byte[] Path = [];

    /// <summary>The glob for Glob.</summary>
    public HttpGlob? Glob;

    /// <summary>The header conditions.</summary>
    public HttpHeaderCondition[] Headers = [];

    /// <summary>Headers that replace every field of the same name.</summary>
    public HttpHeaderEdit[] Set = [];

    /// <summary>Headers appended after the request's own.</summary>
    public HttpHeaderEdit[] Add = [];

    /// <summary>Field names removed from the request.</summary>
    public byte[][] Remove = [];

    /// <summary>The deny response with "Connection: keep-alive".</summary>
    internal byte[] DenyKeepAlive = [];

    /// <summary>The deny response with "Connection: close".</summary>
    internal byte[] DenyClose = [];

    /// <summary>The deny status.</summary>
    public int Status;

    /// <summary>Whether the rule edits headers.</summary>
    public bool Edits => Set.Length != 0 || Add.Length != 0 || Remove.Length != 0;

    /// <summary>Whether the rule could match a request with these scheme, host, and port.</summary>
    internal bool MatchesEndpoint(HttpScheme scheme, ReadOnlySpan<byte> host, int port)
    {
        if (Scheme != HttpScheme.Any && Scheme != scheme)
        {
            return false;
        }
        if (Port >= 0 && Port != port)
        {
            return false;
        }
        if (AnyHost)
        {
            return true;
        }
        if (Host is not null)
        {
            return host.SequenceEqual(Host);
        }
        return host.Length > HostSuffix!.Length && host.EndsWith(HostSuffix);
    }

    /// <summary>Whether the rule matches req.</summary>
    public bool Matches(in HttpRequestView req)
    {
        if (!MatchesEndpoint(req.Scheme, req.Host, req.Port))
        {
            return false;
        }
        if (Methods is not null)
        {
            bool found = false;
            foreach (byte[] m in Methods)
            {
                if (req.Method.SequenceEqual(m))
                {
                    found = true;
                    break;
                }
            }
            if (!found)
            {
                return false;
            }
        }
        switch (PathKind)
        {
            case HttpPathKind.Prefix when !req.Path.StartsWith(Path):
            case HttpPathKind.Exact when !req.Path.SequenceEqual(Path):
            case HttpPathKind.Glob when !Glob!.Match(req.Path):
                return false;
        }
        foreach (HttpHeaderCondition c in Headers)
        {
            if (!c.Matches(req.Headers))
            {
                return false;
            }
        }
        return true;
    }
}

/// <summary>The result of one policy decision.</summary>
public readonly struct HttpDecision
{
    /// <summary>The matching rule, or null for the default.</summary>
    public readonly HttpRule? Rule;

    /// <summary>The action.</summary>
    public readonly HttpAction Action;

    internal HttpDecision(HttpRule? rule, HttpAction action)
    {
        Rule = rule;
        Action = action;
    }

    /// <summary>The rule name, or "default".</summary>
    public string RuleName => Rule?.Name ?? "default";
}

/// <summary>Size limits of request parsing.</summary>
public readonly record struct HttpLimits(int MaxRequestLine, int MaxHeaderBytes, int MaxHeaders, int HeaderTimeoutSeconds)
{
    /// <summary>The defaults: 8 KiB request lines, 64 KiB header blocks, 128 fields, 30 s.</summary>
    public static readonly HttpLimits Default = new(8 << 10, 64 << 10, 128, 30);
}

/// <summary>A validated, compiled HTTP policy.</summary>
public sealed class CompiledHttpPolicy
{
    /// <summary>The policy JSON as given (the "http" member).</summary>
    public byte[] Source = [];

    /// <summary>The default action.</summary>
    public HttpAction Default = HttpAction.Deny;

    /// <summary>The ordered rules.</summary>
    public HttpRule[] Rules = [];

    /// <summary>TCP ports that carry plain HTTP.</summary>
    public int[] HttpPorts = [80];

    /// <summary>TCP ports that carry HTTP inside TLS.</summary>
    public int[] HttpsPorts = [443];

    /// <summary>The explicit proxy port on 10.0.2.3, or 0.</summary>
    public int ExplicitPort;

    /// <summary>Whether TCP flows to other ports pass through unfiltered.</summary>
    public bool OtherTcpAllowed;

    /// <summary>Whether UDP flows other than the DNS relay pass.</summary>
    public bool OtherUdpAllowed;

    /// <summary>Whether TLS clients that send no SNI may proceed, with the destination address as the host.</summary>
    public bool NoSniAllowed;

    /// <summary>Which decisions are audited.</summary>
    public HttpAuditMode Audit = HttpAuditMode.All;

    /// <summary>Parser limits.</summary>
    public HttpLimits Limits = HttpLimits.Default;

    /// <summary>The secret sources the policy names.</summary>
    public Dictionary<string, HttpSecretSource> Secrets = new(StringComparer.Ordinal);

    /// <summary>The default deny response with keep-alive.</summary>
    internal byte[] DenyKeepAlive = [];

    /// <summary>The default deny response with close.</summary>
    internal byte[] DenyClose = [];

    /// <summary>The default deny status.</summary>
    public int DenyStatus = 403;

    /// <summary>Applies the first matching rule, or the default.</summary>
    public HttpDecision Decide(in HttpRequestView req)
    {
        foreach (HttpRule r in Rules)
        {
            if (r.Matches(req))
            {
                return new HttpDecision(r, r.Action);
            }
        }
        return new HttpDecision(null, Default);
    }

    /// <summary>Whether some request to this endpoint could be allowed.</summary>
    public bool MayAllow(HttpScheme scheme, ReadOnlySpan<byte> host, int port)
    {
        foreach (HttpRule r in Rules)
        {
            if (r.Action == HttpAction.Allow && r.MatchesEndpoint(scheme, host, port))
            {
                return true;
            }
        }
        return Default == HttpAction.Allow;
    }

    /// <summary>Whether port carries plain HTTP.</summary>
    public bool IsHttpPort(int port) => Array.IndexOf(HttpPorts, port) >= 0;

    /// <summary>Whether port carries HTTPS.</summary>
    public bool IsHttpsPort(int port) => Array.IndexOf(HttpsPorts, port) >= 0;
}

/// <summary>The parser and compiler of HTTP policies.</summary>
public static class HttpPolicy
{
    /// <summary>The largest "http" member.</summary>
    public const int MaxPolicyBytes = 64 << 10;

    /// <summary>The largest document that also holds NAT sections.</summary>
    public const int MaxDocumentBytes = MaxPolicyBytes * 2;

    /// <summary>The most rules.</summary>
    public const int MaxRules = 1024;

    private const int MaxBodyBytes = 4 << 10;
    private const int MaxListItems = 64;

    private static readonly JsonDocumentOptions s_jsonOptions = new() { MaxDepth = 16, CommentHandling = JsonCommentHandling.Disallow, AllowTrailingCommas = false };

    /// <summary>
    /// Splits a policy document with the "egress", "ingress", and "http"
    /// members. The NAT members are re-parsed with the Go-compatible
    /// ParseNATPolicy; nat is null when the document has neither. http is
    /// the raw "http" member, or null when absent.
    /// </summary>
    public static GoError? ParseDocument(ReadOnlySpan<byte> data, out NATPolicyConfig? nat, out byte[]? http)
    {
        nat = null;
        http = null;
        if (data.Length > MaxDocumentBytes)
        {
            return new GoError($"policy document exceeds {MaxDocumentBytes >> 10} KiB");
        }
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(data.ToArray(), s_jsonOptions);
        }
        catch (JsonException e)
        {
            return new GoError("parse policy document: " + e.Message);
        }
        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return new GoError("parse policy document: expected an object");
            }
            var natParts = new List<string>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (JsonProperty p in doc.RootElement.EnumerateObject())
            {
                if (!seen.Add(p.Name))
                {
                    return new GoError($"parse policy document: duplicate field {GoText.Quote(p.Name)}");
                }
                switch (p.Name)
                {
                    case "egress":
                    case "ingress":
                        natParts.Add("\"" + p.Name + "\":" + p.Value.GetRawText());
                        break;
                    case "http":
                        http = Encoding.UTF8.GetBytes(p.Value.GetRawText());
                        break;
                    default:
                        return new GoError($"parse policy document: unknown field {GoText.Quote(p.Name)}");
                }
            }
            if (natParts.Count != 0)
            {
                byte[] natDoc = Encoding.UTF8.GetBytes("{" + string.Join(",", natParts) + "}");
                if (NatPolicy.ParseNATPolicy(natDoc, out NATPolicyConfig cfg) is { } err)
                {
                    return err;
                }
                nat = cfg;
            }
        }
        return null;
    }

    /// <summary>
    /// Parses and compiles the "http" member. secrets holds the values that
    /// were read before the lockdown; every secret the policy names must be
    /// in it with the same source. Pass null to only validate the policy
    /// (secret references are then checked against the policy's own list).
    /// </summary>
    public static GoError? Compile(ReadOnlySpan<byte> json, HttpSecretStore? secrets, out CompiledHttpPolicy? policy)
    {
        policy = null;
        if (json.Length > MaxPolicyBytes)
        {
            return new GoError($"http policy exceeds {MaxPolicyBytes >> 10} KiB");
        }
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json.ToArray(), s_jsonOptions);
        }
        catch (JsonException e)
        {
            return new GoError("parse http policy: " + e.Message);
        }
        using (doc)
        {
            var p = new CompiledHttpPolicy { Source = json.ToArray() };
            try
            {
                CompileRoot(doc.RootElement, secrets, p);
            }
            catch (PolicyError e)
            {
                return new GoError("http policy: " + e.Message);
            }
            policy = p;
            return null;
        }
    }

    /// <summary>Reads the secrets that a policy names (before the host lockdown).</summary>
    public static GoError? LoadSecrets(CompiledHttpPolicy policy, Func<string, string?> getenv, Func<string, int, byte[]> readFile, out HttpSecretStore store) =>
        HttpSecretStore.Load(policy.Secrets, getenv, readFile, out store);

    private sealed class PolicyError(string message) : Exception(message);

    private static void Fail(string path, string message) => throw new PolicyError(path.Length == 0 ? message : path + ": " + message);

    private delegate void Field(JsonElement v, string path);

    private static void Fields(JsonElement obj, string path, Dictionary<string, Field> fields)
    {
        if (obj.ValueKind != JsonValueKind.Object)
        {
            Fail(path, "expected an object");
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (JsonProperty p in obj.EnumerateObject())
        {
            string sub = path.Length == 0 ? p.Name : path + "." + p.Name;
            if (!seen.Add(p.Name))
            {
                Fail(path, $"duplicate field {GoText.Quote(p.Name)}");
            }
            if (!fields.TryGetValue(p.Name, out Field? f))
            {
                Fail(path, $"unknown field {GoText.Quote(p.Name)}");
            }
            f!(p.Value, sub);
        }
    }

    private static string Str(JsonElement v, string path, bool allowEmpty = false)
    {
        if (v.ValueKind != JsonValueKind.String)
        {
            Fail(path, "expected a string");
        }
        string s = v.GetString()!;
        if (!allowEmpty && s.Length == 0)
        {
            Fail(path, "must not be empty");
        }
        return s;
    }

    private static int Int(JsonElement v, string path, int min, int max)
    {
        if (v.ValueKind != JsonValueKind.Number || !v.TryGetInt32(out int x))
        {
            throw new PolicyError($"{path}: expected an integer");
        }
        if (x < min || x > max)
        {
            Fail(path, $"must be in [{min}, {max}]");
        }
        return x;
    }

    private static bool Bool(JsonElement v, string path)
    {
        if (v.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            Fail(path, "expected true or false");
        }
        return v.GetBoolean();
    }

    private static List<JsonElement> Array(JsonElement v, string path, int max)
    {
        if (v.ValueKind != JsonValueKind.Array)
        {
            Fail(path, "expected an array");
        }
        var items = new List<JsonElement>();
        foreach (JsonElement e in v.EnumerateArray())
        {
            if (items.Count == max)
            {
                Fail(path, $"more than {max} items");
            }
            items.Add(e);
        }
        return items;
    }

    private static HttpAction ActionOf(string s, string path) => s switch
    {
        "allow" => HttpAction.Allow,
        "deny" => HttpAction.Deny,
        _ => throw new PolicyError($"{path}: must be \"allow\" or \"deny\""),
    };

    private static int[] Ports(JsonElement v, string path)
    {
        var ports = new List<int>();
        int i = 0;
        foreach (JsonElement e in Array(v, path, MaxListItems))
        {
            int port = Int(e, $"{path}[{i++}]", 1, 65535);
            if (ports.Contains(port))
            {
                Fail(path, $"duplicate port {port}");
            }
            ports.Add(port);
        }
        return [.. ports];
    }

    private static void CompileRoot(JsonElement root, HttpSecretStore? secrets, CompiledHttpPolicy p)
    {
        string denyBody = "blocked by the sandbox HTTP policy\n";
        int maxLine = p.Limits.MaxRequestLine, maxHeaderBytes = p.Limits.MaxHeaderBytes, maxHeaders = p.Limits.MaxHeaders, timeout = p.Limits.HeaderTimeoutSeconds;
        JsonElement? rules = null;
        Fields(root, "", new Dictionary<string, Field>(StringComparer.Ordinal)
        {
            ["default"] = (v, path) => p.Default = ActionOf(Str(v, path), path),
            ["deny_status"] = (v, path) => p.DenyStatus = Int(v, path, 400, 599),
            ["deny_body"] = (v, path) => denyBody = Body(v, path),
            ["http_ports"] = (v, path) => p.HttpPorts = Ports(v, path),
            ["https_ports"] = (v, path) => p.HttpsPorts = Ports(v, path),
            ["explicit_port"] = (v, path) => p.ExplicitPort = Int(v, path, 0, 65535),
            ["other_tcp"] = (v, path) => p.OtherTcpAllowed = ActionOf(Str(v, path), path) == HttpAction.Allow,
            ["other_udp"] = (v, path) => p.OtherUdpAllowed = ActionOf(Str(v, path), path) == HttpAction.Allow,
            ["no_sni"] = (v, path) => p.NoSniAllowed = ActionOf(Str(v, path), path) == HttpAction.Allow,
            ["audit"] = (v, path) => p.Audit = Str(v, path) switch
            {
                "all" => HttpAuditMode.All,
                "deny" => HttpAuditMode.Deny,
                "none" => HttpAuditMode.None,
                _ => throw new PolicyError($"{path}: must be \"all\", \"deny\", or \"none\""),
            },
            ["max_request_line"] = (v, path) => maxLine = Int(v, path, 256, 64 << 10),
            ["max_header_bytes"] = (v, path) => maxHeaderBytes = Int(v, path, 1 << 10, 1 << 20),
            ["max_headers"] = (v, path) => maxHeaders = Int(v, path, 8, 1024),
            ["header_timeout_seconds"] = (v, path) => timeout = Int(v, path, 1, 3600),
            ["secrets"] = (v, path) => ParseSecrets(v, path, p.Secrets),
            ["rules"] = (v, path) => rules = v,
        });
        foreach (int port in p.HttpPorts)
        {
            if (System.Array.IndexOf(p.HttpsPorts, port) >= 0)
            {
                Fail("", $"port {port} is in both http_ports and https_ports");
            }
        }
        if (p.ExplicitPort != 0 && p.ExplicitPort == 53)
        {
            Fail("explicit_port", "must not be the DNS port");
        }
        if (maxLine > maxHeaderBytes)
        {
            Fail("", "max_request_line must not exceed max_header_bytes");
        }
        p.Limits = new HttpLimits(maxLine, maxHeaderBytes, maxHeaders, timeout);
        (p.DenyKeepAlive, p.DenyClose) = DenyResponses(p.DenyStatus, denyBody);
        if (rules is { } rs)
        {
            var list = new List<HttpRule>();
            int i = 0;
            foreach (JsonElement r in Array(rs, "rules", MaxRules))
            {
                list.Add(CompileRule(r, $"rules[{i}]", i, p, secrets, denyBody));
                i++;
            }
            p.Rules = [.. list];
        }
    }

    private static string Body(JsonElement v, string path)
    {
        string s = Str(v, path, allowEmpty: true);
        if (Encoding.UTF8.GetByteCount(s) > MaxBodyBytes)
        {
            Fail(path, $"longer than {MaxBodyBytes} bytes");
        }
        return s;
    }

    private static void ParseSecrets(JsonElement v, string path, Dictionary<string, HttpSecretSource> secrets)
    {
        if (v.ValueKind != JsonValueKind.Object)
        {
            Fail(path, "expected an object");
        }
        foreach (JsonProperty s in v.EnumerateObject())
        {
            string sub = path + "." + s.Name;
            if (secrets.ContainsKey(s.Name))
            {
                Fail(path, $"duplicate field {GoText.Quote(s.Name)}");
            }
            if (secrets.Count == HttpSecretStore.MaxSecrets)
            {
                Fail(path, $"more than {HttpSecretStore.MaxSecrets} secrets");
            }
            if (!HttpSyntax.IsToken(Encoding.UTF8.GetBytes(s.Name)))
            {
                Fail(sub, "secret names must be tokens");
            }
            string env = "", file = "";
            Fields(s.Value, sub, new Dictionary<string, Field>(StringComparer.Ordinal)
            {
                ["env"] = (x, xp) => env = Str(x, xp),
                ["file"] = (x, xp) => file = Str(x, xp),
            });
            if ((env.Length == 0) == (file.Length == 0))
            {
                Fail(sub, "needs exactly one of \"env\" and \"file\"");
            }
            if (env.Contains('=', StringComparison.Ordinal) || env.Contains('\0', StringComparison.Ordinal))
            {
                Fail(sub + ".env", "invalid variable name");
            }
            if (file.Length != 0 && !Path.IsPathFullyQualified(file))
            {
                Fail(sub + ".file", "must be an absolute host path");
            }
            secrets[s.Name] = new HttpSecretSource(env, file);
        }
    }

    private static (byte[] KeepAlive, byte[] Close) DenyResponses(int status, string body)
    {
        byte[] b = Encoding.UTF8.GetBytes(body);
        string head = $"HTTP/1.1 {status} {HttpSyntax.Reason(status)}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {b.Length}\r\nX-Gvx-Policy: deny\r\n";
        return ([.. Encoding.ASCII.GetBytes(head + "Connection: keep-alive\r\n\r\n"), .. b], [.. Encoding.ASCII.GetBytes(head + "Connection: close\r\n\r\n"), .. b]);
    }

    private static HttpRule CompileRule(JsonElement r, string path, int index, CompiledHttpPolicy p, HttpSecretStore? secrets, string defaultBody)
    {
        var rule = new HttpRule { Name = $"rule-{index + 1}" };
        string? action = null, body = null;
        int status = 0;
        int pathFields = 0;
        Fields(r, path, new Dictionary<string, Field>(StringComparer.Ordinal)
        {
            ["name"] = (v, vp) =>
            {
                rule.Name = Str(v, vp);
                if (rule.Name.Length > 128 || !HttpSyntax.IsToken(Encoding.UTF8.GetBytes(rule.Name)))
                {
                    Fail(vp, "rule names must be tokens of at most 128 bytes");
                }
            },
            ["action"] = (v, vp) => action = Str(v, vp),
            ["scheme"] = (v, vp) => rule.Scheme = Str(v, vp) switch
            {
                "http" => HttpScheme.Http,
                "https" => HttpScheme.Https,
                _ => throw new PolicyError($"{vp}: must be \"http\" or \"https\""),
            },
            ["host"] = (v, vp) => CompileHost(Str(v, vp), vp, rule),
            ["port"] = (v, vp) => rule.Port = Int(v, vp, 1, 65535),
            ["methods"] = (v, vp) =>
            {
                var ms = new List<byte[]>();
                int i = 0;
                foreach (JsonElement m in Array(v, vp, MaxListItems))
                {
                    byte[] b = Encoding.UTF8.GetBytes(Str(m, $"{vp}[{i++}]"));
                    if (!HttpSyntax.IsToken(b))
                    {
                        Fail(vp, "methods must be tokens");
                    }
                    ms.Add(b);
                }
                rule.Methods = [.. ms];
            },
            ["path"] = (v, vp) => { pathFields++; rule.PathKind = HttpPathKind.Prefix; rule.Path = PathBytes(Str(v, vp), vp); },
            ["path_exact"] = (v, vp) => { pathFields++; rule.PathKind = HttpPathKind.Exact; rule.Path = PathBytes(Str(v, vp), vp); },
            ["path_glob"] = (v, vp) =>
            {
                pathFields++;
                rule.PathKind = HttpPathKind.Glob;
                if (HttpGlob.TryCompile(Encoding.UTF8.GetBytes(Str(v, vp)), out HttpGlob? g) is { } gerr)
                {
                    Fail(vp, gerr);
                }
                rule.Glob = g;
            },
            ["headers"] = (v, vp) =>
            {
                var conds = new List<HttpHeaderCondition>();
                int i = 0;
                foreach (JsonElement c in Array(v, vp, MaxListItems))
                {
                    conds.Add(CompileCondition(c, $"{vp}[{i++}]"));
                }
                rule.Headers = [.. conds];
            },
            ["set_headers"] = (v, vp) => rule.Set = Edits(v, vp, p, secrets),
            ["add_headers"] = (v, vp) => rule.Add = Edits(v, vp, p, secrets),
            ["remove_headers"] = (v, vp) =>
            {
                var names = new List<byte[]>();
                int i = 0;
                foreach (JsonElement n in Array(v, vp, MaxListItems))
                {
                    names.Add(FieldName(Str(n, $"{vp}[{i}]"), $"{vp}[{i}]"));
                    i++;
                }
                rule.Remove = [.. names];
            },
            ["status"] = (v, vp) => status = Int(v, vp, 400, 599),
            ["body"] = (v, vp) => body = Body(v, vp),
        });
        if (action is null)
        {
            Fail(path, "missing \"action\"");
        }
        rule.Action = ActionOf(action!, path + ".action");
        if (pathFields > 1)
        {
            Fail(path, "at most one of \"path\", \"path_exact\", and \"path_glob\"");
        }
        if (rule.Action == HttpAction.Deny)
        {
            if (rule.Edits)
            {
                Fail(path, "a deny rule cannot edit headers");
            }
            rule.Status = status != 0 ? status : p.DenyStatus;
            (rule.DenyKeepAlive, rule.DenyClose) = status == 0 && body is null ? (p.DenyKeepAlive, p.DenyClose) : DenyResponses(rule.Status, body ?? defaultBody);
        }
        else if (status != 0 || body is not null)
        {
            Fail(path, "\"status\" and \"body\" apply only to deny rules");
        }
        bool injects = rule.Set.Any(static e => e.Secret.Length != 0) || rule.Add.Any(static e => e.Secret.Length != 0);
        if (injects && rule.Scheme != HttpScheme.Https)
        {
            Fail(path, "a rule that injects a secret must set \"scheme\": \"https\"");
        }
        if (injects && rule.AnyHost)
        {
            Fail(path, "a rule that injects a secret must name a host");
        }
        return rule;
    }

    private static void CompileHost(string host, string path, HttpRule rule)
    {
        if (host == "*")
        {
            return;
        }
        rule.AnyHost = false;
        if (host.StartsWith("*.", StringComparison.Ordinal))
        {
            byte[] suffix = Encoding.UTF8.GetBytes(host[1..].ToLowerInvariant());
            Span<byte> tmp = stackalloc byte[256];
            if (!HttpSyntax.TryParseAuthority(suffix.AsSpan(1), tmp, out _, out int sp) || sp >= 0 || suffix.AsSpan(1).IndexOf((byte)'*') >= 0)
            {
                Fail(path, "invalid wildcard host");
            }
            rule.HostSuffix = suffix;
            return;
        }
        string h = host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('[') ? "[" + host + "]" : host;
        byte[] raw = Encoding.UTF8.GetBytes(h);
        Span<byte> outb = stackalloc byte[256];
        if (!HttpSyntax.TryParseAuthority(raw, outb, out int n, out int port) || port >= 0)
        {
            Fail(path, "invalid host (use \"port\" for the port)");
        }
        rule.Host = outb[..n].ToArray();
    }

    private static byte[] PathBytes(string s, string path)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        if (b.Length == 0 || b[0] != (byte)'/' || b.Length > HttpGlob.MaxLength || !HttpSyntax.IsTarget(b) || b.AsSpan().IndexOf((byte)'?') >= 0)
        {
            Fail(path, "must be an absolute path of visible ASCII without a query");
        }
        return b;
    }

    private static byte[] FieldName(string s, string path)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        if (!HttpSyntax.IsToken(b) || b.Length > 256)
        {
            Fail(path, "invalid header name");
        }
        if (Ascii.EqualsIgnoreCase(b, "host"u8) || Ascii.EqualsIgnoreCase(b, "content-length"u8) || Ascii.EqualsIgnoreCase(b, "transfer-encoding"u8) ||
            Ascii.EqualsIgnoreCase(b, "connection"u8) || Ascii.EqualsIgnoreCase(b, "upgrade"u8) || Ascii.EqualsIgnoreCase(b, "te"u8) ||
            Ascii.EqualsIgnoreCase(b, "trailer"u8) || Ascii.EqualsIgnoreCase(b, "expect"u8))
        {
            Fail(path, $"the proxy owns header {GoText.Quote(s)}; rules cannot edit it");
        }
        return b;
    }

    private static HttpHeaderCondition CompileCondition(JsonElement c, string path)
    {
        var cond = new HttpHeaderCondition();
        int kinds = 0;
        Fields(c, path, new Dictionary<string, Field>(StringComparer.Ordinal)
        {
            ["name"] = (v, vp) =>
            {
                cond.Name = Encoding.UTF8.GetBytes(Str(v, vp));
                if (!HttpSyntax.IsToken(cond.Name))
                {
                    Fail(vp, "invalid header name");
                }
            },
            ["value"] = (v, vp) => { kinds++; cond.Value = FieldValue(Str(v, vp, allowEmpty: true), vp); },
            ["prefix"] = (v, vp) => { kinds++; cond.Prefix = FieldValue(Str(v, vp), vp); },
            ["absent"] = (v, vp) =>
            {
                if (!Bool(v, vp))
                {
                    Fail(vp, "only true is meaningful");
                }
                kinds++;
                cond.Absent = true;
            },
        });
        if (cond.Name.Length == 0)
        {
            Fail(path, "missing \"name\"");
        }
        if (kinds > 1)
        {
            Fail(path, "at most one of \"value\", \"prefix\", and \"absent\"");
        }
        return cond;
    }

    private static byte[] FieldValue(string s, string path)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        if (b.Length > 8 << 10 || !HttpSyntax.IsFieldValue(b))
        {
            Fail(path, "invalid header value");
        }
        return b;
    }

    private static HttpHeaderEdit[] Edits(JsonElement v, string path, CompiledHttpPolicy p, HttpSecretStore? secrets)
    {
        var edits = new List<HttpHeaderEdit>();
        int i = 0;
        foreach (JsonElement e in Array(v, path, MaxListItems))
        {
            string ep = $"{path}[{i++}]";
            string name = "", secret = "";
            string? value = null, prefix = null;
            Fields(e, ep, new Dictionary<string, Field>(StringComparer.Ordinal)
            {
                ["name"] = (x, xp) => name = Str(x, xp),
                ["value"] = (x, xp) => value = Str(x, xp, allowEmpty: true),
                ["secret"] = (x, xp) => secret = Str(x, xp),
                ["prefix"] = (x, xp) => prefix = Str(x, xp),
            });
            if (name.Length == 0)
            {
                Fail(ep, "missing \"name\"");
            }
            byte[] nb = FieldName(name, ep + ".name");
            if ((value is null) == (secret.Length == 0))
            {
                Fail(ep, "needs exactly one of \"value\" and \"secret\"");
            }
            if (prefix is not null && secret.Length == 0)
            {
                Fail(ep, "\"prefix\" applies only with \"secret\"");
            }
            byte[] vb;
            if (secret.Length != 0)
            {
                if (!p.Secrets.TryGetValue(secret, out HttpSecretSource? src))
                {
                    Fail(ep + ".secret", $"unknown secret {GoText.Quote(secret)}");
                }
                byte[] pre = prefix is null ? [] : FieldValue(prefix + "x", ep + ".prefix")[..^1];
                if (secrets is null)
                {
                    vb = [.. pre, (byte)'x'];
                }
                else
                {
                    if (!secrets.Has(secret, src!))
                    {
                        Fail(ep + ".secret", $"secret {GoText.Quote(secret)} from {src} was not read when the sandbox started");
                    }
                    vb = [.. pre, .. secrets.Value(secret)];
                }
            }
            else
            {
                vb = FieldValue(value!, ep + ".value");
            }
            byte[] line = [.. nb, (byte)':', (byte)' ', .. vb, (byte)'\r', (byte)'\n'];
            edits.Add(new HttpHeaderEdit { Name = nb, Line = line, Secret = secret });
        }
        return [.. edits];
    }
}
