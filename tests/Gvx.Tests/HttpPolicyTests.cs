// C#-only tests: the HTTP egress proxy is a feature of the port that the Go
// oracle does not have (docs/port/http-proxy.md), so these tests check the
// documented behavior directly instead of replaying golden data.
//
// They cover the policy document format, its limits and validation, rule
// matching, secrets, and path globs.

using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;

namespace Gvx.Tests;

public sealed class HttpPolicyTests
{
    internal static CompiledHttpPolicy Compile(string json, HttpSecretStore? secrets = null)
    {
        GoError? err = HttpPolicy.Compile(Encoding.UTF8.GetBytes(json), secrets, out CompiledHttpPolicy? p);
        Assert.True(err is null, err?.Message);
        return p!;
    }

    internal static string CompileError(string json, HttpSecretStore? secrets = null)
    {
        GoError? err = HttpPolicy.Compile(Encoding.UTF8.GetBytes(json), secrets, out _);
        Assert.NotNull(err);
        return err.Message;
    }

    /// <summary>Parses raw as a request and decides it.</summary>
    internal static HttpDecision Decide(CompiledHttpPolicy p, string raw, HttpScheme scheme = HttpScheme.Http, int port = 80)
    {
        using var r = new HttpReader(new MemoryStream(Encoding.Latin1.GetBytes(raw)), 1 << 16);
        var h = new RequestHead(128);
        HeadError e = HeadParser.ParseRequest(r, h, HttpLimits.Default);
        Assert.False(e.IsError, e.Reason);
        byte[] buf = r.Buffer;
        var view = new HttpRequestView(scheme, h.Method(buf), h.HostSpan, port, h.Path(buf), new HttpHeaderView(buf, h.Headers.AsSpan(0, h.HeaderCount)));
        return p.Decide(view);
    }

    [Fact]
    public void NatParserStillRejectsHttpMember()
    {
        // With the feature off the NAT parser is Go's, and Go rejects the member.
        GoError? err = NatPolicy.ParseNATPolicy("{\"http\":{}}"u8, out _);
        Assert.Equal("parse NAT policy: unknown field \"http\"", err?.Message);
    }

    [Fact]
    public void DocumentSplitsNatAndHttp()
    {
        GoError? err = HttpPolicy.ParseDocument("""{"egress":{"default":"allow"},"http":{"default":"deny"}}"""u8, out NATPolicyConfig? nat, out byte[]? http);
        Assert.Null(err);
        Assert.Equal("allow", nat!.Egress.Default);
        Assert.Equal("{\"default\":\"deny\"}", Encoding.UTF8.GetString(http!));

        err = HttpPolicy.ParseDocument("""{"http":{}}"""u8, out nat, out http);
        Assert.Null(err);
        Assert.Null(nat);
        Assert.NotNull(http);

        // NAT sections keep Go's error text.
        err = HttpPolicy.ParseDocument("""{"egress":{"bogus":1},"http":{}}"""u8, out _, out _);
        Assert.Equal("parse NAT policy: egress: unknown field \"bogus\"", err?.Message);

        Assert.Contains("unknown field \"other\"", HttpPolicy.ParseDocument("""{"other":1}"""u8, out _, out _)?.Message);
        Assert.Contains("duplicate field \"http\"", HttpPolicy.ParseDocument("""{"http":{},"http":{}}"""u8, out _, out _)?.Message);
        Assert.NotNull(HttpPolicy.ParseDocument(new byte[HttpPolicy.MaxDocumentBytes + 1], out _, out _));
    }

    [Fact]
    public void Defaults()
    {
        CompiledHttpPolicy p = Compile("{}");
        Assert.Equal(HttpAction.Deny, p.Default);
        Assert.Equal([80], p.HttpPorts);
        Assert.Equal([443], p.HttpsPorts);
        Assert.False(p.OtherTcpAllowed);
        Assert.False(p.OtherUdpAllowed);
        Assert.False(p.NoSniAllowed);
        Assert.Equal(HttpAuditMode.All, p.Audit);
        Assert.Equal(HttpLimits.Default, p.Limits);
        Assert.StartsWith("HTTP/1.1 403 Forbidden\r\n", Encoding.ASCII.GetString(p.DenyClose));
        Assert.Contains("Connection: close\r\n", Encoding.ASCII.GetString(p.DenyClose));
        Assert.Contains("Connection: keep-alive\r\n", Encoding.ASCII.GetString(p.DenyKeepAlive));
    }

    [Theory]
    [InlineData("""{"default":"maybe"}""", "default: must be \"allow\" or \"deny\"")]
    [InlineData("""{"bogus":1}""", "unknown field \"bogus\"")]
    [InlineData("""{"default":"deny","default":"allow"}""", "duplicate field \"default\"")]
    [InlineData("""{"deny_status":200}""", "deny_status: must be in [400, 599]")]
    [InlineData("""{"http_ports":[80],"https_ports":[80]}""", "port 80 is in both")]
    [InlineData("""{"http_ports":[0]}""", "http_ports[0]: must be in [1, 65535]")]
    [InlineData("""{"explicit_port":53}""", "explicit_port: must not be the DNS port")]
    [InlineData("""{"max_request_line":100}""", "max_request_line: must be in [256, 65536]")]
    [InlineData("""{"rules":[{"host":"a.com"}]}""", "rules[0]: missing \"action\"")]
    [InlineData("""{"rules":[{"action":"allow","host":"a..com"}]}""", "rules[0].host: invalid host")]
    [InlineData("""{"rules":[{"action":"allow","host":"a.com:443"}]}""", "rules[0].host: invalid host")]
    [InlineData("""{"rules":[{"action":"allow","host":"*.*.com"}]}""", "rules[0].host: invalid wildcard host")]
    [InlineData("""{"rules":[{"action":"allow","path":"relative"}]}""", "rules[0].path: must be an absolute path")]
    [InlineData("""{"rules":[{"action":"allow","path":"/a","path_exact":"/b"}]}""", "at most one of \"path\"")]
    [InlineData("""{"rules":[{"action":"allow","path_glob":"/a/***"}]}""", "more than two stars")]
    [InlineData("""{"rules":[{"action":"allow","methods":["G T"]}]}""", "methods must be tokens")]
    [InlineData("""{"rules":[{"action":"deny","add_headers":[{"name":"X","value":"1"}]}]}""", "a deny rule cannot edit headers")]
    [InlineData("""{"rules":[{"action":"allow","status":403}]}""", "apply only to deny rules")]
    [InlineData("""{"rules":[{"action":"allow","set_headers":[{"name":"Host","value":"x"}]}]}""", "the proxy owns header \"Host\"")]
    [InlineData("""{"rules":[{"action":"allow","set_headers":[{"name":"X","value":"a\r\nB: c"}]}]}""", "invalid header value")]
    [InlineData("""{"rules":[{"action":"allow","set_headers":[{"name":"X"}]}]}""", "exactly one of \"value\" and \"secret\"")]
    [InlineData("""{"rules":[{"action":"allow","scheme":"https","host":"a.com","set_headers":[{"name":"X","secret":"nope"}]}]}""", "unknown secret \"nope\"")]
    [InlineData("""{"secrets":{"k":{"env":"K"}},"rules":[{"action":"allow","host":"a.com","set_headers":[{"name":"X","secret":"k"}]}]}""", "must set \"scheme\": \"https\"")]
    [InlineData("""{"secrets":{"k":{"env":"K"}},"rules":[{"action":"allow","scheme":"https","set_headers":[{"name":"X","secret":"k"}]}]}""", "must name a host")]
    [InlineData("""{"secrets":{"k":{"env":"K","file":"/x"}}}""", "exactly one of \"env\" and \"file\"")]
    [InlineData("""{"secrets":{"k":{"file":"relative"}}}""", "must be an absolute host path")]
    [InlineData("""{"rules":[{"action":"allow","headers":[{"name":"A","value":"1","absent":true}]}]}""", "at most one of \"value\"")]
    public void CompileErrors(string json, string want) => Assert.Contains(want, CompileError(json));

    [Fact]
    public void RuleLimit()
    {
        string rules = string.Join(",", Enumerable.Repeat("""{"action":"allow"}""", HttpPolicy.MaxRules + 1));
        Assert.Contains("more than 1024 items", CompileError("{\"rules\":[" + rules + "]}"));
        Assert.Contains("exceeds 64 KiB", CompileError("{\"deny_body\":\"" + new string('a', HttpPolicy.MaxPolicyBytes) + "\"}"));
    }

    [Fact]
    public void Matching()
    {
        CompiledHttpPolicy p = Compile("""
        {"default":"deny","rules":[
          {"name":"exact","action":"allow","host":"api.example.com","methods":["GET"],"path":"/v1/"},
          {"name":"wild","action":"allow","host":"*.cdn.example","port":8080},
          {"name":"tls-only","action":"allow","scheme":"https","host":"secure.example"},
          {"name":"glob","action":"allow","host":"g.example","path_glob":"/repos/*/issues/**"},
          {"name":"exactpath","action":"allow","host":"e.example","path_exact":"/only"},
          {"name":"hdr","action":"allow","host":"h.example","headers":[{"name":"X-Token","value":"abc"},{"name":"X-Debug","absent":true},{"name":"User-Agent","prefix":"curl/"}]},
          {"name":"block","action":"deny","status":451,"body":"nope","host":"*"}
        ]}
        """);
        Assert.Equal("exact", Decide(p, "GET /v1/x?q=1 HTTP/1.1\r\nHost: API.example.com\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "POST /v1/x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "GET /v2 HTTP/1.1\r\nHost: api.example.com\r\n\r\n").RuleName);
        Assert.Equal("wild", Decide(p, "GET / HTTP/1.1\r\nHost: a.b.cdn.example\r\n\r\n", port: 8080).RuleName);
        Assert.Equal("block", Decide(p, "GET / HTTP/1.1\r\nHost: cdn.example\r\n\r\n", port: 8080).RuleName);
        Assert.Equal("block", Decide(p, "GET / HTTP/1.1\r\nHost: a.cdn.example\r\n\r\n", port: 80).RuleName);
        Assert.Equal("block", Decide(p, "GET / HTTP/1.1\r\nHost: secure.example\r\n\r\n").RuleName);
        Assert.Equal("tls-only", Decide(p, "GET / HTTP/1.1\r\nHost: secure.example\r\n\r\n", HttpScheme.Https, 443).RuleName);
        Assert.Equal("glob", Decide(p, "GET /repos/gvx/issues/1/comments HTTP/1.1\r\nHost: g.example\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "GET /repos/a/b/issues/1 HTTP/1.1\r\nHost: g.example\r\n\r\n").RuleName);
        Assert.Equal("exactpath", Decide(p, "GET /only HTTP/1.1\r\nHost: e.example\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "GET /only/ HTTP/1.1\r\nHost: e.example\r\n\r\n").RuleName);
        Assert.Equal("hdr", Decide(p, "GET / HTTP/1.1\r\nHost: h.example\r\nx-token: abc\r\nUser-Agent: curl/8\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "GET / HTTP/1.1\r\nHost: h.example\r\nx-token: abc\r\nUser-Agent: curl/8\r\nX-Debug: 1\r\n\r\n").RuleName);
        Assert.Equal("block", Decide(p, "GET / HTTP/1.1\r\nHost: h.example\r\nx-token: abcd\r\nUser-Agent: curl/8\r\n\r\n").RuleName);
        HttpDecision d = Decide(p, "GET / HTTP/1.1\r\nHost: other\r\n\r\n");
        Assert.Equal(HttpAction.Deny, d.Action);
        Assert.Equal(451, d.Rule!.Status);
        Assert.EndsWith("\r\n\r\nnope", Encoding.ASCII.GetString(d.Rule.DenyClose));
        Assert.Equal("default", Decide(Compile("{}"), "GET / HTTP/1.1\r\nHost: x\r\n\r\n").RuleName);
    }

    [Fact]
    public void MatchingIPv6AndMayAllow()
    {
        CompiledHttpPolicy p = Compile("""{"rules":[{"action":"allow","host":"::1"},{"action":"allow","scheme":"https","host":"*.example.com"}]}""");
        Assert.Equal("rule-1", Decide(p, "GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n").RuleName);
        Assert.True(p.MayAllow(HttpScheme.Https, "a.example.com"u8, 443));
        Assert.False(p.MayAllow(HttpScheme.Https, "example.com"u8, 443));
        Assert.False(p.MayAllow(HttpScheme.Http, "a.example.com"u8, 80));
    }

    [Fact]
    public void MatchingAllocatesNothing()
    {
        CompiledHttpPolicy p = Compile("""{"rules":[{"action":"allow","host":"*.example.com","methods":["GET","HEAD"],"path_glob":"/a/*/b","headers":[{"name":"Accept","prefix":"application/"}]}]}""");
        byte[] raw = Encoding.ASCII.GetBytes("GET /a/x/b HTTP/1.1\r\nHost: www.example.com\r\nAccept: application/json\r\n\r\n");
        using var r = new HttpReader(new MemoryStream(raw), 1 << 16);
        var h = new RequestHead(128);
        Assert.False(HeadParser.ParseRequest(r, h, HttpLimits.Default).IsError);
        byte[] buf = r.Buffer;
        long bytes = Alloc.Min(() =>
        {
            var view = new HttpRequestView(HttpScheme.Http, h.Method(buf), h.HostSpan, 80, h.Path(buf), new HttpHeaderView(buf, h.Headers.AsSpan(0, h.HeaderCount)));
            if (p.Decide(view).Action != HttpAction.Allow)
            {
                throw new InvalidOperationException();
            }
        });
        Assert.Equal(0, bytes);
    }

    [Theory]
    [InlineData("/a/*/c", "/a/b/c", true)]
    [InlineData("/a/*/c", "/a/b/x/c", false)]
    [InlineData("/a/*/c", "/a//c", true)]
    [InlineData("/a/**", "/a/b/c/d", true)]
    [InlineData("/a/**", "/a", false)]
    [InlineData("/a/**/z", "/a/z", false)]
    [InlineData("/a/**/z", "/a/b/c/z", true)]
    [InlineData("/*.json", "/x.json", true)]
    [InlineData("/*.json", "/dir/x.json", false)]
    [InlineData("/v*/x", "/v1/x", true)]
    [InlineData("/exact", "/exact", true)]
    [InlineData("/exact", "/exactly", false)]
    [InlineData("/**", "/", true)]
    public void Globs(string pattern, string path, bool want)
    {
        Assert.Null(HttpGlob.TryCompile(Encoding.ASCII.GetBytes(pattern), out HttpGlob? g));
        Assert.Equal(want, g!.Match(Encoding.ASCII.GetBytes(path)));
    }

    [Fact]
    public void GlobIsLinear()
    {
        // A pattern that makes backtracking matchers exponential.
        string pattern = "/" + string.Concat(Enumerable.Repeat("**a", 16));
        Assert.Null(HttpGlob.TryCompile(Encoding.ASCII.GetBytes(pattern), out HttpGlob? g));
        byte[] path = Encoding.ASCII.GetBytes("/" + new string('a', 8000) + "b");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.False(g!.Match(path));
        Assert.True(sw.ElapsedMilliseconds < 1000);
        Assert.NotNull(HttpGlob.TryCompile(Encoding.ASCII.GetBytes("/" + string.Concat(Enumerable.Repeat("*a", 17))), out _));
    }

    [Fact]
    public void Secrets()
    {
        string dir = Directory.CreateTempSubdirectory("px-secret").FullName;
        try
        {
            string file = Path.Combine(dir, "token");
            File.WriteAllText(file, "file-secret\n");
            string json = $$$"""
            {"secrets":{"a":{"env":"PX_TEST_A"},"b":{"file":{{{System.Text.Json.JsonSerializer.Serialize(file)}}}}},
             "rules":[{"name":"inj","action":"allow","scheme":"https","host":"api.example",
                       "set_headers":[{"name":"Authorization","secret":"a","prefix":"Bearer "}],
                       "add_headers":[{"name":"X-Key","secret":"b"}],
                       "remove_headers":["Cookie"]}]}
            """;
            CompiledHttpPolicy unchecked_ = Compile(json);
            var env = new Dictionary<string, string> { ["PX_TEST_A"] = "env-secret" };
            Assert.Null(HttpPolicy.LoadSecrets(unchecked_, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out HttpSecretStore store));
            CompiledHttpPolicy p = Compile(json, store);
            HttpRule rule = p.Rules[0];
            Assert.Equal("Authorization: Bearer env-secret\r\n", Encoding.ASCII.GetString(rule.Set[0].Line));
            Assert.Equal("X-Key: file-secret\r\n", Encoding.ASCII.GetString(rule.Add[0].Line));
            // The source text names only the sources.
            Assert.DoesNotContain("env-secret", Encoding.UTF8.GetString(p.Source));

            // A replacement may use only secrets read at start, from the same source.
            Assert.Contains("was not read when the sandbox started", CompileError(json.Replace("PX_TEST_A", "PX_TEST_OTHER"), store));

            // Missing and malformed secrets fail.
            Assert.Contains("is not set", HttpPolicy.LoadSecrets(unchecked_, _ => null, HttpSecretStore.ReadHostFile, out _)!.Message);
            env["PX_TEST_A"] = "bad\r\nX-Evil: 1";
            Assert.Contains("cannot carry", HttpPolicy.LoadSecrets(unchecked_, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out _)!.Message);
            env["PX_TEST_A"] = "";
            Assert.Contains("is empty", HttpPolicy.LoadSecrets(unchecked_, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out _)!.Message);
            env["PX_TEST_A"] = "ok";
            File.WriteAllBytes(file, new byte[HttpSecretStore.MaxSecretBytes + 5]);
            Assert.NotNull(HttpPolicy.LoadSecrets(unchecked_, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out _));
            File.Delete(file);
            Assert.Contains("read " + file, HttpPolicy.LoadSecrets(unchecked_, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out _)!.Message);
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }
}
