// C#-only tests: the HTTP egress proxy is a feature of the port that the Go
// oracle does not have (docs/port/http-proxy.md), so these tests check the
// documented behavior directly instead of replaying golden data.
//
// The proxy engine runs over loopback sockets: the test plays the guest on
// one end, and an in-process upstream server echoes each request head it
// receives as the response body, so tests see exactly what the proxy sent.
// HTTPS tests run a TLS upstream with a test CA that the proxy trusts.

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gvx.Errors;
using Gvx.Netbackend;
using Gvx.Netbackend.HttpProxy;
using IpAddr = Gvx.GoNetip.Addr;

namespace Gvx.Tests;

/// <summary>An upstream HTTP(S) server that echoes request heads, for proxy tests.</summary>
internal sealed class EchoUpstream : IDisposable
{
    private readonly TcpListener _ln;
    private readonly X509Certificate2? _cert;
    private readonly Thread _thread;
    private volatile bool _closed;

    /// <summary>Every request head the server received, in order.</summary>
    public readonly List<string> Heads = [];

    /// <summary>Every request body the server received, in order.</summary>
    public readonly List<string> Bodies = [];

    public EchoUpstream(X509Certificate2? cert = null, int port = 0)
    {
        _cert = cert;
        _ln = new TcpListener(IPAddress.Loopback, port);
        _ln.Start();
        _thread = new Thread(Accept) { IsBackground = true };
        _thread.Start();
    }

    public int Port => ((IPEndPoint)_ln.LocalEndpoint).Port;

    private void Accept()
    {
        while (!_closed)
        {
            TcpClient c;
            try
            {
                c = _ln.AcceptTcpClient();
            }
            catch (SocketException)
            {
                return;
            }
            new Thread(() => Serve(c)) { IsBackground = true }.Start();
        }
    }

    private static string? ReadLine(Stream s)
    {
        var sb = new StringBuilder();
        while (true)
        {
            int b = s.ReadByte();
            if (b < 0)
            {
                return null;
            }
            sb.Append((char)b);
            if (b == '\n')
            {
                return sb.ToString();
            }
        }
    }

    private void Serve(TcpClient c)
    {
        try
        {
            using (c)
            {
                Stream s = c.GetStream();
                if (_cert is not null)
                {
                    var ssl = new SslStream(s);
                    ssl.AuthenticateAsServer(new SslServerAuthenticationOptions { ServerCertificate = _cert, ApplicationProtocols = [SslApplicationProtocol.Http11] });
                    s = ssl;
                }
                while (true)
                {
                    var head = new StringBuilder();
                    string? line;
                    long cl = 0;
                    bool chunked = false, expect = false, ws = false, close = false;
                    while ((line = ReadLine(s)) is not null)
                    {
                        head.Append(line);
                        if (line == "\r\n")
                        {
                            break;
                        }
                        string l = line.ToLowerInvariant();
                        if (l.StartsWith("content-length:", StringComparison.Ordinal))
                        {
                            cl = long.Parse(l[15..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
                        }
                        chunked |= l.StartsWith("transfer-encoding:", StringComparison.Ordinal);
                        expect |= l.StartsWith("expect:", StringComparison.Ordinal);
                        ws |= l.StartsWith("upgrade: websocket", StringComparison.Ordinal);
                        close |= l.StartsWith("connection: close", StringComparison.Ordinal);
                    }
                    if (line is null)
                    {
                        return;
                    }
                    lock (Heads)
                    {
                        Heads.Add(head.ToString());
                    }
                    if (expect)
                    {
                        s.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);
                    }
                    if (ws)
                    {
                        s.Write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"u8);
                        var buf = new byte[4096];
                        int n;
                        while ((n = s.Read(buf)) > 0)
                        {
                            s.Write(buf.AsSpan(0, n));
                        }
                        return;
                    }
                    var body = new StringBuilder();
                    if (chunked)
                    {
                        while (true)
                        {
                            string size = ReadLine(s)!;
                            int n = Convert.ToInt32(size.Split(';')[0].Trim(), 16);
                            if (n == 0)
                            {
                                while (ReadLine(s) is { } t && t != "\r\n")
                                {
                                }
                                break;
                            }
                            var b = new byte[n];
                            s.ReadExactly(b);
                            body.Append(Encoding.Latin1.GetString(b));
                            ReadLine(s);
                        }
                    }
                    else if (cl > 0)
                    {
                        var b = new byte[cl];
                        s.ReadExactly(b);
                        body.Append(Encoding.Latin1.GetString(b));
                    }
                    lock (Heads)
                    {
                        Bodies.Add(body.ToString());
                    }
                    byte[] resp = Encoding.Latin1.GetBytes(head.ToString());
                    if (head.ToString().StartsWith("GET /chunked", StringComparison.Ordinal))
                    {
                        s.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{resp.Length:x}\r\n"));
                        s.Write(resp);
                        s.Write("\r\n0\r\n\r\n"u8);
                    }
                    else
                    {
                        s.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {resp.Length}\r\nX-Body-Length: {body.Length}\r\n\r\n"));
                        s.Write(resp);
                    }
                    s.Flush();
                    if (close)
                    {
                        return;
                    }
                }
            }
        }
        catch (Exception)
        {
        }
    }

    public void Dispose()
    {
        _closed = true;
        _ln.Stop();
    }
}

/// <summary>A dialer that sends every host to one loopback port and records the hosts.</summary>
internal sealed class LoopbackDialer(int port) : IEgressDialer
{
    public readonly List<string> Hosts = [];

    public GoError? Dial(GoContext ctx, string host, int p, out INetConn? conn)
    {
        lock (Hosts)
        {
            Hosts.Add($"{host}:{p}");
        }
        if (host == "unreachable.test")
        {
            conn = null;
            return new GoError("connection refused");
        }
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        s.Connect(IPAddress.Loopback, port);
        conn = new SocketNetConn(s);
        return null;
    }
}

/// <summary>Collects audit records.</summary>
internal sealed class AuditList : IHttpAuditSink
{
    public readonly List<HttpAuditRecord> Records = [];

    public void Record(in HttpAuditRecord record)
    {
        lock (Records)
        {
            Records.Add(record);
        }
    }
}

/// <summary>A test certificate authority and a server certificate for upstream.test.</summary>
internal static class TestPki
{
    public static readonly Lazy<(X509Certificate2 Root, X509Certificate2 Server)> Pair = new(() =>
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rreq = new CertificateRequest("CN=px test root", rootKey, HashAlgorithmName.SHA256);
        rreq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rreq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        X509Certificate2 root = rreq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sreq = new CertificateRequest("CN=upstream.test", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("upstream.test");
        san.AddDnsName("other.test");
        san.AddDnsName("host.docker.internal");
        san.AddIpAddress(IPAddress.Parse("127.0.0.2"));
        sreq.CertificateExtensions.Add(san.Build());
        sreq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        X509Certificate2 server = sreq.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(29), [1, 2, 3, 4]).CopyWithPrivateKey(key);
        if (OperatingSystem.IsWindows())
        {
            // SChannel serves only a key that a key storage provider holds, as ProxyCertificates does.
            using X509Certificate2 ephemeral = server;
            server = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null, X509KeyStorageFlags.Exportable);
        }
        return (root, server);
    });
}

/// <summary>Runs one proxy engine against an echo upstream.</summary>
internal sealed class ProxyRig : IDisposable
{
    public readonly EchoUpstream Upstream;
    public readonly LoopbackDialer Dialer;
    public readonly AuditList Audit = new();
    public readonly HttpProxyEngine Engine;
    public readonly ProxyCertificateAuthority CA;
    private readonly List<Thread> _threads = [];

    public ProxyRig(string policy, bool tls = false, HttpSecretStore? secrets = null)
    {
        Upstream = new EchoUpstream(tls ? TestPki.Pair.Value.Server : null);
        Dialer = new LoopbackDialer(Upstream.Port);
        CA = ProxyCertificateAuthority.Create("px test sandbox", 4);
        Engine = new HttpProxyEngine(new HttpProxyOptions
        {
            Policy = HttpPolicyTests.Compile(policy, secrets),
            Secrets = secrets ?? HttpSecretStore.Empty,
            Authority = CA,
            Trust = new UpstreamTrust([TestPki.Pair.Value.Root.RawData]),
            Audit = Audit,
        });
    }

    /// <summary>Opens a guest connection to dst:port that the engine serves.</summary>
    public Stream Connect(int port, bool explicitAddress = false)
    {
        using var ln = new TcpListener(IPAddress.Loopback, 0);
        ln.Start();
        var client = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        client.Connect((IPEndPoint)ln.LocalEndpoint);
        Socket server = ln.AcceptSocket();
        var flow = new EgressFlow
        {
            Destination = Gvx.GoNetip.ParseAddr("93.184.216.34"),
            Port = port,
            Explicit = explicitAddress,
            Guest = new SocketNetConn(server),
            Dialer = Dialer,
        };
        var t = new Thread(() => Engine.Serve(GoContext.Background, flow)) { IsBackground = true };
        t.Start();
        _threads.Add(t);
        return new NetworkStream(client, true) { ReadTimeout = 10000 };
    }

    /// <summary>Opens a TLS guest connection with SNI sni, trusting only the sandbox CA.</summary>
    public SslStream ConnectTls(string sni, int port = 443, Stream? over = null)
    {
        var ssl = new SslStream(over ?? Connect(port), false);
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.Add(CA.Certificate);
        ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = sni,
            CertificateChainPolicy = policy,
            ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
        });
        ssl.ReadTimeout = 10000;
        return ssl;
    }

    public void Dispose()
    {
        foreach (Thread t in _threads)
        {
            t.Join(5000);
        }
        Upstream.Dispose();
        CA.Dispose();
    }

    /// <summary>Reads one response (Content-Length or chunked framing) and returns it whole.</summary>
    public static string ReadResponse(Stream s)
    {
        var head = new StringBuilder();
        long cl = -1;
        bool chunked = false;
        while (true)
        {
            string? line = ReadLine(s);
            if (line is null)
            {
                return head.ToString();
            }
            head.Append(line);
            if (line == "\r\n")
            {
                if (head.ToString().StartsWith("HTTP/1.1 1", StringComparison.Ordinal))
                {
                    continue;
                }
                break;
            }
            string l = line.ToLowerInvariant();
            if (l.StartsWith("content-length:", StringComparison.Ordinal))
            {
                cl = long.Parse(l[15..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
            }
            chunked |= l.StartsWith("transfer-encoding: chunked", StringComparison.Ordinal);
        }
        if (chunked)
        {
            while (true)
            {
                string size = ReadLine(s)!;
                head.Append(size);
                int n = Convert.ToInt32(size.Trim(), 16);
                if (n == 0)
                {
                    head.Append(ReadLine(s));
                    break;
                }
                var b = new byte[n + 2];
                s.ReadExactly(b);
                head.Append(Encoding.Latin1.GetString(b));
            }
        }
        else if (cl > 0)
        {
            var b = new byte[cl];
            s.ReadExactly(b);
            head.Append(Encoding.Latin1.GetString(b));
        }
        return head.ToString();
    }

    private static string? ReadLine(Stream s)
    {
        var sb = new StringBuilder();
        while (true)
        {
            int b;
            try
            {
                b = s.ReadByte();
            }
            catch (IOException)
            {
                b = -1;
            }
            if (b < 0)
            {
                return sb.Length == 0 ? null : sb.ToString();
            }
            sb.Append((char)b);
            if (b == '\n')
            {
                return sb.ToString();
            }
        }
    }

    /// <summary>Reads until the peer closes.</summary>
    public static string ReadToEnd(Stream s)
    {
        var ms = new MemoryStream();
        try
        {
            s.CopyTo(ms);
        }
        catch (IOException)
        {
        }
        return Encoding.Latin1.GetString(ms.ToArray());
    }
}

public sealed class HttpProxyTests
{
    private const string AllowAll = """{"default":"allow"}""";

    private static void Send(Stream s, string raw)
    {
        s.Write(Encoding.Latin1.GetBytes(raw));
        s.Flush();
    }

    [Theory]
    // Framing ambiguities (request smuggling).
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3, 3\r\n\r\nabc", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +3\r\n\r\nabc", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0x3\r\n\r\nabc", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n", 501)]
    [InlineData("POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n", 400)]
    // Line syntax.
    [InlineData("GET / HTTP/1.1\nHost: a\n\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nX: b\rc\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nX: b\0c\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nX: b\r\n c\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\n\tX: b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nX Y: b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\n: b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nX(: b\r\n\r\n", 400)]
    [InlineData("GET  / HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1 \r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /\0 HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("G\0T / HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET / HTTP/2.0\r\nHost: a\r\n\r\n", 505)]
    [InlineData("GET / HTTP/1.1\r\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /\x80 HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    // Host.
    [InlineData("GET / HTTP/1.1\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: user@a\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a:0\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a:99999\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a.\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a/b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n", 400)]
    // Targets.
    [InlineData("GET http://b/ HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET http://a@b/ HTTP/1.1\r\nHost: b\r\n\r\n", 400)]
    [InlineData("GET /a/../b HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a/./b HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a/.. HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a/%2e%2e/b HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a%2Fb HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a%5cb HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a%00 HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a%zz HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a\\b HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET //a HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET /a#f HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET * HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    [InlineData("GET a HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    // Expect and Upgrade.
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nExpect: 200-ok\r\n\r\n", 417)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: foo\r\nConnection: upgrade\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n", 400)]
    [InlineData("\r\n\r\n\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n", 400)]
    public void ParserRejects(string raw, int status)
    {
        using var r = new HttpReader(new MemoryStream(Encoding.Latin1.GetBytes(raw)), 1 << 16);
        var h = new RequestHead(128);
        HeadError e = HeadParser.ParseRequest(r, h, HttpLimits.Default);
        Assert.True(e.IsError, "accepted: " + raw);
        Assert.Equal(status, e.Status);
    }

    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\n\r\n")]
    [InlineData("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n")]
    [InlineData("GET /a/b.c/%41?x=../y HTTP/1.1\r\nHost: A.Example:8080\r\nX-Empty:\r\nX:  v  \r\n\r\n")]
    [InlineData("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n")]
    [InlineData("GET http://a:80/x HTTP/1.1\r\nHost: a\r\n\r\n")]
    [InlineData("GET / HTTP/1.0\r\nHost: [::1]:8080\r\n\r\n")]
    [InlineData("CONNECT a:443 HTTP/1.1\r\nHost: a:443\r\n\r\n")]
    [InlineData("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: CHUNKED\r\n\r\n")]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n")]
    public void ParserAccepts(string raw)
    {
        using var r = new HttpReader(new MemoryStream(Encoding.Latin1.GetBytes(raw)), 1 << 16);
        var h = new RequestHead(128);
        HeadError e = HeadParser.ParseRequest(r, h, HttpLimits.Default);
        Assert.False(e.IsError, e.Reason);
        Assert.Equal(raw.Length, h.HeadLength);
    }

    [Fact]
    public void ParserLimits()
    {
        var limits = new HttpLimits(256, 1024, 8, 30);
        HeadError Parse(string raw)
        {
            using var r = new HttpReader(new MemoryStream(Encoding.Latin1.GetBytes(raw)), 4096);
            return HeadParser.ParseRequest(r, new RequestHead(128), limits);
        }
        Assert.Equal(414, Parse("GET /" + new string('a', 300) + " HTTP/1.1\r\nHost: a\r\n\r\n").Status);
        Assert.Equal(431, Parse("GET / HTTP/1.1\r\nHost: a\r\nX: " + new string('a', 1100) + "\r\n\r\n").Status);
        Assert.Equal(431, Parse("GET / HTTP/1.1\r\nHost: a\r\n" + string.Concat(Enumerable.Repeat("X: 1\r\n", 8)) + "\r\n").Status);
        Assert.Equal(400, Parse("GET / HTTP/1.1\r\nHost: a\r\n").Status);
    }

    [Fact]
    public void ParserAllocatesNothing()
    {
        byte[] raw = Encoding.ASCII.GetBytes("POST /api/v1/items?id=7 HTTP/1.1\r\nHost: api.example.com\r\nUser-Agent: curl/8.5\r\nAccept: */*\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n");
        var ms = new MemoryStream(raw);
        using var r = new HttpReader(ms, 1 << 16);
        var h = new RequestHead(128);
        long bytes = Alloc.Min(() =>
        {
            ms.Position = 0;
            r.Clear();
            if (HeadParser.ParseRequest(r, h, HttpLimits.Default).IsError)
            {
                throw new InvalidOperationException();
            }
        });
        Assert.Equal(0, bytes);
    }

    [Theory]
    [InlineData("1a", 26, true)]
    [InlineData("1a;ext=1", 26, true)]
    [InlineData("1a ;ext", 26, true)]
    [InlineData("", 0, false)]
    [InlineData("-1", 0, false)]
    [InlineData("1a x", 0, false)]
    [InlineData("10000000000000000", 0, false)]
    [InlineData("1a;\0", 0, false)]
    public void ChunkSizes(string line, long want, bool ok)
    {
        Assert.Equal(ok, HeadParser.TryParseChunkSize(Encoding.Latin1.GetBytes(line), out long size));
        if (ok)
        {
            Assert.Equal(want, size);
        }
    }

    [Fact]
    public void KeepAliveRelaysHeadsUnchanged()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        string req1 = "GET /one HTTP/1.1\r\nhOsT: Upstream.Test\r\nX-Case:   MiXeD\r\nx-dup: 1\r\nX-Dup: 2\r\n\r\n";
        Send(g, req1);
        string resp = ProxyRig.ReadResponse(g);
        Assert.StartsWith("HTTP/1.1 200 OK\r\n", resp);
        Assert.EndsWith(req1, resp);
        string req2 = "POST /two HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 5\r\n\r\nhello";
        Send(g, req2);
        resp = ProxyRig.ReadResponse(g);
        Assert.Contains("X-Body-Length: 5", resp);
        Assert.Equal(["upstream.test:80"], rig.Dialer.Hosts);
        Assert.Equal("hello", rig.Upstream.Bodies[1]);
        Assert.Equal(2, rig.Audit.Records.Count(static r => r.Action == "allow"));
    }

    [Fact]
    public void DenyKeepsConnectionForBodylessRequests()
    {
        using var rig = new ProxyRig("""{"default":"deny","rules":[{"name":"ok","action":"allow","path":"/ok"}]}""");
        using Stream g = rig.Connect(80);
        Send(g, "GET /secret HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.StartsWith("HTTP/1.1 403 Forbidden\r\n", resp);
        Assert.Contains("Connection: keep-alive", resp);
        Send(g, "GET /ok HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 OK", ProxyRig.ReadResponse(g));
        Assert.Single(rig.Upstream.Heads);
        HttpAuditRecord deny = rig.Audit.Records.First(static r => r.Action == "deny");
        Assert.Equal(("GET", "upstream.test", 80, "/secret", "default", 403), (deny.Method, deny.Host, deny.Port, deny.Path, deny.Rule, deny.Status));
    }

    [Fact]
    public void DenyWithBodyCloses()
    {
        using var rig = new ProxyRig("""{"default":"deny","deny_status":451,"deny_body":"no"}""");
        using Stream g = rig.Connect(80);
        Send(g, "POST / HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 3\r\n\r\nabc");
        string resp = ProxyRig.ReadToEnd(g);
        Assert.StartsWith("HTTP/1.1 451 Unavailable For Legal Reasons\r\n", resp);
        Assert.EndsWith("Connection: close\r\n\r\nno", resp);
        Assert.Empty(rig.Dialer.Hosts);
    }

    [Fact]
    public void SmugglingNeverReachesUpstream()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "POST / HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        string resp = ProxyRig.ReadToEnd(g);
        Assert.StartsWith("HTTP/1.1 400 Bad Request\r\n", resp);
        Assert.Empty(rig.Upstream.Heads);
        Assert.Contains(rig.Audit.Records, static r => r.Action == "error" && r.Status == 400);
    }

    [Fact]
    public void PipelinedOrderAndHostSwitch()
    {
        using var rig = new ProxyRig("""{"default":"allow","rules":[{"action":"deny","path":"/no"}]}""");
        using Stream g = rig.Connect(80);
        Send(g, "GET /a HTTP/1.1\r\nHost: upstream.test\r\n\r\nGET /no HTTP/1.1\r\nHost: upstream.test\r\n\r\nGET /b HTTP/1.1\r\nHost: other.test\r\n\r\n");
        Assert.EndsWith("GET /a HTTP/1.1\r\nHost: upstream.test\r\n\r\n", ProxyRig.ReadResponse(g));
        Assert.StartsWith("HTTP/1.1 403", ProxyRig.ReadResponse(g));
        Assert.EndsWith("GET /b HTTP/1.1\r\nHost: other.test\r\n\r\n", ProxyRig.ReadResponse(g));
        Assert.Equal(["upstream.test:80", "other.test:80"], rig.Dialer.Hosts);
    }

    [Fact]
    public void ChunkedBothWays()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "POST /chunked HTTP/1.1\r\nHost: upstream.test\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nTrailer-A: 1\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.Contains("X-Body-Length: 5", resp);
        Assert.Equal("abcde", rig.Upstream.Bodies[0]);
        Send(g, "GET /chunked HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        resp = ProxyRig.ReadResponse(g);
        Assert.Contains("Transfer-Encoding: chunked", resp);
        Assert.EndsWith("0\r\n\r\n", resp);
        // Malformed chunk framing ends the connection.
        Send(g, "POST / HTTP/1.1\r\nHost: upstream.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n");
        Assert.Equal("", ProxyRig.ReadToEnd(g));
    }

    [Fact]
    public void ExpectContinue()
    {
        using var rig = new ProxyRig("""{"default":"allow","rules":[{"action":"deny","path":"/no"}]}""");
        using Stream g = rig.Connect(80);
        Send(g, "PUT /up HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
        var line = new byte[25];
        g.ReadExactly(line);
        Assert.Equal("HTTP/1.1 100 Continue\r\n\r\n", Encoding.ASCII.GetString(line));
        Send(g, "data");
        Assert.Contains("X-Body-Length: 4", ProxyRig.ReadResponse(g));
        // A denied request answers at once without waiting for the body.
        Send(g, "PUT /no HTTP/1.1\r\nHost: upstream.test\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403", ProxyRig.ReadToEnd(g));
    }

    [Fact]
    public void WebSocketUpgradeRelaysRaw()
    {
        using var rig = new ProxyRig("""{"default":"deny","rules":[{"action":"allow","host":"upstream.test","path_exact":"/ws","headers":[{"name":"Upgrade","value":"websocket"}]}]}""");
        using Stream g = rig.Connect(80);
        Send(g, "GET /ws HTTP/1.1\r\nHost: upstream.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.StartsWith("HTTP/1.1 101 Switching Protocols", resp);
        byte[] frame = [0x81, 0x85, 1, 2, 3, 4, 0x69, 0x67, 0x6f, 0x68, 0x6e];
        g.Write(frame);
        var echo = new byte[frame.Length];
        g.ReadExactly(echo);
        Assert.Equal(frame, echo);
        // Raw bytes after the upgrade are not parsed as HTTP.
        Send(g, "GARBAGE \0\r\n");
        var more = new byte[11];
        g.ReadExactly(more);
        Assert.Equal("GARBAGE \0\r\n", Encoding.Latin1.GetString(more));
    }

    [Fact]
    public void H2cUpgradeIsStripped()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "GET / HTTP/1.1\r\nHost: upstream.test\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQCAAAAAAIAAAAA\r\nAccept: */*\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.EndsWith("GET / HTTP/1.1\r\nHost: upstream.test\r\nAccept: */*\r\n\r\n", resp);
    }

    [Fact]
    public void HeaderEditsPlainHttp()
    {
        using var rig = new ProxyRig("""
        {"default":"deny","rules":[{"action":"allow","host":"upstream.test",
          "set_headers":[{"name":"User-Agent","value":"gvx"}],
          "add_headers":[{"name":"X-Added","value":"1"}],
          "remove_headers":["Cookie"]}]}
        """);
        using Stream g = rig.Connect(80);
        Send(g, "GET / HTTP/1.1\r\nCookie: a=1\r\nHost: upstream.test\r\nuser-agent: curl\r\nAccept: */*\r\nUser-Agent: again\r\ncookie: b\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.EndsWith("GET / HTTP/1.1\r\nHost: upstream.test\r\nUser-Agent: gvx\r\nAccept: */*\r\nX-Added: 1\r\n\r\n", resp);
    }

    [Fact]
    public void UpstreamFailureIs502()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "GET / HTTP/1.1\r\nHost: unreachable.test\r\n\r\n");
        string resp = ProxyRig.ReadToEnd(g);
        Assert.StartsWith("HTTP/1.1 502 Bad Gateway\r\n", resp);
        Assert.Contains("connection refused", resp);
    }

    [Fact]
    public void HostPortMustMatchConnection()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "GET / HTTP/1.1\r\nHost: upstream.test:8080\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 421 Misdirected Request\r\n", ProxyRig.ReadToEnd(g));
    }

    [Fact]
    public void HttpsInterceptionInjectsSecret()
    {
        var env = new Dictionary<string, string> { ["PX_TOKEN"] = "s3cret" };
        string policy = """
        {"secrets":{"tok":{"env":"PX_TOKEN"}},"default":"deny","rules":[
          {"name":"api","action":"allow","scheme":"https","host":"upstream.test","path":"/api/",
           "set_headers":[{"name":"Authorization","secret":"tok","prefix":"Bearer "}]}]}
        """;
        CompiledHttpPolicy raw = HttpPolicyTests.Compile(policy);
        Assert.Null(HttpPolicy.LoadSecrets(raw, k => env.GetValueOrDefault(k), HttpSecretStore.ReadHostFile, out HttpSecretStore store));
        using var rig = new ProxyRig(policy, tls: true, secrets: store);
        using SslStream g = rig.ConnectTls("upstream.test");
        Assert.Equal(SslApplicationProtocol.Http11, g.NegotiatedApplicationProtocol);
        Assert.Contains("upstream.test", g.RemoteCertificate!.Subject, StringComparison.Ordinal);
        Send(g, "GET /api/x HTTP/1.1\r\nHost: upstream.test\r\nAuthorization: guest-value\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.EndsWith("GET /api/x HTTP/1.1\r\nHost: upstream.test\r\nAuthorization: Bearer s3cret\r\n\r\n", resp);
        Send(g, "GET /other HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        resp = ProxyRig.ReadResponse(g);
        Assert.StartsWith("HTTP/1.1 403", resp);
        // The secret never appears in audit records.
        Assert.DoesNotContain(rig.Audit.Records, static r => r.ToString().Contains("s3cret", StringComparison.Ordinal));
        Assert.Contains(rig.Audit.Records, static r => r.Action == "allow" && r.Scheme == "https" && r.Rule == "api");
    }

    [Fact]
    public void HttpsHostMustMatchSni()
    {
        using var rig = new ProxyRig(AllowAll, tls: true);
        using SslStream g = rig.ConnectTls("upstream.test");
        Send(g, "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 421 Misdirected Request", ProxyRig.ReadResponse(g));
        Assert.Empty(rig.Upstream.Heads);
    }

    [Fact]
    public void HttpsUpstreamValidationFails()
    {
        // The upstream certificate does not name evil.test, so the proxy refuses it.
        using var rig = new ProxyRig(AllowAll, tls: true);
        using SslStream g = rig.ConnectTls("evil.test");
        Send(g, "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n");
        string resp = ProxyRig.ReadResponse(g);
        Assert.StartsWith("HTTP/1.1 502 Bad Gateway", resp);
        Assert.Contains("upstream TLS to evil.test:443 failed", resp);
    }

    [Fact]
    public void HttpsWithoutSniIsRefused()
    {
        using var rig = new ProxyRig(AllowAll, tls: true);
        var ssl = new SslStream(rig.Connect(443), false, (_, _, _, _) => true);
        Assert.ThrowsAny<Exception>(() => ssl.AuthenticateAsClient(new SslClientAuthenticationOptions { TargetHost = "" }));
        Assert.Contains(rig.Audit.Records, static r => r.Reason.Contains("no server name", StringComparison.Ordinal));
    }

    [Fact]
    public void LeafCacheIsBounded()
    {
        using var ca = ProxyCertificateAuthority.Create("px", 2);
        SslStreamCertificateContext a = ca.Leaf("a.test");
        Assert.Same(a, ca.Leaf("a.test"));
        ca.Leaf("b.test");
        ca.Leaf("c.test");
        Assert.Equal(2, ca.CachedLeaves);
        Assert.NotSame(a, ca.Leaf("a.test"));
        using X509Certificate2 leaf = ca.MintLeaf("10.0.0.1");
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.CustomTrustStore.Add(ca.Certificate);
        Assert.True(chain.Build(leaf));
        Assert.True(ca.Certificate.Extensions.OfType<X509BasicConstraintsExtension>().Single().CertificateAuthority);
        Assert.NotNull(ca.Certificate.GetECDsaPublicKey());
        Assert.False(ca.Certificate.HasPrivateKey);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", ca.Pem);
    }

    [Fact]
    public void ExplicitProxyAbsoluteForm()
    {
        using var rig = new ProxyRig("""{"default":"deny","explicit_port":3128,"rules":[{"action":"allow","host":"upstream.test"}]}""");
        Assert.Equal(EgressTcpVerdict.Proxy, rig.Engine.ClassifyTcp(Gvx.GoNetip.ParseAddr("10.0.2.3"), 3128, true));
        using Stream g = rig.Connect(3128, explicitAddress: true);
        Send(g, "GET http://upstream.test/x?y=1 HTTP/1.1\r\nHost: upstream.test\r\nProxy-Connection: keep-alive\r\nAccept: */*\r\n\r\n");
        Assert.EndsWith("GET /x?y=1 HTTP/1.1\r\nHost: upstream.test\r\nAccept: */*\r\n\r\n", ProxyRig.ReadResponse(g));
        Send(g, "GET http://other.test/ HTTP/1.1\r\nHost: other.test\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403", ProxyRig.ReadResponse(g));
    }

    [Fact]
    public void ExplicitProxyConnectTls()
    {
        using var rig = new ProxyRig("""{"default":"deny","explicit_port":3128,"rules":[{"action":"allow","scheme":"https","host":"upstream.test"}]}""", tls: true);
        Stream g = rig.Connect(3128, explicitAddress: true);
        Send(g, "CONNECT upstream.test:443 HTTP/1.1\r\nHost: upstream.test:443\r\n\r\n");
        var ok = new byte[39];
        g.ReadExactly(ok);
        Assert.Equal("HTTP/1.1 200 Connection established\r\n\r\n", Encoding.ASCII.GetString(ok));
        using SslStream s = rig.ConnectTls("upstream.test", over: g);
        Send(s, "GET /in HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        Assert.EndsWith("GET /in HTTP/1.1\r\nHost: upstream.test\r\n\r\n", ProxyRig.ReadResponse(s));

        using Stream g2 = rig.Connect(3128, explicitAddress: true);
        Send(g2, "CONNECT denied.test:443 HTTP/1.1\r\nHost: denied.test:443\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403", ProxyRig.ReadToEnd(g2));
    }

    [Fact]
    public void Classification()
    {
        CompiledHttpPolicy p = HttpPolicyTests.Compile("""{"http_ports":[80,8080],"https_ports":[443],"other_tcp":"allow"}""");
        var e = new HttpProxyEngine(new HttpProxyOptions { Policy = p });
        IpAddr dst = Gvx.GoNetip.ParseAddr("1.2.3.4");
        Assert.Equal(EgressTcpVerdict.Proxy, e.ClassifyTcp(dst, 8080, false));
        Assert.Equal(EgressTcpVerdict.Relay, e.ClassifyTcp(dst, 22, false));
        Assert.False(e.AllowsUdp(dst, 443));
        e.Replace(HttpPolicyTests.Compile("{}"));
        Assert.Equal(EgressTcpVerdict.Deny, e.ClassifyTcp(dst, 22, false));
        Assert.False(e.AllowsUdp(dst, 53));
        Assert.Equal(EgressTcpVerdict.Deny, e.ClassifyTcp(dst, 8080, false));
    }

    [Fact]
    public void HotReplacementAppliesToNextRequest()
    {
        using var rig = new ProxyRig(AllowAll);
        using Stream g = rig.Connect(80);
        Send(g, "GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200", ProxyRig.ReadResponse(g));
        rig.Engine.Replace(HttpPolicyTests.Compile("""{"default":"deny"}"""));
        Send(g, "GET / HTTP/1.1\r\nHost: upstream.test\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 403", ProxyRig.ReadResponse(g));
    }

    [Fact]
    public void ClientHelloParsing()
    {
        // A real ClientHello from .NET, captured through a recording stream.
        var rec = new RecordingStream();
        var ssl = new SslStream(rec, false, (_, _, _, _) => true);
        Assert.ThrowsAny<Exception>(() => ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
        {
            TargetHost = "Sni.Example",
            ApplicationProtocols = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11],
        }));
        using var r = new HttpReader(new MemoryStream(rec.Written.ToArray()), 1 << 17);
        TlsClientHello? h = TlsClientHello.Read(r, out string reason);
        Assert.True(h is not null, reason);
        Assert.Equal("Sni.Example", h.ServerName);
        Assert.Equal(["h2", "http/1.1"], h.Alpn);
        using var bad = new HttpReader(new MemoryStream("GET / HTTP/1.1\r\n"u8.ToArray()), 1 << 17);
        Assert.Null(TlsClientHello.Read(bad, out reason));
        Assert.Equal("not a TLS handshake", reason);
    }

    private sealed class RecordingStream : Stream
    {
        public readonly MemoryStream Written = new();

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => 0;

        public override long Position { get; set; }

        public override void Flush()
        {
        }

        public override int Read(byte[] buffer, int offset, int count) => 0;

        public override long Seek(long offset, SeekOrigin origin) => 0;

        public override void SetLength(long value)
        {
        }

        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);
    }
}
