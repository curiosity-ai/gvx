// Differential tests of the Kubernetes admission webhook (webhook,
// webhook/pkg/cli, webhook/pkg/injector) against tests/golden/webhook from
// oracle/golden_webhook.go. The admission corpus replays every recorded
// request through the C# handler and compares status and body bytes; Go's
// patch order there comes from a shadow jsonpatch that walks keys in sorted
// order, which the oracle checks against the real handler. The HTTP
// exchanges replay raw requests over TLS; the client cases replay the API
// server replies CreateConfiguration meets; the CLI cases run the webhook
// executable (tools/Gvx.Webhook.Cli).

using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Webhook;

namespace Gvx.Tests;

public sealed partial class WebhookGoldenTests
{
    private static WebhookCerts Certs() => WebhookCerts.Load(Golden.PathOf("webhook"), out _)!;

    private static Dictionary<string, byte[]> CorpusBodies()
    {
        var d = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (string line in Golden.Lines("webhook", "admission.jsonl"))
        {
            using var doc = JsonDocument.Parse(line);
            d[doc.RootElement.GetProperty("name").GetString()!] = Convert.FromBase64String(doc.RootElement.GetProperty("body").GetString()!);
        }
        return d;
    }

    [Fact]
    public void AdmissionCorpus()
    {
        var failures = new List<string>();
        foreach (string line in Golden.Lines("webhook", "admission.jsonl"))
        {
            using var doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            string name = e.GetProperty("name").GetString()!;
            byte[] body = Convert.FromBase64String(e.GetProperty("body").GetString()!);
            int status = e.GetProperty("status").GetInt32();
            bool panic = e.TryGetProperty("panic", out JsonElement p) && p.GetBoolean();
            try
            {
                (int gotStatus, byte[] gotBody) = Injector.Admit(body);
                if (panic)
                {
                    failures.Add($"{name}: want panic, got {gotStatus}");
                    continue;
                }
                byte[] want = Convert.FromBase64String(e.GetProperty("resp").GetString()!);
                if (gotStatus != status || !gotBody.AsSpan().SequenceEqual(want))
                {
                    failures.Add($"{name}: status {gotStatus} want {status}\n got  {Encoding.UTF8.GetString(gotBody)}\n want {Encoding.UTF8.GetString(want)}\n patch {Patch(gotBody)}\n want  {Patch(want)}");
                }
            }
            catch (WebhookPanicException)
            {
                if (!panic)
                {
                    failures.Add($"{name}: unexpected panic");
                }
            }
        }
        Assert.True(failures.Count == 0, string.Join("\n", failures));
    }

    private static string Patch(byte[] resp)
    {
        try
        {
            using var doc = JsonDocument.Parse(resp);
            if (doc.RootElement.GetProperty("response").TryGetProperty("patch", out JsonElement p))
            {
                return Encoding.UTF8.GetString(Convert.FromBase64String(p.GetString()!));
            }
        }
        catch (Exception e) when (e is JsonException or KeyNotFoundException or InvalidOperationException)
        {
        }
        return "";
    }

    [Fact]
    public void QuantityCanonicalForms()
    {
        // Spot checks beside the corpus: Go's canonical text of a few values.
        (string In, string Out)[] cases =
        [
            ("1000m", "1"), ("0.1", "100m"), ("1024Mi", "1Gi"), ("1.5Gi", "1536Mi"), ("+1", "+1"),
            ("1e3", "1e3"), ("1000E", "1"), ("1e-12", "1e-9"), ("0.5Ki", "512"), ("12345678901234567890", "12345678901234567890"),
        ];
        foreach ((string input, string output) in cases)
        {
            Assert.True(Quantity.TryParse(input, out Quantity q), input);
            Assert.Equal("\"" + output + "\"", q.MarshalJson());
        }
    }

    [Fact]
    public void HttpExchanges()
    {
        Dictionary<string, byte[]> bodies = CorpusBodies();
        string Post(string path, string name, string extra)
        {
            string b = Encoding.Latin1.GetString(bodies[name]);
            return $"POST {path} HTTP/1.1\r\nHost: webhook\r\nContent-Type: application/json\r\n{extra}Content-Length: {bodies[name].Length}\r\n\r\n{b}";
        }
        string Chunked(string name)
        {
            string body = Encoding.Latin1.GetString(bodies[name]);
            var sb = new StringBuilder("POST /mutate HTTP/1.1\r\nHost: webhook\r\nTransfer-Encoding: chunked\r\n\r\n");
            while (body.Length > 0)
            {
                int n = Math.Min(body.Length, 100);
                sb.Append(n.ToString("x", CultureInfo.InvariantCulture)).Append("\r\n").Append(body, 0, n).Append("\r\n");
                body = body[n..];
            }
            return sb.Append("0\r\n\r\n").ToString();
        }
        (string Name, string[] Reqs)[] exchanges =
        [
            ("post-minimal", [Post("/", "minimal", "")]),
            ("post-any-path", [Post("/some/path?x=1", "wrong-resource", "")]),
            ("post-chunked", [Chunked("selinux")]),
            ("post-big", [Post("/", "big", "")]),
            ("get-empty", ["GET / HTTP/1.1\r\nHost: webhook\r\n\r\n"]),
            ("post-invalid", [Post("/", "body-invalid", "")]),
            ("keep-alive", [Post("/", "minimal", ""), Post("/", "object-null", "Connection: close\r\n")]),
            ("http10", ["POST / HTTP/1.0\r\nContent-Length: " + bodies["minimal"].Length.ToString(CultureInfo.InvariantCulture) + "\r\n\r\n" + Encoding.Latin1.GetString(bodies["minimal"])]),
            ("panic", [Post("/", "request-missing", "")]),
        ];
        X509Certificate2 cert = Injector.GetTlsCertificate(Certs(), out string? err)!;
        Assert.Null(err);
        using var server = new WebhookServer(cert, b => Injector.Admit(b));
        Assert.Null(server.Listen("127.0.0.1", 0));
        var serve = new Thread(server.Serve) { IsBackground = true };
        serve.Start();
        int port = server.LocalEndPoint!.Port;

        var got = new StringBuilder();
        foreach ((string name, string[] reqs) in exchanges)
        {
            using var tcp = new TcpClient("127.0.0.1", port);
            using var tls = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            tls.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                ApplicationProtocols = [SslApplicationProtocol.Http11],
            });
            foreach (string r in reqs)
            {
                tls.Write(Encoding.Latin1.GetBytes(r));
            }
            tls.Flush();
            var reader = new ResponseReader(tls);
            got.Append("== ").Append(name).Append('\n');
            foreach (string _ in reqs)
            {
                if (!reader.Read(got))
                {
                    break;
                }
            }
        }
        Assert.Equal(File.ReadAllText(Golden.PathOf("webhook", "http.txt")), got.ToString());
    }

    // The fields of Go's http.ReadResponse that the golden prints.
    private sealed class ResponseReader(Stream s)
    {
        private int Byte()
        {
            try
            {
                return s.ReadByte();
            }
            catch (IOException)
            {
                return -1;
            }
        }

        private string? Line()
        {
            var sb = new StringBuilder();
            while (true)
            {
                int c = Byte();
                if (c < 0)
                {
                    return sb.Length == 0 ? null : sb.ToString();
                }
                if (c == '\n')
                {
                    return sb.ToString().TrimEnd('\r');
                }
                sb.Append((char)c);
            }
        }

        public bool Read(StringBuilder o)
        {
            string? status = Line();
            if (status is null)
            {
                o.Append("<error: EOF>\n");
                return false;
            }
            string proto = status[..status.IndexOf(' ')];
            var headers = new SortedDictionary<string, string>(StringComparer.Ordinal);
            while (Line() is { Length: > 0 } h)
            {
                int c = h.IndexOf(':');
                headers[h[..c]] = h[(c + 1)..].Trim();
            }
            bool chunked = headers.Remove("Transfer-Encoding", out string? te) && te == "chunked";
            bool close = proto == "HTTP/1.0" || (headers.Remove("Connection", out string? conn) && conn == "close");
            long cl = headers.TryGetValue("Content-Length", out string? cls) ? long.Parse(cls, CultureInfo.InvariantCulture) : -1;
            var body = new MemoryStream();
            if (chunked)
            {
                while (true)
                {
                    int n = int.Parse(Line()!, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    if (n == 0)
                    {
                        Line();
                        break;
                    }
                    for (int i = 0; i < n; i++)
                    {
                        body.WriteByte((byte)Byte());
                    }
                    Line();
                }
            }
            else if (cl >= 0)
            {
                for (long i = 0; i < cl; i++)
                {
                    body.WriteByte((byte)Byte());
                }
            }
            else
            {
                int c;
                while ((c = Byte()) >= 0)
                {
                    body.WriteByte((byte)c);
                }
            }
            o.Append(proto).Append(' ').Append(status[(status.IndexOf(' ') + 1)..]).Append('\n');
            foreach ((string k, string v) in headers)
            {
                o.Append(k).Append(": ").Append(k == "Date" ? "<date>" : v).Append('\n');
            }
            o.Append("TransferEncoding: ").Append(chunked ? "[chunked]" : "[]").Append('\n');
            o.Append("ContentLength: ").Append(chunked ? -1 : cl).Append('\n');
            o.Append("Close: ").Append(close ? "true" : "false").Append('\n');
            o.Append("Body: ").Append(Convert.ToBase64String(body.ToArray())).Append('\n');
            return true;
        }
    }

    [GeneratedRegex("^Reply: ([0-9]+) \"([^\"]*)\" \"([^\"]*)\" (\\S*)$")]
    private static partial Regex ReplyLine();

    private sealed record Reply(int Status, string CType, string Retry, byte[] Body);

    [Fact]
    public void ClientRequests()
    {
        // The scripted replies come from the golden's Reply lines.
        var cases = new List<(string Name, List<Reply> Replies)>();
        foreach (string line in Golden.Lines("webhook", "client.txt"))
        {
            if (line.StartsWith("== ", StringComparison.Ordinal))
            {
                cases.Add((line[3..], []));
            }
            else if (line.StartsWith("Reply: ", StringComparison.Ordinal))
            {
                Match m = ReplyLine().Match(line);
                Assert.True(m.Success, line);
                cases[^1].Replies.Add(new Reply(int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture), m.Groups[2].Value, m.Groups[3].Value, Convert.FromBase64String(m.Groups[4].Value)));
            }
        }
        WebhookCerts certs = Certs();
        var got = new StringBuilder();
        foreach ((string name, List<Reply> replies) in cases)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var record = new StringBuilder();
            var t = new Thread(() =>
            {
                foreach (Reply r in replies)
                {
                    ServeOnce(listener, record, r);
                }
            })
            { IsBackground = true };
            t.Start();
            string? err = null;
            GoProcess.RunScoped(["/usr/local/bin/webhook"], TextWriter.Null, TextWriter.Null, null, () =>
            {
                using var client = new KubeClient($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}", "test-token");
                GoStruct sel = Injector.ParsePodLabels("gvisor");
                err = Injector.CreateConfiguration(client, certs, sel);
                return 0;
            });
            Assert.True(t.Join(TimeSpan.FromSeconds(30)), name);
            got.Append("== ").Append(name).Append('\n').Append(record).Append("Error: ").Append(err ?? "<nil>").Append('\n');
        }
        // client-go's user agent names runtime.GOARCH; the golden is linux/amd64.
        string want = File.ReadAllText(Golden.PathOf("webhook", "client.txt"));
        if (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64)
        {
            want = want.Replace(" (linux/amd64) ", " (linux/arm64) ", StringComparison.Ordinal);
        }
        Assert.Equal(want, got.ToString());
    }

    // Serves one HTTP/1.1 request on listener and records it as the oracle does.
    private static void ServeOnce(TcpListener listener, StringBuilder record, Reply reply)
    {
        using TcpClient c = listener.AcceptTcpClient();
        using NetworkStream s = c.GetStream();
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string requestLine = ReadLine(s);
        string? line;
        while ((line = ReadLine(s)).Length > 0)
        {
            int i = line.IndexOf(':');
            headers[line[..i]] = line[(i + 1)..].Trim();
        }
        byte[] reqBody = new byte[int.Parse(headers.GetValueOrDefault("Content-Length", "0"), CultureInfo.InvariantCulture)];
        int off = 0;
        while (off < reqBody.Length)
        {
            off += s.Read(reqBody, off, reqBody.Length - off);
        }
        string[] parts = requestLine.Split(' ');
        record.Append(parts[0]).Append(' ').Append(parts[1]).Append('\n');
        foreach (string k in new[] { "Accept", "Authorization", "Content-Type", "User-Agent" })
        {
            string v = headers.GetValueOrDefault(k, "");
            if (k == "User-Agent")
            {
                // client-go names GOOS/GOARCH; the oracle ran on linux/amd64.
                v = v.Replace($"({HostGoosGoarch()})", "(linux/amd64)", StringComparison.Ordinal);
            }
            record.Append(k).Append(": ").Append(v).Append('\n');
        }
        record.Append("Body: ").Append(Convert.ToBase64String(reqBody)).Append('\n');
        record.Append("Reply: ").Append(reply.Status).Append(" \"").Append(reply.CType).Append("\" \"").Append(reply.Retry).Append("\" ")
            .Append(Convert.ToBase64String(reply.Body)).Append('\n');
        var resp = new StringBuilder();
        resp.Append("HTTP/1.1 ").Append(reply.Status).Append(" X\r\n");
        if (reply.CType.Length > 0)
        {
            resp.Append("Content-Type: ").Append(reply.CType).Append("\r\n");
        }
        if (reply.Retry.Length > 0)
        {
            resp.Append("Retry-After: ").Append(reply.Retry).Append("\r\n");
        }
        resp.Append("Content-Length: ").Append(reply.Body.Length).Append("\r\nConnection: close\r\n\r\n");
        s.Write(Encoding.ASCII.GetBytes(resp.ToString()));
        s.Write(reply.Body);
    }

    private static string ReadLine(Stream s)
    {
        var sb = new StringBuilder();
        int c;
        while ((c = s.ReadByte()) >= 0 && c != '\n')
        {
            sb.Append((char)c);
        }
        return sb.ToString().TrimEnd('\r');
    }

    [Fact]
    public async Task ServesAdmissionOverHttps()
    {
        // End to end: the CLI's server on a loopback port with the test
        // certificate, and a client that trusts the test CA.
        WebhookCerts certs = Certs();
        Dictionary<string, byte[]> bodies = CorpusBodies();
        WebhookServer? srv = null;
        using var ready = new ManualResetEventSlim();
        var address = new StringValue { Value = "127.0.0.1" };
        string? serveErr = null;
        var t = new Thread(() => serveErr = WebhookCli.StartWebhookHttps(certs, address, 0, s =>
        {
            srv = s;
            ready.Set();
        }))
        { IsBackground = true };
        t.Start();
        Assert.True(ready.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken), serveErr);
        try
        {
            var roots = new X509Certificate2Collection();
            roots.ImportFromPem(Encoding.ASCII.GetString(certs.CaCert));
            using var handler = new SocketsHttpHandler
            {
                SslOptions = new SslClientAuthenticationOptions
                {
                    RemoteCertificateValidationCallback = (_, c, _, _) =>
                    {
                        using var chain = new X509Chain();
                        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        chain.ChainPolicy.CustomTrustStore.AddRange(roots);
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        return chain.Build(new X509Certificate2(c!));
                    },
                },
            };
            using var http = new HttpClient(handler);
            using var content = new ByteArrayContent(bodies["selinux"]);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            using HttpResponseMessage resp = await http.PostAsync($"https://localhost:{srv!.LocalEndPoint!.Port}/mutate", content, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, resp.StatusCode);
            Assert.Equal("text/plain; charset=utf-8", resp.Content.Headers.ContentType!.ToString());
            byte[] got = await resp.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
            string want = Golden.Lines("webhook", "admission.jsonl").Select(l => JsonDocument.Parse(l).RootElement)
                .First(e => e.GetProperty("name").GetString() == "selinux").GetProperty("resp").GetString()!;
            Assert.Equal(Convert.FromBase64String(want), got);
        }
        finally
        {
            srv?.Dispose();
            t.Join(TimeSpan.FromSeconds(30));
        }
        Assert.Null(serveErr);
    }

    [GeneratedRegex(@"(?m)^([DIW])\d{4} \d\d:\d\d:\d\d\.\d{6} +\d+ [^\]]*\] ")]
    private static partial Regex LogPrefix();

    private static string HostGoosGoarch() =>
        (OperatingSystem.IsWindows() ? "windows" : OperatingSystem.IsMacOS() ? "darwin" : "linux") + "/" +
        (System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.Arm64 ? "arm64" : "amd64");

    private static string Binary()
    {
        string dir = AppContext.BaseDirectory.TrimEnd('/');
        string tfm = Path.GetFileName(dir);
        string cfg = Path.GetFileName(Path.GetDirectoryName(dir))!;
        string root = Path.GetFullPath(Golden.PathOf("..", ".."));
        return Path.Combine(root, "tools", "Gvx.Webhook.Cli", "bin", cfg, tfm, "webhook");
    }

    [Fact]
    public async Task CliStartup()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "sets argv[0] with bash exec -a");
        string tmp = Directory.CreateTempSubdirectory("wh-cli-").FullName;
        try
        {
            string empty = Path.Combine(tmp, "empty");
            string certs = Path.Combine(tmp, "certs");
            Directory.CreateDirectory(empty);
            Directory.CreateDirectory(certs);
            foreach (string f in new[] { "caKey.pem", "caCert.pem", "serverKey.pem", "serverCert.pem" })
            {
                File.Copy(Golden.PathOf("webhook", f), Path.Combine(certs, f));
            }
            (string Name, string Dir, string[] Env, string[] Args)[] cases =
            [
                ("no-certs", empty, [], []),
                ("not-in-cluster", certs, [], []),
                ("host-only", certs, ["KUBERNETES_SERVICE_HOST=10.0.0.1"], []),
                ("no-token", certs, ["KUBERNETES_SERVICE_HOST=10.0.0.1", "KUBERNETES_SERVICE_PORT=443"], ["-port=8443", "-pod-namespace-labels=a, b"]),
                ("bad-port", certs, [], ["-port=abc"]),
                ("unknown-flag", certs, [], ["-nope"]),
                ("help", certs, [], ["-h"]),
                ("extra-args", certs, [], ["-address=127.0.0.1", "x", "y"]),
            ];
            var got = new StringBuilder();
            foreach ((string name, string dir, string[] env, string[] args) in cases)
            {
                // exec -a gives the program the argv[0] Go's golden used.
                var psi = new ProcessStartInfo("/bin/bash")
                {
                    WorkingDirectory = dir,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                };
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add("exec -a webhook \"$0\" \"$@\"");
                psi.ArgumentList.Add(Binary());
                foreach (string a in args)
                {
                    psi.ArgumentList.Add(a);
                }
                psi.Environment.Clear();
                psi.Environment["PATH"] = "/usr/bin:/bin";
                psi.Environment["HOME"] = "/nonexistent";
                if (Environment.GetEnvironmentVariable("DOTNET_ROOT") is { } root)
                {
                    psi.Environment["DOTNET_ROOT"] = root;
                }
                foreach (string kv in env)
                {
                    int i = kv.IndexOf('=');
                    psi.Environment[kv[..i]] = kv[(i + 1)..];
                }
                using Process p = Process.Start(psi)!;
                Task<string> stdout = p.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
                Task<string> stderr = p.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
                Assert.True(p.WaitForExit(TimeSpan.FromSeconds(60)), name);
                string err = LogPrefix().Replace(await stderr, "$1 ");
                int g = err.IndexOf("\n\ngoroutine ", StringComparison.Ordinal);
                if (g >= 0)
                {
                    err = err[..(g + 1)];
                }
                got.Append("== ").Append(name).Append("\nexit: ").Append(p.ExitCode).Append("\nstdout:\n").Append(await stdout).Append("stderr:\n").Append(err);
            }
            Assert.Equal(File.ReadAllText(Golden.PathOf("webhook", "cli.txt")), got.ToString());
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    [Trait("Category", HostGolden.Category)]
    public void ChooseHostInterface()
    {
        string[] want = HostGolden.Lines("webhookhost");
        IPAddress? ip = HostInterface.Choose(out string? err);
        Assert.Equal(want[0], ip is null ? $"err {err}" : $"ip {ip}");
    }
}
