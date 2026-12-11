// C#-only whole-system tests of the HTTP egress proxy (docs/port/http-proxy.md).
// The Go oracle has no proxy, so these tests check documented behavior: the
// C# rungvx boots guests from the pinned images of the container suite, and
// their clients reach an in-process host server that echoes every request
// head it receives, so the tests see exactly what passed the proxy.
//
// The tests need a kit that scripts/proxy-e2e.sh builds. They skip unless
// GVX_PROXY_E2E names the kit. Every rungvx runs in a fresh private mount
// namespace (unshare -m).

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gvx.Interop;

namespace Gvx.Tests;

[Collection(SandboxE2ECollection.Name)]
[Trait("Category", "Sandbox")]
public sealed class ProxyE2ETests
{
    /// <summary>The variable that names the kit directory.</summary>
    public const string Variable = "GVX_PROXY_E2E";

    private const string Secret = "px-e2e-secret-7f3a";
    private const string H = "host.docker.internal";

    private const string Policy = """
    {"http":{
      "default":"deny","http_ports":[18080],"https_ports":[18443],"other_tcp":"deny",
      "secrets":{"tok":{"env":"PX_E2E_TOKEN"}},
      "rules":[
        {"name":"inject","action":"allow","scheme":"https","host":"host.docker.internal","path":"/inject/",
         "set_headers":[{"name":"Authorization","secret":"tok","prefix":"Bearer "}],
         "add_headers":[{"name":"X-Proxy","value":"gvx"}]},
        {"name":"plain","action":"allow","scheme":"http","host":"host.docker.internal","path":"/allowed/",
         "add_headers":[{"name":"X-Proxy","value":"gvx"}],"remove_headers":["X-Remove-Me"]},
        {"name":"hdr","action":"allow","host":"host.docker.internal","path_exact":"/hdr","headers":[{"name":"X-Allow","value":"yes"}]},
        {"name":"ws","action":"allow","host":"host.docker.internal","path_exact":"/ws","headers":[{"name":"Upgrade","value":"websocket"}]},
        {"name":"denied","action":"deny","path":"/denied","status":451,"body":"denied by px\n"}
      ]}}
    """;

    private static string? Kit()
    {
        string? kit = Environment.GetEnvironmentVariable(Variable);
        Assert.SkipWhen(string.IsNullOrEmpty(kit), $"{Variable} is unset. Run scripts/proxy-e2e.sh to build the kit and run these tests.");
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "booting sandboxes needs root on Linux");
        return kit;
    }

    private sealed class Servers : IDisposable
    {
        public readonly EchoUpstream Http = new(null, 18080);
        public readonly EchoUpstream Https = new(TestPki.Pair.Value.Server, 18443);

        public void Dispose()
        {
            Http.Dispose();
            Https.Dispose();
        }
    }

    // Runs script with sh in image and returns the exit code and the output.
    private static (int Exit, string Out) Run(string kit, string image, string script, params string[] extra)
    {
        File.WriteAllText(Path.Combine(kit, "policy.json"), Policy);
        File.WriteAllText(Path.Combine(kit, "root.pem"), TestPki.Pair.Value.Root.ExportCertificatePem() + "\n");
        var psi = new ProcessStartInfo("unshare")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = kit,
        };
        string[] args =
        [
            "-m", "--propagation", "private", "--", Path.Combine(kit, "cs", "rungvx"), "run",
            "-image", Path.Combine(kit, "images", image + ".tar"), "-cache-dir", Path.Combine(kit, "cache"),
            "--http-policy-file", Path.Combine(kit, "policy.json"),
            "--http-upstream-ca", Path.Combine(kit, "root.pem"),
            "--http-ca-out", Path.Combine(kit, "ca-" + image + ".pem"),
            "-v", Path.Combine(kit, "px") + ":/px:ro",
            "-v", Path.Combine(kit, "pylib") + ":/pylib:ro",
            "-m", "1g",
            .. extra,
            "--entrypoint", "/bin/sh", "--", "-c", script,
        ];
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment.Clear();
        psi.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        psi.Environment["HOME"] = Path.Combine(kit, "home");
        psi.Environment["XDG_RUNTIME_DIR"] = Path.Combine(kit, "run");
        psi.Environment["PX_E2E_TOKEN"] = Secret;
        psi.Environment["GVX_HTTP_PROXY_DEBUG"] = "1";
        return RunProcess(psi, TimeSpan.FromMinutes(15));
    }

    // Runs psi with an empty stdin and returns the exit code and stdout, then stderr.
    private static (int Exit, string Out) RunProcess(ProcessStartInfo psi, TimeSpan timeout)
    {
        psi.RedirectStandardInput = true;
        using Process p = Process.Start(psi)!;
        p.StandardInput.Close();
        var err = new StringBuilder();
        var t = new Thread(() => err.Append(p.StandardError.ReadToEnd())) { IsBackground = true };
        t.Start();
        string output = p.StandardOutput.ReadToEnd();
        if (!p.WaitForExit(timeout))
        {
            p.Kill(true);
            p.WaitForExit();
        }
        t.Join();
        return (p.ExitCode, output + "\n--- stderr\n" + err);
    }

    private static string Section(string output, string name)
    {
        int i = output.IndexOf("== " + name + "\n", StringComparison.Ordinal);
        Assert.True(i >= 0, $"section {name} missing:\n{output}");
        int start = i + name.Length + 4;
        int end = output.IndexOf("\n== ", start, StringComparison.Ordinal);
        return end < 0 ? output[start..] : output[start..end];
    }

    [Fact]
    public void RulesOverHttpAndHttps()
    {
        string kit = Kit()!;
        using var servers = new Servers();
        string script = $$"""
            H={{H}}
            echo "== plain"; curl -sS -H 'X-Remove-Me: 1' http://$H:18080/allowed/a
            echo "== deny"; curl -sS -w 'code %{http_code}\n' http://$H:18080/denied/x
            echo "== default"; curl -sS -o /dev/null -w 'code %{http_code}\n' http://$H:18080/other
            echo "== hdr-yes"; curl -sS -o /dev/null -w 'code %{http_code}\n' -H 'X-Allow: yes' http://$H:18080/hdr
            echo "== hdr-no"; curl -sS -o /dev/null -w 'code %{http_code}\n' -H 'X-Allow: no' http://$H:18080/hdr
            echo "== https"; curl -sS -H 'Authorization: guest' https://$H:18443/inject/curl
            echo "== https-deny"; curl -sS -o /dev/null -w 'code %{http_code}\n' https://$H:18443/nope
            echo "== requests"; PYTHONPATH=/pylib python3 /px/pyfetch.py https://$H:18443/inject/py
            echo "== go"; /px/gofetch https://$H:18443/inject/go
            echo "== ws"; python3 /px/ws.py $H 18080
            echo "== other-port"; curl -sS -m 10 http://$H:18081/ >/dev/null 2>&1; echo "exit $?"
            echo "== env"; env | grep -c {{Secret}}; env | grep -E '^(SSL_CERT_FILE|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS)=' | sort
            echo "== end"
            """;
        (int exit, string o) = Run(kit, "golang", script);
        Assert.True(exit == 0, o);
        string plain = Section(o, "plain");
        Assert.Contains("GET /allowed/a HTTP/1.1\r\nHost: host.docker.internal:18080\r\n", plain);
        Assert.Contains("X-Proxy: gvx", plain);
        Assert.DoesNotContain("X-Remove-Me", plain);
        Assert.Contains("denied by px", Section(o, "deny"));
        Assert.Contains("code 451", Section(o, "deny"));
        Assert.Contains("code 403", Section(o, "default"));
        Assert.Contains("code 200", Section(o, "hdr-yes"));
        Assert.Contains("code 403", Section(o, "hdr-no"));
        string https = Section(o, "https");
        Assert.Contains("Authorization: Bearer " + Secret, https);
        Assert.DoesNotContain("Authorization: guest", https);
        Assert.Contains("code 403", Section(o, "https-deny"));
        string req = Section(o, "requests");
        Assert.Contains("requests status 200", req);
        Assert.Contains("urllib status 200", req);
        Assert.Equal(2, CountOf(req, "Authorization: Bearer " + Secret));
        Assert.Contains("go status 200", Section(o, "go"));
        Assert.Contains("Authorization: Bearer " + Secret, Section(o, "go"));
        Assert.Contains("ws HTTP/1.1 101", Section(o, "ws"));
        Assert.Contains("ws echo ok", Section(o, "ws"));
        Assert.DoesNotContain("exit 0", Section(o, "other-port"));
        string env = Section(o, "env");
        Assert.StartsWith("0\n", env);
        Assert.Contains("REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt", env);
        Assert.Contains("NODE_EXTRA_CA_CERTS=/etc/gvx/http-proxy-ca.pem", env);
        Assert.StartsWith("-----BEGIN CERTIFICATE-----", File.ReadAllText(Path.Combine(kit, "ca-golang.pem")));
    }

    private static int CountOf(string s, string what)
    {
        int n = 0;
        for (int i = s.IndexOf(what, StringComparison.Ordinal); i >= 0; i = s.IndexOf(what, i + 1, StringComparison.Ordinal))
        {
            n++;
        }
        return n;
    }

    private const string RunscPolicy = """
    {"http":{
      "default":"deny","http_ports":[18080],"https_ports":[18443],"other_tcp":"deny","no_sni":"allow",
      "secrets":{"tok":{"env":"PX_E2E_TOKEN"}},
      "rules":[
        {"name":"inject","action":"allow","scheme":"https","host":"127.0.0.2","path":"/inject/",
         "set_headers":[{"name":"Authorization","secret":"tok","prefix":"Bearer "}],
         "add_headers":[{"name":"X-Proxy","value":"gvx"}]},
        {"name":"plain","action":"allow","scheme":"http","host":"127.0.0.2","path":"/allowed/"},
        {"name":"denied","action":"deny","path":"/denied","status":451}
      ]}}
    """;

    // runsc --network=sandbox: the netgofer proxies. The sandbox's network
    // namespace comes from `sandboxprobe proxy-netns` (an eth0 with a default
    // route), and the echo server runs inside it on 127.0.0.2.
    [Fact]
    public void RunscNetgofer()
    {
        string kit = Kit()!;
        string sbkit = Path.Combine(kit, "sandbox");
        string runsc = Path.Combine(sbkit, "cs", "runsc");
        Assert.SkipUnless(File.Exists(runsc), "the kit has no sandbox-e2e kit; run scripts/proxy-e2e.sh");
        string image = "/var/tmp/gvx-images/rootfs/golang";
        Assert.SkipUnless(Directory.Exists(image), "the golang image is not unpacked");
        string dir = Directory.CreateTempSubdirectory("px-runsc-").FullName;
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(dir, (UnixFileMode)0x1ED);
        }
        Process? netns = null, echo = null;
        try
        {
            File.WriteAllText(Path.Combine(dir, "policy.json"), RunscPolicy);
            File.WriteAllText(Path.Combine(dir, "root.pem"), TestPki.Pair.Value.Root.ExportCertificatePem() + "\n");
            File.WriteAllText(Path.Combine(dir, "server.pem"), TestPki.Pair.Value.Server.ExportCertificatePem() + "\n");
            File.WriteAllText(Path.Combine(dir, "server.key"), TestPki.Pair.Value.Server.GetECDsaPrivateKey()!.ExportPkcs8PrivateKeyPem() + "\n");
            string ns = Path.Combine(dir, "netns");
            File.WriteAllBytes(ns, []);
            netns = StartReady("unshare", ["--net=" + ns, Path.Combine(sbkit, "rootfs", "sandboxprobe"), "proxy-netns"]);
            echo = StartReady("nsenter", ["--net=" + ns, "python3", Path.Combine(kit, "px", "echo_server.py"), "127.0.0.2", "18080", "18443", Path.Combine(dir, "server.pem"), Path.Combine(dir, "server.key")]);
            string bundle = Path.Combine(dir, "bundle");
            Directory.CreateDirectory(bundle);
            SandboxE2ETests.Run("cp", ["-a", "--link", image, Path.Combine(bundle, "rootfs")], TimeSpan.FromMinutes(5));
            string script = """
                echo "== plain"; curl -sS http://127.0.0.2:18080/allowed/a
                echo "== deny"; curl -sS -o /dev/null -w 'code %{http_code}\n' http://127.0.0.2:18080/denied
                echo "== https"; curl -sS -H 'Authorization: guest' https://127.0.0.2:18443/inject/runsc
                echo "== py"; python3 -c 'import urllib.request as u; print(u.urlopen("https://127.0.0.2:18443/inject/py").read().decode())'
                echo "== other"; curl -sS -m 10 http://127.0.0.2:7070/ >/dev/null 2>&1; echo "exit $?"
                echo "== env"; env | grep -c px-e2e-secret
                exit 0
                """;
            string spec = System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["ociVersion"] = "1.0.0",
                ["process"] = new Dictionary<string, object>
                {
                    ["user"] = new Dictionary<string, int> { ["uid"] = 0, ["gid"] = 0 },
                    ["args"] = new[] { "/bin/sh", "-c", script },
                    ["env"] = new[] { "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" },
                    ["cwd"] = "/",
                },
                ["root"] = new Dictionary<string, object> { ["path"] = "rootfs", ["readonly"] = false },
                ["hostname"] = "runsc",
                ["mounts"] = new object[]
                {
                    new Dictionary<string, string> { ["destination"] = "/proc", ["type"] = "proc", ["source"] = "proc" },
                    new Dictionary<string, string> { ["destination"] = "/tmp", ["type"] = "tmpfs", ["source"] = "tmpfs" },
                },
                ["linux"] = new Dictionary<string, object>
                {
                    ["namespaces"] = new object[]
                    {
                        new Dictionary<string, string> { ["type"] = "pid" },
                        new Dictionary<string, string> { ["type"] = "network", ["path"] = ns },
                        new Dictionary<string, string> { ["type"] = "ipc" },
                        new Dictionary<string, string> { ["type"] = "uts" },
                        new Dictionary<string, string> { ["type"] = "mount" },
                    },
                },
            });
            File.WriteAllText(Path.Combine(bundle, "config.json"), spec);
            string root = Path.Combine(dir, "root");
            Directory.CreateDirectory(root);
            var psi = new ProcessStartInfo("unshare") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, WorkingDirectory = bundle };
            foreach (string a in (string[])["-m", "--propagation", "private", "--", runsc, "--root=" + root, "--platform=systrap", "--network=sandbox",
                "--netgofer=proxy-loopback", "--http-policy-file=" + Path.Combine(dir, "policy.json"), "--http-upstream-ca=" + Path.Combine(dir, "root.pem"),
                "--http-ca-out=" + Path.Combine(dir, "ca.pem"), "run", "--bundle=" + bundle, "px-runsc-e2e"])
            {
                psi.ArgumentList.Add(a);
            }
            psi.Environment["PX_E2E_TOKEN"] = Secret;
            (int exit, string o) = RunProcess(psi, TimeSpan.FromMinutes(10));
            Assert.True(exit == 0, o);
            Assert.Contains("GET /allowed/a HTTP/1.1", Section(o, "plain"));
            Assert.Contains("code 451", Section(o, "deny"));
            Assert.Contains("Authorization: Bearer " + Secret, Section(o, "https"));
            Assert.DoesNotContain("Authorization: guest", Section(o, "https"));
            Assert.Contains("X-Proxy: gvx", Section(o, "https"));
            Assert.Contains("Authorization: Bearer " + Secret, Section(o, "py"));
            Assert.DoesNotContain("exit 0", Section(o, "other"));
            Assert.StartsWith("0", Section(o, "env"));
            Assert.StartsWith("-----BEGIN CERTIFICATE-----", File.ReadAllText(Path.Combine(dir, "ca.pem")));
        }
        finally
        {
            foreach (Process? q in (Process?[])[echo, netns])
            {
                if (q is not null)
                {
                    q.StandardInput.Close();
                    if (!q.WaitForExit(10000))
                    {
                        q.Kill(true);
                    }
                    q.Dispose();
                }
            }
            SandboxE2ETests.RemoveAll(dir);
        }
    }

    private static Process StartReady(string file, string[] args)
    {
        var psi = new ProcessStartInfo(file) { RedirectStandardInput = true, RedirectStandardOutput = true, UseShellExecute = false };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        Process p = Process.Start(psi)!;
        string? ready = p.StandardOutput.ReadLine();
        Assert.True(ready == "ready", $"{file} {string.Join(' ', args)}: {ready}");
        return p;
    }

    [Theory]
    [InlineData("alpine", "wget -qO- https://host.docker.internal:18443/inject/wget", 1)]
    [InlineData("debian", "/usr/lib/apt/apt-helper download-file https://host.docker.internal:18443/inject/apt /tmp/o >/dev/null && cat /tmp/o", 1)]
    [InlineData("python", "python3 /px/pyfetch.py https://host.docker.internal:18443/inject/py", 2)]
    [InlineData("node", "node /px/fetch.js https://host.docker.internal:18443/inject/node", 2)]
    [InlineData("temurin", "java /px/Fetch.java https://host.docker.internal:18443/inject/java && keytool -list -cacerts -storepass changeit -alias gvx-http-proxy-ca", 1)]
    [InlineData("nginx", "curl -sS https://host.docker.internal:18443/inject/nginx", 1)]
    [InlineData("golang", "curl -sS https://host.docker.internal:18443/inject/curl && /px/gofetch https://host.docker.internal:18443/inject/go", 2)]
    public void ImagesTrustTheCA(string image, string command, int injected)
    {
        string kit = Kit()!;
        Assert.SkipUnless(File.Exists(Path.Combine(kit, "images", image + ".tar")), $"image {image} is not in the kit");
        using var servers = new Servers();
        (int exit, string o) = Run(kit, image, "echo '== out'; " + command + "; echo; echo \"== exit $?\"");
        Assert.True(exit == 0, o);
        string body = Section(o, "out");
        Assert.True(CountOf(body, "Authorization: Bearer " + Secret) == injected, o);
        Assert.Contains("X-Proxy: gvx", body);
        if (image == "temurin")
        {
            Assert.Contains("gvx-http-proxy-ca", body);
            Assert.Contains("trustedCertEntry", body);
        }
        Assert.Contains("== exit 0", o);
    }
}
