// C#-only tests: guest trust installation for the HTTP egress proxy
// (docs/port/http-proxy.md). The Go oracle has no such feature.
//
// The Java key store fixtures come from keytool 21 (Temurin) and were made
// with:
//   keytool -importcert -noprompt -alias fixture -file c.pem \
//     -keystore store.<TYPE> -storetype <TYPE> -storepass changeit
// so the tests check the editor against the format Java itself writes:
// the digest of JKS and the PBES2-era PKCS#12 MAC must verify, and the
// stores must keep every entry they had. scripts/proxy-e2e.sh checks the
// other direction: keytool lists the stores this editor writes.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Gvx.Hostcerts;
using Gvx.Netbackend.HttpProxy;

namespace Gvx.Tests;

/// <summary>An in-memory guest root for the trust installer.</summary>
internal sealed class MemTrustFS(bool canCreate = true) : ITrustFS
{
    public readonly Dictionary<string, byte[]> Files = new(StringComparer.Ordinal);
    public readonly HashSet<string> Dirs = new(StringComparer.Ordinal) { "/" };

    public void Add(string path, byte[] data)
    {
        Files[path] = data;
        for (string d = Path.GetDirectoryName(path)!; d.Length > 1; d = Path.GetDirectoryName(d)!)
        {
            Dirs.Add(d);
        }
    }

    public byte[]? Read(string path, int limit) => Files.TryGetValue(path, out byte[]? d) ? d[..Math.Min(d.Length, limit)] : null;

    public IReadOnlyList<string> List(string dir)
    {
        string prefix = dir.TrimEnd('/') + "/";
        return [.. Files.Keys.Concat(Dirs).Where(p => p.StartsWith(prefix, StringComparison.Ordinal)).Select(p => p[prefix.Length..].Split('/')[0]).Distinct().Order(StringComparer.Ordinal)];
    }

    public bool IsDir(string path) => Dirs.Contains(path);

    public void Replace(string path, byte[] data)
    {
        if (!Files.ContainsKey(path))
        {
            throw new IOException("missing " + path);
        }
        Files[path] = data;
    }

    public bool Create(string path, byte[] data)
    {
        if (!canCreate)
        {
            return false;
        }
        Add(path, data);
        return true;
    }
}

public sealed class ProxyTrustTests
{
    private const string JksFixture = "/u3+7QAAAAIAAAABAAAAAgAHZml4dHVyZQAAAaJcgMPJAAVYLjUwOQAAAZMwggGPMIIBNaADAgECAhQBn7VJ5fc2UKWcM5FN8yKeSB7UljAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJweCBrZXl0b29sIGZpeHR1cmUwHhcNMjYxMjA5MjAzMTExWhcNMzYxMjA2MjAzMTExWjAdMRswGQYDVQQDDBJweCBrZXl0b29sIGZpeHR1cmUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASNUB21DqAvN8fYMHwI151M9k1+VN3u+sjoiqlbec14ipzpEO9THoYoN2Nh9wLneSvVTycX3KKIjHMwuUMXogsso1MwUTAdBgNVHQ4EFgQU3dRc1IkWrQJYnXWGo2PvCtaj5p4wHwYDVR0jBBgwFoAU3dRc1IkWrQJYnXWGo2PvCtaj5p4wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA4PZUrG4W5ywB7Twa+6pM8ElwpZqcNQa2BbNf8RlIlxoCID88uwRisKEaz3+XD8kmP1cyd8xP2J5UR+ZdOJoB9SI4PPeJgeYTHE4UlDS8TFE2OCQaJlc=";

    private const string Pkcs12Fixture = "MIIDAgIBAzCCAqwGCSqGSIb3DQEHAaCCAp0EggKZMIIClTCCApEGCSqGSIb3DQEHBqCCAoIwggJ+AgEAMIICdwYJKoZIhvcNAQcBMGYGCSqGSIb3DQEFDTBZMDgGCSqGSIb3DQEFDDArBBQBHwT7yzSIwyhZiJm0jU+zEApHRwICJxACASAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEECSr9SQCwfwhhiaV/7uuDCGAggIA4wMXV1S2yzfj9JFP9Lk5JgwQAABOTHZVzWerLhaN9O9ybTEtrOIajD0W3IMZcR9T/7VWk4mZYwkd5KaJjmTV7bHyBBNXC2xmeqC6feicI6nhkG90mj4sks3ncNdjNa3GjPubHyPOPlajVVgQez5MQpHyls53K8MJgrBAg/MybOZVJE3SDSTs42QsmJPYVMm1o9VaL00t/2GU6wAor2rlnzyOvZButKcteQ5HE7sxYl8y2dx7E0Ge8zTCDphQi+oPTiO1ZbkdHub5oDqF/ZZzaPJz/qGbIdvYZSQw8aaZbhyZu6MLnVztJdT52f3HpJAce0ayojIykDdCm/q/I6Y+NcHo04bJn3bor9wzfSHxtOh9KakZT13cjRzu5MfwvNQ4unpVbZWWA99k7dHt96ZAS25PSEPA4xwvAwDpiBe/kie1vpSjBqyMCaXCSgjvIHrXWBIv915xh8Xn1KM2A+dzT+kG+HcQc2VwmlT65Ktm11B5NVfZnzDK+Xzo33Pm30WOle/mB4NUef7GIlFxx82MpaNykjp1uSLwpU7e9baTyU13uPSkpgkXKzhTPSmqQf0UTnYjKUdMdxMJiqyj9NjauzglN5OhHOlKV07Aq/zzFwrZbvZyDMUVLLgYpV6G7XKeCXYyjBYlgoUp/zQC5PPPuXxN5GRgwup+QEFMrftr8AswTTAxMA0GCWCGSAFlAwQCAQUABCAkHlRd4vtggBoauiGhqeM+7+nDTETzT9xypVjWc8n7oQQULA0W4TEPoZtQdbEy9lNQ3gyIkZ8CAicQ";

    // The certificate the fixtures hold; "openssl x509 -hash" prints 6158ffd1 for it.
    private const string FixtureCertPem = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJqekNDQVRXZ0F3SUJBZ0lVQVorMVNlWDNObENsbkRPUlRmTWlua2dlMUpZd0NnWUlLb1pJemowRUF3SXcKSFRFYk1Ca0dBMVVFQXd3U2NIZ2dhMlY1ZEc5dmJDQm1hWGgwZFhKbE1CNFhEVEkyTVRJd09USXdNekV4TVZvWApEVE0yTVRJd05qSXdNekV4TVZvd0hURWJNQmtHQTFVRUF3d1NjSGdnYTJWNWRHOXZiQ0JtYVhoMGRYSmxNRmt3CkV3WUhLb1pJemowQ0FRWUlLb1pJemowREFRY0RRZ0FFalZBZHRRNmdMemZIMkRCOENOZWRUUFpOZmxUZDd2ckkKNklxcFczbk5lSXFjNlJEdlV4NkdLRGRqWWZjQzUza3IxVThuRjl5aWlJeHpNTGxERjZJTExLTlRNRkV3SFFZRApWUjBPQkJZRUZOM1VYTlNKRnEwQ1dKMTFocU5qN3dyV28rYWVNQjhHQTFVZEl3UVlNQmFBRk4zVVhOU0pGcTBDCldKMTFocU5qN3dyV28rYWVNQThHQTFVZEV3RUIvd1FGTUFNQkFmOHdDZ1lJS29aSXpqMEVBd0lEU0FBd1JRSWgKQU9EMlZLeHVGdWNzQWUwOEd2dXFUUEJKY0tXYW5EVUd0Z1d6WC9FWlNKY2FBaUEvUExzRVlyQ2hHczkvbHcvSgpKajlYTW5mTVQ5aWVWRWZtWFRpYUFmVWlPQT09Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K";

    private static byte[] FixtureCertDer()
    {
        string pem = Encoding.ASCII.GetString(Convert.FromBase64String(FixtureCertPem));
        using X509Certificate2 c = X509Certificate2.CreateFromPem(pem);
        return c.RawData;
    }

    private static readonly Lazy<ProxyCertificateAuthority> s_ca = new(() => ProxyCertificateAuthority.Create("px trust test"));

    [Fact]
    public void JksFromKeytool()
    {
        byte[] store = Convert.FromBase64String(JksFixture);
        Assert.Equal(JavaKeystore.Format.Jks, JavaKeystore.Detect(store));
        List<JavaKeystore.JksEntry>? entries = JavaKeystore.ParseJks(store, "changeit", out string reason);
        Assert.True(entries is not null, reason);
        JavaKeystore.JksEntry e = Assert.Single(entries);
        Assert.Equal((2, "fixture"), (e.Tag, e.Alias));
        Assert.Equal(FixtureCertDer(), e.Certificate);
        Assert.Null(JavaKeystore.ParseJks(store, "wrong", out reason));
        Assert.Contains("digest mismatch", reason);

        byte[] ca = s_ca.Value.Der;
        byte[]? updated = JavaKeystore.AddTrusted(store, "Gvx-Http-Proxy-CA", ca, "changeit", out reason);
        Assert.True(updated is not null, reason);
        entries = JavaKeystore.ParseJks(updated, "changeit", out reason);
        Assert.True(entries is not null, reason);
        Assert.Equal(["fixture", "gvx-http-proxy-ca"], entries.Select(static x => x.Alias));
        Assert.Equal(ca, entries[1].Certificate);
        // A second install changes nothing.
        Assert.Same(updated, JavaKeystore.AddTrusted(updated, "gvx-http-proxy-ca", ca, "changeit", out _));
        Assert.Null(JavaKeystore.AddTrusted(store, "fixture", ca, "changeit", out reason));
        Assert.Contains("already names another entry", reason);
    }

    [Fact]
    public void Pkcs12FromKeytool()
    {
        byte[] store = Convert.FromBase64String(Pkcs12Fixture);
        Assert.Equal(JavaKeystore.Format.Pkcs12, JavaKeystore.Detect(store));
        // keytool encrypts its own CertBags, so none is visible, but the MAC must verify.
        Assert.Empty(JavaKeystore.ParsePkcs12Certificates(store, "changeit", out string reason));
        Assert.Equal("", reason);
        JavaKeystore.ParsePkcs12Certificates(store, "wrong", out reason);
        Assert.Contains("MAC mismatch", reason);

        byte[] ca = s_ca.Value.Der;
        byte[]? updated = JavaKeystore.AddTrusted(store, "gvx-http-proxy-ca", ca, "changeit", out reason);
        Assert.True(updated is not null, reason);
        var certs = JavaKeystore.ParsePkcs12Certificates(updated, "changeit", out reason);
        Assert.Equal("", reason);
        (byte[] cert, string? alias, bool trusted) = Assert.Single(certs);
        Assert.Equal(ca, cert);
        Assert.Equal("gvx-http-proxy-ca", alias);
        Assert.True(trusted);
        // .NET reads the result too, MAC included, and still sees keytool's entry.
        X509Certificate2Collection all = X509CertificateLoader.LoadPkcs12Collection(updated, "changeit");
        Assert.Contains(all, c => c.RawData.AsSpan().SequenceEqual(FixtureCertDer()));
        Assert.Contains(all, c => c.RawData.AsSpan().SequenceEqual(ca));
        Assert.Same(updated, JavaKeystore.AddTrusted(updated, "gvx-http-proxy-ca", ca, "changeit", out _));
    }

    [Fact]
    public void Pkcs12WithoutMac()
    {
        // The cacerts of JDK 18 and later have no password and no MAC.
        string path = "/var/tmp/gvx-images/rootfs/temurin/opt/java/openjdk/lib/security/cacerts";
        byte[] store = File.Exists(path) ? File.ReadAllBytes(path) : BuildMaclessStore();
        int before = JavaKeystore.ParsePkcs12Certificates(store, "changeit", out _).Count;
        byte[]? updated = JavaKeystore.AddTrusted(store, "gvx-http-proxy-ca", s_ca.Value.Der, "changeit", out string reason);
        Assert.True(updated is not null, reason);
        var certs = JavaKeystore.ParsePkcs12Certificates(updated, "changeit", out _);
        Assert.Equal(before + 1, certs.Count);
        Assert.True(certs[^1].Trusted);
    }

    private static byte[] BuildMaclessStore()
    {
        byte[] withMac = JavaKeystore.AddTrusted(Convert.FromBase64String(Pkcs12Fixture), "x", FixtureCertDer(), "changeit", out _)!;
        var r = new System.Formats.Asn1.AsnReader(withMac, System.Formats.Asn1.AsnEncodingRules.BER).ReadSequence();
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            w.WriteEncodedValue(r.ReadEncodedValue().Span);
            w.WriteEncodedValue(r.ReadEncodedValue().Span);
        }
        return w.Encode();
    }

    [Fact]
    public void Pkcs12KdfMatchesRfc()
    {
        // The MAC key of keytool's store, checked through the MAC itself above;
        // here the derivation is checked against .NET's PKCS#12 import, which
        // uses the same algorithm for the MAC of a store it exports.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=kdf", key, HashAlgorithmName.SHA256);
        using X509Certificate2 c = req.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        byte[] pfx = new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(c.RawData)).Export(X509ContentType.Pkcs12, "changeit")!;
        JavaKeystore.ParsePkcs12Certificates(pfx, "changeit", out string reason);
        Assert.Equal("", reason);
    }

    [Fact]
    public void OpenSslSubjectHash()
    {
        Assert.Equal("6158ffd1", ProxyTrust.OpenSslSubjectHash(FixtureCertDer()));
        // Case and whitespace fold as OpenSSL folds them.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using X509Certificate2 a = new CertificateRequest("CN=Px  Test, O=GVX", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        using X509Certificate2 b = new CertificateRequest("CN=px test, O=gvx", key, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        Assert.Equal(ProxyTrust.OpenSslSubjectHash(a.RawData), ProxyTrust.OpenSslSubjectHash(b.RawData));
        if (File.Exists("/usr/bin/openssl"))
        {
            string dir = Directory.CreateTempSubdirectory("px-hash").FullName;
            try
            {
                string f = Path.Combine(dir, "ca.pem");
                File.WriteAllText(f, s_ca.Value.Pem);
                var psi = new System.Diagnostics.ProcessStartInfo("/usr/bin/openssl", ["x509", "-in", f, "-noout", "-hash"]) { RedirectStandardOutput = true };
                using var p = System.Diagnostics.Process.Start(psi)!;
                string want = p.StandardOutput.ReadToEnd().Trim();
                p.WaitForExit();
                Assert.Equal(want, ProxyTrust.OpenSslSubjectHash(s_ca.Value.Der));
            }
            finally
            {
                Directory.Delete(dir, true);
            }
        }
    }

    private static byte[] Pem(string s) => Encoding.ASCII.GetBytes(s);

    [Fact]
    public void InstallsIntoDistributionStores()
    {
        var fs = new MemTrustFS();
        byte[] debian = Pem("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        fs.Add("/etc/ssl/certs/ca-certificates.crt", debian);
        fs.Add("/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt", Pem("x"));
        fs.Add("/var/lib/ca-certificates/ca-bundle.pem", Pem("y\n"));
        fs.Add("/usr/lib/python3/dist-packages/certifi/cacert.pem", Pem("z\n"));
        fs.Add("/usr/local/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem", Pem("w\n"));
        fs.Add("/opt/java/openjdk/lib/security/cacerts", JavaKeystore.EmptyJks("changeit"));
        fs.Add("/usr/lib/jvm/java-17/lib/security/cacerts", Convert.FromBase64String(Pkcs12Fixture));
        fs.Add("/etc/ssl/certs/java/cacerts", Pem("not a store"));
        ProxyTrustResult res = ProxyTrust.Install(fs, s_ca.Value.Der, ["JAVA_HOME=/opt/java/openjdk"]);
        string pem = s_ca.Value.Pem;
        Assert.Equal(Encoding.ASCII.GetString(debian) + pem, Encoding.ASCII.GetString(fs.Files["/etc/ssl/certs/ca-certificates.crt"]));
        Assert.Equal("x\n" + pem, Encoding.ASCII.GetString(fs.Files["/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt"]));
        Assert.EndsWith(pem, Encoding.ASCII.GetString(fs.Files["/var/lib/ca-certificates/ca-bundle.pem"]));
        Assert.EndsWith(pem, Encoding.ASCII.GetString(fs.Files["/usr/lib/python3/dist-packages/certifi/cacert.pem"]));
        Assert.EndsWith(pem, Encoding.ASCII.GetString(fs.Files["/usr/local/lib/python3.12/site-packages/pip/_vendor/certifi/cacert.pem"]));
        string hashed = $"/etc/ssl/certs/{ProxyTrust.OpenSslSubjectHash(s_ca.Value.Der)}.0";
        Assert.Equal(pem, Encoding.ASCII.GetString(fs.Files[hashed]));
        Assert.Equal(pem, Encoding.ASCII.GetString(fs.Files[ProxyTrust.CAPath]));
        Assert.Equal("gvx-http-proxy-ca", JavaKeystore.ParseJks(fs.Files["/opt/java/openjdk/lib/security/cacerts"], "changeit", out _)![0].Alias);
        Assert.True(JavaKeystore.ParsePkcs12Certificates(fs.Files["/usr/lib/jvm/java-17/lib/security/cacerts"], "changeit", out _).Single().Trusted);
        Assert.Contains(res.Skipped, static s => s.StartsWith("/etc/ssl/certs/java/cacerts", StringComparison.Ordinal));
        Assert.Equal("/etc/ssl/certs/ca-certificates.crt", res.SystemBundle);
        Assert.Equal(
            [new("REQUESTS_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"), new("CURL_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"), new KeyValuePair<string, string>("NODE_EXTRA_CA_CERTS", ProxyTrust.CAPath)],
            res.Env);

        // A second run finds everything in place.
        var before = fs.Files.ToDictionary(static kv => kv.Key, static kv => kv.Value);
        ProxyTrust.Install(fs, s_ca.Value.Der, ["JAVA_HOME=/opt/java/openjdk"]);
        foreach ((string k, byte[] v) in before)
        {
            Assert.Equal(v, fs.Files[k]);
        }
    }

    [Fact]
    public void ImageWithoutBundle()
    {
        var fs = new MemTrustFS();
        ProxyTrustResult res = ProxyTrust.Install(fs, s_ca.Value.Der, null);
        Assert.Null(res.SystemBundle);
        Assert.Contains(new KeyValuePair<string, string>("SSL_CERT_FILE", ProxyTrust.CAPath), res.Env);
        Assert.Equal([ProxyTrust.CAPath], res.Updated);

        // debian-slim: no ca-certificates, but the directory exists.
        var slim = new MemTrustFS();
        slim.Dirs.Add("/etc/ssl");
        slim.Dirs.Add("/etc/ssl/certs");
        res = ProxyTrust.Install(slim, s_ca.Value.Der, null);
        Assert.Equal(s_ca.Value.Pem, Encoding.ASCII.GetString(slim.Files["/etc/ssl/certs/ca-certificates.crt"]));
        Assert.Equal("/etc/ssl/certs/ca-certificates.crt", res.SystemBundle);
        Assert.Contains(new KeyValuePair<string, string>("SSL_CERT_FILE", ProxyTrust.CAPath), res.Env);
        Assert.Contains(new KeyValuePair<string, string>("CURL_CA_BUNDLE", "/etc/ssl/certs/ca-certificates.crt"), res.Env);
    }

    [Fact]
    public void PersistentRootOnlyReplaces()
    {
        var fs = new MemTrustFS(canCreate: false);
        fs.Add("/etc/ssl/cert.pem", Pem("a\n"));
        fs.Dirs.Add("/etc/ssl/certs");
        ProxyTrustResult res = ProxyTrust.Install(fs, s_ca.Value.Der, null);
        Assert.Equal(["/etc/ssl/cert.pem"], res.Updated);
        Assert.Null(res.CAFile);
        Assert.Contains(new KeyValuePair<string, string>("NODE_EXTRA_CA_CERTS", "/etc/ssl/cert.pem"), res.Env);
        Assert.Contains(res.Skipped, static s => s.Contains("cannot take new files", StringComparison.Ordinal));
    }
}
