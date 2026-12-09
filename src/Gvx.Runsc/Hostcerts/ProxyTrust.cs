// Makes a guest root trust the per-sandbox CA of the HTTP egress proxy.
// This is a C#-only feature with no Go source; see docs/port/http-proxy.md
// for the list of trust stores, the environment variables, and what cannot
// be covered.
//
// The installer runs after the root is mounted and before the init process
// starts. It never touches the host image: with a memory-backed overlay
// upper layer it writes changed copies into that layer; otherwise the
// ITrustFS mounts generated files over the originals.

using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Gvx.Hostcerts;

/// <summary>The guest file operations the trust installer needs.</summary>
public interface ITrustFS
{
    /// <summary>A regular file (final symbolic links followed) up to limit bytes, or null when missing.</summary>
    byte[]? Read(string path, int limit);

    /// <summary>The names in a directory, or an empty list when it does not exist.</summary>
    IReadOnlyList<string> List(string dir);

    /// <summary>Whether path is a directory.</summary>
    bool IsDir(string path);

    /// <summary>Replaces the contents of an existing file without changing the host image.</summary>
    void Replace(string path, byte[] data);

    /// <summary>Creates a new file (and its directories); false when this root cannot take new files.</summary>
    bool Create(string path, byte[] data);
}

/// <summary>What the installer changed.</summary>
public sealed class ProxyTrustResult
{
    /// <summary>The files that now trust the CA, in the order the installer met them.</summary>
    public readonly List<string> Updated = [];

    /// <summary>Stores that the installer could not update, with the reason.</summary>
    public readonly List<string> Skipped = [];

    /// <summary>The first system PEM bundle, or null when the image has none.</summary>
    public string? SystemBundle;

    /// <summary>The file that holds only the CA, or null when none could be created.</summary>
    public string? CAFile;

    /// <summary>The environment variables to add (only where the image and the user set none).</summary>
    public readonly List<KeyValuePair<string, string>> Env = [];
}

/// <summary>Installs the egress proxy CA into the trust stores of a guest root.</summary>
public static class ProxyTrust
{
    /// <summary>The file that holds only the CA.</summary>
    public const string CAPath = "/etc/gvx/http-proxy-ca.pem";

    /// <summary>The alias of the CA in Java stores.</summary>
    public const string JavaAlias = "gvx-http-proxy-ca";

    private const int MaxBundle = 16 << 20;
    private const int MaxSitePackages = 32;
    private const int MaxJavaStores = 16;

    /// <summary>The PEM bundles of common distributions, in lookup order.</summary>
    public static readonly string[] Bundles =
    [
        "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
        "/etc/ssl/cert.pem", // Alpine, OpenSSL default
        "/etc/pki/tls/certs/ca-bundle.crt", // RHEL, Fedora, CentOS
        "/etc/pki/tls/cert.pem", // RHEL, Fedora
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // RHEL, Fedora
        "/etc/pki/ca-trust/extracted/openssl/ca-bundle.trust.crt", // RHEL, Fedora (OpenSSL trusted format)
        "/etc/ssl/ca-bundle.pem", // SUSE
        "/var/lib/ca-certificates/ca-bundle.pem", // SUSE
        "/etc/pki/tls/cacert.pem", // older RHEL
    ];

    // Python site directories that may hold certifi or pip's vendored copy.
    private static readonly string[] s_pythonRoots = ["/usr/lib", "/usr/local/lib", "/usr/lib64", "/opt/conda/lib", "/root/.local/lib"];

    /// <summary>
    /// Installs caDer into every trust store it finds. imageEnv is the
    /// guest environment (for JAVA_HOME). warn receives one line per store
    /// it skips.
    /// </summary>
    public static ProxyTrustResult Install(ITrustFS fs, byte[] caDer, IReadOnlyList<string>? imageEnv)
    {
        var res = new ProxyTrustResult();
        string pem = PemEncoding.WriteString("CERTIFICATE", caDer) + "\n";
        byte[] pemBytes = Encoding.ASCII.GetBytes(pem);
        string body = Convert.ToBase64String(caDer)[..64];

        foreach (string bundle in Bundles)
        {
            if (AppendPem(fs, bundle, pemBytes, body, res) && res.SystemBundle is null)
            {
                res.SystemBundle = bundle;
            }
        }
        bool hadBundle = res.SystemBundle is not null;
        if (!hadBundle && fs.IsDir("/etc/ssl/certs") && fs.Create(Bundles[0], pemBytes))
        {
            // Images without ca-certificates (debian-slim) still have the
            // directory; tools that default to the Debian path (apt, curl,
            // OpenSSL) then trust the proxy, which sees all HTTPS anyway.
            res.Updated.Add(Bundles[0]);
            res.SystemBundle = Bundles[0];
        }
        foreach (string certifi in FindCertifi(fs))
        {
            AppendPem(fs, certifi, pemBytes, body, res);
        }
        if (fs.IsDir("/etc/ssl/certs"))
        {
            AddHashedCert(fs, caDer, pemBytes, res);
        }
        foreach (string store in FindJavaStores(fs, imageEnv))
        {
            AddToJavaStore(fs, store, caDer, res);
        }
        if (fs.Create(CAPath, pemBytes))
        {
            res.CAFile = CAPath;
            res.Updated.Add(CAPath);
        }

        string? any = res.SystemBundle ?? res.CAFile;
        if (any is not null)
        {
            if (!hadBundle)
            {
                res.Env.Add(new("SSL_CERT_FILE", res.CAFile ?? any));
            }
            res.Env.Add(new("REQUESTS_CA_BUNDLE", any));
            res.Env.Add(new("CURL_CA_BUNDLE", any));
            res.Env.Add(new("NODE_EXTRA_CA_CERTS", res.CAFile ?? any));
        }
        return res;
    }

    // Appends the CA to an existing PEM file that lacks it. Returns true when the file exists.
    private static bool AppendPem(ITrustFS fs, string path, byte[] pem, string body, ProxyTrustResult res)
    {
        byte[]? data;
        try
        {
            data = fs.Read(path, MaxBundle + 1);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            res.Skipped.Add($"{path}: {e.Message}");
            return false;
        }
        if (data is null)
        {
            return false;
        }
        if (data.Length > MaxBundle)
        {
            res.Skipped.Add($"{path}: larger than {MaxBundle} bytes");
            return true;
        }
        if (Encoding.ASCII.GetString(data).Contains(body, StringComparison.Ordinal))
        {
            // Another name for a file already updated, or a CA already present.
            return true;
        }
        byte[] sep = data.Length > 0 && data[^1] != (byte)'\n' ? [(byte)'\n'] : [];
        try
        {
            fs.Replace(path, [.. data, .. sep, .. pem]);
            res.Updated.Add(path);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            res.Skipped.Add($"{path}: {e.Message}");
        }
        return true;
    }

    // Finds certifi's cacert.pem (and pip's vendored copy) in a bounded search of Python site directories.
    internal static List<string> FindCertifi(ITrustFS fs)
    {
        var sites = new List<string>();
        foreach (string root in s_pythonRoots)
        {
            if (sites.Count >= MaxSitePackages)
            {
                break;
            }
            foreach (string name in fs.List(root))
            {
                if (!name.StartsWith("python3", StringComparison.Ordinal) && name != "python")
                {
                    continue;
                }
                foreach (string sub in (string[])["site-packages", "dist-packages"])
                {
                    string d = root + "/" + name + "/" + sub;
                    if (sites.Count < MaxSitePackages && fs.IsDir(d))
                    {
                        sites.Add(d);
                    }
                }
            }
        }
        var found = new List<string>();
        foreach (string site in sites)
        {
            foreach (string rel in (string[])["certifi/cacert.pem", "pip/_vendor/certifi/cacert.pem"])
            {
                string p = site + "/" + rel;
                if (fs.Read(p, 1) is not null)
                {
                    found.Add(p);
                }
            }
        }
        return found;
    }

    // Finds Java cacerts files.
    internal static List<string> FindJavaStores(ITrustFS fs, IReadOnlyList<string>? imageEnv)
    {
        var dirs = new List<string>();
        foreach (string e in imageEnv ?? [])
        {
            if (e.StartsWith("JAVA_HOME=", StringComparison.Ordinal) && e.Length > 10 && e[10] == '/')
            {
                dirs.Add(e[10..].TrimEnd('/'));
            }
        }
        dirs.Add("/opt/java/openjdk");
        foreach (string name in fs.List("/usr/lib/jvm"))
        {
            dirs.Add("/usr/lib/jvm/" + name);
        }
        var stores = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string d in dirs)
        {
            foreach (string rel in (string[])["/lib/security/cacerts", "/jre/lib/security/cacerts"])
            {
                string p = d + rel;
                if (stores.Count < MaxJavaStores && seen.Add(p) && fs.Read(p, 1) is not null)
                {
                    stores.Add(p);
                }
            }
        }
        const string debianJava = "/etc/ssl/certs/java/cacerts";
        if (stores.Count < MaxJavaStores && fs.Read(debianJava, 1) is not null)
        {
            stores.Add(debianJava);
        }
        return stores;
    }

    private static void AddToJavaStore(ITrustFS fs, string path, byte[] caDer, ProxyTrustResult res)
    {
        byte[]? data = fs.Read(path, JavaKeystore.MaxStoreBytes + 1);
        if (data is null)
        {
            return;
        }
        if (data.Length > JavaKeystore.MaxStoreBytes)
        {
            res.Skipped.Add($"{path}: larger than {JavaKeystore.MaxStoreBytes} bytes");
            return;
        }
        byte[]? updated = JavaKeystore.AddTrusted(data, JavaAlias, caDer, JavaKeystore.DefaultPassword, out string reason);
        if (updated is null)
        {
            res.Skipped.Add($"{path}: {reason}");
            return;
        }
        if (ReferenceEquals(updated, data))
        {
            return;
        }
        try
        {
            fs.Replace(path, updated);
            res.Updated.Add(path);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            res.Skipped.Add($"{path}: {e.Message}");
        }
    }

    // Adds /etc/ssl/certs/<subject hash>.N for OpenSSL's CApath lookups.
    private static void AddHashedCert(ITrustFS fs, byte[] caDer, byte[] pem, ProxyTrustResult res)
    {
        string hash;
        try
        {
            hash = OpenSslSubjectHash(caDer);
        }
        catch (CryptographicException e)
        {
            res.Skipped.Add($"/etc/ssl/certs: {e.Message}");
            return;
        }
        for (int i = 0; i < 10; i++)
        {
            string p = $"/etc/ssl/certs/{hash}.{i}";
            byte[]? existing = fs.Read(p, MaxBundle);
            if (existing is not null)
            {
                if (existing.AsSpan().SequenceEqual(pem))
                {
                    return;
                }
                continue;
            }
            if (fs.Create(p, pem))
            {
                res.Updated.Add(p);
            }
            else
            {
                res.Skipped.Add($"{p}: this root cannot take new files");
            }
            return;
        }
    }

    /// <summary>
    /// OpenSSL's X509_NAME_hash of the subject of a certificate (as
    /// "openssl x509 -hash" prints it): SHA-1 over the canonical encoding,
    /// whose attribute values are UTF8Strings, trimmed, with runs of
    /// whitespace collapsed to one space and ASCII letters lower-cased.
    /// </summary>
    public static string OpenSslSubjectHash(byte[] certDer)
    {
        using X509Certificate2 cert = X509CertificateLoader.LoadCertificate(certDer);
        var reader = new System.Formats.Asn1.AsnReader(cert.SubjectName.RawData, System.Formats.Asn1.AsnEncodingRules.DER);
        System.Formats.Asn1.AsnReader rdns = reader.ReadSequence();
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        while (rdns.HasData)
        {
            System.Formats.Asn1.AsnReader set = rdns.ReadSetOf();
            using (w.PushSetOf())
            {
                while (set.HasData)
                {
                    System.Formats.Asn1.AsnReader atv = set.ReadSequence();
                    string oid = atv.ReadObjectIdentifier();
                    System.Formats.Asn1.Asn1Tag tag = atv.PeekTag();
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(oid);
                        if (tag.TagClass == System.Formats.Asn1.TagClass.Universal && IsStringTag(tag.TagValue))
                        {
                            string v = atv.ReadCharacterString((System.Formats.Asn1.UniversalTagNumber)tag.TagValue);
                            w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.UTF8String, Canonical(v));
                        }
                        else
                        {
                            w.WriteEncodedValue(atv.ReadEncodedValue().Span);
                        }
                    }
                }
            }
        }
        byte[] canon = w.Encode();
        byte[] sha = SHA1.HashData(canon);
        uint h = (uint)(sha[0] | (sha[1] << 8) | (sha[2] << 16) | (sha[3] << 24));
        return h.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static bool IsStringTag(int t) => t is 12 or 19 or 20 or 22 or 26 or 28 or 30;

    private static string Canonical(string v)
    {
        var sb = new StringBuilder(v.Length);
        bool space = false;
        foreach (char c in v.Trim(' ', '\t', '\n', '\r', '\f', '\v'))
        {
            if (c is ' ' or '\t' or '\n' or '\r' or '\f' or '\v')
            {
                space = true;
                continue;
            }
            if (space)
            {
                sb.Append(' ');
                space = false;
            }
            sb.Append(c is >= 'A' and <= 'Z' ? (char)(c | 0x20) : c);
        }
        return sb.ToString();
    }
}
