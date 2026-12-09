// HTTP egress proxy: the per-sandbox certificate authority and the leaf
// certificates it mints for intercepted TLS. This is a C#-only feature with
// no Go source; see docs/port/http-proxy.md.
//
// The CA key is an ECDSA P-256 key generated at sandbox start. It lives in
// host memory only: the guest receives the certificate, never the key, and
// checkpoints refuse to run while the proxy is enabled. Every leaf shares
// one P-256 key, so minting a leaf costs one signature.

using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Gvx.Netbackend.HttpProxy;

/// <summary>A per-sandbox certificate authority for TLS interception.</summary>
public sealed class ProxyCertificateAuthority : IDisposable
{
    /// <summary>How long the CA and its leaves stay valid.</summary>
    public static readonly TimeSpan Validity = TimeSpan.FromDays(365);

    private readonly ECDsa _caKey;
    private readonly ECDsa _leafKey;
    private readonly X509Certificate2 _ca;
    private readonly X509Certificate2 _caPublic;
    private readonly X509AuthorityKeyIdentifierExtension _aki;
    private readonly DateTimeOffset _notBefore;
    private readonly DateTimeOffset _notAfter;
    private readonly object _mu = new();
    private readonly Dictionary<string, LinkedListNode<(string Host, SslStreamCertificateContext Ctx)>> _cache = new(StringComparer.Ordinal);
    private readonly LinkedList<(string Host, SslStreamCertificateContext Ctx)> _lru = new();
    private readonly int _capacity;

    private ProxyCertificateAuthority(string name, int capacity, DateTimeOffset now)
    {
        _capacity = capacity;
        _notBefore = now.AddHours(-1);
        _notAfter = now + Validity;
        _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var dn = new X500DistinguishedNameBuilder();
        dn.AddOrganizationName("gvx");
        dn.AddCommonName(name);
        var req = new CertificateRequest(dn.Build(), _caKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature, true));
        var ski = new X509SubjectKeyIdentifierExtension(req.PublicKey, false);
        req.CertificateExtensions.Add(ski);
        _ca = req.CreateSelfSigned(_notBefore, _notAfter);
        _caPublic = X509CertificateLoader.LoadCertificate(_ca.RawData);
        _aki = X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski);
    }

    private ProxyCertificateAuthority(X509Certificate2 caWithKey, ECDsa caKey, int capacity)
    {
        _capacity = capacity;
        _caKey = caKey;
        _leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _ca = caWithKey;
        _caPublic = X509CertificateLoader.LoadCertificate(_ca.RawData);
        _notBefore = _ca.NotBefore.ToUniversalTime();
        _notAfter = _ca.NotAfter.ToUniversalTime();
        X509SubjectKeyIdentifierExtension ski = _caPublic.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault()
            ?? new X509SubjectKeyIdentifierExtension(_caPublic.PublicKey, false);
        _aki = X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(ski);
    }

    /// <summary>
    /// Rebuilds a CA from its certificate and PKCS#8 key, for a proxy that
    /// runs in another host process than the one that created the CA (the
    /// runsc netgofer). Leaves get a fresh key.
    /// </summary>
    public static ProxyCertificateAuthority Import(byte[] certDer, byte[] pkcs8Key, int capacity = 1024)
    {
        ECDsa key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(pkcs8Key, out _);
        using X509Certificate2 pub = X509CertificateLoader.LoadCertificate(certDer);
        return new ProxyCertificateAuthority(pub.CopyWithPrivateKey(key), key, Math.Max(capacity, 1));
    }

    /// <summary>The CA key in PKCS#8, for handing to the proxy process. Callers must not persist it.</summary>
    public byte[] ExportKeyPkcs8() => _caKey.ExportPkcs8PrivateKey();

    /// <summary>Creates a CA named name whose leaf cache holds at most capacity hosts.</summary>
    public static ProxyCertificateAuthority Create(string name, int capacity = 1024) =>
        new(name, Math.Max(capacity, 1), DateTimeOffset.UtcNow);

    /// <summary>The CA certificate without its key.</summary>
    public X509Certificate2 Certificate => _caPublic;

    /// <summary>The CA certificate in DER.</summary>
    public byte[] Der => _caPublic.RawData;

    /// <summary>The CA certificate in PEM.</summary>
    public string Pem => _caPublic.ExportCertificatePem() + "\n";

    /// <summary>The number of cached leaves.</summary>
    public int CachedLeaves
    {
        get
        {
            lock (_mu)
            {
                return _cache.Count;
            }
        }
    }

    /// <summary>
    /// The certificate context for host (a lower-case DNS name or IP
    /// literal), minting and caching the leaf on first use.
    /// </summary>
    public SslStreamCertificateContext Leaf(string host)
    {
        lock (_mu)
        {
            if (_cache.TryGetValue(host, out var node))
            {
                _lru.Remove(node);
                _lru.AddFirst(node);
                return node.Value.Ctx;
            }
        }
        SslStreamCertificateContext ctx = SslStreamCertificateContext.Create(MintLeaf(host), [_caPublic], offline: true);
        lock (_mu)
        {
            if (_cache.TryGetValue(host, out var node))
            {
                return node.Value.Ctx;
            }
            if (_cache.Count >= _capacity)
            {
                LinkedListNode<(string Host, SslStreamCertificateContext Ctx)> last = _lru.Last!;
                _lru.RemoveLast();
                _cache.Remove(last.Value.Host);
            }
            _cache[host] = _lru.AddFirst((host, ctx));
            return ctx;
        }
    }

    /// <summary>Mints a leaf certificate with its private key for host.</summary>
    public X509Certificate2 MintLeaf(string host)
    {
        var dn = new X500DistinguishedNameBuilder();
        dn.AddCommonName(host.Length <= 64 ? host : host[..64]);
        var req = new CertificateRequest(dn.Build(), _leafKey, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            san.AddIpAddress(ip);
        }
        else
        {
            san.AddDnsName(host);
        }
        req.CertificateExtensions.Add(san.Build(true));
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(_aki);
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        serial[0] |= 0x01;
        using X509Certificate2 pub = req.Create(_ca, _notBefore, _notAfter, serial);
        X509Certificate2 leaf = pub.CopyWithPrivateKey(_leafKey);
        if (OperatingSystem.IsWindows())
        {
            // SChannel needs a key that a key storage provider holds.
            using (leaf)
            {
                return X509CertificateLoader.LoadPkcs12(leaf.Export(X509ContentType.Pkcs12), null);
            }
        }
        return leaf;
    }

    /// <summary>Formats DER certificates as one PEM bundle.</summary>
    public static string ToPem(IEnumerable<byte[]> ders)
    {
        var sb = new StringBuilder();
        foreach (byte[] der in ders)
        {
            sb.Append(PemEncoding.WriteString("CERTIFICATE", der)).Append('\n');
        }
        return sb.ToString();
    }

    public void Dispose()
    {
        _caKey.Dispose();
        _leafKey.Dispose();
        _ca.Dispose();
        _caPublic.Dispose();
    }
}

/// <summary>Upstream TLS settings: the roots the proxy trusts when it validates origin servers.</summary>
public sealed class UpstreamTrust
{
    private readonly X509Certificate2Collection _roots;

    /// <summary>Trusts roots (DER certificates), usually the host's roots read before the lockdown.</summary>
    public UpstreamTrust(IEnumerable<byte[]> roots)
    {
        _roots = [];
        foreach (byte[] der in roots)
        {
            try
            {
                _roots.Add(X509CertificateLoader.LoadCertificate(der));
            }
            catch (CryptographicException)
            {
                // A malformed root cannot anchor a chain; skip it.
            }
        }
    }

    /// <summary>The number of trusted roots.</summary>
    public int Count => _roots.Count;

    /// <summary>The client options for host: full chain and name validation, http/1.1 only.</summary>
    public SslClientAuthenticationOptions ClientOptions(string host)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.AddRange(_roots);
        return new SslClientAuthenticationOptions
        {
            TargetHost = host,
            ApplicationProtocols = [SslApplicationProtocol.Http11],
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            CertificateChainPolicy = policy,
        };
    }
}
