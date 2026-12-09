// Adds a trusted certificate to a Java trust store (cacerts) for the HTTP
// egress proxy. This is a C#-only feature with no Go source; see
// docs/port/http-proxy.md.
//
// Java reads three formats. JKS and JCEKS stores end in a SHA-1 digest keyed
// by the store password; a trusted certificate entry is tag 2, an alias, a
// timestamp, and the certificate. PKCS#12 stores (the cacerts of JDK 18
// and later) hold certificates in CertBags; Java trusts a CertBag only when
// it carries Oracle's trusted key usage attribute. The editor appends one
// entry and recomputes the digest or the MAC; it never decrypts or rewrites
// existing entries.

using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace Gvx.Hostcerts;

/// <summary>Edits Java key stores.</summary>
public static class JavaKeystore
{
    /// <summary>The password that every JDK ships cacerts with.</summary>
    public const string DefaultPassword = "changeit";

    /// <summary>The largest store the editor reads.</summary>
    public const int MaxStoreBytes = 4 << 20;

    private const uint MagicJKS = 0xFEEDFEED;
    private const uint MagicJCEKS = 0xCECECECE;
    private const string OidData = "1.2.840.113549.1.7.1";
    private const string OidCertBag = "1.2.840.113549.1.12.10.1.3";
    private const string OidX509Cert = "1.2.840.113549.1.9.22.1";
    private const string OidFriendlyName = "1.2.840.113549.1.9.20";
    private const string OidOracleTrustedUsage = "2.16.840.1.113894.746875.1.1";
    private const string OidAnyExtendedKeyUsage = "2.5.29.37.0";

    /// <summary>The store formats.</summary>
    public enum Format
    {
        /// <summary>Not a store the editor knows.</summary>
        Unknown,

        /// <summary>Sun JKS.</summary>
        Jks,

        /// <summary>Sun JCEKS.</summary>
        Jceks,

        /// <summary>PKCS#12.</summary>
        Pkcs12,
    }

    /// <summary>Detects the format of a store.</summary>
    public static Format Detect(ReadOnlySpan<byte> store)
    {
        if (store.Length >= 4)
        {
            uint magic = BinaryPrimitives.ReadUInt32BigEndian(store);
            if (magic == MagicJKS)
            {
                return Format.Jks;
            }
            if (magic == MagicJCEKS)
            {
                return Format.Jceks;
            }
        }
        return store.Length > 0 && store[0] == 0x30 ? Format.Pkcs12 : Format.Unknown;
    }

    /// <summary>
    /// Returns store with a trusted entry for certDer named alias, or null
    /// with a reason. A store that already trusts the certificate comes
    /// back unchanged (the same array).
    /// </summary>
    public static byte[]? AddTrusted(byte[] store, string alias, byte[] certDer, string password, out string reason)
    {
        reason = "";
        try
        {
            return Detect(store) switch
            {
                Format.Jks or Format.Jceks => AddJks(store, alias, certDer, password, out reason),
                Format.Pkcs12 => AddPkcs12(store, alias, certDer, password, out reason),
                _ => Fail("not a JKS, JCEKS, or PKCS#12 store", out reason),
            };
        }
        catch (Exception e) when (e is AsnContentException or CryptographicException or FormatException or ArgumentException or IndexOutOfRangeException)
        {
            reason = "malformed store: " + e.Message;
            return null;
        }
    }

    private static byte[]? Fail(string why, out string reason)
    {
        reason = why;
        return null;
    }

    // ---- JKS and JCEKS ----

    /// <summary>The digest that ends a JKS or JCEKS store.</summary>
    internal static byte[] JksDigest(ReadOnlySpan<byte> body, string password)
    {
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        h.AppendData(Encoding.BigEndianUnicode.GetBytes(password));
        h.AppendData("Mighty Aphrodite"u8);
        h.AppendData(body);
        return h.GetHashAndReset();
    }

    /// <summary>One entry of a JKS store: its alias and, for trusted entries, the certificate.</summary>
    public readonly record struct JksEntry(int Tag, string Alias, long TimestampMs, byte[]? Certificate);

    /// <summary>Parses the entries of a JKS or JCEKS store after checking its digest.</summary>
    public static List<JksEntry>? ParseJks(byte[] store, string password, out string reason)
    {
        reason = "";
        if (store.Length < 32)
        {
            return Fail2("truncated store", out reason);
        }
        ReadOnlySpan<byte> body = store.AsSpan(0, store.Length - 20);
        if (!JksDigest(body, password).AsSpan().SequenceEqual(store.AsSpan(store.Length - 20)))
        {
            return Fail2("the store password is not \"" + password + "\" (digest mismatch)", out reason);
        }
        uint version = BinaryPrimitives.ReadUInt32BigEndian(body[4..]);
        if (version != 2)
        {
            return Fail2($"unsupported store version {version}", out reason);
        }
        int count = BinaryPrimitives.ReadInt32BigEndian(body[8..]);
        int pos = 12;
        var entries = new List<JksEntry>();
        for (int i = 0; i < count; i++)
        {
            int tag = BinaryPrimitives.ReadInt32BigEndian(body[pos..]);
            pos += 4;
            string alias = ReadUtf(body, ref pos);
            long ts = BinaryPrimitives.ReadInt64BigEndian(body[pos..]);
            pos += 8;
            byte[]? cert = null;
            switch (tag)
            {
                case 1:
                {
                    int kl = BinaryPrimitives.ReadInt32BigEndian(body[pos..]);
                    pos += 4 + kl;
                    int chain = BinaryPrimitives.ReadInt32BigEndian(body[pos..]);
                    pos += 4;
                    for (int c = 0; c < chain; c++)
                    {
                        ReadCert(body, ref pos);
                    }
                    break;
                }
                case 2:
                    cert = ReadCert(body, ref pos);
                    break;
                default:
                    return Fail2($"entry {GoText.Quote(alias)} has tag {tag}, which the editor cannot skip", out reason);
            }
            entries.Add(new JksEntry(tag, alias, ts, cert));
        }
        if (pos != body.Length)
        {
            return Fail2("trailing bytes after the last entry", out reason);
        }
        return entries;
    }

    private static List<JksEntry>? Fail2(string why, out string reason)
    {
        reason = why;
        return null;
    }

    private static string ReadUtf(ReadOnlySpan<byte> b, ref int pos)
    {
        int n = BinaryPrimitives.ReadUInt16BigEndian(b[pos..]);
        pos += 2;
        // Java's modified UTF-8 matches UTF-8 for the aliases of key stores (no NUL, BMP only).
        string s = Encoding.UTF8.GetString(b.Slice(pos, n));
        pos += n;
        return s;
    }

    private static byte[] ReadCert(ReadOnlySpan<byte> b, ref int pos)
    {
        string type = ReadUtf(b, ref pos);
        if (type != "X.509")
        {
            throw new FormatException($"certificate type {type}");
        }
        int n = BinaryPrimitives.ReadInt32BigEndian(b[pos..]);
        pos += 4;
        byte[] c = b.Slice(pos, n).ToArray();
        pos += n;
        return c;
    }

    private static void WriteUtf(List<byte> o, string s)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        o.Add((byte)(b.Length >> 8));
        o.Add((byte)b.Length);
        o.AddRange(b);
    }

    private static void WriteInt(List<byte> o, long v, int bytes)
    {
        for (int i = bytes - 1; i >= 0; i--)
        {
            o.Add((byte)(v >> (i * 8)));
        }
    }

    private static byte[]? AddJks(byte[] store, string alias, byte[] certDer, string password, out string reason)
    {
        List<JksEntry>? entries = ParseJks(store, password, out reason);
        if (entries is null)
        {
            return null;
        }
        string a = alias.ToLowerInvariant();
        foreach (JksEntry e in entries)
        {
            if (e.Certificate is not null && e.Certificate.AsSpan().SequenceEqual(certDer))
            {
                return store;
            }
            if (e.Alias == a)
            {
                return Fail("alias " + GoText.Quote(a) + " already names another entry", out reason);
            }
        }
        var o = new List<byte>(store.Length + certDer.Length + 64);
        o.AddRange(store.AsSpan(0, 8).ToArray());
        WriteInt(o, entries.Count + 1, 4);
        o.AddRange(store.AsSpan(12, store.Length - 32).ToArray());
        WriteInt(o, 2, 4);
        WriteUtf(o, a);
        WriteInt(o, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(), 8);
        WriteUtf(o, "X.509");
        WriteInt(o, certDer.Length, 4);
        o.AddRange(certDer);
        byte[] body = [.. o];
        return [.. body, .. JksDigest(body, password)];
    }

    /// <summary>Builds an empty JKS store (tests and images without cacerts).</summary>
    public static byte[] EmptyJks(string password)
    {
        byte[] body = [0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 0];
        return [.. body, .. JksDigest(body, password)];
    }

    // ---- PKCS#12 ----

    /// <summary>The certificates of a PKCS#12 store's unencrypted CertBags, with whether Java trusts each.</summary>
    public static List<(byte[] Cert, string? Alias, bool Trusted)> ParsePkcs12Certificates(byte[] store, string password, out string reason)
    {
        var certs = new List<(byte[], string?, bool)>();
        reason = "";
        var pfx = new AsnReader(store, AsnEncodingRules.BER).ReadSequence();
        pfx.ReadInteger();
        byte[] authSafe = ReadDataContent(pfx.ReadSequence());
        if (pfx.HasData && !VerifyMac(pfx.ReadSequence(), authSafe, password, out reason))
        {
            return certs;
        }
        var safes = new AsnReader(authSafe, AsnEncodingRules.BER).ReadSequence();
        while (safes.HasData)
        {
            AsnReader ci = safes.ReadSequence();
            if (ci.ReadObjectIdentifier() != OidData)
            {
                // Encrypted contents hold no trust anchors in JDK stores.
                continue;
            }
            byte[] safeContents = ci.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
            var bags = new AsnReader(safeContents, AsnEncodingRules.BER).ReadSequence();
            while (bags.HasData)
            {
                AsnReader bag = bags.ReadSequence();
                string bagId = bag.ReadObjectIdentifier();
                AsnReader value = bag.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                if (bagId != OidCertBag)
                {
                    continue;
                }
                AsnReader cb = value.ReadSequence();
                if (cb.ReadObjectIdentifier() != OidX509Cert)
                {
                    continue;
                }
                byte[] der = cb.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
                string? alias = null;
                bool trusted = false;
                if (bag.HasData)
                {
                    AsnReader attrs = bag.ReadSetOf();
                    while (attrs.HasData)
                    {
                        AsnReader attr = attrs.ReadSequence();
                        string id = attr.ReadObjectIdentifier();
                        AsnReader vals = attr.ReadSetOf();
                        if (id == OidFriendlyName)
                        {
                            alias = vals.ReadCharacterString(UniversalTagNumber.BMPString);
                        }
                        else if (id == OidOracleTrustedUsage)
                        {
                            trusted = true;
                        }
                    }
                }
                certs.Add((der, alias, trusted));
            }
        }
        return certs;
    }

    private static byte[] ReadDataContent(AsnReader contentInfo)
    {
        string type = contentInfo.ReadObjectIdentifier();
        if (type != OidData)
        {
            throw new FormatException("the PFX is not password-integrity protected data (" + type + ")");
        }
        return contentInfo.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadOctetString();
    }

    private static byte[]? AddPkcs12(byte[] store, string alias, byte[] certDer, string password, out string reason)
    {
        var pfx = new AsnReader(store, AsnEncodingRules.BER).ReadSequence();
        System.Numerics.BigInteger version = pfx.ReadInteger();
        if (version != 3)
        {
            return Fail($"unsupported PFX version {version}", out reason);
        }
        byte[] authSafe = ReadDataContent(pfx.ReadSequence());
        ReadOnlyMemory<byte> macRaw = pfx.HasData ? pfx.PeekEncodedValue() : default;
        AsnReader? macData = pfx.HasData ? pfx.ReadSequence() : null;
        string? macAlg = null;
        byte[]? salt = null;
        int iterations = 1;
        if (macData is not null)
        {
            if (!VerifyMac(macData, authSafe, password, out reason))
            {
                return null;
            }
            // Read the parameters again to reuse them for the new MAC.
            var m = new AsnReader(macRaw, AsnEncodingRules.BER).ReadSequence();
            AsnReader digestInfo = m.ReadSequence();
            macAlg = digestInfo.ReadSequence().ReadObjectIdentifier();
            digestInfo.ReadOctetString();
            salt = m.ReadOctetString();
            iterations = m.HasData ? (int)m.ReadInteger() : 1;
        }
        foreach ((byte[] cert, string? _, bool trusted) in ParsePkcs12Certificates(store, password, out reason))
        {
            if (trusted && cert.AsSpan().SequenceEqual(certDer))
            {
                return store;
            }
        }

        // Re-encode the authenticated safe with one more data ContentInfo.
        var safes = new AsnReader(authSafe, AsnEncodingRules.BER).ReadSequence();
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            while (safes.HasData)
            {
                w.WriteEncodedValue(safes.ReadEncodedValue().Span);
            }
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(OidData);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    w.WriteOctetString(TrustedCertSafeContents(alias, certDer));
                }
            }
        }
        byte[] newAuthSafe = w.Encode();

        var o = new AsnWriter(AsnEncodingRules.DER);
        using (o.PushSequence())
        {
            o.WriteInteger(3);
            using (o.PushSequence())
            {
                o.WriteObjectIdentifier(OidData);
                using (o.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    o.WriteOctetString(newAuthSafe);
                }
            }
            if (macAlg is not null)
            {
                HashAlgorithmName hash = HashOf(macAlg)!.Value;
                byte[] key = Pkcs12Kdf(hash, password, salt!, iterations, 3, HashLength(hash));
                byte[] mac = Hmac(hash, key, newAuthSafe);
                using (o.PushSequence())
                {
                    using (o.PushSequence())
                    {
                        using (o.PushSequence())
                        {
                            o.WriteObjectIdentifier(macAlg);
                            o.WriteNull();
                        }
                        o.WriteOctetString(mac);
                    }
                    o.WriteOctetString(salt);
                    o.WriteInteger(iterations);
                }
            }
        }
        reason = "";
        return o.Encode();
    }

    private static byte[] TrustedCertSafeContents(string alias, byte[] certDer)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        {
            using (w.PushSequence())
            {
                w.WriteObjectIdentifier(OidCertBag);
                using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                {
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(OidX509Cert);
                        using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
                        {
                            w.WriteOctetString(certDer);
                        }
                    }
                }
                using (w.PushSetOf())
                {
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(OidFriendlyName);
                        using (w.PushSetOf())
                        {
                            w.WriteCharacterString(UniversalTagNumber.BMPString, alias.ToLowerInvariant());
                        }
                    }
                    using (w.PushSequence())
                    {
                        w.WriteObjectIdentifier(OidOracleTrustedUsage);
                        using (w.PushSetOf())
                        {
                            w.WriteObjectIdentifier(OidAnyExtendedKeyUsage);
                        }
                    }
                }
            }
        }
        return w.Encode();
    }

    private static bool VerifyMac(AsnReader macData, byte[] authSafe, string password, out string reason)
    {
        reason = "";
        AsnReader digestInfo = macData.ReadSequence();
        string alg = digestInfo.ReadSequence().ReadObjectIdentifier();
        byte[] want = digestInfo.ReadOctetString();
        byte[] salt = macData.ReadOctetString();
        int iterations = macData.HasData ? (int)macData.ReadInteger() : 1;
        if (HashOf(alg) is not { } hash)
        {
            reason = "unsupported PKCS#12 MAC algorithm " + alg;
            return false;
        }
        if (iterations < 1 || iterations > 10_000_000)
        {
            reason = "unreasonable MAC iteration count";
            return false;
        }
        byte[] key = Pkcs12Kdf(hash, password, salt, iterations, 3, HashLength(hash));
        if (!CryptographicOperations.FixedTimeEquals(Hmac(hash, key, authSafe), want))
        {
            reason = "the store password is not \"" + password + "\" (MAC mismatch)";
            return false;
        }
        return true;
    }

    private static HashAlgorithmName? HashOf(string oid) => oid switch
    {
        "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
        "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
        "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
        "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
        _ => null,
    };

    private static int HashLength(HashAlgorithmName h) =>
        h == HashAlgorithmName.SHA1 ? 20 : h == HashAlgorithmName.SHA256 ? 32 : h == HashAlgorithmName.SHA384 ? 48 : 64;

    private static int BlockLength(HashAlgorithmName h) => h == HashAlgorithmName.SHA384 || h == HashAlgorithmName.SHA512 ? 128 : 64;

    private static byte[] Hmac(HashAlgorithmName h, byte[] key, byte[] data) =>
        h == HashAlgorithmName.SHA1 ? HMACSHA1.HashData(key, data) :
        h == HashAlgorithmName.SHA256 ? HMACSHA256.HashData(key, data) :
        h == HashAlgorithmName.SHA384 ? HMACSHA384.HashData(key, data) : HMACSHA512.HashData(key, data);

    /// <summary>The PKCS#12 key derivation of RFC 7292 appendix B.2.</summary>
    internal static byte[] Pkcs12Kdf(HashAlgorithmName hash, string password, byte[] salt, int iterations, byte id, int n)
    {
        int u = HashLength(hash);
        int v = BlockLength(hash);
        byte[] pw = password.Length == 0 ? [] : [.. Encoding.BigEndianUnicode.GetBytes(password), 0, 0];
        byte[] d = Enumerable.Repeat(id, v).ToArray();
        byte[] s = Repeat(salt, v * ((salt.Length + v - 1) / v));
        byte[] p = Repeat(pw, v * ((pw.Length + v - 1) / v));
        byte[] i = [.. s, .. p];
        var result = new byte[n];
        int c = (n + u - 1) / u;
        for (int k = 0; k < c; k++)
        {
            using var ih = IncrementalHash.CreateHash(hash);
            ih.AppendData(d);
            ih.AppendData(i);
            byte[] a = ih.GetHashAndReset();
            for (int r = 1; r < iterations; r++)
            {
                ih.AppendData(a);
                a = ih.GetHashAndReset();
            }
            Array.Copy(a, 0, result, k * u, Math.Min(u, n - (k * u)));
            byte[] b = Repeat(a, v);
            for (int j = 0; j < i.Length; j += v)
            {
                int carry = 1;
                for (int x = v - 1; x >= 0; x--)
                {
                    int sum = i[j + x] + b[x] + carry;
                    i[j + x] = (byte)sum;
                    carry = sum >> 8;
                }
            }
        }
        return result;
    }

    private static byte[] Repeat(byte[] src, int len)
    {
        var o = new byte[len];
        if (src.Length == 0)
        {
            return o;
        }
        for (int i = 0; i < len; i++)
        {
            o[i] = src[i % src.Length];
        }
        return o;
    }
}
