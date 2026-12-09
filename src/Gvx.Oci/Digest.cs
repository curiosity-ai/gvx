// Port of the github.com/opencontainers/go-digest subset that pkg/oci uses,
// and the digest helpers of pkg/oci/pull.go (validateSHA256, isDigestRef,
// verifyDigest, verifyBody).

using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Gvx.Oci;

/// <summary>go-digest: algorithm-prefixed content digests.</summary>
public static partial class Digest
{
    /// <summary>ErrDigestInvalidFormat.</summary>
    public static readonly OciSentinel ErrInvalidFormat = new("invalid checksum digest format");

    /// <summary>ErrDigestInvalidLength.</summary>
    public static readonly OciSentinel ErrInvalidLength = new("invalid checksum digest length");

    /// <summary>ErrDigestUnsupported.</summary>
    public static readonly OciSentinel ErrUnsupported = new("unsupported digest algorithm");

    [GeneratedRegex(@"^[a-z0-9]+(?:[.+_-][a-z0-9]+)*:[a-zA-Z0-9=_-]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex DigestAnchored();

    /// <summary>The hex length of a registered algorithm, or 0.</summary>
    private static int HexLen(ReadOnlySpan<char> alg) => alg switch
    {
        "sha256" => 64,
        "sha384" => 96,
        "sha512" => 128,
        _ => 0,
    };

    /// <summary>Digest.Validate: null when d is valid, else the sentinel error.</summary>
    public static OciSentinel? Validate(string d)
    {
        int i = d.IndexOf(':');
        if (i <= 0 || i + 1 == d.Length)
        {
            return ErrInvalidFormat;
        }
        ReadOnlySpan<char> alg = d.AsSpan(0, i);
        int n = HexLen(alg);
        if (n == 0)
        {
            return DigestAnchored().IsMatch(d) ? ErrUnsupported : ErrInvalidFormat;
        }
        return ValidateEncoded(n, d.AsSpan(i + 1));
    }

    private static OciSentinel? ValidateEncoded(int n, ReadOnlySpan<char> enc)
    {
        if (enc.Length != n)
        {
            return ErrInvalidLength;
        }
        foreach (char c in enc)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return ErrInvalidFormat;
            }
        }
        return null;
    }

    /// <summary>digest.SHA256.Validate(encoded).</summary>
    public static bool IsSHA256Hex(ReadOnlySpan<char> encoded) => ValidateEncoded(64, encoded) is null;

    /// <summary>digest.Parse: returns the error (null when valid).</summary>
    public static OciSentinel? Parse(string s) => Validate(s);

    /// <summary>Digest.Algorithm: the text before the first colon.</summary>
    public static string Algorithm(string d)
    {
        int i = d.IndexOf(':');
        return i < 0 ? "" : d[..i];
    }

    /// <summary>Digest.Encoded: the text after the first colon.</summary>
    public static string Encoded(string d)
    {
        int i = d.IndexOf(':');
        return i < 0 ? "" : d[(i + 1)..];
    }

    /// <summary>digest.FromBytes with SHA-256.</summary>
    public static string FromBytes(ReadOnlySpan<byte> b) => "sha256:" + HexOf(b);

    /// <summary>The lowercase hex SHA-256 of b.</summary>
    public static string HexOf(ReadOnlySpan<byte> b)
    {
        Span<byte> sum = stackalloc byte[32];
        SHA256.HashData(b, sum);
        return Convert.ToHexStringLower(sum);
    }

    /// <summary>validateSHA256: null when d is a well-formed sha256 digest.</summary>
    internal static OciException? ValidateSHA256(string d)
    {
        if (Validate(d) is not null || Algorithm(d) != "sha256")
        {
            return new OciException($"oci: unsupported or malformed digest {GoQuote(d)}");
        }
        return null;
    }

    /// <summary>isDigestRef.</summary>
    internal static bool IsDigestRef(string r) => r.Length == 71 && r.StartsWith("sha256:", StringComparison.Ordinal) && IsSHA256Hex(r.AsSpan(7));

    /// <summary>verifyDigest: compares body against a SHA-256 digest.</summary>
    internal static OciException? VerifyDigest(string d, ReadOnlySpan<byte> body)
    {
        OciException? err = ValidateSHA256(d);
        if (err is not null)
        {
            return err;
        }
        string got = HexOf(body);
        if (!d.AsSpan(7).SequenceEqual(got))
        {
            return new DigestMismatchException($"oci: content digest mismatch: sha256 is {got}, want {d[7..]}");
        }
        return null;
    }

    /// <summary>verifyBody: compares body against the digest and size of its descriptor.</summary>
    internal static OciException? VerifyBody(Descriptor desc, ReadOnlySpan<byte> body)
    {
        if (body.Length != desc.Size)
        {
            return new DigestMismatchException($"oci: content digest mismatch: {desc.Digest} has {body.Length} bytes, descriptor says {desc.Size}");
        }
        return VerifyDigest(desc.Digest, body);
    }

    internal static string GoQuote(string s) => GoText.Quote(s);
}
