// Port of the public surface of pkg/oci/push.go: the options, events, and
// results of PushImage, and ParseAuthConfig. The upload protocol itself
// (blob existence checks, cross-repository mounts, chunked uploads, and the
// manifest PUT) is not ported; PushImage throws (docs/port/divergences.md).

using System.Text;

namespace Gvx.Oci;

/// <summary>PushOptions configures LayerCache.PushImage.</summary>
public sealed class PushOptions
{
    public HttpMessageHandler? Client;
    public string BaseURL = "";
    public Credentials? Credentials;
    public Credentials? SourceCredentials;
    public CredentialStore Store = new();
    public Action<PushEvent>? Progress;
}

/// <summary>PushEvent describes one completed step of PushImage.</summary>
public sealed record PushEvent(string Kind, string Digest, long Size, string Status);

/// <summary>PushResult summarizes the outcome of PushImage.</summary>
public sealed record PushResult(string Digest, string ConfigDigest, int PushedBlobs, int MountedBlobs, int SkippedBlobs, long UploadedBytes);

public sealed partial class LayerCache
{
    /// <summary>PushImage uploads img to target. Not ported: throws OciException.</summary>
    public PushResult PushImage(Image img, Reference target, PushOptions opts, CancellationToken ct = default)
    {
        _ = img;
        _ = target;
        _ = opts;
        _ = ct;
        throw new OciException("oci: push is not ported to C# yet");
    }

    /// <summary>
    /// ParseAuthConfig parses Docker X-Registry-Auth credentials from raw
    /// JSON or base64-encoded JSON (standard or URL-safe, padded or not).
    /// </summary>
    public static Credentials ParseAuthConfig(byte[] raw)
    {
        ReadOnlySpan<byte> trimmed = raw.AsSpan().Trim(" \t\n\v\f\r"u8);
        if (trimmed.IsEmpty)
        {
            throw new OciException("oci: registry auth payload is empty");
        }
        byte[] payload = trimmed.ToArray();
        if (payload[0] != '{')
        {
            byte[]? decoded = DecodeBase64Flexible(Encoding.UTF8.GetString(trimmed));
            if (decoded is null)
            {
                throw new OciException("oci: decode registry auth payload: invalid base64 data");
            }
            payload = decoded.AsSpan().Trim(" \t\n\v\f\r"u8).ToArray();
        }
        string user = "", pass = "", auth = "", token = "";
        try
        {
            JVal v = JVal.Parse(payload);
            var b = new JBind("authEntry");
            if (v.Kind == JVal.K.Object)
            {
                JBind.Fields(v, ["auth", "username", "password", "identitytoken"], (j, g) =>
                {
                    switch (j)
                    {
                        case 0: auth = b.Str(g, "auth", auth); break;
                        case 1: user = b.Str(g, "username", user); break;
                        case 2: pass = b.Str(g, "password", pass); break;
                        default: token = b.Str(g, "identitytoken", token); break;
                    }
                });
            }
            else if (v.Kind != JVal.K.Null)
            {
                b.TypeError(v, "", "oci.authEntry");
            }
            b.Finish();
        }
        catch (OciException e)
        {
            throw new OciException("oci: parse registry auth JSON: " + e.Message, e);
        }
        if (user.Length != 0 || pass.Length != 0)
        {
            return new Credentials(user, pass, token);
        }
        if (auth.Length != 0)
        {
            byte[]? decoded = DecodeBase64Flexible(GoText.TrimSpace(auth));
            if (decoded is null)
            {
                throw new OciException("oci: decode auth field in registry auth JSON: invalid base64 data");
            }
            string s = Encoding.UTF8.GetString(decoded);
            int colon = s.IndexOf(':');
            if (colon < 0)
            {
                throw new OciException("oci: auth field in registry auth JSON must decode to username:password");
            }
            return new Credentials(s[..colon], s[(colon + 1)..], token);
        }
        if (token.Length != 0)
        {
            return new Credentials("", "", token);
        }
        throw new OciException("oci: registry auth JSON contains no username, password, auth, or identitytoken");
    }

    // decodeBase64Flexible: standard, URL-safe, then the unpadded forms.
    private static byte[]? DecodeBase64Flexible(string s)
    {
        foreach ((bool url, bool padded) in new[] { (false, true), (true, true), (false, false), (true, false) })
        {
            if (TryDecode(s, url, padded, out byte[] outv))
            {
                return outv;
            }
        }
        return null;
    }

    // encoding/base64 DecodeString: rejects characters of the other alphabet,
    // wrong padding, and (strict decoding is off) ignores \r and \n.
    private static bool TryDecode(string s, bool url, bool padded, out byte[] result)
    {
        result = [];
        var clean = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (c is '\r' or '\n')
            {
                continue;
            }
            if (url ? c is '+' or '/' : c is '-' or '_')
            {
                return false;
            }
            clean.Append(c);
        }
        string t = clean.ToString();
        if (padded)
        {
            if (t.Length % 4 != 0)
            {
                return false;
            }
        }
        else
        {
            if (t.Contains('='))
            {
                return false;
            }
            if (t.Length % 4 == 1)
            {
                return false;
            }
            t += new string('=', (4 - (t.Length % 4)) % 4);
        }
        if (url)
        {
            t = t.Replace('-', '+').Replace('_', '/');
        }
        try
        {
            result = Convert.FromBase64String(t);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
