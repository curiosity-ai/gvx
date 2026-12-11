// Port of pkg/oci/reference.go.

using DigestOps = Gvx.Oci.Digest;

namespace Gvx.Oci;

/// <summary>
/// Reference names an image in a registry. Registry is the canonical host
/// with an optional port; Docker Hub is always "docker.io". A reference
/// without a tag and a digest has the tag "latest".
/// </summary>
public readonly record struct Reference(string Registry, string Repository, string Tag, string Digest)
{
    /// <summary>DockerHubRegistry.</summary>
    public const string DockerHubRegistry = "docker.io";

    private const string HubRepositoryRoot = "library/";
    private const string PlaceholderRegistry = "registry.invalid";

    /// <summary>
    /// ParseReference parses a Docker image reference such as "alpine:3.20".
    /// Throws OciException wrapping ErrInvalidReference.
    /// </summary>
    public static Reference Parse(string s)
    {
        if (s == "")
        {
            throw OciErrors.Wrap("oci: invalid image reference: reference is empty", OciErrors.ErrInvalidReference);
        }
        string input = s;
        int slash = s.IndexOf('/');
        if (slash >= 0)
        {
            string first = s[..slash], rest = s[(slash + 1)..];
            string host = first.ToLowerInvariant();
            if (RegistryClient.DockerHubHosts.Contains(host))
            {
                input = DockerHubRegistry + "/" + rest;
            }
            else if (IsRegistryComponent(first))
            {
                Exception? err = ValidateRegistryHost(host);
                if (err is not null)
                {
                    throw Invalid(s, err);
                }
                input = host + "/" + rest;
            }
            else
            {
                input = DockerHubRegistry + "/" + s;
            }
        }
        DockerNamed named = ParseNamed(s, input);
        string domain = named.Domain.ToLowerInvariant();
        Exception? herr = ValidateRegistryHost(domain);
        if (herr is not null)
        {
            throw Invalid(s, herr);
        }
        (string tag, string dgst) = ExtractTagAndDigest(named);
        return new Reference(domain, named.Path, tag, dgst);
    }

    /// <summary>ParseReferenceAt parses s for an explicit registry base URL.</summary>
    public static Reference ParseAt(string s, string baseURL)
    {
        if (s == "")
        {
            throw OciErrors.Wrap("oci: invalid image reference: reference is empty", OciErrors.ErrInvalidReference);
        }
        string pathSpec = s;
        int slash = s.IndexOf('/');
        if (slash >= 0 && IsRegistryComponent(s[..slash]))
        {
            Exception? err = ValidateRegistryHost(s[..slash].ToLowerInvariant());
            if (err is not null)
            {
                throw Invalid(s, err);
            }
            pathSpec = s[(slash + 1)..];
        }
        DockerNamed named = ParseNamed(s, PlaceholderRegistry + "/" + pathSpec);
        (string tag, string dgst) = ExtractTagAndDigest(named);
        baseURL = baseURL.Trim(GoSpace).TrimEnd('/');
        return new Reference(RegistryOfBaseURL(baseURL), Pull.NormalizeRegistryRepo(baseURL, named.Path), tag, dgst);
    }

    /// <summary>The ASCII space characters that strings.TrimSpace removes.</summary>
    internal static readonly char[] GoSpace = [' ', '\t', '\n', '\v', '\f', '\r', '\u0085', ' '];

    private static OciException Invalid(string s, Exception err) =>
        OciErrors.Wrap($"oci: invalid image reference {GoText.Quote(s)}: {err.Message}", OciErrors.ErrInvalidReference, err);

    private static DockerNamed ParseNamed(string raw, string input)
    {
        int at = raw.IndexOf('@');
        if (at > 0)
        {
            string digestPart = raw[(at + 1)..];
            OciSentinel? derr = DigestOps.Parse(digestPart);
            if (derr is not null)
            {
                throw OciErrors.Wrap($"oci: invalid image reference {GoText.Quote(raw)}: invalid digest {GoText.Quote(digestPart)}: {derr.Message}", OciErrors.ErrInvalidReference, derr);
            }
            if (DigestOps.Algorithm(digestPart) != "sha256")
            {
                throw OciErrors.Wrap($"oci: invalid image reference {GoText.Quote(raw)}: unsupported digest algorithm {GoText.Quote(DigestOps.Algorithm(digestPart))}", OciErrors.ErrInvalidReference);
            }
        }
        try
        {
            return DockerReference.ParseNormalizedNamed(input);
        }
        catch (OciException e)
        {
            if (ReferenceEquals(e, DockerReference.ErrNameContainsUppercase) || e.Message.Contains("must be lowercase", StringComparison.Ordinal))
            {
                throw OciErrors.Wrap($"oci: invalid image reference {GoText.Quote(raw)}: {e.Message} (uppercase characters are not allowed)", OciErrors.ErrInvalidReference, e);
            }
            throw Invalid(raw, e);
        }
    }

    private static (string tag, string dgst) ExtractTagAndDigest(DockerNamed named)
    {
        string tag = named.Tag, dgst = named.Digest;
        if (tag == "" && dgst == "")
        {
            tag = "latest";
        }
        return (tag, dgst);
    }

    /// <summary>isRegistryComponent: the Docker rule for the first path component.</summary>
    internal static bool IsRegistryComponent(string c) => c.AsSpan().IndexOfAny('.', ':') >= 0 || c == "localhost";

    /// <summary>validateRegistryHost: null when host is valid.</summary>
    internal static OciException? ValidateRegistryHost(string host)
    {
        if (host == "" || host != host.ToLowerInvariant() || !DockerReference.AnchoredDomain().IsMatch(host))
        {
            return new OciException($"invalid reference format: invalid registry host {GoText.Quote(host)}");
        }
        string port = "";
        if (host.StartsWith('['))
        {
            int end = host.IndexOf(']');
            string hostname = host[1..end];
            port = host[(end + 1)..];
            if (port.StartsWith(':'))
            {
                port = port[1..];
            }
            if (!NetipAddr.TryParse(hostname, out _))
            {
                return new OciException($"registry host {GoText.Quote(host)} has an invalid IPv6 address");
            }
        }
        else
        {
            int i = host.IndexOf(':');
            if (i >= 0)
            {
                port = host[(i + 1)..];
            }
        }
        if (port != "")
        {
            if (!GoText.TryParseUint(port, 10, 16, out ulong n, out _) || n == 0)
            {
                return new OciException($"registry host {GoText.Quote(host)} has an invalid port");
            }
        }
        return null;
    }

    /// <summary>registryOfBaseURL: the registry name that a stored base URL denotes.</summary>
    internal static string RegistryOfBaseURL(string baseURL)
    {
        string trimmed = baseURL.Trim(GoSpace).TrimEnd('/');
        if (GoText.EqualFold(trimmed, Pull.DefaultRegistryBaseURL))
        {
            return DockerHubRegistry;
        }
        if (GoUrl.TryParse(trimmed, out GoUrl u, out _) && u.Host != "")
        {
            return u.Host.ToLowerInvariant();
        }
        return trimmed.ToLowerInvariant();
    }

    /// <summary>referenceOf: the reference of a stored image record.</summary>
    internal static Reference Of(string baseURL, string repository) => new(RegistryOfBaseURL(baseURL), repository, "", "");

    /// <summary>BaseURL: the registry endpoint. Loopback registries use http.</summary>
    public string BaseURL()
    {
        if (Registry == DockerHubRegistry)
        {
            return Pull.DefaultRegistryBaseURL;
        }
        return (IsLoopbackRegistry(Registry) ? "http" : "https") + "://" + Registry;
    }

    private static bool IsLoopbackRegistry(string registry)
    {
        string host = registry;
        if (host.StartsWith('['))
        {
            int end = host.IndexOf(']');
            if (end > 0)
            {
                host = host[1..end];
            }
        }
        else
        {
            int i = host.IndexOf(':');
            if (i >= 0)
            {
                host = host[..i];
            }
        }
        if (host == "localhost")
        {
            return true;
        }
        return NetipAddr.TryParse(host, out NetipAddr addr) && addr.IsLoopback;
    }

    /// <summary>ManifestReference: the value after /manifests/. A digest wins over a tag.</summary>
    public string ManifestReference() => Digest != "" ? Digest : Tag;

    /// <summary>Name: the canonical repository name, such as "docker.io/library/alpine".</summary>
    public string Name() => Registry + "/" + Repository;

    /// <summary>String: the canonical form, such as "docker.io/library/alpine:3.20".</summary>
    public override string ToString() => Name() + Suffix();

    private string Suffix() => (Tag != "" ? ":" + Tag : "") + (Digest != "" ? "@" + Digest : "");

    /// <summary>FamiliarName: the repository name as users write it.</summary>
    public string FamiliarName()
    {
        if (DockerReference.TryWithName(Name(), out DockerNamed named))
        {
            return DockerReference.FamiliarName(named);
        }
        if (Registry != DockerHubRegistry)
        {
            return Name();
        }
        if (Repository.StartsWith(HubRepositoryRoot, StringComparison.Ordinal))
        {
            string rest = Repository[HubRepositoryRoot.Length..];
            if (!rest.Contains('/'))
            {
                return rest;
            }
        }
        return Repository;
    }

    /// <summary>Familiar: the display form with tag and digest.</summary>
    public string Familiar() => FamiliarName() + Suffix();
}
