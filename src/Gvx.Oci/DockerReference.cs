// Port of the github.com/distribution/reference v0.6.0 subset that
// pkg/oci/reference.go uses: the grammar (regexp.go), Parse, WithName,
// ParseNormalizedNamed, splitDockerDomain, and the familiar name. Go regexp
// is leftmost-first like .NET's; the patterns spell \w and [[:xdigit:]] as
// ASCII classes and anchor with \z, as RE2's $ does.

using System.Text.RegularExpressions;

namespace Gvx.Oci;

/// <summary>A parsed distribution reference: domain, path, tag, and digest.</summary>
internal sealed record DockerNamed(string Domain, string Path, string Tag, string Digest)
{
    /// <summary>Named.Name: domain/path, or path when the domain is empty.</summary>
    public string Name => Domain == "" ? Path : Domain + "/" + Path;
}

/// <summary>distribution/reference.</summary>
internal static partial class DockerReference
{
    public const int RepositoryNameTotalLengthMax = 255;

    public static readonly OciSentinel ErrReferenceInvalidFormat = new("invalid reference format");
    public static readonly OciSentinel ErrNameContainsUppercase = new("repository name must be lowercase");
    public static readonly OciSentinel ErrNameEmpty = new("repository name must have at least one component");
    public static readonly OciSentinel ErrNameTooLong = new("repository name must not be more than 255 characters");

    private const string Alphanumeric = "[a-z0-9]+";
    private const string Separator = "(?:[._]|__|[-]+)";
    private const string DomainNameComponent = "(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])";
    private const string OptionalPort = "(?::[0-9]+)?";
    private const string Tag = "[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}";
    private const string DigestPat = "[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][0-9A-Fa-f]{32,}";
    private const string Ipv6Address = @"\[(?:[a-fA-F0-9:]+)\]";
    private const string DomainName = DomainNameComponent + @"(?:\." + DomainNameComponent + ")*";
    private const string Host = "(?:" + DomainName + "|" + Ipv6Address + ")";
    private const string DomainAndPort = Host + OptionalPort;
    private const string PathComponent = Alphanumeric + "(?:" + Separator + Alphanumeric + ")*";
    private const string RemoteName = PathComponent + "(?:/" + PathComponent + ")*";
    private const string NamePat = "(?:" + DomainAndPort + "/)?" + RemoteName;

    /// <summary>reference.DomainRegexp anchored (pkg/oci anchoredDomainRegexp).</summary>
    [GeneratedRegex("^" + DomainAndPort + @"\z", RegexOptions.CultureInvariant)]
    public static partial Regex AnchoredDomain();

    [GeneratedRegex("^(?:(" + DomainAndPort + ")/)?(" + RemoteName + @")\z", RegexOptions.CultureInvariant)]
    private static partial Regex AnchoredName();

    [GeneratedRegex("^(" + NamePat + ")(?::(" + Tag + "))?(?:@(" + DigestPat + @"))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex ReferenceRegexp();

    [GeneratedRegex(@"^([a-f0-9]{64})\z", RegexOptions.CultureInvariant)]
    private static partial Regex AnchoredIdentifier();

    /// <summary>reference.Parse. Throws OciException with the library's error.</summary>
    public static DockerNamed Parse(string s)
    {
        Match m = ReferenceRegexp().Match(s);
        if (!m.Success)
        {
            if (s == "")
            {
                throw ErrNameEmpty;
            }
            if (ReferenceRegexp().IsMatch(s.ToLowerInvariant()))
            {
                throw ErrNameContainsUppercase;
            }
            throw ErrReferenceInvalidFormat;
        }
        string domain, path;
        Match nm = AnchoredName().Match(m.Groups[1].Value);
        if (nm.Success)
        {
            domain = nm.Groups[1].Value;
            path = nm.Groups[2].Value;
        }
        else
        {
            domain = "";
            path = m.Groups[1].Value;
        }
        if (path.Length > RepositoryNameTotalLengthMax)
        {
            throw ErrNameTooLong;
        }
        string tag = m.Groups[2].Value;
        string dgst = m.Groups[3].Value;
        if (dgst != "")
        {
            OciSentinel? err = Digest.Parse(dgst);
            if (err is not null)
            {
                throw err;
            }
        }
        // getBestReferenceType: a reference without a name has no Named form.
        if (m.Groups[1].Value == "")
        {
            throw ErrNameEmpty;
        }
        return new DockerNamed(domain, path, tag, dgst);
    }

    /// <summary>reference.WithName. Returns false on error.</summary>
    public static bool TryWithName(string name, out DockerNamed named)
    {
        Match m = AnchoredName().Match(name);
        if (!m.Success || m.Groups[2].Value.Length > RepositoryNameTotalLengthMax)
        {
            named = new DockerNamed("", "", "", "");
            return false;
        }
        named = new DockerNamed(m.Groups[1].Value, m.Groups[2].Value, "", "");
        return true;
    }

    /// <summary>reference.ParseNormalizedNamed. Throws OciException.</summary>
    public static DockerNamed ParseNormalizedNamed(string s)
    {
        if (AnchoredIdentifier().IsMatch(s))
        {
            throw new OciException($"invalid repository name ({s}), cannot specify 64-byte hexadecimal strings");
        }
        (string domain, string remainder) = SplitDockerDomain(s);
        int tagSep = remainder.IndexOf(':');
        string remote = tagSep > -1 ? remainder[..tagSep] : remainder;
        if (remote.ToLowerInvariant() != remote)
        {
            throw new OciException($"invalid reference format: repository name ({remote}) must be lowercase");
        }
        return Parse(domain + "/" + remainder);
    }

    private static (string domain, string remote) SplitDockerDomain(string name)
    {
        int slash = name.IndexOf('/');
        if (slash < 0)
        {
            return ("docker.io", "library/" + name);
        }
        string maybeDomain = name[..slash], maybeRemote = name[(slash + 1)..];
        string domain, remote;
        if (maybeDomain == "localhost")
        {
            (domain, remote) = (maybeDomain, maybeRemote);
        }
        else if (maybeDomain == "index.docker.io")
        {
            (domain, remote) = ("docker.io", maybeRemote);
        }
        else if (maybeDomain.AsSpan().IndexOfAny('.', ':') >= 0)
        {
            (domain, remote) = (maybeDomain, maybeRemote);
        }
        else if (maybeDomain.ToLowerInvariant() != maybeDomain)
        {
            (domain, remote) = (maybeDomain, maybeRemote);
        }
        else
        {
            (domain, remote) = ("docker.io", name);
        }
        if (domain == "docker.io" && !remote.Contains('/'))
        {
            remote = "library/" + remote;
        }
        return (domain, remote);
    }

    /// <summary>reference.FamiliarName of a named repository.</summary>
    public static string FamiliarName(DockerNamed n)
    {
        if (n.Domain != "docker.io")
        {
            return n.Name;
        }
        string path = n.Path;
        if (path.StartsWith("library/", StringComparison.Ordinal))
        {
            string rem = path["library/".Length..];
            if (!rem.Contains('/'))
            {
                path = rem;
            }
        }
        return path;
    }
}
