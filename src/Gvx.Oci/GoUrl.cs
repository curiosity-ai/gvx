// Port of the net/url subset that pkg/oci uses: Parse, String, Redacted,
// Hostname, Query, ResolveReference, and url.Values. Go strings are bytes;
// the port escapes the UTF-8 bytes of .NET strings.

using System.Text;

namespace Gvx.Oci;

/// <summary>A *url.Error or a parse error with Go's message.</summary>
public sealed class GoUrlException(string message) : OciException(message)
{
}

/// <summary>url.URL.</summary>
public sealed class GoUrl
{
    private enum Enc
    {
        Path = 1,
        PathSegment,
        Host,
        Zone,
        UserPassword,
        QueryComponent,
        Fragment,
    }

    public string Scheme = "";
    public string Opaque = "";
    public string? User;
    public string? Password;
    public string Host = "";
    public string Path = "";
    public string RawPath = "";
    public bool OmitHost;
    public bool ForceQuery;
    public string RawQuery = "";
    public string Fragment = "";
    public string RawFragment = "";

    /// <summary>A shallow copy.</summary>
    public GoUrl Clone() => (GoUrl)MemberwiseClone();

    private static bool IsHex(char c) => c is (>= '0' and <= '9') or (>= 'a' and <= 'f') or (>= 'A' and <= 'F');

    private static int Unhex(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => 0,
    };

    private static bool ShouldEscape(byte c, Enc mode)
    {
        if (c is (>= (byte)'a' and <= (byte)'z') or (>= (byte)'A' and <= (byte)'Z') or (>= (byte)'0' and <= (byte)'9'))
        {
            return false;
        }
        if (mode is Enc.Host or Enc.Zone)
        {
            switch (c)
            {
                case (byte)'!' or (byte)'$' or (byte)'&' or (byte)'\'' or (byte)'(' or (byte)')' or (byte)'*' or (byte)'+' or (byte)',' or (byte)';' or (byte)'=' or (byte)':' or (byte)'[' or (byte)']' or (byte)'<' or (byte)'>' or (byte)'"':
                    return false;
            }
        }
        switch (c)
        {
            case (byte)'-' or (byte)'_' or (byte)'.' or (byte)'~':
                return false;
            case (byte)'$' or (byte)'&' or (byte)'+' or (byte)',' or (byte)'/' or (byte)':' or (byte)';' or (byte)'=' or (byte)'?' or (byte)'@':
                switch (mode)
                {
                    case Enc.Path:
                        return c == '?';
                    case Enc.PathSegment:
                        return c is (byte)'/' or (byte)';' or (byte)',' or (byte)'?';
                    case Enc.UserPassword:
                        return c is (byte)'@' or (byte)'/' or (byte)'?' or (byte)':';
                    case Enc.QueryComponent:
                        return true;
                    case Enc.Fragment:
                        return false;
                }
                break;
        }
        if (mode == Enc.Fragment && c is (byte)'!' or (byte)'(' or (byte)')' or (byte)'*')
        {
            return false;
        }
        return true;
    }

    private static string Unescape(string s, Enc mode)
    {
        int n = 0;
        bool hasPlus = false;
        for (int i = 0; i < s.Length;)
        {
            switch (s[i])
            {
                case '%':
                    n++;
                    if (i + 2 >= s.Length || !IsHex(s[i + 1]) || !IsHex(s[i + 2]))
                    {
                        string t = s[i..];
                        if (t.Length > 3)
                        {
                            t = t[..3];
                        }
                        throw new GoUrlException("invalid URL escape " + GoText.Quote(t));
                    }
                    if (mode == Enc.Host && Unhex(s[i + 1]) < 8 && s.Substring(i, 3) != "%25")
                    {
                        throw new GoUrlException("invalid URL escape " + GoText.Quote(s.Substring(i, 3)));
                    }
                    if (mode == Enc.Zone)
                    {
                        byte v = (byte)((Unhex(s[i + 1]) << 4) | Unhex(s[i + 2]));
                        if (s.Substring(i, 3) != "%25" && v != ' ' && ShouldEscape(v, Enc.Host))
                        {
                            throw new GoUrlException("invalid URL escape " + GoText.Quote(s.Substring(i, 3)));
                        }
                    }
                    i += 3;
                    break;
                case '+':
                    hasPlus = mode == Enc.QueryComponent;
                    i++;
                    break;
                default:
                    if (mode is Enc.Host or Enc.Zone && s[i] < 0x80 && ShouldEscape((byte)s[i], mode))
                    {
                        throw new GoUrlException("invalid character " + GoText.Quote(s.Substring(i, 1)) + " in host name");
                    }
                    i++;
                    break;
            }
        }
        if (n == 0 && !hasPlus)
        {
            return s;
        }
        byte[] src = Encoding.UTF8.GetBytes(s);
        var dst = new List<byte>(src.Length);
        for (int i = 0; i < src.Length; i++)
        {
            switch (src[i])
            {
                case (byte)'%':
                    dst.Add((byte)((Unhex((char)src[i + 1]) << 4) | Unhex((char)src[i + 2])));
                    i += 2;
                    break;
                case (byte)'+':
                    dst.Add(mode == Enc.QueryComponent ? (byte)' ' : (byte)'+');
                    break;
                default:
                    dst.Add(src[i]);
                    break;
            }
        }
        return Encoding.UTF8.GetString([.. dst]);
    }

    private static string Escape(string s, Enc mode)
    {
        byte[] b = Encoding.UTF8.GetBytes(s);
        bool any = false;
        foreach (byte c in b)
        {
            if (ShouldEscape(c, mode))
            {
                any = true;
                break;
            }
        }
        if (!any)
        {
            return s;
        }
        var sb = new StringBuilder(b.Length + 8);
        foreach (byte c in b)
        {
            if (c == ' ' && mode == Enc.QueryComponent)
            {
                sb.Append('+');
            }
            else if (ShouldEscape(c, mode))
            {
                sb.Append('%').Append("0123456789ABCDEF"[c >> 4]).Append("0123456789ABCDEF"[c & 15]);
            }
            else
            {
                sb.Append((char)c);
            }
        }
        return sb.ToString();
    }

    /// <summary>url.QueryEscape.</summary>
    public static string QueryEscape(string s) => Escape(s, Enc.QueryComponent);

    /// <summary>url.PathEscape.</summary>
    public static string PathEscape(string s) => Escape(s, Enc.PathSegment);

    /// <summary>url.QueryUnescape. Throws GoUrlException.</summary>
    public static string QueryUnescape(string s) => Unescape(s, Enc.QueryComponent);

    /// <summary>url.Parse. Throws GoUrlException with the *url.Error text.</summary>
    public static GoUrl Parse(string rawURL)
    {
        int hash = rawURL.IndexOf('#');
        string u = hash < 0 ? rawURL : rawURL[..hash];
        string frag = hash < 0 ? "" : rawURL[(hash + 1)..];
        GoUrl url;
        try
        {
            url = ParseNoFrag(u);
        }
        catch (GoUrlException e)
        {
            throw new GoUrlException($"parse {GoText.Quote(u)}: {e.Message}");
        }
        if (frag == "")
        {
            return url;
        }
        try
        {
            url.SetFragment(frag);
        }
        catch (GoUrlException e)
        {
            throw new GoUrlException($"parse {GoText.Quote(rawURL)}: {e.Message}");
        }
        return url;
    }

    /// <summary>url.Parse that reports failure with false.</summary>
    public static bool TryParse(string rawURL, out GoUrl url, out string? err)
    {
        try
        {
            url = Parse(rawURL);
            err = null;
            return true;
        }
        catch (GoUrlException e)
        {
            url = new GoUrl();
            err = e.Message;
            return false;
        }
    }

    private static GoUrl ParseNoFrag(string rawURL)
    {
        foreach (char c in rawURL)
        {
            if (c < ' ' || c == 0x7f)
            {
                throw new GoUrlException("net/url: invalid control character in URL");
            }
        }
        var url = new GoUrl();
        if (rawURL == "*")
        {
            url.Path = "*";
            return url;
        }
        string rest = rawURL;
        for (int i = 0; i < rawURL.Length; i++)
        {
            char c = rawURL[i];
            if (c is (>= 'a' and <= 'z') or (>= 'A' and <= 'Z'))
            {
                continue;
            }
            if (c is (>= '0' and <= '9') or '+' or '-' or '.')
            {
                if (i == 0)
                {
                    break;
                }
                continue;
            }
            if (c == ':')
            {
                if (i == 0)
                {
                    throw new GoUrlException("missing protocol scheme");
                }
                url.Scheme = rawURL[..i];
                rest = rawURL[(i + 1)..];
            }
            break;
        }
        url.Scheme = url.Scheme.ToLowerInvariant();
        if (rest.EndsWith('?') && rest.Count(ch => ch == '?') == 1)
        {
            url.ForceQuery = true;
            rest = rest[..^1];
        }
        else
        {
            int q = rest.IndexOf('?');
            if (q >= 0)
            {
                url.RawQuery = rest[(q + 1)..];
                rest = rest[..q];
            }
        }
        if (!rest.StartsWith('/'))
        {
            if (url.Scheme != "")
            {
                url.Opaque = rest;
                return url;
            }
            int slash = rest.IndexOf('/');
            string segment = slash < 0 ? rest : rest[..slash];
            if (segment.Contains(':'))
            {
                throw new GoUrlException("first path segment in URL cannot contain colon");
            }
        }
        if ((url.Scheme != "" || !rest.StartsWith("///", StringComparison.Ordinal)) && rest.StartsWith("//", StringComparison.Ordinal))
        {
            string authority = rest[2..];
            rest = "";
            int i = authority.IndexOf('/');
            if (i >= 0)
            {
                rest = authority[i..];
                authority = authority[..i];
            }
            url.ParseAuthority(authority);
        }
        else if (url.Scheme != "" && rest.StartsWith('/'))
        {
            url.OmitHost = true;
        }
        url.SetPath(rest);
        return url;
    }

    private void ParseAuthority(string authority)
    {
        int i = authority.LastIndexOf('@');
        Host = ParseHost(i < 0 ? authority : authority[(i + 1)..]);
        if (i < 0)
        {
            return;
        }
        string userinfo = authority[..i];
        foreach (char r in userinfo)
        {
            bool ok = r is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or
                '-' or '.' or '_' or ':' or '~' or '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or '%' or '@';
            if (!ok)
            {
                throw new GoUrlException("net/url: invalid userinfo");
            }
        }
        int colon = userinfo.IndexOf(':');
        if (colon < 0)
        {
            User = Unescape(userinfo, Enc.UserPassword);
        }
        else
        {
            User = Unescape(userinfo[..colon], Enc.UserPassword);
            Password = Unescape(userinfo[(colon + 1)..], Enc.UserPassword);
        }
    }

    private static string ParseHost(string host)
    {
        if (host.StartsWith('['))
        {
            int i = host.LastIndexOf(']');
            if (i < 0)
            {
                throw new GoUrlException("missing ']' in host");
            }
            string colonPort = host[(i + 1)..];
            if (!ValidOptionalPort(colonPort))
            {
                throw new GoUrlException($"invalid port {GoText.Quote(colonPort)} after host");
            }
            int zone = host[..i].IndexOf("%25", StringComparison.Ordinal);
            if (zone >= 0)
            {
                return Unescape(host[..zone], Enc.Host) + Unescape(host[zone..i], Enc.Zone) + Unescape(host[i..], Enc.Host);
            }
        }
        else
        {
            int i = host.LastIndexOf(':');
            if (i != -1)
            {
                string colonPort = host[i..];
                if (!ValidOptionalPort(colonPort))
                {
                    throw new GoUrlException($"invalid port {GoText.Quote(colonPort)} after host");
                }
            }
        }
        return Unescape(host, Enc.Host);
    }

    private void SetPath(string p)
    {
        Path = Unescape(p, Enc.Path);
        RawPath = Escape(Path, Enc.Path) == p ? "" : p;
    }

    private void SetFragment(string f)
    {
        Fragment = Unescape(f, Enc.Fragment);
        RawFragment = Escape(Fragment, Enc.Fragment) == f ? "" : f;
    }

    private static bool ValidEncoded(string s, Enc mode)
    {
        foreach (char ch in s)
        {
            switch (ch)
            {
                case '!' or '$' or '&' or '\'' or '(' or ')' or '*' or '+' or ',' or ';' or '=' or ':' or '@' or '[' or ']' or '%':
                    break;
                default:
                    if (ch >= 0x80 || ShouldEscape((byte)ch, mode))
                    {
                        return false;
                    }
                    break;
            }
        }
        return true;
    }

    /// <summary>URL.EscapedPath.</summary>
    public string EscapedPath()
    {
        if (RawPath != "" && ValidEncoded(RawPath, Enc.Path))
        {
            try
            {
                if (Unescape(RawPath, Enc.Path) == Path)
                {
                    return RawPath;
                }
            }
            catch (GoUrlException)
            {
            }
        }
        if (Path == "*")
        {
            return "*";
        }
        return Escape(Path, Enc.Path);
    }

    private string EscapedFragment()
    {
        if (RawFragment != "" && ValidEncoded(RawFragment, Enc.Fragment))
        {
            try
            {
                if (Unescape(RawFragment, Enc.Fragment) == Fragment)
                {
                    return RawFragment;
                }
            }
            catch (GoUrlException)
            {
            }
        }
        return Escape(Fragment, Enc.Fragment);
    }

    private static bool ValidOptionalPort(string port)
    {
        if (port == "")
        {
            return true;
        }
        if (port[0] != ':')
        {
            return false;
        }
        for (int i = 1; i < port.Length; i++)
        {
            if (port[i] is < '0' or > '9')
            {
                return false;
            }
        }
        return true;
    }

    private string UserString(string? password)
    {
        string s = Escape(User ?? "", Enc.UserPassword);
        if (password is not null)
        {
            s += ":" + Escape(password, Enc.UserPassword);
        }
        return s;
    }

    /// <summary>URL.String.</summary>
    public override string ToString() => Format(Password);

    private string Format(string? password)
    {
        var buf = new StringBuilder();
        if (Scheme != "")
        {
            buf.Append(Scheme).Append(':');
        }
        if (Opaque != "")
        {
            buf.Append(Opaque);
        }
        else
        {
            if (Scheme != "" || Host != "" || User is not null)
            {
                if (!(OmitHost && Host == "" && User is null))
                {
                    if (Host != "" || Path != "" || User is not null)
                    {
                        buf.Append("//");
                    }
                    if (User is not null)
                    {
                        buf.Append(UserString(password)).Append('@');
                    }
                    if (Host != "")
                    {
                        buf.Append(Escape(Host, Enc.Host));
                    }
                }
            }
            string path = EscapedPath();
            if (path != "" && path[0] != '/' && Host != "")
            {
                buf.Append('/');
            }
            if (buf.Length == 0)
            {
                int slash = path.IndexOf('/');
                string segment = slash < 0 ? path : path[..slash];
                if (segment.Contains(':'))
                {
                    buf.Append("./");
                }
            }
            buf.Append(path);
        }
        if (ForceQuery || RawQuery != "")
        {
            buf.Append('?').Append(RawQuery);
        }
        if (Fragment != "")
        {
            buf.Append('#').Append(EscapedFragment());
        }
        return buf.ToString();
    }

    /// <summary>URL.Redacted: the password becomes "xxxxx".</summary>
    public string Redacted() => Format(Password is null ? null : "xxxxx");

    /// <summary>URL.Hostname.</summary>
    public string Hostname() => SplitHostPort(Host).host;

    /// <summary>URL.Port.</summary>
    public string Port() => SplitHostPort(Host).port;

    private static (string host, string port) SplitHostPort(string hostPort)
    {
        string host = hostPort, port = "";
        int colon = host.LastIndexOf(':');
        if (colon != -1 && ValidOptionalPort(host[colon..]))
        {
            port = host[(colon + 1)..];
            host = host[..colon];
        }
        if (host.StartsWith('[') && host.EndsWith(']'))
        {
            host = host[1..^1];
        }
        return (host, port);
    }

    /// <summary>URL.RequestURI.</summary>
    public string RequestURI()
    {
        string result = Opaque;
        if (result == "")
        {
            result = EscapedPath();
            if (result == "")
            {
                result = "/";
            }
        }
        else if (result.StartsWith("//", StringComparison.Ordinal))
        {
            result = Scheme + ":" + result;
        }
        if (ForceQuery || RawQuery != "")
        {
            result += "?" + RawQuery;
        }
        return result;
    }

    /// <summary>URL.Query.</summary>
    public GoValues Query() => GoValues.Parse(RawQuery);

    /// <summary>URL.Parse(ref): parses ref and resolves it against this URL.</summary>
    public GoUrl ParseRef(string reference) => ResolveReference(Parse(reference));

    /// <summary>URL.ResolveReference.</summary>
    public GoUrl ResolveReference(GoUrl r)
    {
        GoUrl url = r.Clone();
        if (r.Scheme == "")
        {
            url.Scheme = Scheme;
        }
        if (r.Scheme != "" || r.Host != "" || r.User is not null)
        {
            url.SetPath(ResolvePath(r.EscapedPath(), ""));
            return url;
        }
        if (r.Opaque != "")
        {
            url.User = null;
            url.Password = null;
            url.Host = "";
            url.Path = "";
            return url;
        }
        if (r.Path == "" && !r.ForceQuery && r.RawQuery == "")
        {
            url.RawQuery = RawQuery;
            if (r.Fragment == "")
            {
                url.Fragment = Fragment;
                url.RawFragment = RawFragment;
            }
        }
        if (r.Path == "" && Opaque != "")
        {
            url.Opaque = Opaque;
            url.User = null;
            url.Password = null;
            url.Host = "";
            url.Path = "";
            return url;
        }
        url.Host = Host;
        url.User = User;
        url.Password = Password;
        url.SetPath(ResolvePath(EscapedPath(), r.EscapedPath()));
        return url;
    }

    private static string ResolvePath(string bas, string reference)
    {
        string full;
        if (reference == "")
        {
            full = bas;
        }
        else if (reference[0] != '/')
        {
            int i = bas.LastIndexOf('/');
            full = bas[..(i + 1)] + reference;
        }
        else
        {
            full = reference;
        }
        if (full == "")
        {
            return "";
        }
        string elem = "";
        var dst = new StringBuilder("/");
        bool first = true;
        string remaining = full;
        bool found = true;
        while (found)
        {
            int cut = remaining.IndexOf('/');
            found = cut >= 0;
            elem = found ? remaining[..cut] : remaining;
            remaining = found ? remaining[(cut + 1)..] : "";
            if (elem == ".")
            {
                first = false;
                continue;
            }
            if (elem == "..")
            {
                string str = dst.ToString()[1..];
                int index = str.LastIndexOf('/');
                dst.Clear().Append('/');
                if (index == -1)
                {
                    first = true;
                }
                else
                {
                    dst.Append(str[..index]);
                }
            }
            else
            {
                if (!first)
                {
                    dst.Append('/');
                }
                dst.Append(elem);
                first = false;
            }
        }
        if (elem is "." or "..")
        {
            dst.Append('/');
        }
        string res = dst.ToString();
        if (res.Length > 1 && res[1] == '/')
        {
            res = res[1..];
        }
        return res;
    }
}

/// <summary>url.Values: keys map to value lists; Encode sorts keys.</summary>
public sealed class GoValues
{
    private readonly Dictionary<string, List<string>> _m = new(StringComparer.Ordinal);

    /// <summary>url.ParseQuery, ignoring errors as URL.Query does.</summary>
    public static GoValues Parse(string query)
    {
        var v = new GoValues();
        while (query != "")
        {
            int amp = query.IndexOf('&');
            string key = amp < 0 ? query : query[..amp];
            query = amp < 0 ? "" : query[(amp + 1)..];
            if (key.Contains(';') || key == "")
            {
                continue;
            }
            int eq = key.IndexOf('=');
            string value = eq < 0 ? "" : key[(eq + 1)..];
            key = eq < 0 ? key : key[..eq];
            try
            {
                key = GoUrl.QueryUnescape(key);
                value = GoUrl.QueryUnescape(value);
            }
            catch (GoUrlException)
            {
                continue;
            }
            v.Add(key, value);
        }
        return v;
    }

    /// <summary>Values.Get.</summary>
    public string Get(string key) => _m.TryGetValue(key, out List<string>? vs) && vs.Count > 0 ? vs[0] : "";

    /// <summary>Values.Has.</summary>
    public bool Has(string key) => _m.ContainsKey(key);

    /// <summary>Values.Set.</summary>
    public void Set(string key, string value) => _m[key] = [value];

    /// <summary>Values.Add.</summary>
    public void Add(string key, string value)
    {
        if (!_m.TryGetValue(key, out List<string>? vs))
        {
            vs = [];
            _m[key] = vs;
        }
        vs.Add(value);
    }

    /// <summary>The values of key.</summary>
    public IReadOnlyList<string> Values(string key) => _m.TryGetValue(key, out List<string>? vs) ? vs : [];

    /// <summary>Values.Encode.</summary>
    public string Encode()
    {
        var keys = _m.Keys.ToList();
        keys.Sort(StringComparer.Ordinal);
        var buf = new StringBuilder();
        foreach (string k in keys)
        {
            string ke = GoUrl.QueryEscape(k);
            foreach (string val in _m[k])
            {
                if (buf.Length > 0)
                {
                    buf.Append('&');
                }
                buf.Append(ke).Append('=').Append(GoUrl.QueryEscape(val));
            }
        }
        return buf.ToString();
    }
}
