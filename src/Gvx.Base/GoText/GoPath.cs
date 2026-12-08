// Port of Go's path.Clean and the Unix path/filepath.Join, which runsc and
// the sentry use on slash-separated paths.

using System.Text;

namespace Gvx;

/// <summary>Go's slash-separated path helpers (path and Unix path/filepath).</summary>
public static class GoPath
{
    /// <summary>
    /// path.Clean: the shortest equivalent path, by lexical processing. It
    /// joins repeated slashes and removes "." and inner ".." elements.
    /// </summary>
    public static string Clean(string path)
    {
        if (path.Length == 0)
        {
            return ".";
        }
        bool rooted = path[0] == '/';
        int n = path.Length;
        var b = new StringBuilder(n);
        int r = 0, dotdot = 0;
        if (rooted)
        {
            b.Append('/');
            r = 1;
            dotdot = 1;
        }
        while (r < n)
        {
            if (path[r] == '/')
            {
                r++;
            }
            else if (path[r] == '.' && (r + 1 == n || path[r + 1] == '/'))
            {
                r++;
            }
            else if (path[r] == '.' && path[r + 1] == '.' && (r + 2 == n || path[r + 2] == '/'))
            {
                r += 2;
                if (b.Length > dotdot)
                {
                    int w = b.Length - 1;
                    while (w > dotdot && b[w] != '/')
                    {
                        w--;
                    }
                    b.Length = w;
                }
                else if (!rooted)
                {
                    if (b.Length > 0)
                    {
                        b.Append('/');
                    }
                    b.Append("..");
                    dotdot = b.Length;
                }
            }
            else
            {
                if ((rooted && b.Length != 1) || (!rooted && b.Length != 0))
                {
                    b.Append('/');
                }
                for (; r < n && path[r] != '/'; r++)
                {
                    b.Append(path[r]);
                }
            }
        }
        return b.Length == 0 ? "." : b.ToString();
    }

    /// <summary>
    /// filepath.Join on Unix: joins the non-empty elements with slashes and
    /// cleans the result. All empty elements give "".
    /// </summary>
    public static string Join(params ReadOnlySpan<string> elems)
    {
        for (int i = 0; i < elems.Length; i++)
        {
            if (elems[i].Length != 0)
            {
                return Clean(string.Join('/', elems[i..].ToArray()));
            }
        }
        return "";
    }

    /// <summary>path.Dir: all but the last element, cleaned. An empty path gives ".".</summary>
    public static string Dir(string path)
    {
        int i = path.LastIndexOf('/');
        return Clean(path[..(i + 1)]);
    }

    /// <summary>filepath.IsAbs on Unix.</summary>
    public static bool IsAbs(string path) => path.StartsWith('/');

    /// <summary>
    /// path.Base and Unix filepath.Base: the last element, after trailing
    /// slashes are removed. "" gives "." and a path of slashes gives "/".
    /// </summary>
    public static string Base(string path)
    {
        if (path.Length == 0)
        {
            return ".";
        }
        path = path.TrimEnd('/');
        if (path.Length == 0)
        {
            return "/";
        }
        return path[(path.LastIndexOf('/') + 1)..];
    }

    /// <summary>path.Dir and Unix filepath.Dir: all but the last element, cleaned.</summary>
    public static string Dir(string path) => Clean(path[..(path.LastIndexOf('/') + 1)]);

    /// <summary>
    /// Unix filepath.Rel: a path that is lexically equal to targ when joined
    /// to basePath. Returns null and Go's error text when there is none.
    /// </summary>
    public static string? Rel(string basePath, string targPath, out string? err)
    {
        err = null;
        string b = Clean(basePath);
        string t = Clean(targPath);
        if (t == b)
        {
            return ".";
        }
        if (b == ".")
        {
            b = "";
        }
        bool baseSlashed = b.Length > 0 && b[0] == '/';
        bool targSlashed = t.Length > 0 && t[0] == '/';
        if (baseSlashed != targSlashed)
        {
            err = "Rel: can't make " + targPath + " relative to " + basePath;
            return null;
        }
        int bl = b.Length, tl = t.Length;
        int b0 = 0, bi = 0, t0 = 0, ti = 0;
        while (true)
        {
            while (bi < bl && b[bi] != '/')
            {
                bi++;
            }
            while (ti < tl && t[ti] != '/')
            {
                ti++;
            }
            if (t.AsSpan(t0, ti - t0).SequenceEqual(b.AsSpan(b0, bi - b0)) is false)
            {
                break;
            }
            if (bi < bl)
            {
                bi++;
            }
            if (ti < tl)
            {
                ti++;
            }
            b0 = bi;
            t0 = ti;
        }
        if (b.AsSpan(b0, bi - b0).SequenceEqual(".."))
        {
            err = "Rel: can't make " + targPath + " relative to " + basePath;
            return null;
        }
        if (b0 != bl)
        {
            // Base elements left: go up before going down.
            int seps = b.AsSpan(b0, bl - b0).Count('/');
            var sb = new StringBuilder("..");
            for (int i = 0; i < seps; i++)
            {
                sb.Append("/..");
            }
            if (t0 != tl)
            {
                sb.Append('/').Append(t, t0, tl - t0);
            }
            return sb.ToString();
        }
        return t[t0..];
    }
}
