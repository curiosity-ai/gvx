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
}
