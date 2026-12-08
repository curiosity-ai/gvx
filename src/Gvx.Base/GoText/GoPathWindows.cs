// Port of the Windows path/filepath functions that host code needs on every
// host (Go: internal/filepathlite/path.go and path_windows.go, and
// path/filepath/path.go and path_windows.go): Clean, VolumeName, Dir, Join,
// and Rel with Windows separators and case-insensitive comparison.

using System.Text;

namespace Gvx;

/// <summary>Go's path/filepath as it behaves on Windows.</summary>
public static class GoPathWindows
{
    /// <summary>filepath.Separator on Windows.</summary>
    public const char Separator = '\\';

    /// <summary>os.IsPathSeparator on Windows.</summary>
    public static bool IsPathSeparator(char c) => c is '\\' or '/';

    /// <summary>filepath.FromSlash.</summary>
    public static string FromSlash(string path) => path.Replace('/', '\\');

    private static char ToUpper(char c) => c is >= 'a' and <= 'z' ? (char)(c - 32) : c;

    private static bool PathHasPrefixFold(ReadOnlySpan<char> s, string prefix)
    {
        if (s.Length < prefix.Length)
        {
            return false;
        }
        for (int i = 0; i < prefix.Length; i++)
        {
            if (IsPathSeparator(prefix[i]))
            {
                if (!IsPathSeparator(s[i]))
                {
                    return false;
                }
            }
            else if (ToUpper(prefix[i]) != ToUpper(s[i]))
            {
                return false;
            }
        }
        return s.Length <= prefix.Length || IsPathSeparator(s[prefix.Length]);
    }

    private static int UncLen(string path, int prefixLen)
    {
        int count = 0;
        for (int i = prefixLen; i < path.Length; i++)
        {
            if (IsPathSeparator(path[i]) && ++count == 2)
            {
                return i;
            }
        }
        return path.Length;
    }

    private static bool CutPath(ReadOnlySpan<char> path, out ReadOnlySpan<char> before, out ReadOnlySpan<char> after)
    {
        for (int i = 0; i < path.Length; i++)
        {
            if (IsPathSeparator(path[i]))
            {
                before = path[..i];
                after = path[(i + 1)..];
                return true;
            }
        }
        before = path;
        after = default;
        return false;
    }

    private static int ValidVolumeNameLen(string path, int n)
    {
        ReadOnlySpan<char> p = path.AsSpan(0, n);
        while (!p.IsEmpty)
        {
            CutPath(p, out ReadOnlySpan<char> part, out p);
            if (part.SequenceEqual(".."))
            {
                return 0;
            }
        }
        return n;
    }

    /// <summary>filepath.VolumeName length (filepathlite.VolumeNameLen).</summary>
    public static int VolumeNameLen(string path)
    {
        if (path.Length >= 2 && path[1] == ':')
        {
            return 2;
        }
        if (path.Length == 0 || !IsPathSeparator(path[0]))
        {
            return 0;
        }
        if (PathHasPrefixFold(path, @"\\.") || PathHasPrefixFold(path, @"\\?") || PathHasPrefixFold(path, @"\??"))
        {
            if (path.Length == 3)
            {
                return 3;
            }
            if (PathHasPrefixFold(path.AsSpan(4), "UNC"))
            {
                return ValidVolumeNameLen(path, UncLen(path, @"\\.\UNC\".Length));
            }
            if (!CutPath(path.AsSpan(4), out _, out ReadOnlySpan<char> rest))
            {
                return ValidVolumeNameLen(path, path.Length);
            }
            return ValidVolumeNameLen(path, path.Length - rest.Length - 1);
        }
        if (path.Length >= 2 && IsPathSeparator(path[1]))
        {
            return ValidVolumeNameLen(path, UncLen(path, 2));
        }
        return 0;
    }

    /// <summary>filepath.VolumeName.</summary>
    public static string VolumeName(string path) => FromSlash(path[..VolumeNameLen(path)]);

    // filepathlite's lazybuf: buf stays null while the output is a prefix of path.
    private struct LazyBuf
    {
        public string Path;
        public string VolAndPath;
        public int VolLen;
        public char[]? Buf;
        public int W;

        public readonly char Index(int i) => Buf is not null ? Buf[i] : Path[i];

        public void Append(char c)
        {
            if (Buf is null)
            {
                if (W < Path.Length && Path[W] == c)
                {
                    W++;
                    return;
                }
                Buf = new char[Path.Length + 2];
                Path.AsSpan(0, W).CopyTo(Buf);
            }
            if (W >= Buf.Length)
            {
                Array.Resize(ref Buf, Buf.Length * 2);
            }
            Buf[W++] = c;
        }

        public void Prepend(char a, char b)
        {
            var nb = new char[W + 2];
            nb[0] = a;
            nb[1] = b;
            Buf.AsSpan(0, W).CopyTo(nb.AsSpan(2));
            Buf = nb;
            W += 2;
        }

        public readonly string String() =>
            Buf is null ? VolAndPath[..(VolLen + W)] : VolAndPath[..VolLen] + new string(Buf, 0, W);
    }

    /// <summary>filepath.Clean on Windows.</summary>
    public static string Clean(string path)
    {
        string originalPath = path;
        int volLen = VolumeNameLen(path);
        path = path[volLen..];
        if (path.Length == 0)
        {
            if (volLen > 1 && IsPathSeparator(originalPath[0]) && IsPathSeparator(originalPath[1]))
            {
                return FromSlash(originalPath);
            }
            return originalPath + ".";
        }
        bool rooted = IsPathSeparator(path[0]);
        int n = path.Length;
        var o = new LazyBuf { Path = path, VolAndPath = originalPath, VolLen = volLen };
        int r = 0, dotdot = 0;
        if (rooted)
        {
            o.Append(Separator);
            r = 1;
            dotdot = 1;
        }
        while (r < n)
        {
            if (IsPathSeparator(path[r]))
            {
                r++;
            }
            else if (path[r] == '.' && (r + 1 == n || IsPathSeparator(path[r + 1])))
            {
                r++;
            }
            else if (path[r] == '.' && path[r + 1] == '.' && (r + 2 == n || IsPathSeparator(path[r + 2])))
            {
                r += 2;
                if (o.W > dotdot)
                {
                    o.W--;
                    while (o.W > dotdot && !IsPathSeparator(o.Index(o.W)))
                    {
                        o.W--;
                    }
                }
                else if (!rooted)
                {
                    if (o.W > 0)
                    {
                        o.Append(Separator);
                    }
                    o.Append('.');
                    o.Append('.');
                    dotdot = o.W;
                }
            }
            else
            {
                if ((rooted && o.W != 1) || (!rooted && o.W != 0))
                {
                    o.Append(Separator);
                }
                for (; r < n && !IsPathSeparator(path[r]); r++)
                {
                    o.Append(path[r]);
                }
            }
        }
        if (o.W == 0)
        {
            o.Append('.');
        }
        PostClean(ref o);
        return FromSlash(o.String());
    }

    private static void PostClean(ref LazyBuf o)
    {
        if (o.VolLen != 0 || o.Buf is null)
        {
            return;
        }
        for (int i = 0; i < o.W; i++)
        {
            char c = o.Buf[i];
            if (IsPathSeparator(c))
            {
                break;
            }
            if (c == ':')
            {
                o.Prepend('.', Separator);
                return;
            }
        }
        if (o.W >= 3 && IsPathSeparator(o.Buf[0]) && o.Buf[1] == '?' && o.Buf[2] == '?')
        {
            o.Prepend(Separator, '.');
        }
    }

    /// <summary>filepath.Dir on Windows.</summary>
    public static string Dir(string path)
    {
        string vol = VolumeName(path);
        int i = path.Length - 1;
        while (i >= vol.Length && !IsPathSeparator(path[i]))
        {
            i--;
        }
        string dir = Clean(path[vol.Length..(i + 1)]);
        if (dir == "." && vol.Length > 2)
        {
            return vol;
        }
        return vol + dir;
    }

    /// <summary>filepath.Join on Windows.</summary>
    public static string Join(params ReadOnlySpan<string> elems)
    {
        var b = new StringBuilder();
        char lastChar = '\0';
        foreach (string elem in elems)
        {
            string e = elem;
            if (b.Length == 0)
            {
            }
            else if (IsPathSeparator(lastChar))
            {
                int k = 0;
                while (k < e.Length && IsPathSeparator(e[k]))
                {
                    k++;
                }
                e = e[k..];
                if (b.Length == 1 && e.StartsWith("??", StringComparison.Ordinal) && (e.Length == 2 || IsPathSeparator(e[2])))
                {
                    b.Append(@".\");
                }
            }
            else if (lastChar == ':')
            {
            }
            else
            {
                b.Append('\\');
                lastChar = '\\';
            }
            if (e.Length > 0)
            {
                b.Append(e);
                lastChar = e[^1];
            }
        }
        return b.Length == 0 ? "" : Clean(b.ToString());
    }

    // sameWord on Windows is strings.EqualFold.
    private static bool SameWord(ReadOnlySpan<char> a, ReadOnlySpan<char> b) => GoText.EqualFold(a, b);

    /// <summary>
    /// filepath.Rel on Windows. Returns null and Go's error text when targ
    /// cannot be made relative to base.
    /// </summary>
    public static string? Rel(string basePath, string targPath, out string? err)
    {
        err = null;
        string baseVol = VolumeName(basePath);
        string targVol = VolumeName(targPath);
        string bas = Clean(basePath);
        string targ = Clean(targPath);
        if (SameWord(targ, bas))
        {
            return ".";
        }
        bas = bas[baseVol.Length..];
        targ = targ[targVol.Length..];
        if (bas == ".")
        {
            bas = "";
        }
        else if (bas.Length == 0 && VolumeNameLen(baseVol) > 2)
        {
            bas = Separator.ToString();
        }
        bool baseSlashed = bas.Length > 0 && bas[0] == Separator;
        bool targSlashed = targ.Length > 0 && targ[0] == Separator;
        if (baseSlashed != targSlashed || !SameWord(baseVol, targVol))
        {
            err = "Rel: can't make " + targPath + " relative to " + basePath;
            return null;
        }
        int bl = bas.Length, tl = targ.Length;
        int b0 = 0, bi = 0, t0 = 0, ti = 0;
        while (true)
        {
            while (bi < bl && bas[bi] != Separator)
            {
                bi++;
            }
            while (ti < tl && targ[ti] != Separator)
            {
                ti++;
            }
            if (!SameWord(targ.AsSpan(t0, ti - t0), bas.AsSpan(b0, bi - b0)))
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
        if (bas.AsSpan(b0, bi - b0).SequenceEqual(".."))
        {
            err = "Rel: can't make " + targPath + " relative to " + basePath;
            return null;
        }
        if (b0 != bl)
        {
            int seps = bas.AsSpan(b0, bl - b0).Count(Separator);
            var sb = new StringBuilder("..");
            for (int i = 0; i < seps; i++)
            {
                sb.Append(Separator).Append("..");
            }
            if (t0 != tl)
            {
                sb.Append(Separator).Append(targ, t0, tl - t0);
            }
            return Clean(sb.ToString());
        }
        return targ[t0..];
    }
}
