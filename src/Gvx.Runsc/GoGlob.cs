// Go's path/filepath Match and Glob on Unix (Go 1.27 path/filepath/match.go),
// which runsc uses to find container state files.

using System.Text;
using Gvx.Errors;

namespace Gvx.Runsc;

/// <summary>filepath.ErrBadPattern.</summary>
public sealed class GoBadPatternException() : RunscException("syntax error in pattern");

/// <summary>filepath.Match and filepath.Glob.</summary>
public static class GoGlob
{
    /// <summary>filepath.Match. Throws GoBadPatternException for a malformed pattern.</summary>
    public static bool Match(string pattern, string name) => Match(Encoding.UTF8.GetBytes(pattern), Encoding.UTF8.GetBytes(name));

    private static bool Match(ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> name)
    {
    Pattern:
        while (pattern.Length > 0)
        {
            bool star = ScanChunk(pattern, out ReadOnlySpan<byte> chunk, out pattern);
            if (star && chunk.IsEmpty)
            {
                // A trailing * matches the rest unless it has a /.
                return !name.Contains((byte)'/');
            }
            bool ok = MatchChunk(chunk, name, out ReadOnlySpan<byte> t);
            if (ok && (t.IsEmpty || pattern.Length > 0))
            {
                name = t;
                continue;
            }
            if (star)
            {
                for (int i = 0; i < name.Length && name[i] != '/'; i++)
                {
                    if (MatchChunk(chunk, name[(i + 1)..], out t))
                    {
                        // The last chunk must exhaust the name.
                        if (pattern.IsEmpty && t.Length > 0)
                        {
                            continue;
                        }
                        name = t;
                        goto Pattern;
                    }
                }
            }
            return false;
        }
        return name.IsEmpty;
    }

    private static bool ScanChunk(ReadOnlySpan<byte> pattern, out ReadOnlySpan<byte> chunk, out ReadOnlySpan<byte> rest)
    {
        bool star = false;
        while (pattern.Length > 0 && pattern[0] == '*')
        {
            pattern = pattern[1..];
            star = true;
        }
        bool inrange = false;
        int i;
        for (i = 0; i < pattern.Length; i++)
        {
            byte c = pattern[i];
            if (c == '\\')
            {
                if (i + 1 < pattern.Length)
                {
                    i++;
                }
            }
            else if (c == '[')
            {
                inrange = true;
            }
            else if (c == ']')
            {
                inrange = false;
            }
            else if (c == '*' && !inrange)
            {
                break;
            }
        }
        chunk = pattern[..i];
        rest = pattern[i..];
        return star;
    }

    private static int DecodeRune(ReadOnlySpan<byte> s, out int n)
    {
        System.Buffers.OperationStatus st = Rune.DecodeFromUtf8(s, out Rune r, out n);
        if (st != System.Buffers.OperationStatus.Done)
        {
            n = s.IsEmpty ? 0 : Math.Max(1, n);
            return 0xFFFD;
        }
        return r.Value;
    }

    // matchChunk throws for a malformed chunk; it returns false on mismatch.
    private static bool MatchChunk(ReadOnlySpan<byte> chunk, ReadOnlySpan<byte> s, out ReadOnlySpan<byte> rest)
    {
        rest = default;
        bool failed = false;
        while (chunk.Length > 0)
        {
            if (!failed && s.IsEmpty)
            {
                failed = true;
            }
            switch (chunk[0])
            {
                case (byte)'[':
                {
                    int r = 0;
                    if (!failed)
                    {
                        r = DecodeRune(s, out int n);
                        s = s[n..];
                    }
                    chunk = chunk[1..];
                    bool negated = false;
                    if (chunk.Length > 0 && chunk[0] == '^')
                    {
                        negated = true;
                        chunk = chunk[1..];
                    }
                    bool match = false;
                    int nrange = 0;
                    while (true)
                    {
                        if (chunk.Length > 0 && chunk[0] == ']' && nrange > 0)
                        {
                            chunk = chunk[1..];
                            break;
                        }
                        int lo = GetEsc(ref chunk);
                        int hi = lo;
                        if (chunk[0] == '-')
                        {
                            chunk = chunk[1..];
                            hi = GetEsc(ref chunk);
                        }
                        if (lo <= r && r <= hi)
                        {
                            match = true;
                        }
                        nrange++;
                    }
                    if (match == negated)
                    {
                        failed = true;
                    }
                    break;
                }
                case (byte)'?':
                    if (!failed)
                    {
                        if (s[0] == '/')
                        {
                            failed = true;
                        }
                        DecodeRune(s, out int n);
                        s = s[n..];
                    }
                    chunk = chunk[1..];
                    break;
                case (byte)'\\':
                    chunk = chunk[1..];
                    if (chunk.IsEmpty)
                    {
                        throw new GoBadPatternException();
                    }
                    goto default;
                default:
                    if (!failed)
                    {
                        if (chunk[0] != s[0])
                        {
                            failed = true;
                        }
                        s = s[1..];
                    }
                    chunk = chunk[1..];
                    break;
            }
        }
        if (failed)
        {
            return false;
        }
        rest = s;
        return true;
    }

    private static int GetEsc(ref ReadOnlySpan<byte> chunk)
    {
        if (chunk.IsEmpty || chunk[0] == '-' || chunk[0] == ']')
        {
            throw new GoBadPatternException();
        }
        if (chunk[0] == '\\')
        {
            chunk = chunk[1..];
            if (chunk.IsEmpty)
            {
                throw new GoBadPatternException();
            }
        }
        System.Buffers.OperationStatus st = Rune.DecodeFromUtf8(chunk, out Rune r, out int n);
        bool bad = st != System.Buffers.OperationStatus.Done;
        if (bad)
        {
            n = 1;
        }
        chunk = chunk[n..];
        if (bad || chunk.IsEmpty)
        {
            throw new GoBadPatternException();
        }
        return r.Value;
    }

    private static bool HasMeta(string path) => path.AsSpan().IndexOfAny("*?[\\") >= 0;

    /// <summary>filepath.Glob on Unix. I/O errors yield no matches; a malformed pattern throws.</summary>
    public static List<string> Glob(string pattern) => GlobWithLimit(pattern, 0);

    private static List<string> GlobWithLimit(string pattern, int depth)
    {
        if (depth == 10000)
        {
            throw new GoBadPatternException();
        }
        Match(pattern, "");
        if (!HasMeta(pattern))
        {
            return GoOs.TryStat(pattern, out _, follow: false) == Errno.NOERRNO ? [pattern] : [];
        }
        int slash = pattern.LastIndexOf('/');
        string dir = pattern[..(slash + 1)], file = pattern[(slash + 1)..];
        dir = dir switch
        {
            "" => ".",
            "/" => dir,
            _ => dir[..^1],
        };
        if (!HasMeta(dir))
        {
            return GlobDir(dir, file, []);
        }
        if (dir == pattern)
        {
            throw new GoBadPatternException();
        }
        var matches = new List<string>();
        foreach (string d in GlobWithLimit(dir, depth + 1))
        {
            matches = GlobDir(d, file, matches);
        }
        return matches;
    }

    private static List<string> GlobDir(string dir, string pattern, List<string> m)
    {
        if (GoOs.TryStat(dir, out GoFileInfo fi) != Errno.NOERRNO || !fi.IsDir)
        {
            return m;
        }
        string[] names;
        try
        {
            names = [.. Directory.EnumerateFileSystemEntries(dir).Select(Path.GetFileName).OfType<string>()];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return m;
        }
        Array.Sort(names, (a, b) => Encoding.UTF8.GetBytes(a).AsSpan().SequenceCompareTo(Encoding.UTF8.GetBytes(b)));
        foreach (string n in names)
        {
            if (Match(pattern, n))
            {
                m.Add(GoPath.Join(dir, n));
            }
        }
        return m;
    }
}
