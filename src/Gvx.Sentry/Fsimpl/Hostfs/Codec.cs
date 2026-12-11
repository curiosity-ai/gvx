// Port of pkg/sentry/fsimpl/hostfs codec.go and the rules of clutter.go:
// the name codec that maps guest names to host names on volumes that
// restrict Windows names, fold case, or normalize Unicode, and the host
// shell files that guest listings hide. Workspace strings hold one char per
// byte, so the codec works on the UTF-8 bytes of a name as Go does.

using System.Text;
using Gvx.Errors;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The Go unicode helpers that the codec needs (FoldTable.g.cs holds the data).</summary>
internal static partial class FoldTable
{
    private static readonly Dictionary<int, (int Next, bool Lower)> s_map = Build();

    private static Dictionary<int, (int Next, bool Lower)> Build()
    {
        ReadOnlySpan<int> t = Orbits;
        var m = new Dictionary<int, (int, bool)>(Count);
        for (int i = 0; i < t.Length; i += 3)
        {
            m[t[i]] = (t[i + 1], t[i + 2] != 0);
        }
        return m;
    }

    /// <summary>unicode.SimpleFold.</summary>
    public static int SimpleFold(int r) => s_map.TryGetValue(r, out var e) ? e.Next : r;

    /// <summary>unicode.IsLower for a rune with a fold orbit; others use the Unicode category.</summary>
    public static bool IsLower(int r) =>
        s_map.TryGetValue(r, out var e) ? e.Lower : r < 0x110000 && Rune.IsValid(r) && Rune.IsLower(new Rune(r));
}

/// <summary>Translates between guest names and host names (Go: NameCodec).</summary>
internal readonly struct NameCodec
{
    private const string WinForbiddenBytes = "\\/:*?\"<>|";
    private const string UpperHex = "0123456789ABCDEF";

    public readonly bool Active;
    public readonly bool WinNames;
    public readonly bool FoldCase;

    public NameCodec(in WorkspaceCaps caps)
    {
        Active = caps.RestrictsWinNames || !caps.CaseSensitive || caps.UnicodeNormalized;
        WinNames = caps.RestrictsWinNames;
        FoldCase = !caps.CaseSensitive;
    }

    private static byte[] B(string s) => Encoding.Latin1.GetBytes(s);

    private static string S(ReadOnlySpan<byte> b) => Encoding.Latin1.GetString(b);

    /// <summary>ToHost: the host name of a new entry; exists reports names that a level must avoid.</summary>
    public Errno ToHost(string guest, Func<string, bool>? exists, out string host)
    {
        host = guest;
        if (!Active)
        {
            return Errno.NOERRNO;
        }
        if (!ValidGuestName(guest))
        {
            return ErrInvalidHostName;
        }
        for (int level = 0; level <= MaxLevel(); level++)
        {
            Errno err = Encode(guest, level, out string h);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            host = h;
            if (exists is null || !exists(h))
            {
                break;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>ToGuest: the guest name of a host name; a name that does not decode stays as it is.</summary>
    public string ToGuest(string host) => !Active ? host : Decode(host, out string guest) ? guest : host;

    public int MaxLevel() => FoldCase ? 2 : 0;

    /// <summary>forms: the distinct encodings of guest, level by level.</summary>
    public Errno Forms(string guest, out List<string> output)
    {
        output = [];
        if (!Active)
        {
            output.Add(guest);
            return Errno.NOERRNO;
        }
        if (!ValidGuestName(guest))
        {
            return ErrInvalidHostName;
        }
        for (int level = 0; level <= MaxLevel(); level++)
        {
            Errno err = Encode(guest, level, out string h);
            if (err != Errno.NOERRNO)
            {
                output = [];
                return err;
            }
            if (output.Count == 0 || output[^1] != h)
            {
                output.Add(h);
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>leafForm: the level-0 encoding.</summary>
    public Errno LeafForm(string guest, out string leaf)
    {
        leaf = guest;
        if (!Active)
        {
            return Errno.NOERRNO;
        }
        if (!ValidGuestName(guest))
        {
            leaf = "";
            return ErrInvalidHostName;
        }
        return Encode(guest, 0, out leaf);
    }

    public static bool ValidGuestName(string name) =>
        name.Length != 0 && name != "." && name != ".." && name.AsSpan().IndexOfAny('/', '\0') < 0;

    /// <summary>utf8.ValidString over a workspace string, which holds one char per byte; no allocation for short names.</summary>
    internal static bool ValidUtf8(string s)
    {
        if (Ascii.IsValid(s))
        {
            return true;
        }
        Span<byte> buf = s.Length <= 1024 ? stackalloc byte[s.Length] : new byte[s.Length];
        for (int i = 0; i < s.Length; i++)
        {
            buf[i] = (byte)s[i];
        }
        return System.Text.Unicode.Utf8.IsValid(buf);
    }

    /// <summary>needsPrefix: whether the level-0 encoding cannot be the guest name itself.</summary>
    public bool NeedsPrefix(string guest)
    {
        if (guest.StartsWith(Workspace.CodecPrefix, StringComparison.Ordinal) || !ValidUtf8(guest))
        {
            return true;
        }
        if (!WinNames)
        {
            return false;
        }
        foreach (char b in guest)
        {
            if (b < 0x20 || WinForbiddenBytes.Contains(b))
            {
                return true;
            }
        }
        char last = guest[^1];
        if (last == '.' || last == ' ')
        {
            return true;
        }
        return IsReservedDeviceName(guest);
    }

    private bool Escapes(int r, int level)
    {
        if (r == '%')
        {
            return true;
        }
        if (WinNames && (r < 0x20 || (r < 0x80 && WinForbiddenBytes.Contains((char)r))))
        {
            return true;
        }
        if (level >= 1 && !IsFoldRepresentative(r))
        {
            return true;
        }
        return level >= 2 && HasCase(r);
    }

    /// <summary>encode: the host form of guest at level.</summary>
    public Errno Encode(string guest, int level, out string host)
    {
        if (level == 0 && !NeedsPrefix(guest))
        {
            host = guest;
            return CheckLength(guest);
        }
        byte[] g = B(guest);
        bool guard = guest.StartsWith("tmp.", StringComparison.Ordinal) || guest.StartsWith("swap.", StringComparison.Ordinal);
        var b = new StringBuilder(Workspace.CodecPrefix.Length + g.Length + 8);
        b.Append(Workspace.CodecPrefix);
        for (int i = 0; i < g.Length;)
        {
            (int r, int size) = GoText.DecodeRune(g.AsSpan(i));
            bool escape = r == GoText.RuneError && size == 1;
            escape = escape || Escapes(r, level) || (i == 0 && guard);
            escape = escape || (WinNames && i + size == g.Length && (r == '.' || r == ' '));
            for (int j = i; j < i + size; j++)
            {
                if (escape)
                {
                    b.Append('%').Append(UpperHex[g[j] >> 4]).Append(UpperHex[g[j] & 0x0F]);
                }
                else
                {
                    b.Append((char)g[j]);
                }
            }
            i += size;
        }
        host = b.ToString();
        return CheckLength(host);
    }

    /// <summary>checkLength: the name fits NAME_MAX, in UTF-16 units on Windows.</summary>
    public Errno CheckLength(string host)
    {
        int n = host.Length;
        if (WinNames && !Ascii.IsValid(host))
        {
            n = 0;
            Span<byte> h = host.Length <= 1024 ? stackalloc byte[host.Length] : new byte[host.Length];
            for (int i = 0; i < h.Length; i++)
            {
                h[i] = (byte)host[i];
            }
            for (int i = 0; i < h.Length;)
            {
                (int r, int size) = GoText.DecodeRune(h[i..]);
                n += r >= 0x10000 ? 2 : 1;
                i += size;
            }
        }
        return n > Workspace.MaxFilenameLen ? ErrNameTooLong : Errno.NOERRNO;
    }

    /// <summary>decode: the guest name of a host name and whether it is valid.</summary>
    public static bool Decode(string host, out string guest)
    {
        if (!host.StartsWith(Workspace.CodecPrefix, StringComparison.Ordinal))
        {
            guest = host;
            return true;
        }
        string rest = host[Workspace.CodecPrefix.Length..];
        if (!rest.Contains('%'))
        {
            guest = rest;
            return ValidGuestName(rest);
        }
        var b = new StringBuilder(rest.Length);
        for (int i = 0; i < rest.Length; i++)
        {
            if (rest[i] != '%')
            {
                b.Append(rest[i]);
                continue;
            }
            if (i + 2 >= rest.Length || !HexValue(rest[i + 1], out int hi) || !HexValue(rest[i + 2], out int lo))
            {
                guest = "";
                return false;
            }
            b.Append((char)((hi << 4) | lo));
            i += 2;
        }
        guest = b.ToString();
        return ValidGuestName(guest);
    }

    /// <summary>canonicalGuest: the guest name of a host name that is one of its encodings.</summary>
    public bool CanonicalGuest(string host, out string guest)
    {
        if (!Decode(host, out guest))
        {
            guest = "";
            return false;
        }
        if (!host.StartsWith(Workspace.CodecPrefix, StringComparison.Ordinal))
        {
            return true;
        }
        for (int level = 0; level <= MaxLevel(); level++)
        {
            if (Encode(guest, level, out string form) == Errno.NOERRNO && form == host)
            {
                return true;
            }
        }
        return false;
    }

    private static bool HexValue(char c, out int v)
    {
        v = c is >= '0' and <= '9' ? c - '0' : c is >= 'A' and <= 'F' ? c - 'A' + 10 : -1;
        return v >= 0;
    }

    /// <summary>hasCase: the rune has a case partner.</summary>
    public static bool HasCase(int r) =>
        r < 0x80 ? r is >= 'a' and <= 'z' or >= 'A' and <= 'Z' : FoldTable.SimpleFold(r) != r;

    /// <summary>isFoldRepresentative: the rune is the form that a case-insensitive volume keeps.</summary>
    public static bool IsFoldRepresentative(int r)
    {
        if (r < 0x80)
        {
            return r < 'A' || r > 'Z';
        }
        int next = FoldTable.SimpleFold(r);
        if (next == r)
        {
            return true;
        }
        if (!FoldTable.IsLower(r))
        {
            return false;
        }
        for (int o = next; o != r; o = FoldTable.SimpleFold(o))
        {
            if (FoldTable.IsLower(o) && o < r)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>foldKey: the key under which a case-insensitive volume matches names.</summary>
    public static string FoldKey(string name, bool normalize)
    {
        byte[] n = B(name);
        if (normalize && !IsAscii(n))
        {
            n = FoldTable.Nfc(n);
        }
        if (IsAscii(n))
        {
            bool lower = false;
            foreach (byte c in n)
            {
                if (c is >= (byte)'a' and <= (byte)'z')
                {
                    lower = true;
                    break;
                }
            }
            if (!lower)
            {
                return S(n);
            }
        }
        var output = new List<byte>(n.Length);
        Span<byte> enc = stackalloc byte[4];
        for (int i = 0; i < n.Length;)
        {
            (int r, int size) = GoText.DecodeRune(n.AsSpan(i));
            i += size;
            int m = r;
            if (r < 0x80)
            {
                if (r is >= 'a' and <= 'z')
                {
                    m = r - 'a' + 'A';
                }
            }
            else
            {
                for (int o = FoldTable.SimpleFold(r); o != r; o = FoldTable.SimpleFold(o))
                {
                    if (o < m)
                    {
                        m = o;
                    }
                }
            }
            int w = new Rune(m).EncodeToUtf8(enc);
            output.AddRange(enc[..w]);
        }
        return S([.. output]);
    }

    private static bool IsAscii(ReadOnlySpan<byte> s) => !s.ContainsAnyInRange((byte)0x80, (byte)0xFF);

    /// <summary>isReservedDeviceName: a Windows device name, with or without an extension.</summary>
    public static bool IsReservedDeviceName(string name)
    {
        int dot = name.IndexOf('.');
        ReadOnlySpan<char> stem = (dot < 0 ? name.AsSpan() : name.AsSpan(0, dot)).TrimEnd(' ');
        if (stem.Length < 3 || stem.Length > 7)
        {
            return false;
        }
        foreach (string device in (ReadOnlySpan<string>)["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"])
        {
            if (stem.Equals(device, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        if (!stem[..3].Equals("COM", StringComparison.OrdinalIgnoreCase) && !stem[..3].Equals("LPT", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }
        Span<byte> tail = stackalloc byte[4];
        if (stem.Length - 3 > tail.Length)
        {
            return false;
        }
        tail = tail[..(stem.Length - 3)];
        for (int i = 0; i < tail.Length; i++)
        {
            tail[i] = (byte)stem[3 + i];
        }
        (int r, int size) = GoText.DecodeRune(tail);
        if (size == 0 || size != tail.Length)
        {
            return false;
        }
        return r is >= '0' and <= '9' or 0xB9 or 0xB2 or 0xB3;
    }
}

/// <summary>The host shell files that guest listings hide (Go: clutterRules).</summary>
internal readonly record struct ClutterRules(bool DsStore, bool AppleDouble, bool ThumbsDB)
{
    public const long AppleDoubleMaxSize = 64 << 10;

    /// <summary>The first bytes of an AppleDouble file.</summary>
    public static ReadOnlySpan<byte> AppleDoubleMagic => [0x00, 0x05, 0x16, 0x07];

    /// <summary>clutterRulesFor: macOS hides .DS_Store and AppleDouble files; Windows hides Thumbs.db.</summary>
    public static ClutterRules For(string goos) => goos switch
    {
        "darwin" => new ClutterRules(true, true, false),
        "windows" => new ClutterRules(false, false, true),
        _ => default,
    };

    /// <summary>candidate: the name can be clutter.</summary>
    public bool Candidate(string leaf) =>
        (DsStore && leaf == ".DS_Store") ||
        (ThumbsDB && string.Equals(leaf, "Thumbs.db", StringComparison.OrdinalIgnoreCase)) ||
        (AppleDouble && leaf.Length > 2 && leaf.StartsWith("._", StringComparison.Ordinal));

    /// <summary>needsContent: the decision needs the first bytes of the file.</summary>
    public bool NeedsContent(string leaf) => AppleDouble && leaf.StartsWith("._", StringComparison.Ordinal);
}
