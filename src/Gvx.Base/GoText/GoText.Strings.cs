// Port of the parts of Go's strings package that work on UTF-16 strings.

using System.Text;

namespace Gvx;

public static partial class GoText
{
    /// <summary>strings.TrimSpace. Every Unicode space lies in the BMP, so chars suffice.</summary>
    public static string TrimSpace(string s)
    {
        int start = 0, end = s.Length;
        while (start < end && IsSpace(s[start]))
        {
            start++;
        }
        while (end > start && IsSpace(s[end - 1]))
        {
            end--;
        }
        return s[start..end];
    }

    /// <summary>
    /// strings.EqualFold for two single runes: true when they lie in the same
    /// unicode.SimpleFold orbit. Runes whose upper-then-lower case mappings
    /// in .NET agree share an orbit, except the Turkish dotted and dotless i,
    /// which Go keeps apart. ExtraFoldKey adds the orbits that .NET's case
    /// mappings miss: CaseFolding.txt equivalences, U+017F, and letters newer
    /// than .NET's Unicode tables. A test checks the relation against every
    /// orbit of Go's tables.
    /// </summary>
    public static bool EqualFoldRune(int a, int b)
    {
        if (a == b)
        {
            return true;
        }
        if ((a | b) < 0x80)
        {
            return (uint)((a | 0x20) - 'a') < 26 && (a | 0x20) == (b | 0x20);
        }
        if (!Rune.IsValid(a) || !Rune.IsValid(b) || a is 0x130 or 0x131 || b is 0x130 or 0x131)
        {
            return false;
        }
        if (FoldKey(a) == FoldKey(b))
        {
            return true;
        }
        int ka = ExtraFoldKey(a);
        return ka >= 0 && ka == ExtraFoldKey(b);
    }

    /// <summary>The lower case of the upper case of r, which names its case orbit in .NET.</summary>
    internal static int FoldKey(int r) => Rune.ToLowerInvariant(Rune.ToUpperInvariant(new Rune(r))).Value;

    private static int ExtraFoldKey(int r) => r switch
    {
        'S' or 's' or 0x17F => 's',
        0x390 or 0x1FD3 => 0x390,
        0x3B0 or 0x1FE3 => 0x3B0,
        0xA7CE or 0xA7CF => 0xA7CE,
        0xA7D2 or 0xA7D3 => 0xA7D2,
        0xA7D4 or 0xA7D5 => 0xA7D4,
        0xFB05 or 0xFB06 => 0xFB05,
        >= 0x16EA0 and <= 0x16EB8 => r,
        >= 0x16EBB and <= 0x16ED3 => r - 0x1B,
        _ => -1,
    };

    /// <summary>
    /// strings.EqualFold on UTF-16 text. A lone surrogate decodes to U+FFFD,
    /// as it does when Go converts the text to UTF-8.
    /// </summary>
    public static bool EqualFold(ReadOnlySpan<char> s, ReadOnlySpan<char> t)
    {
        while (!s.IsEmpty && !t.IsEmpty)
        {
            Rune.DecodeFromUtf16(s, out Rune sr, out int sn);
            Rune.DecodeFromUtf16(t, out Rune tr, out int tn);
            if (!EqualFoldRune(sr.Value, tr.Value))
            {
                return false;
            }
            s = s[sn..];
            t = t[tn..];
        }
        return s.IsEmpty && t.IsEmpty;
    }

    /// <summary>unicode.IsControl: the C0 and C1 control characters.</summary>
    public static bool IsControl(int r) => r < 0x20 || (r >= 0x7F && r < 0xA0);
}
