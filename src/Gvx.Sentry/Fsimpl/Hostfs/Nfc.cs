// Port of the NFC transform of golang.org/x/text/unicode/norm, as the hostfs
// name codec (pkg/sentry/fsimpl/hostfs codec.go) uses it. The solution runs in
// invariant globalization mode, where string.Normalize does nothing, so the
// tables come from Go (FoldTable.g.cs, oracle/hostfsfoldgen.go).

namespace Gvx.Sentry.Fsimpl.Hostfs;

internal static partial class FoldTable
{
    private const int SBase = 0xAC00, LBase = 0x1100, VBase = 0x1161, TBase = 0x11A7;
    private const int LCount = 19, VCount = 21, TCount = 28, NCount = VCount * TCount, SCount = LCount * NCount;

    // Go's norm inserts U+034F after this many non-starters (stream-safe text format).
    private const int MaxNonStarters = 30;

    private static readonly Dictionary<int, byte> s_ccc = BuildCcc();
    private static readonly Dictionary<int, (int Start, int Len)> s_decomp = BuildDecomp();
    private static readonly Dictionary<long, int> s_compose = BuildCompose();

    private static Dictionary<int, byte> BuildCcc()
    {
        ReadOnlySpan<int> t = Ccc;
        var m = new Dictionary<int, byte>(t.Length / 2);
        for (int i = 0; i < t.Length; i += 2)
        {
            m[t[i]] = (byte)t[i + 1];
        }
        return m;
    }

    private static Dictionary<int, (int, int)> BuildDecomp()
    {
        ReadOnlySpan<int> t = Decomp;
        var m = new Dictionary<int, (int, int)>();
        for (int i = 0; i < t.Length; i += 2 + t[i + 1])
        {
            m[t[i]] = (i + 2, t[i + 1]);
        }
        return m;
    }

    private static Dictionary<long, int> BuildCompose()
    {
        ReadOnlySpan<int> t = Compose;
        var m = new Dictionary<long, int>(t.Length / 3);
        for (int i = 0; i < t.Length; i += 3)
        {
            m[((long)t[i] << 32) | (uint)t[i + 1]] = t[i + 2];
        }
        return m;
    }

    /// <summary>The canonical combining class of a rune; invalid bytes (negative values) are starters.</summary>
    public static int CombiningClass(int r) => r >= 0 && s_ccc.TryGetValue(r, out byte c) ? c : 0;

    /// <summary>norm.NFC.Bytes over UTF-8. Invalid bytes pass through and block composition.</summary>
    public static byte[] Nfc(ReadOnlySpan<byte> s)
    {
        // Decode to runes; an invalid byte b becomes -1 - b.
        var runes = new List<int>(s.Length);
        int nonStarters = 0;
        for (int i = 0; i < s.Length;)
        {
            (int r, int size) = GoText.DecodeRune(s[i..]);
            if (r == GoText.RuneError && size == 1)
            {
                runes.Add(-1 - s[i]);
                nonStarters = 0;
                i++;
                continue;
            }
            i += size;
            int before = runes.Count;
            Decompose(r, runes);
            for (int j = before; j < runes.Count; j++)
            {
                if (CombiningClass(runes[j]) == 0)
                {
                    nonStarters = 0;
                }
                else if (++nonStarters > MaxNonStarters)
                {
                    runes.Insert(j, 0x034F);
                    nonStarters = 0;
                }
            }
        }
        Reorder(runes);
        ComposeAll(runes);
        var output = new List<byte>(s.Length);
        Span<byte> enc = stackalloc byte[4];
        foreach (int r in runes)
        {
            if (r < 0)
            {
                output.Add((byte)(-1 - r));
                continue;
            }
            int w = new System.Text.Rune(r).EncodeToUtf8(enc);
            for (int k = 0; k < w; k++)
            {
                output.Add(enc[k]);
            }
        }
        return [.. output];
    }

    private static void Decompose(int r, List<int> output)
    {
        int si = r - SBase;
        if (si >= 0 && si < SCount)
        {
            output.Add(LBase + (si / NCount));
            output.Add(VBase + (si % NCount / TCount));
            if (si % TCount != 0)
            {
                output.Add(TBase + (si % TCount));
            }
            return;
        }
        if (s_decomp.TryGetValue(r, out var d))
        {
            ReadOnlySpan<int> t = Decomp;
            for (int k = 0; k < d.Len; k++)
            {
                output.Add(t[d.Start + k]);
            }
            return;
        }
        output.Add(r);
    }

    // Reorder sorts each run of non-starters by class, keeping equal classes in order.
    private static void Reorder(List<int> runes)
    {
        for (int i = 1; i < runes.Count; i++)
        {
            int c = CombiningClass(runes[i]);
            if (c == 0)
            {
                continue;
            }
            for (int j = i; j > 0; j--)
            {
                int p = CombiningClass(runes[j - 1]);
                if (p == 0 || p <= c)
                {
                    break;
                }
                (runes[j - 1], runes[j]) = (runes[j], runes[j - 1]);
            }
        }
    }

    private static bool TryCompose(int a, int b, out int c)
    {
        int li = a - LBase, vi = b - VBase;
        if (li >= 0 && li < LCount && vi >= 0 && vi < VCount)
        {
            c = SBase + (((li * VCount) + vi) * TCount);
            return true;
        }
        int si = a - SBase, ti = b - TBase;
        if (si >= 0 && si < SCount && si % TCount == 0 && ti > 0 && ti < TCount)
        {
            c = a + ti;
            return true;
        }
        if (a < 0 || b < 0)
        {
            c = 0;
            return false;
        }
        return s_compose.TryGetValue(((long)a << 32) | (uint)b, out c);
    }

    // ComposeAll is the canonical composition algorithm of UAX #15.
    private static void ComposeAll(List<int> runes)
    {
        if (runes.Count == 0)
        {
            return;
        }
        int starterPos = 0;
        int starter = runes[0];
        int lastClass = CombiningClass(starter);
        if (lastClass != 0 || starter < 0)
        {
            lastClass = 256;
        }
        int outPos = 1;
        for (int i = 1; i < runes.Count; i++)
        {
            int ch = runes[i];
            int cls = CombiningClass(ch);
            if (starter >= 0 && ch >= 0 && (lastClass < cls || lastClass == 0) && TryCompose(starter, ch, out int composite))
            {
                runes[starterPos] = composite;
                starter = composite;
                continue;
            }
            if (cls == 0)
            {
                starterPos = outPos;
                starter = ch;
            }
            lastClass = ch < 0 ? 256 : cls;
            runes[outPos++] = ch;
        }
        runes.RemoveRange(outPos, runes.Count - outPos);
    }
}
