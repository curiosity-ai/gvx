// Go text helpers used to reproduce error messages of the host packages:
// strconv.Quote (%q), strings.Fields, and strconv.ParseUint(s, 10, 64).

using System.Globalization;
using System.Text;

namespace Gvx.Host;

internal static class GoText
{
    /// <summary>Go's %q of a byte string.</summary>
    public static string Quote(ReadOnlySpan<byte> s)
    {
        var sb = new StringBuilder("\"");
        while (!s.IsEmpty)
        {
            var status = Rune.DecodeFromUtf8(s, out Rune r, out int n);
            if (status != System.Buffers.OperationStatus.Done)
            {
                sb.Append("\\x").Append(s[0].ToString("x2", CultureInfo.InvariantCulture));
                s = s[1..];
                continue;
            }
            s = s[n..];
            int v = r.Value;
            switch (v)
            {
                case '"': sb.Append("\\\""); continue;
                case '\\': sb.Append("\\\\"); continue;
                case '\a': sb.Append("\\a"); continue;
                case '\b': sb.Append("\\b"); continue;
                case '\f': sb.Append("\\f"); continue;
                case '\n': sb.Append("\\n"); continue;
                case '\r': sb.Append("\\r"); continue;
                case '\t': sb.Append("\\t"); continue;
                case '\v': sb.Append("\\v"); continue;
            }
            if (IsPrint(r))
            {
                sb.Append(r.ToString());
            }
            else if (v < ' ' || v == 0x7f)
            {
                sb.Append("\\x").Append(v.ToString("x2", CultureInfo.InvariantCulture));
            }
            else if (v < 0x10000)
            {
                sb.Append("\\u").Append(v.ToString("x4", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append("\\U").Append(v.ToString("x8", CultureInfo.InvariantCulture));
            }
        }
        return sb.Append('"').ToString();
    }

    // strconv.IsPrint: letters, marks, numbers, punctuation, symbols, and ASCII space.
    private static bool IsPrint(Rune r)
    {
        if (r.Value == ' ')
        {
            return true;
        }
        return Rune.GetUnicodeCategory(r) switch
        {
            UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.Surrogate or UnicodeCategory.PrivateUse
                or UnicodeCategory.OtherNotAssigned or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                or UnicodeCategory.SpaceSeparator => false,
            _ => true,
        };
    }

    /// <summary>
    /// strings.Fields: splits s around runs of Unicode white space. Writes up
    /// to fields.Length ranges and returns the total field count.
    /// </summary>
    public static int Fields(ReadOnlySpan<byte> s, Span<Range> fields)
    {
        int count = 0;
        int start = -1;
        int i = 0;
        while (i < s.Length)
        {
            var status = Rune.DecodeFromUtf8(s[i..], out Rune r, out int n);
            bool space = status == System.Buffers.OperationStatus.Done && Rune.IsWhiteSpace(r);
            if (status != System.Buffers.OperationStatus.Done)
            {
                n = 1;
            }
            if (space)
            {
                if (start >= 0)
                {
                    if (count < fields.Length)
                    {
                        fields[count] = start..i;
                    }
                    count++;
                    start = -1;
                }
            }
            else if (start < 0)
            {
                start = i;
            }
            i += n;
        }
        if (start >= 0)
        {
            if (count < fields.Length)
            {
                fields[count] = start..s.Length;
            }
            count++;
        }
        return count;
    }

    /// <summary>strconv.ParseUint(s, 10, 64) with Go's error text.</summary>
    public static bool TryParseUint(ReadOnlySpan<byte> s, out ulong v, out string? error)
    {
        v = 0;
        error = null;
        if (s.IsEmpty)
        {
            error = $"strconv.ParseUint: parsing {Quote(s)}: invalid syntax";
            return false;
        }
        foreach (byte c in s)
        {
            uint d = (uint)(c - '0');
            if (d > 9)
            {
                error = $"strconv.ParseUint: parsing {Quote(s)}: invalid syntax";
                v = 0;
                return false;
            }
            // Go returns the range error as soon as the value overflows.
            if (v > ulong.MaxValue / 10 || (v == ulong.MaxValue / 10 && d > ulong.MaxValue % 10))
            {
                error = $"strconv.ParseUint: parsing {Quote(s)}: value out of range";
                v = ulong.MaxValue;
                return false;
            }
            v = v * 10 + d;
        }
        return true;
    }
}
