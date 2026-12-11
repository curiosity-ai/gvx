// strconv.Unquote and strconv.UnquoteChar (strconv/quote.go) over .NET
// strings. Go strings are bytes; here the result is the UTF-8 decoding of the
// bytes Go would produce, so \xNN escapes that do not form valid UTF-8 become
// U+FFFD.

using System.Text;

namespace Gvx;

public static partial class GoText
{
    /// <summary>strconv.ErrSyntax text.</summary>
    public const string ErrSyntaxText = "invalid syntax";

    /// <summary>
    /// strconv.UnquoteChar: decodes the first character or escape of s inside
    /// a literal quoted by quote. Returns false on a syntax error.
    /// </summary>
    public static bool TryUnquoteChar(string s, char quote, out int value, out bool multibyte, out string tail)
    {
        value = 0;
        multibyte = false;
        tail = "";
        if (s.Length == 0)
        {
            return false;
        }
        char c = s[0];
        if (c == quote && (quote == '\'' || quote == '"'))
        {
            return false;
        }
        if (c >= 0x80)
        {
            Rune.DecodeFromUtf16(s, out Rune r, out int size);
            value = r.Value;
            multibyte = true;
            tail = s[size..];
            return true;
        }
        if (c != '\\')
        {
            value = c;
            tail = s[1..];
            return true;
        }
        if (s.Length <= 1)
        {
            return false;
        }
        char e = s[1];
        s = s[2..];
        switch (e)
        {
            case 'a': value = 7; break;
            case 'b': value = 8; break;
            case 'f': value = 12; break;
            case 'n': value = 10; break;
            case 'r': value = 13; break;
            case 't': value = 9; break;
            case 'v': value = 11; break;
            case 'x':
            case 'u':
            case 'U':
            {
                int n = e == 'x' ? 2 : e == 'u' ? 4 : 8;
                if (s.Length < n)
                {
                    return false;
                }
                int v = 0;
                for (int j = 0; j < n; j++)
                {
                    int x = HexVal(s[j]);
                    if (x < 0)
                    {
                        return false;
                    }
                    v = (v << 4) | x;
                }
                s = s[n..];
                if (e == 'x')
                {
                    value = v;
                    break;
                }
                if (!IsValidRune(v))
                {
                    return false;
                }
                value = v;
                multibyte = true;
                break;
            }
            case >= '0' and <= '7':
            {
                int v = e - '0';
                if (s.Length < 2)
                {
                    return false;
                }
                for (int j = 0; j < 2; j++)
                {
                    int x = s[j] - '0';
                    if (x < 0 || x > 7)
                    {
                        return false;
                    }
                    v = (v << 3) | x;
                }
                s = s[2..];
                if (v > 255)
                {
                    return false;
                }
                value = v;
                break;
            }
            case '\\':
                value = '\\';
                break;
            case '\'':
            case '"':
                if (e != quote)
                {
                    return false;
                }
                value = e;
                break;
            default:
                return false;
        }
        tail = s;
        return true;
    }

    /// <summary>strconv.Unquote of a "", '', or `` literal. Returns false on a syntax error.</summary>
    public static bool TryUnquote(string s, out string result)
    {
        result = "";
        if (s.Length < 2)
        {
            return false;
        }
        char quote = s[0];
        if (quote != s[^1])
        {
            return false;
        }
        string body = s[1..^1];
        if (quote == '`')
        {
            if (body.Contains('`'))
            {
                return false;
            }
            result = body.Contains('\r') ? body.Replace("\r", "", StringComparison.Ordinal) : body;
            return true;
        }
        if (quote != '"' && quote != '\'')
        {
            return false;
        }
        if (body.Contains('\n'))
        {
            return false;
        }
        if (!body.Contains('\\') && !body.Contains(quote))
        {
            if (quote == '"')
            {
                result = body;
                return true;
            }
            if (body.Length > 0)
            {
                Rune.DecodeFromUtf16(body, out _, out int size);
                if (size == body.Length)
                {
                    result = body;
                    return true;
                }
            }
            return false;
        }
        var bytes = new List<byte>(body.Length);
        Span<byte> enc = stackalloc byte[4];
        string rest = body;
        while (rest.Length > 0)
        {
            if (!TryUnquoteChar(rest, quote, out int v, out bool mb, out string tail))
            {
                return false;
            }
            rest = tail;
            if (v < 0x80 || !mb)
            {
                bytes.Add((byte)v);
            }
            else
            {
                int n = new Rune(v).EncodeToUtf8(enc);
                for (int i = 0; i < n; i++)
                {
                    bytes.Add(enc[i]);
                }
            }
            if (quote == '\'' && rest.Length != 0)
            {
                return false;
            }
        }
        if (quote == '\'' && bytes.Count == 0)
        {
            return false;
        }
        result = Encoding.UTF8.GetString(bytes.ToArray());
        return true;
    }

    private static int HexVal(char c) => c switch
    {
        >= '0' and <= '9' => c - '0',
        >= 'a' and <= 'f' => c - 'a' + 10,
        >= 'A' and <= 'F' => c - 'A' + 10,
        _ => -1,
    };

    private static bool IsValidRune(int r) => r is >= 0 and < 0xD800 or > 0xDFFF and <= 0x10FFFF;
}
