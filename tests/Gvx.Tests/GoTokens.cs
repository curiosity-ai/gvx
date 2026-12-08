using System.Globalization;
using System.Text;

namespace Gvx.Tests;

/// <summary>Splits golden lines that mix bare words and Go %q strings.</summary>
internal static class GoTokens
{
    /// <summary>Splits on spaces; a token that starts with a quote runs to its closing quote and is unquoted.</summary>
    public static List<string> Split(string line)
    {
        var tokens = new List<string>();
        int i = 0;
        while (i < line.Length)
        {
            if (line[i] == ' ')
            {
                i++;
                continue;
            }
            if (line[i] == '"')
            {
                int j = i + 1;
                while (line[j] != '"')
                {
                    j += line[j] == '\\' ? 2 : 1;
                }
                tokens.Add(Unquote(line[i..(j + 1)]));
                i = j + 1;
                continue;
            }
            int k = line.IndexOf(' ', i);
            if (k < 0)
            {
                k = line.Length;
            }
            tokens.Add(line[i..k]);
            i = k;
        }
        return tokens;
    }

    /// <summary>Go strconv.Unquote of a double-quoted string; \x bytes are decoded as UTF-8.</summary>
    public static string Unquote(string q)
    {
        var bytes = new List<byte>();
        for (int i = 1; i < q.Length - 1; i++)
        {
            char c = q[i];
            if (c != '\\')
            {
                int n = char.IsSurrogate(c) ? 2 : 1;
                bytes.AddRange(Encoding.UTF8.GetBytes(q.Substring(i, n)));
                i += n - 1;
                continue;
            }
            char e = q[++i];
            switch (e)
            {
                case 'a': bytes.Add(7); break;
                case 'b': bytes.Add(8); break;
                case 'f': bytes.Add(12); break;
                case 'n': bytes.Add(10); break;
                case 'r': bytes.Add(13); break;
                case 't': bytes.Add(9); break;
                case 'v': bytes.Add(11); break;
                case 'x':
                    bytes.Add(byte.Parse(q.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 2;
                    break;
                case 'u':
                case 'U':
                {
                    int len = e == 'u' ? 4 : 8;
                    int r = int.Parse(q.AsSpan(i + 1, len), NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    bytes.AddRange(Encoding.UTF8.GetBytes(char.ConvertFromUtf32(r)));
                    i += len;
                    break;
                }
                default:
                    bytes.Add((byte)e);
                    break;
            }
        }
        return Encoding.UTF8.GetString(bytes.ToArray());
    }
}
