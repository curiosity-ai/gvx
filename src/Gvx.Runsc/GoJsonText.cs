// Go encoding/json string escaping, for JSON that must match json.Marshal
// byte for byte.

using System.Globalization;
using System.Text;

namespace Gvx.Runsc;

/// <summary>Writes JSON strings as Go's json.Marshal does.</summary>
internal static class GoJsonText
{
    private const string Hex = "0123456789abcdef";

    /// <summary>
    /// Appends the quoted JSON form of s, given as UTF-8: escapes control
    /// bytes, quote, backslash, &lt;, &gt;, &amp;, U+2028, and U+2029, and
    /// replaces each invalid UTF-8 byte with a raw U+FFFD.
    /// </summary>
    public static void Quote(StringBuilder sb, ReadOnlySpan<byte> s)
    {
        sb.Append('"');
        int i = 0;
        while (i < s.Length)
        {
            byte b = s[i];
            if (b < 0x80)
            {
                switch (b)
                {
                    case (byte)'"':
                        sb.Append("\\\"");
                        break;
                    case (byte)'\\':
                        sb.Append("\\\\");
                        break;
                    case (byte)'\n':
                        sb.Append("\\n");
                        break;
                    case (byte)'\r':
                        sb.Append("\\r");
                        break;
                    case (byte)'\t':
                        sb.Append("\\t");
                        break;
                    case (byte)'\b':
                        sb.Append("\\b");
                        break;
                    case (byte)'\f':
                        sb.Append("\\f");
                        break;
                    case (byte)'<' or (byte)'>' or (byte)'&':
                        sb.Append("\\u00").Append(Hex[b >> 4]).Append(Hex[b & 0xf]);
                        break;
                    default:
                        if (b < 0x20)
                        {
                            sb.Append("\\u00").Append(Hex[b >> 4]).Append(Hex[b & 0xf]);
                        }
                        else
                        {
                            sb.Append((char)b);
                        }
                        break;
                }
                i++;
                continue;
            }
            if (Rune.DecodeFromUtf8(s[i..], out Rune r, out int n) != System.Buffers.OperationStatus.Done)
            {
                sb.Append((char)0xfffd);
                i++;
                continue;
            }
            if (r.Value is 0x2028 or 0x2029)
            {
                sb.Append("\\u").Append(r.Value.ToString("x4", CultureInfo.InvariantCulture));
            }
            else
            {
                sb.Append(r.ToString());
            }
            i += n;
        }
        sb.Append('"');
    }

    /// <summary>Appends the JSON form of a .NET string, encoded as UTF-8.</summary>
    public static void Quote(StringBuilder sb, string s) => Quote(sb, Encoding.UTF8.GetBytes(s));
}
