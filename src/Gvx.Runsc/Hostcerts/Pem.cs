// Go's encoding/pem Decode and EncodeToMemory, and encoding/base64
// StdEncoding.Decode with its error offsets, as pkg/gvx/hostcerts uses them.

using System.Text;

namespace Gvx.Hostcerts;

/// <summary>A decoded PEM block (Go <c>pem.Block</c>).</summary>
internal sealed record PemBlock(string Type, Dictionary<string, string> Headers, byte[] Bytes);

internal static class GoPem
{
    private static ReadOnlySpan<byte> PemStart => "\n-----BEGIN "u8;

    private static ReadOnlySpan<byte> PemEnd => "\n-----END "u8;

    private static ReadOnlySpan<byte> PemEndOfLine => "-----"u8;

    private static ReadOnlySpan<byte> GetLine(ReadOnlySpan<byte> data, out ReadOnlySpan<byte> rest, out int consumed)
    {
        int i = data.IndexOf((byte)'\n');
        int j;
        if (i < 0)
        {
            i = data.Length;
            j = i;
        }
        else
        {
            j = i + 1;
            if (i > 0 && data[i - 1] == '\r')
            {
                i--;
            }
        }
        rest = data[j..];
        consumed = j;
        return data[..i].TrimEnd(" \t"u8);
    }

    /// <summary>
    /// Go pem.Decode: finds the next valid block and returns it with the rest
    /// of data, or null and data when there is none.
    /// </summary>
    public static PemBlock? Decode(ReadOnlySpan<byte> data, out ReadOnlySpan<byte> restOut)
    {
        ReadOnlySpan<byte> rest = data;
        restOut = data;
        int endTrailerIndex = 0;
        while (true)
        {
            if (endTrailerIndex < 0 || endTrailerIndex > rest.Length)
            {
                return null;
            }
            rest = rest[endTrailerIndex..];

            int endIndex = rest.IndexOf(PemEnd);
            if (endIndex < 0)
            {
                return null;
            }
            endTrailerIndex = endIndex + PemEnd.Length;
            int beginIndex = rest[..endIndex].LastIndexOf(PemStart[1..]);
            if (beginIndex < 0 || (beginIndex > 0 && rest[beginIndex - 1] != '\n'))
            {
                continue;
            }
            rest = rest[(beginIndex + PemStart.Length - 1)..];
            endIndex -= beginIndex + PemStart.Length - 1;
            endTrailerIndex -= beginIndex + PemStart.Length - 1;

            ReadOnlySpan<byte> typeLine = GetLine(rest, out rest, out int consumed);
            endIndex -= consumed;
            endTrailerIndex -= consumed;
            if (!typeLine.EndsWith(PemEndOfLine))
            {
                continue;
            }
            typeLine = typeLine[..^PemEndOfLine.Length];

            var headers = new Dictionary<string, string>(StringComparer.Ordinal);
            bool eof = false;
            while (true)
            {
                if (rest.Length == 0)
                {
                    eof = true;
                    break;
                }
                ReadOnlySpan<byte> line = GetLine(rest, out ReadOnlySpan<byte> next, out int c);
                int colon = line.IndexOf((byte)':');
                if (colon < 0)
                {
                    break;
                }
                headers[Encoding.UTF8.GetString(line[..colon].Trim(" \t\n\v\f\r"u8))] = Encoding.UTF8.GetString(line[(colon + 1)..].Trim(" \t\n\v\f\r"u8));
                rest = next;
                endIndex -= c;
                endTrailerIndex -= c;
            }
            if (eof)
            {
                return null;
            }

            if (headers.Count > 0 && endIndex < 0)
            {
                continue;
            }

            ReadOnlySpan<byte> endTrailer = rest[endTrailerIndex..];
            int endTrailerLen = typeLine.Length + PemEndOfLine.Length;
            if (endTrailer.Length < endTrailerLen)
            {
                continue;
            }

            ReadOnlySpan<byte> restOfEndLine = endTrailer[endTrailerLen..];
            endTrailer = endTrailer[..endTrailerLen];
            if (!endTrailer.StartsWith(typeLine) || !endTrailer.EndsWith(PemEndOfLine))
            {
                continue;
            }

            if (GetLine(restOfEndLine, out _, out _).Length != 0)
            {
                continue;
            }

            byte[] bytes = [];
            if (endIndex > 0)
            {
                byte[] b64 = RemoveSpacesAndTabs(rest[..endIndex]);
                if (!GoBase64.TryDecodeStd(b64, out bytes, out _))
                {
                    continue;
                }
            }

            GetLine(rest[(endIndex + PemEnd.Length - 1)..], out restOut, out _);
            return new PemBlock(Encoding.UTF8.GetString(typeLine), headers, bytes);
        }
    }

    private static byte[] RemoveSpacesAndTabs(ReadOnlySpan<byte> data)
    {
        var r = new List<byte>(data.Length);
        foreach (byte b in data)
        {
            if (b is not ((byte)' ' or (byte)'\t'))
            {
                r.Add(b);
            }
        }
        return [.. r];
    }

    /// <summary>Go pem.EncodeToMemory of a block without headers.</summary>
    public static byte[] Encode(string type, ReadOnlySpan<byte> der)
    {
        var sb = new StringBuilder();
        sb.Append("-----BEGIN ").Append(type).Append("-----\n");
        string b64 = Convert.ToBase64String(der);
        for (int i = 0; i < b64.Length; i += 64)
        {
            sb.Append(b64.AsSpan(i, Math.Min(64, b64.Length - i))).Append('\n');
        }
        sb.Append("-----END ").Append(type).Append("-----\n");
        return Encoding.ASCII.GetBytes(sb.ToString());
    }
}

internal static class GoBase64
{
    private static readonly byte[] s_decodeMap = BuildMap();

    private static byte[] BuildMap()
    {
        var m = new byte[256];
        Array.Fill(m, (byte)0xff);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < alphabet.Length; i++)
        {
            m[alphabet[i]] = (byte)i;
        }
        return m;
    }

    /// <summary>
    /// Go base64.StdEncoding.Decode: padded, ignores CR and LF, lenient
    /// trailing bits. On failure, offset is the CorruptInputError position.
    /// </summary>
    public static bool TryDecodeStd(ReadOnlySpan<byte> src, out byte[] result, out long offset)
    {
        var dst = new List<byte>(src.Length * 3 / 4);
        int si = 0;
        offset = 0;
        Span<byte> dbuf = stackalloc byte[4];
        while (si < src.Length)
        {
            dbuf.Clear();
            int dlen = 4;
            long err = -1;
            for (int j = 0; j < 4; j++)
            {
                if (src.Length == si)
                {
                    if (j == 0)
                    {
                        result = [.. dst];
                        return true;
                    }
                    // StdEncoding pads, so a short quantum is corrupt.
                    result = [.. dst];
                    offset = si - j;
                    return false;
                }
                byte input = src[si];
                si++;
                byte o = s_decodeMap[input];
                if (o != 0xff)
                {
                    dbuf[j] = o;
                    continue;
                }
                if (input is (byte)'\n' or (byte)'\r')
                {
                    j--;
                    continue;
                }
                if (input != '=')
                {
                    result = [.. dst];
                    offset = si - 1;
                    return false;
                }
                if (j is 0 or 1)
                {
                    result = [.. dst];
                    offset = si - 1;
                    return false;
                }
                if (j == 2)
                {
                    while (si < src.Length && src[si] is (byte)'\n' or (byte)'\r')
                    {
                        si++;
                    }
                    if (si == src.Length)
                    {
                        result = [.. dst];
                        offset = src.Length;
                        return false;
                    }
                    if (src[si] != '=')
                    {
                        result = [.. dst];
                        offset = si - 1;
                        return false;
                    }
                    si++;
                }
                while (si < src.Length && src[si] is (byte)'\n' or (byte)'\r')
                {
                    si++;
                }
                if (si < src.Length)
                {
                    err = si;
                }
                dlen = j;
                break;
            }
            uint val = (uint)dbuf[0] << 18 | (uint)dbuf[1] << 12 | (uint)dbuf[2] << 6 | dbuf[3];
            if (dlen >= 2)
            {
                dst.Add((byte)(val >> 16));
            }
            if (dlen >= 3)
            {
                dst.Add((byte)(val >> 8));
            }
            if (dlen >= 4)
            {
                dst.Add((byte)val);
            }
            if (err >= 0)
            {
                result = [.. dst];
                offset = err;
                return false;
            }
        }
        result = [.. dst];
        return true;
    }
}
