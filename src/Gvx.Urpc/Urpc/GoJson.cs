// Go encoding/json output form for urpc payloads.
//
// urpc sends whatever encoding/json produces. System.Text.Json writes the
// same structure but escapes strings and formats some floats differently.
// GoJson rewrites System.Text.Json output into Go's form: strings use Go's
// escapes (\" \\ \b \f \n \r \t, \u00xx for other controls, \u003c \u003e
// \u0026 \u2028 \u2029, raw UTF-8 otherwise, \ufffd for lone surrogates),
// and numbers with an exponent use strconv's 'f' or 'e' layout with Go's
// 1e-6 and 1e21 cutoffs. Everything else is copied.

using System.Buffers;
using System.Text.Json;

namespace Gvx.Urpc;

/// <summary>Rewrites JSON into the bytes Go's encoding/json would produce.</summary>
public static class GoJson
{
    private static readonly SearchValues<byte> s_outside = SearchValues.Create("\"E"u8);
    private static readonly SearchValues<byte> s_inString = SearchValues.Create([(byte)'"', (byte)'\\', (byte)'<', (byte)'>', (byte)'&', 0xe2]);

    private static ReadOnlySpan<byte> Hex => "0123456789abcdef"u8;

    /// <summary>
    /// Appends the Go form of src, a JSON text written by System.Text.Json
    /// (any escaping), to dst.
    /// </summary>
    public static void Transcode(ReadOnlySpan<byte> src, GoJsonBuffer dst)
    {
        int i = 0;
        while (i < src.Length)
        {
            int k = src[i..].IndexOfAny(s_outside);
            if (k < 0)
            {
                dst.Write(src[i..]);
                return;
            }
            dst.Write(src.Slice(i, k));
            i += k;
            if (src[i] == (byte)'"')
            {
                i = String(src, i, dst);
            }
            else
            {
                i = Exponent(src, i, dst);
            }
        }
    }

    /// <summary>Appends s as a Go JSON string literal.</summary>
    public static void WriteString(ReadOnlySpan<char> s, IBufferWriter<byte> dst)
    {
        Put(dst, (byte)'"');
        for (int i = 0; i < s.Length; i++)
        {
            int c = s[i];
            if (char.IsHighSurrogate((char)c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                c = char.ConvertToUtf32((char)c, s[i + 1]);
                i++;
            }
            else if (char.IsSurrogate((char)c))
            {
                c = -1;
            }
            Rune(c, dst);
        }
        Put(dst, (byte)'"');
    }

    private static void Put(IBufferWriter<byte> dst, byte b)
    {
        dst.GetSpan(1)[0] = b;
        dst.Advance(1);
    }

    // Writes rune c in Go's escaped form; c < 0 is an invalid sequence.
    private static void Rune(int c, IBufferWriter<byte> dst)
    {
        Span<byte> o = dst.GetSpan(6);
        int n;
        switch (c)
        {
            case '"': o[0] = (byte)'\\'; o[1] = (byte)'"'; n = 2; break;
            case '\\': o[0] = (byte)'\\'; o[1] = (byte)'\\'; n = 2; break;
            case '\b': o[0] = (byte)'\\'; o[1] = (byte)'b'; n = 2; break;
            case '\f': o[0] = (byte)'\\'; o[1] = (byte)'f'; n = 2; break;
            case '\n': o[0] = (byte)'\\'; o[1] = (byte)'n'; n = 2; break;
            case '\r': o[0] = (byte)'\\'; o[1] = (byte)'r'; n = 2; break;
            case '\t': o[0] = (byte)'\\'; o[1] = (byte)'t'; n = 2; break;
            default:
                if (c < 0 || c < 0x20 || c is '<' or '>' or '&' or 0x2028 or 0x2029)
                {
                    int v = c < 0 ? 0xfffd : c;
                    o[0] = (byte)'\\';
                    o[1] = (byte)'u';
                    o[2] = Hex[(v >> 12) & 0xf];
                    o[3] = Hex[(v >> 8) & 0xf];
                    o[4] = Hex[(v >> 4) & 0xf];
                    o[5] = Hex[v & 0xf];
                    n = 6;
                }
                else
                {
                    n = new System.Text.Rune(c).EncodeToUtf8(o);
                }
                break;
        }
        dst.Advance(n);
    }

    // Rewrites the string literal starting at src[i] (a quote); returns the index after it.
    private static int String(ReadOnlySpan<byte> src, int i, IBufferWriter<byte> dst)
    {
        Put(dst, (byte)'"');
        i++;
        while (true)
        {
            int k = src[i..].IndexOfAny(s_inString);
            if (k < 0)
            {
                throw new JsonException("unterminated string");
            }
            dst.Write(src.Slice(i, k));
            i += k;
            byte b = src[i];
            switch (b)
            {
                case (byte)'"':
                    Put(dst, b);
                    return i + 1;
                case (byte)'<':
                case (byte)'>':
                case (byte)'&':
                    Rune(b, dst);
                    i++;
                    break;
                case 0xe2:
                    if (i + 2 < src.Length && src[i + 1] == 0x80 && (src[i + 2] == 0xa8 || src[i + 2] == 0xa9))
                    {
                        Rune(src[i + 2] == 0xa8 ? 0x2028 : 0x2029, dst);
                        i += 3;
                    }
                    else
                    {
                        Put(dst, b);
                        i++;
                    }
                    break;
                default:
                    i = Escape(src, i, dst);
                    break;
            }
        }
    }

    // Decodes the escape at src[i] (a backslash) and writes it in Go form.
    private static int Escape(ReadOnlySpan<byte> src, int i, IBufferWriter<byte> dst)
    {
        byte e = src[i + 1];
        int c;
        switch (e)
        {
            case (byte)'b': c = '\b'; break;
            case (byte)'f': c = '\f'; break;
            case (byte)'n': c = '\n'; break;
            case (byte)'r': c = '\r'; break;
            case (byte)'t': c = '\t'; break;
            case (byte)'u':
            {
                c = Hex4(src.Slice(i + 2, 4));
                if (char.IsHighSurrogate((char)c) && i + 12 <= src.Length && src[i + 6] == '\\' && src[i + 7] == 'u')
                {
                    int lo = Hex4(src.Slice(i + 8, 4));
                    if (char.IsLowSurrogate((char)lo))
                    {
                        Rune(char.ConvertToUtf32((char)c, (char)lo), dst);
                        return i + 12;
                    }
                }
                Rune(char.IsSurrogate((char)c) ? -1 : c, dst);
                return i + 6;
            }
            default: c = e; break; // \" \\ \/
        }
        Rune(c, dst);
        return i + 2;
    }

    private static int Hex4(ReadOnlySpan<byte> h)
    {
        int v = 0;
        foreach (byte b in h)
        {
            v = (v << 4) | (b <= '9' ? b - '0' : (b | 0x20) - 'a' + 10);
        }
        return v;
    }

    // Rewrites a number whose exponent marker 'E' is at src[i]. The mantissa
    // was already copied to dst; it is re-read from src.
    private static int Exponent(ReadOnlySpan<byte> src, int i, GoJsonBuffer dst)
    {
        int start = i;
        while (start > 0 && (src[start - 1] is (byte)'-' or (byte)'.' || (uint)(src[start - 1] - '0') <= 9))
        {
            start--;
        }
        ReadOnlySpan<byte> mant = src[start..i];
        int j = i + 1;
        bool negExp = false;
        if (j < src.Length && src[j] is (byte)'+' or (byte)'-')
        {
            negExp = src[j] == '-';
            j++;
        }
        int exp = 0;
        while (j < src.Length && (uint)(src[j] - '0') <= 9)
        {
            exp = exp * 10 + (src[j] - '0');
            j++;
        }
        if (negExp)
        {
            exp = -exp;
        }
        if (mant.Length == 0)
        {
            // Not a number (an 'E' outside strings cannot occur otherwise).
            dst.Write(src.Slice(i, j - i));
            return j;
        }
        // Transcode already copied the mantissa verbatim; replace it.
        dst.Rewind(mant.Length);
        WriteGoFloat(mant, exp, dst);
        return j;
    }

    /// <summary>Writes a float given as decimal mantissa text and exponent in Go's encoding/json layout.</summary>
    private static void WriteGoFloat(ReadOnlySpan<byte> mant, int exp, IBufferWriter<byte> dst)
    {
        Span<byte> digits = stackalloc byte[32];
        int nd = 0, intDigits = -1;
        bool neg = false;
        foreach (byte b in mant)
        {
            if (b == '-')
            {
                neg = true;
            }
            else if (b == '.')
            {
                intDigits = nd;
            }
            else if (nd < digits.Length)
            {
                digits[nd++] = b;
            }
        }
        if (intDigits < 0)
        {
            intDigits = nd;
        }
        // Strip leading zeros ("0.5E-07" cannot occur, but stay safe).
        int lead = 0;
        while (lead < nd - 1 && digits[lead] == '0')
        {
            lead++;
            intDigits--;
        }
        ReadOnlySpan<byte> d = digits[lead..nd];
        while (d.Length > 1 && d[^1] == '0')
        {
            d = d[..^1];
        }
        int dp = intDigits + exp; // value = 0.d times 10^dp
        int x = dp - 1;
        Span<byte> o = dst.GetSpan(d.Length + 40);
        int n = 0;
        if (neg)
        {
            o[n++] = (byte)'-';
        }
        bool zero = d.Length == 1 && d[0] == '0';
        if (!zero && (x < -6 || x >= 21))
        {
            o[n++] = d[0];
            if (d.Length > 1)
            {
                o[n++] = (byte)'.';
                d[1..].CopyTo(o[n..]);
                n += d.Length - 1;
            }
            o[n++] = (byte)'e';
            o[n++] = x < 0 ? (byte)'-' : (byte)'+';
            int ax = Math.Abs(x);
            // Go pads to two digits, then strips the pad for negative exponents.
            if (ax < 10 && x >= 0)
            {
                o[n++] = (byte)'0';
            }
            n += WriteInt(ax, o[n..]);
        }
        else if (zero)
        {
            o[n++] = (byte)'0';
        }
        else if (dp <= 0)
        {
            o[n++] = (byte)'0';
            o[n++] = (byte)'.';
            o.Slice(n, -dp).Fill((byte)'0');
            n += -dp;
            d.CopyTo(o[n..]);
            n += d.Length;
        }
        else if (dp >= d.Length)
        {
            d.CopyTo(o[n..]);
            n += d.Length;
            o.Slice(n, dp - d.Length).Fill((byte)'0');
            n += dp - d.Length;
        }
        else
        {
            d[..dp].CopyTo(o[n..]);
            n += dp;
            o[n++] = (byte)'.';
            d[dp..].CopyTo(o[n..]);
            n += d.Length - dp;
        }
        dst.Advance(n);
    }

    private static int WriteInt(int v, Span<byte> o)
    {
        Span<byte> t = stackalloc byte[11];
        int k = t.Length;
        do
        {
            t[--k] = (byte)('0' + v % 10);
            v /= 10;
        }
        while (v > 0);
        t[k..].CopyTo(o);
        return t.Length - k;
    }

    /// <summary>
    /// Finds the end of the first complete JSON value in buf. Returns false
    /// when more input is needed. With final set, a truncated value throws
    /// <see cref="UrpcDecodeException"/> "unexpected EOF", and empty or blank
    /// input throws "EOF". Malformed JSON throws with the reader's message.
    /// </summary>
    public static bool TryFrame(ReadOnlySpan<byte> buf, bool final, out int end)
    {
        end = 0;
        if (final && buf.Trim(" \t\r\n"u8).IsEmpty)
        {
            throw new UrpcDecodeException("EOF");
        }
        var r = new Utf8JsonReader(buf, final, new JsonReaderState(new JsonReaderOptions { MaxDepth = 10000 }));
        try
        {
            if (!r.Read())
            {
                if (final)
                {
                    throw new UrpcDecodeException(buf.Trim(" \t\r\n"u8).IsEmpty ? "EOF" : "unexpected EOF");
                }
                return false;
            }
            if (!r.TrySkip())
            {
                if (final)
                {
                    throw new UrpcDecodeException("unexpected EOF");
                }
                return false;
            }
            end = (int)r.BytesConsumed;
            return true;
        }
        catch (JsonException e) when (e is not UrpcDecodeException)
        {
            if (final && r.BytesConsumed >= buf.Length)
            {
                throw new UrpcDecodeException("unexpected EOF");
            }
            throw new UrpcDecodeException(e.Message);
        }
    }
}

/// <summary>A JSON decode failure; the message is the Go error text where the port can match it.</summary>
public sealed class UrpcDecodeException(string message) : JsonException(message);

/// <summary>A growable byte buffer that GoJson can rewind. Reuse it with Clear to avoid allocation.</summary>
public sealed class GoJsonBuffer : IBufferWriter<byte>
{
    private byte[] _buf;
    private int _n;

    public GoJsonBuffer(int capacity = 256) => _buf = new byte[capacity];

    /// <summary>The bytes written so far.</summary>
    public ReadOnlySpan<byte> WrittenSpan => _buf.AsSpan(0, _n);

    /// <summary>The bytes written so far.</summary>
    public ReadOnlyMemory<byte> WrittenMemory => _buf.AsMemory(0, _n);

    /// <summary>The count of bytes written.</summary>
    public int WrittenCount => _n;

    /// <summary>Forgets everything written, keeping the storage.</summary>
    public void Clear() => _n = 0;

    /// <summary>Drops the last n bytes.</summary>
    public void Rewind(int n) => _n -= n;

    public void Advance(int count) => _n += count;

    public Memory<byte> GetMemory(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buf.AsMemory(_n);
    }

    public Span<byte> GetSpan(int sizeHint = 0)
    {
        Ensure(sizeHint);
        return _buf.AsSpan(_n);
    }

    private void Ensure(int hint)
    {
        hint = Math.Max(hint, 1);
        if (_buf.Length - _n < hint)
        {
            Array.Resize(ref _buf, Math.Max(_buf.Length * 2, _n + hint));
        }
    }
}
