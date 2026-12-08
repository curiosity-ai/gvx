// Formatting helpers for procfs and sysfs. Go writes file contents with
// fmt.Fprintf into a bytes.Buffer; these helpers append the same ASCII text to
// an ArrayBufferWriter without allocating, for the hot files.

using System.Buffers;
using System.Text;

namespace Gvx.Sentry.Fsimpl.Proc;

/// <summary>Allocation-free text output for generated files.</summary>
public static class ProcText
{
    /// <summary>Appends bytes.</summary>
    public static void Write(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> s) => buf.Write(s);

    /// <summary>Appends one byte.</summary>
    public static void WriteByte(ArrayBufferWriter<byte> buf, byte b)
    {
        buf.GetSpan(1)[0] = b;
        buf.Advance(1);
    }

    /// <summary>Appends s, which may hold any UTF-16 text, as UTF-8.</summary>
    public static void WriteString(ArrayBufferWriter<byte> buf, string s)
    {
        int n = Encoding.UTF8.GetMaxByteCount(s.Length);
        int w = Encoding.UTF8.GetBytes(s, buf.GetSpan(n));
        buf.Advance(w);
    }

    /// <summary>Appends a StringBuilder's text as UTF-8.</summary>
    public static void WriteBuilder(ArrayBufferWriter<byte> buf, StringBuilder sb)
    {
        foreach (ReadOnlyMemory<char> chunk in sb.GetChunks())
        {
            int n = Encoding.UTF8.GetMaxByteCount(chunk.Length);
            int w = Encoding.UTF8.GetBytes(chunk.Span, buf.GetSpan(n));
            buf.Advance(w);
        }
    }

    /// <summary>Appends v in decimal (Go %d).</summary>
    public static void WriteInt(ArrayBufferWriter<byte> buf, long v)
    {
        Span<byte> span = buf.GetSpan(20);
        v.TryFormat(span, out int w, default, System.Globalization.CultureInfo.InvariantCulture);
        buf.Advance(w);
    }

    /// <summary>Appends v in decimal (Go %d).</summary>
    public static void WriteUint(ArrayBufferWriter<byte> buf, ulong v)
    {
        Span<byte> span = buf.GetSpan(20);
        v.TryFormat(span, out int w, default, System.Globalization.CultureInfo.InvariantCulture);
        buf.Advance(w);
    }

    /// <summary>Appends v in decimal, padded with spaces to width (Go %*d, or %-*d when left).</summary>
    public static void WriteIntPadded(ArrayBufferWriter<byte> buf, long v, int width, bool left = false)
    {
        Span<byte> tmp = stackalloc byte[20];
        v.TryFormat(tmp, out int w, default, System.Globalization.CultureInfo.InvariantCulture);
        Pad(buf, tmp[..w], width, left);
    }

    /// <summary>Appends v in decimal, padded with spaces to width (Go %*d, or %-*d when left).</summary>
    public static void WriteUintPadded(ArrayBufferWriter<byte> buf, ulong v, int width, bool left = false)
    {
        Span<byte> tmp = stackalloc byte[20];
        v.TryFormat(tmp, out int w, default, System.Globalization.CultureInfo.InvariantCulture);
        Pad(buf, tmp[..w], width, left);
    }

    /// <summary>Appends s padded with spaces to width (Go %*s, or %-*s when left).</summary>
    public static void WritePadded(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> s, int width, bool left = false) => Pad(buf, s, width, left);

    private static void Pad(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> s, int width, bool left)
    {
        int pad = Math.Max(width - s.Length, 0);
        Span<byte> span = buf.GetSpan(s.Length + pad);
        if (left)
        {
            s.CopyTo(span);
            span.Slice(s.Length, pad).Fill((byte)' ');
        }
        else
        {
            span[..pad].Fill((byte)' ');
            s.CopyTo(span[pad..]);
        }
        buf.Advance(s.Length + pad);
    }

    /// <summary>Appends v in hexadecimal, zero-padded to width (Go %0*x or %0*X).</summary>
    public static void WriteHex(ArrayBufferWriter<byte> buf, ulong v, int width, bool upper = false)
    {
        Span<byte> tmp = stackalloc byte[16];
        int n = 0;
        do
        {
            int d = (int)(v & 0xf);
            tmp[15 - n] = (byte)(d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10);
            v >>= 4;
            n++;
        }
        while (v != 0);
        int pad = Math.Max(width - n, 0);
        Span<byte> span = buf.GetSpan(n + pad);
        span[..pad].Fill((byte)'0');
        tmp[(16 - n)..].CopyTo(span[pad..]);
        buf.Advance(n + pad);
    }
}
