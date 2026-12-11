// Text helpers shared by cgroup2fs and cgroupfs: Go strings and strconv
// calls over control file data.

using System.Buffers;
using System.Globalization;
using System.Text;
using Gvx.Errors;
using Gvx.Usermem;

namespace Gvx.Sentry.Fsimpl.Cgroup2fs;

internal static class CgText
{
    /// <summary>Appends s as UTF-8.</summary>
    public static void W(ArrayBufferWriter<byte> buf, string s)
    {
        int n = Encoding.UTF8.GetMaxByteCount(s.Length);
        int w = Encoding.UTF8.GetBytes(s, buf.GetSpan(n));
        buf.Advance(w);
    }

    /// <summary>Appends UTF-8 bytes.</summary>
    public static void W(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> s)
    {
        s.CopyTo(buf.GetSpan(s.Length));
        buf.Advance(s.Length);
    }

    /// <summary>Appends key, a space, v in decimal, and a newline, without allocating.</summary>
    public static void WKV(ArrayBufferWriter<byte> buf, ReadOnlySpan<byte> key, long v)
    {
        Span<byte> span = buf.GetSpan(key.Length + 22);
        key.CopyTo(span);
        span[key.Length] = (byte)' ';
        v.TryFormat(span[(key.Length + 1)..], out int n, default, CultureInfo.InvariantCulture);
        span[key.Length + 1 + n] = (byte)'\n';
        buf.Advance(key.Length + n + 2);
    }

    /// <summary>Appends v in decimal.</summary>
    public static void W(ArrayBufferWriter<byte> buf, long v) => W(buf, v.ToString(CultureInfo.InvariantCulture));

    /// <summary>Appends v in decimal.</summary>
    public static void W(ArrayBufferWriter<byte> buf, ulong v) => W(buf, v.ToString(CultureInfo.InvariantCulture));

    /// <summary>Copies all of src into a new array (Go: make([]byte, src.NumBytes()); src.CopyIn).</summary>
    public static Errno CopyAll(IContext ctx, IOSequence src, out byte[] data, out int n)
    {
        data = new byte[src.NumBytes];
        return src.CopyIn(ctx, data, out n);
    }

    /// <summary>Go string(b): the bytes as UTF-8 text.</summary>
    public static string Str(ReadOnlySpan<byte> b) => Encoding.UTF8.GetString(b);

    /// <summary>Go strings.TrimSpace(string(b)).</summary>
    public static string Trim(ReadOnlySpan<byte> b) => GoText.TrimSpace(Str(b));

    /// <summary>Go strconv.ParseInt(s, 10, bitSize).</summary>
    public static bool ParseInt(string s, int bitSize, out long v) =>
        GoText.TryParseInt(Encoding.UTF8.GetBytes(s), 10, out v, bitSize);

    /// <summary>Go strconv.ParseUint(s, 10, bitSize).</summary>
    public static bool ParseUint(string s, int bitSize, out ulong v) =>
        GoText.TryParseUint(Encoding.UTF8.GetBytes(s), 10, out v, bitSize);

    /// <summary>Whether ParseUint failed with a range error (Go: errors.Is(err, strconv.ErrRange)).</summary>
    public static bool ParseUintRange(string s, int bitSize, out ulong v, out bool rangeErr)
    {
        bool ok = GoText.TryParseUint(Encoding.UTF8.GetBytes(s), 10, bitSize, out v, out string? err);
        rangeErr = !ok && err is not null && err.EndsWith("value out of range", StringComparison.Ordinal);
        return ok;
    }

    /// <summary>Go strconv.Atoi(s).</summary>
    public static bool Atoi(string s, out long v) => ParseInt(s, 64, out v);

    /// <summary>Go strings.Fields(s).</summary>
    public static string[] Fields(string s) =>
        s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
}
