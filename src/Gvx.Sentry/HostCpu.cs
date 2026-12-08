// Port of pkg/sentry/hostcpu/hostcpu.go, getcpu_windows.go, and
// getcpu_darwin.go.

using System.Globalization;
using System.Text;

namespace Gvx.Sentry;

/// <summary>Host CPU numbering (Go: package hostcpu).</summary>
public static class HostCpu
{
    private const string PossiblePath = "/sys/devices/system/cpu/possible";

    /// <summary>
    /// The host CPU running the calling thread (Go: GetCPU). The value can be
    /// stale by the time it returns, as in Go.
    /// </summary>
    public static uint GetCPU() => (uint)Thread.GetCurrentProcessorId();

    /// <summary>Go: CurrentCPU on Windows and macOS.</summary>
    public static uint CurrentCPU() => GetCPU();

    /// <summary>
    /// The largest possible CPU number (Go: MaxPossibleCPU). Linux reads
    /// sysfs; other hosts use the logical processor count.
    /// </summary>
    public static uint MaxPossibleCPU()
    {
        if (!OperatingSystem.IsLinux())
        {
            return (uint)Environment.ProcessorCount - 1;
        }
        // sysfs reports a page-sized length but returns less, so read to the end.
        byte[] data;
        using (var f = new FileStream(PossiblePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 0))
        {
            var ms = new MemoryStream();
            f.CopyTo(ms);
            data = ms.ToArray();
        }
        try
        {
            return (uint)MaxValueInLinuxBitmap(data);
        }
        catch (FormatException e)
        {
            throw new FormatException($"invalid {PossiblePath} ({GoText.Quote(data)}): {e.Message}", e);
        }
    }

    /// <summary>
    /// Parses the largest value of a Linux bitmap list such as "0-3,5-7"
    /// (Go: maxValueInLinuxBitmap). It reads the digits after the last
    /// non-digit rune, slicing bytes as Go does.
    /// </summary>
    public static ulong MaxValueInLinuxBitmap(ReadOnlySpan<byte> str)
    {
        str = TrimSpace(str);
        int idx = -1;
        for (int i = 0; i < str.Length;)
        {
            Rune.DecodeFromUtf8(str[i..], out Rune r, out int n);
            if (!Rune.IsDigit(r))
            {
                idx = i;
            }
            i += n;
        }
        if (idx != -1)
        {
            str = str[(idx + 1)..];
        }
        return ParseUint(str);
    }

    private static ReadOnlySpan<byte> TrimSpace(ReadOnlySpan<byte> s)
    {
        while (!s.IsEmpty)
        {
            Rune.DecodeFromUtf8(s, out Rune r, out int n);
            if (r == Rune.ReplacementChar || !Rune.IsWhiteSpace(r))
            {
                break;
            }
            s = s[n..];
        }
        while (!s.IsEmpty)
        {
            Rune.DecodeLastFromUtf8(s, out Rune r, out int n);
            if (r == Rune.ReplacementChar || !Rune.IsWhiteSpace(r))
            {
                break;
            }
            s = s[..^n];
        }
        return s;
    }

    /// <summary>Go: strconv.ParseUint(s, 10, 64), with its error text.</summary>
    private static ulong ParseUint(ReadOnlySpan<byte> s)
    {
        if (s.IsEmpty)
        {
            throw new FormatException($"strconv.ParseUint: parsing {GoText.Quote(s)}: invalid syntax");
        }
        ulong v = 0;
        bool overflow = false;
        foreach (byte c in s)
        {
            if (c < '0' || c > '9')
            {
                throw new FormatException($"strconv.ParseUint: parsing {GoText.Quote(s)}: invalid syntax");
            }
            ulong d = (ulong)(c - '0');
            if (v > (ulong.MaxValue - d) / 10)
            {
                overflow = true;
            }
            v = v * 10 + d;
        }
        if (overflow)
        {
            throw new FormatException($"strconv.ParseUint: parsing {GoText.Quote(s)}: value out of range");
        }
        return v;
    }

}
