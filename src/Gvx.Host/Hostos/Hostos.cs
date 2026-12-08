// Port of pkg/hostos/hostos.go.

using System.Buffers;
using System.Text;
using Gvx.Host;
using Gvx.Interop;

namespace Gvx.Hostos;

/// <summary>A semantic version of the form "%d.%d[.%d]" (Go: hostos.Version).</summary>
public readonly struct Version : IEquatable<Version>
{
    // "v" followed by a valid semver core, or null for the zero Version.
    private readonly string? _version;

    internal Version(string? version) => _version = version;

    /// <summary>Reports whether the version is at least major.minor.</summary>
    public bool AtLeast(long major, long minor) => Hostos.SemverCompareTo(_version, major, minor) >= 0;

    /// <summary>Reports whether the version is less than major.minor.</summary>
    public bool LessThan(long major, long minor) => !AtLeast(major, minor);

    /// <summary>The version without its "v" prefix, or "unknown".</summary>
    public override string ToString() => string.IsNullOrEmpty(_version) ? "unknown" : _version[1..];

    public bool Equals(Version other) => (_version ?? "") == (other._version ?? "");

    public override bool Equals(object? obj) => obj is Version v && Equals(v);

    public override int GetHashCode() => (_version ?? "").GetHashCode(StringComparison.Ordinal);

    public static bool operator ==(Version a, Version b) => a.Equals(b);

    public static bool operator !=(Version a, Version b) => !a.Equals(b);
}

/// <summary>Exception carrying a Go error message from pkg/hostos.</summary>
public sealed class HostosException(string message) : Exception(message);

/// <summary>Host OS information (Go: package hostos).</summary>
public static class Hostos
{
    private static readonly Lazy<(Version Version, string? Error)> s_kernel = new(ProbeKernel);

    /// <summary>
    /// Returns the kernel version from uname(2). The result is computed once.
    /// Throws <see cref="HostosException"/> with Go's message on failure.
    /// </summary>
    public static Version KernelVersion()
    {
        var (v, err) = s_kernel.Value;
        if (err is not null)
        {
            throw new HostosException(err);
        }
        return v;
    }

    /// <summary>Like <see cref="KernelVersion"/>, but returns the error text instead of throwing.</summary>
    public static bool TryKernelVersion(out Version version, out string? error)
    {
        (version, error) = s_kernel.Value;
        return error is null;
    }

    private static (Version, string?) ProbeKernel()
    {
        if (OperatingSystem.IsWindows())
        {
            // Go: unix.Uname returns ENOSYS on Windows.
            return (default, "function not implemented");
        }
        Span<byte> rel = stackalloc byte[256];
        int n = Posix.UnameRelease(rel);
        if (n < 0)
        {
            return (default, Errors.LinuxErr.Message(Host.HostErrno.FromHost(-n)));
        }
        return ParseRelease(rel[..n]);
    }

    /// <summary>The version extraction of KernelVersion for a given release string.</summary>
    internal static (Version Version, string? Error) ParseRelease(ReadOnlySpan<byte> release)
    {
        // Go: regexp `[0-9]+\.[0-9]+(\.[0-9]+)?`, leftmost match, then semver.IsValid.
        ReadOnlySpan<byte> m = FindVersion(release);
        string version = "v" + Encoding.Latin1.GetString(m);
        if (!IsValidCore(m))
        {
            return (default, $"invalid version found in release {GoText.Quote(release)}");
        }
        return (new Version(version), null);
    }

    private static ReadOnlySpan<byte> FindVersion(ReadOnlySpan<byte> s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            int j = Digits(s, i);
            if (j == i || j >= s.Length || s[j] != '.')
            {
                continue;
            }
            int k = Digits(s, j + 1);
            if (k == j + 1)
            {
                continue;
            }
            if (k < s.Length && s[k] == '.')
            {
                int l = Digits(s, k + 1);
                if (l > k + 1)
                {
                    k = l;
                }
            }
            return s[i..k];
        }
        return default;
    }

    private static int Digits(ReadOnlySpan<byte> s, int i)
    {
        while (i < s.Length && (uint)(s[i] - '0') <= 9)
        {
            i++;
        }
        return i;
    }

    // semver.IsValid for "v" + m, where m is empty or matched the regexp above:
    // every component must be "0" or lack a leading zero.
    private static bool IsValidCore(ReadOnlySpan<byte> m)
    {
        if (m.IsEmpty)
        {
            return false;
        }
        foreach (Range r in m.Split((byte)'.'))
        {
            ReadOnlySpan<byte> part = m[r];
            if (part.IsEmpty || (part.Length > 1 && part[0] == '0'))
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>
    /// semver.Compare(v, fmt.Sprintf("v%d.%d", major, minor)). v is null, empty,
    /// or a valid version core. A negative component makes the right side
    /// invalid, and every valid version compares above an invalid one.
    /// </summary>
    internal static int SemverCompareTo(string? v, long major, long minor)
    {
        bool vValid = !string.IsNullOrEmpty(v);
        bool wValid = major >= 0 && minor >= 0;
        if (!vValid || !wValid)
        {
            return (vValid ? 1 : 0) - (wValid ? 1 : 0);
        }
        ReadOnlySpan<char> s = v.AsSpan(1);
        Span<Range> parts = stackalloc Range[3];
        int n = s.Split(parts, '.');
        int c = CompareInt(s[parts[0]], major);
        if (c != 0)
        {
            return c;
        }
        c = CompareInt(s[parts[1]], minor);
        if (c != 0)
        {
            return c;
        }
        // "v5.4" canonicalizes to "v5.4.0"; a patch above 0 is greater.
        return n == 3 && s[parts[2]] is not "0" ? 1 : 0;
    }

    // Compares a decimal string without leading zeros against a non-negative number.
    private static int CompareInt(ReadOnlySpan<char> x, long y)
    {
        Span<char> buf = stackalloc char[20];
        y.TryFormat(buf, out int len, default, System.Globalization.CultureInfo.InvariantCulture);
        ReadOnlySpan<char> ys = buf[..len];
        if (x.Length != ys.Length)
        {
            return x.Length < ys.Length ? -1 : 1;
        }
        return Math.Sign(x.SequenceCompareTo(ys));
    }

    /// <summary>
    /// Returns "MemTotal" from /proc/meminfo in bytes. Throws
    /// <see cref="HostosException"/> with Go's message on a parse failure and
    /// IOException when the file cannot be read.
    /// </summary>
    public static ulong TotalSystemMemory()
    {
        byte[] data = File.ReadAllBytes("/proc/meminfo");
        if (!TryParseTotalSystemMemory(data, out ulong mem, out string? err))
        {
            throw new HostosException(err!);
        }
        return mem;
    }

    // bufio.Scanner refuses a line that does not fit its 64 KiB buffer.
    private const int MaxScanTokenSize = 64 * 1024;

    /// <summary>Go: parseTotalSystemMemory.</summary>
    internal static bool TryParseTotalSystemMemory(ReadOnlySpan<byte> input, out ulong mem, out string? error)
    {
        mem = 0;
        error = null;
        ReadOnlySpan<byte> rest = input;
        while (!rest.IsEmpty)
        {
            int nl = rest.IndexOf((byte)'\n');
            ReadOnlySpan<byte> line = nl < 0 ? rest : rest[..nl];
            if (line.Length >= MaxScanTokenSize)
            {
                break; // bufio.ErrTooLong ends the scan.
            }
            rest = nl < 0 ? default : rest[(nl + 1)..];
            if (!line.IsEmpty && line[^1] == '\r')
            {
                line = line[..^1];
            }
            if (!line.StartsWith("MemTotal:"u8))
            {
                continue;
            }
            ReadOnlySpan<byte> total = line["MemTotal:".Length..];
            Span<Range> fields = stackalloc Range[3];
            int nf = GoText.Fields(total, fields);
            if (nf == 0 || nf > 2)
            {
                error = $"malformed \"MemTotal\": {GoText.Quote(line)}";
                return false;
            }
            ReadOnlySpan<byte> num = total[fields[0]];
            ReadOnlySpan<byte> unit = nf == 2 ? total[fields[1]] : default;
            if (!GoText.TryParseUint(num, 10, 64, out ulong v, out error))
            {
                return false;
            }
            if (unit.IsEmpty)
            {
                // do nothing.
            }
            else if (unit.SequenceEqual("kB"u8))
            {
                ulong kb = v;
                v = kb * 1024;
                if (v < kb)
                {
                    error = $"\"MemTotal\" too large: {kb}";
                    return false;
                }
            }
            else
            {
                error = $"unknown unit {GoText.Quote(unit)}: {GoText.Quote(line)}";
                return false;
            }
            mem = v;
            return true;
        }
        error = "malformed \"/proc/meminfo\": \"MemTotal\" not found";
        return false;
    }
}
