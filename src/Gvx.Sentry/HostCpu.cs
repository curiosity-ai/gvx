// Port of pkg/sentry/hostcpu/hostcpu.go, getcpu_windows.go, and
// getcpu_darwin.go.

using System.Globalization;
using System.Runtime.Versioning;
using System.Text;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sentry;

/// <summary>Host CPU numbering (Go: package hostcpu).</summary>
public static class HostCpu
{
    private const string PossiblePath = "/sys/devices/system/cpu/possible";

    /// <summary>
    /// The host CPU running the calling thread (Go: GetCPU). The value can be
    /// stale by the time it returns, as in Go. Windows flattens processor
    /// groups (getcpu_windows.go); macOS asks pthread_cpu_number_np
    /// (getcpu_darwin.go). Throws where Go panics.
    /// </summary>
    public static uint GetCPU()
    {
        if (OperatingSystem.IsWindows())
        {
            return WindowsCurrentCPU();
        }
        if (OperatingSystem.IsMacOS())
        {
            return DarwinCurrentCPU();
        }
        return (uint)Thread.GetCurrentProcessorId();
    }

    /// <summary>Go: CurrentCPU on Windows and macOS.</summary>
    public static uint CurrentCPU() => GetCPU();

    /// <summary>
    /// The largest possible CPU number (Go: MaxPossibleCPU). Linux reads
    /// sysfs, Windows sums the processor groups, and macOS reads hw.ncpu.
    /// Throws with Go's error text on failure.
    /// </summary>
    public static uint MaxPossibleCPU()
    {
        if (OperatingSystem.IsWindows())
        {
            WindowsLayout layout = s_windowsLayout.Value;
            if (layout.Error is not null)
            {
                throw new InvalidOperationException(layout.Error);
            }
            return layout.Total - 1;
        }
        if (OperatingSystem.IsMacOS())
        {
            (uint max, string? err) = s_darwinMaxCPU.Value;
            return err is null ? max : throw new InvalidOperationException(err);
        }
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
        return GoText.ParseUint(str, 10);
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

    // ------------------------------------------------------------ Windows

    /// <summary>The processor groups (getcpu_windows.go processorLayout).</summary>
    private sealed record WindowsLayout(uint[] FirstCPU, uint[] Size, uint Total, string? Error);

    private static readonly Lazy<WindowsLayout> s_windowsLayout = new(LoadWindowsLayout);

    private static WindowsLayout LoadWindowsLayout()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WindowsLayout([], [], 0, "not Windows");
        }
        ushort groups = Win32.MaximumProcessorGroupCount(out int err);
        if (groups == 0)
        {
            return new WindowsLayout([], [], 0, "GetMaximumProcessorGroupCount: " + Win32.ErrorText((uint)err));
        }
        var first = new uint[groups];
        var size = new uint[groups];
        uint total = 0;
        for (ushort g = 0; g < groups; g++)
        {
            uint count = Win32.MaximumProcessorCount(g, out err);
            if (count == 0)
            {
                return new WindowsLayout([], [], 0, $"GetMaximumProcessorCount(group {g}): {Win32.ErrorText((uint)err)}");
            }
            first[g] = total;
            size[g] = count;
            total += count;
        }
        return new WindowsLayout(first, size, total, null);
    }

    [SupportedOSPlatform("windows")]
    private static uint WindowsCurrentCPU()
    {
        WindowsLayout layout = s_windowsLayout.Value;
        if (layout.Error is not null)
        {
            throw new InvalidOperationException("hostcpu: cannot read the current CPU: " + layout.Error);
        }
        (ushort group, byte number) = Win32.CurrentProcessorNumber();
        if (group >= layout.Size.Length || number >= layout.Size[group])
        {
            throw new InvalidOperationException(
                $"hostcpu: cannot read the current CPU: host reported a processor outside the processor groups: group={group} number={number}");
        }
        return layout.FirstCPU[group] + number;
    }

    // ------------------------------------------------------------ macOS

    private static readonly Lazy<(uint Max, string? Error)> s_darwinMaxCPU = new(LoadDarwinMaxCPU);

    private static (uint, string?) LoadDarwinMaxCPU()
    {
        if (!OperatingSystem.IsMacOS())
        {
            return (0, "not macOS");
        }
        int e = Posix.SysctlUint32("hw.ncpu", out uint n);
        if (e != 0)
        {
            return (0, "sysctl hw.ncpu: " + Gvx.Host.HostErrno.FromDarwin(-e).HostMessage());
        }
        return n == 0 ? (0, "sysctl hw.ncpu returned 0") : (n - 1, null);
    }

    [SupportedOSPlatform("macos")]
    private static uint DarwinCurrentCPU()
    {
        int rc = Posix.PthreadCpuNumber(out ulong cpu);
        if (rc != 0)
        {
            throw new InvalidOperationException("hostcpu: cannot read the current CPU: pthread_cpu_number_np: " + Gvx.Host.HostErrno.FromDarwin(rc).HostMessage());
        }
        uint max = MaxPossibleCPU();
        if (cpu > max)
        {
            throw new InvalidOperationException(
                $"hostcpu: cannot read the current CPU: host reported a CPU number above the CPU count: cpu={cpu} max={max}");
        }
        return (uint)cpu;
    }
}
