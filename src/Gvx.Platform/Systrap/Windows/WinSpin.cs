// Port of pkg/sentry/platform/systrap/spin_windows.go and the fast path mode
// of fastpath_windows.go: the spin windows of the handoff in ticks of the
// cycle counter, their GVX_SYSTRAP_SPIN_US override, and GVX_SYSTRAP_FASTPATH.

using System.Diagnostics;
using Gvx.Interop;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The spin and yield windows in ticks of the cycle counter (Go: spinWindows).</summary>
public readonly record struct SpinWindows(ulong Stub, ulong Sentry, ulong Yield);

/// <summary>The fast path setting of GVX_SYSTRAP_FASTPATH (Go: fastPathSetting).</summary>
public enum FastPathSetting : long
{
    Auto,
    Required,
    Off,
}

/// <summary>The spin windows of the Windows engine (Go: spin_windows.go).</summary>
public static class WinSpinWindows
{
    public const long DefaultStubSpinNs = 64_000;
    public const long DefaultSentrySpinNs = 8_000;
    public const long DefaultYieldIntervalNs = 1_000_000;

    /// <summary>Sets both windows in microseconds, as "stub,sentry".</summary>
    public const string SpinEnv = "GVX_SYSTRAP_SPIN_US";

    /// <summary>Parses "stub,sentry" in microseconds (Go: parseSpinEnv).</summary>
    public static bool ParseSpinEnv(string v, out double stubUs, out double sentryUs, out string? err)
    {
        stubUs = sentryUs = 0;
        string[] parts = v.Split(',');
        if (parts.Length != 2)
        {
            err = $"{SpinEnv}={GoText.Quote(v)} is not \"stub,sentry\" in microseconds";
            return false;
        }
        Span<double> outv = stackalloc double[2];
        for (int i = 0; i < 2; i++)
        {
            bool ok = GoText.TryParseFloat(parts[i].Trim(), out outv[i], out _);
            if (!ok || outv[i] < 0)
            {
                err = $"{SpinEnv}={GoText.Quote(v)}: {GoText.Quote(parts[i])} is not a non-negative number";
                return false;
            }
        }
        stubUs = outv[0];
        sentryUs = outv[1];
        err = null;
        return true;
    }

    /// <summary>
    /// Converts the spin and yield windows into ticks for a host with numCPU
    /// CPUs and the environment value env (Go: newSpinWindowsForCPUs). One CPU
    /// gets no spin window unless the environment sets one.
    /// </summary>
    public static bool NewForCPUs(double perUs, long numCPU, string? env, out SpinWindows w, out string? err)
    {
        double stubUs = 0, sentryUs = 0;
        w = default;
        if (!string.IsNullOrEmpty(env))
        {
            if (!ParseSpinEnv(env, out stubUs, out sentryUs, out err))
            {
                return false;
            }
        }
        else if (numCPU >= 2)
        {
            stubUs = (double)DefaultStubSpinNs / 1000;
            sentryUs = (double)DefaultSentrySpinNs / 1000;
        }
        ulong yieldTicks = 0;
        if (perUs > 0)
        {
            yieldTicks = Math.Max(GoFloatToUint64((double)DefaultYieldIntervalNs / 1000 * perUs), 1);
        }
        w = new SpinWindows(GoFloatToUint64(stubUs * perUs), GoFloatToUint64(sentryUs * perUs), yieldTicks);
        err = null;
        return true;
    }

    /// <summary>The windows for this host from GVX_SYSTRAP_SPIN_US (Go: newSpinWindows).</summary>
    public static bool New(double perUs, out SpinWindows w, out string? err) =>
        NewForCPUs(perUs, Environment.ProcessorCount, Environment.GetEnvironmentVariable(SpinEnv), out w, out err);

    // Go's uint64(f) for the non-negative values here.
    private static ulong GoFloatToUint64(double f) => f >= 18446744073709551616.0 ? 0x8000000000000000 : (ulong)f;

    private static readonly Lazy<double> s_ticksPerUs = new(Calibrate);

    /// <summary>
    /// The ticks of the cycle counter in one microsecond, from the median of
    /// three one-millisecond samples against the performance counter (Go: spinTicksPerUs).
    /// </summary>
    public static double TicksPerUs => s_ticksPerUs.Value;

    private static double Calibrate()
    {
        double freq = Stopwatch.Frequency;
        long window = (long)(freq / 1000);
        Span<double> rates = stackalloc double[3];
        for (int i = 0; i < 3; i++)
        {
            long q0 = Stopwatch.GetTimestamp();
            ulong c0 = Now();
            long q1;
            for (q1 = Stopwatch.GetTimestamp(); q1 - q0 < window; q1 = Stopwatch.GetTimestamp())
            {
            }
            ulong c1 = Now();
            double us = (q1 - q0) * 1e6 / freq;
            rates[i] = (c1 - c0) / us;
        }
        rates.Sort();
        return rates[1];
    }

    /// <summary>Reads the counter that the stub and the Sentry window use (Go: spinNow).</summary>
    public static ulong Now() =>
        OperatingSystem.IsWindows() && CycleCounter.Available ? CycleCounter.Read() : (ulong)Stopwatch.GetTimestamp();

    /// <summary>Parses GVX_SYSTRAP_FASTPATH (Go: parseFastPathMode).</summary>
    public static FastPathSetting ParseFastPathMode(string? v) => v switch
    {
        "1" => FastPathSetting.Required,
        "0" => FastPathSetting.Off,
        _ => FastPathSetting.Auto,
    };
}
