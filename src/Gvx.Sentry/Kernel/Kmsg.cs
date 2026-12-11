// Port of pkg/sentry/kernel/kmsg_xplat.go: writes to /dev/kmsg and their
// rate limit. The DevkmsgMode type itself is Gvx.Sentry.Fsimpl.Proc.DevkmsgMode;
// the kernel keeps the mode as an int (DevkmsgRatelimit 0, On 1, Off 2).

using System.Globalization;
using Gvx.Errors;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// The rate limit of one /dev/kmsg descriptor: 10 writes per 5 seconds,
/// as Linux's printk_ratelimit for devkmsg (Go: LogRateLimit).
/// </summary>
public sealed class LogRateLimit
{
    private const long LogRateInterval = 5_000_000_000L;
    private const int LogRateBurst = 10;

    private readonly System.Threading.Lock _mu = new();
    private long _begin;
    private bool _started;
    private int _printed;
    private int _missed;

    /// <summary>Reports whether a write at now (nanoseconds) may be logged (Go: Allow).</summary>
    public bool Allow(long now)
    {
        lock (_mu)
        {
            if (!_started)
            {
                _started = true;
                _begin = now;
            }
            if (now - _begin > LogRateInterval)
            {
                _begin = now;
                _printed = 0;
            }
            if (_printed < LogRateBurst)
            {
                _printed++;
                return true;
            }
            _missed++;
            return false;
        }
    }

    /// <summary>The number of suppressed writes (Go: Missed).</summary>
    public int Missed()
    {
        lock (_mu)
        {
            return _missed;
        }
    }
}

public sealed partial class KernelLog
{
    internal const int DevkmsgRatelimit = 0;
    internal const int DevkmsgOn = 1;
    internal const int DevkmsgOff = 2;

    /// <summary>
    /// Logs a write to /dev/kmsg: an optional "&lt;prio&gt;" prefix selects the
    /// level and a nonzero facility (Go: WriteDevkmsg).
    /// </summary>
    public Errno WriteDevkmsg(LogRateLimit rl, ReadOnlySpan<byte> data)
    {
        if (data.Length > KernelLogConsts.KernelLogRecordMax)
        {
            return Errno.EINVAL;
        }
        switch (DevkmsgMode())
        {
            case DevkmsgOff:
                return Errno.NOERRNO;
            case DevkmsgRatelimit:
                long now = Volatile.Read(ref _now)?.Invoke() ?? 0;
                if (!rl.Allow(now))
                {
                    return Errno.NOERRNO;
                }
                break;
        }
        int facility = KernelLogConsts.LogFacilityUser, level = KernelLogConsts.LogDefaultLevel;
        ReadOnlySpan<byte> text = data;
        if (text.Length > 0 && text[0] == (byte)'<')
        {
            ReadOnlySpan<byte> rest = text[1..];
            int end = 0;
            ulong prefix = 0;
            while (end < rest.Length && rest[end] >= '0' && rest[end] <= '9')
            {
                prefix = prefix * 10 + (ulong)(rest[end] - '0');
                end++;
            }
            if (end < rest.Length && rest[end] == '>')
            {
                prefix = (uint)prefix;
                level = (int)(prefix & 7);
                int f = (int)((prefix >> 3) & 0xff);
                if (f != 0)
                {
                    facility = f;
                }
                text = rest[(end + 1)..];
            }
        }
        Emit(facility, level, text);
        return Errno.NOERRNO;
    }

    /// <summary>Logs how many writes rl suppressed, when a descriptor is released (Go: ReleaseDevkmsg).</summary>
    public void ReleaseDevkmsg(LogRateLimit rl, string comm)
    {
        int n = rl.Missed();
        if (n > 0)
        {
            Printk(KernelLogConsts.LogWarning, string.Create(CultureInfo.InvariantCulture, $"{comm}: {n} output lines suppressed due to ratelimiting"));
        }
    }
}
