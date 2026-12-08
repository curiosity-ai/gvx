// Port of the host clock reads of pkg/sentry/time: vdso.go, tsc_amd64.s,
// tsc_offset_unsafe.go, host_tsc.go, calibrated_clock_windows.go, and the
// syscallTSCReferenceClocks of sampler.go.
//
// .NET exposes no RDTSC. On Linux amd64 the cycle counter is the TSC, read
// through Gvx.Interop.CycleCounter, because the guest vDSO computes time from
// the TSC with the parameters calibrated here. Elsewhere it is the Stopwatch
// timestamp. The reference clocks are the managed realtime and monotonic
// clocks. See docs/port/divergences.md.

using System.Diagnostics;
using AtomicInt64 = Gvx.AtomicBitops.Int64;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sentry.Time;

/// <summary>The host's cycle counter and clocks (Go Rdtsc and vdsoClockGettime).</summary>
internal interface IHostClocks
{
    /// <summary>Reads the raw host cycle counter (Go Rdtsc).</summary>
    long Rdtsc();

    /// <summary>Reads clock c in nanoseconds (Go vdsoClockGettime).</summary>
    long ClockGettime(ClockID c);
}

/// <summary>The real host clocks.</summary>
internal sealed class HostClocks : IHostClocks
{
    public static readonly HostClocks Instance = new();

    private static readonly double s_nsPerTick = 1e9 / Stopwatch.Frequency;

    private static readonly bool s_tsc = OperatingSystem.IsLinux() && CycleCounter.Available;

    /// <inheritdoc/>
    public long Rdtsc() => OperatingSystem.IsLinux() && s_tsc ? (long)CycleCounter.Read() : Stopwatch.GetTimestamp();

    /// <inheritdoc/>
    public long ClockGettime(ClockID c) => c switch
    {
        ClockID.Realtime => TimeKeeping.RealtimeNanoseconds(),
        _ => TimeKeeping.MonotonicNanoseconds(),
    };

    internal static long StopwatchNanoseconds(long ticks) =>
        Stopwatch.Frequency == 1_000_000_000 ? ticks : (long)(ticks * s_nsPerTick);
}

/// <summary>Reference clocks read with the guest TSC and the host clocks (Go syscallTSCReferenceClocks).</summary>
internal sealed class SyscallTSCReferenceClocks(IHostClocks host) : IReferenceClocks
{
    /// <inheritdoc/>
    public long Cycles() => TimeKeeping.TSC(host);

    /// <inheritdoc/>
    public Errno Sample(ClockID c, out Sample s)
    {
        long before = Cycles();
        long r = host.ClockGettime(c);
        long after = Cycles();
        s = new Sample(before, after, r);
        return Errno.NOERRNO;
    }
}

/// <summary>Host clock and TSC offset functions of pkg/sentry/time.</summary>
public static class TimeKeeping
{
    // The host page that holds the guest TSC offset, once enabled.
    private static nint s_hostPage;
    private static nint s_guestPage;
    private static Errno s_aliasErr;
    private static readonly Lazy<bool> s_aliasOnce = new(InitAliasedOffset);

    // tscOffset and the mode pointer (Go modeOffset). The mode is active when
    // s_modeActive is 1, and then reads the offset from the host page.
    private static AtomicInt64 s_tscOffset;
    private static int s_modeActive;

    /// <summary>CLOCK_REALTIME in nanoseconds.</summary>
    public static long RealtimeNanoseconds() => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;

    /// <summary>The host monotonic clock in nanoseconds.</summary>
    public static long MonotonicNanoseconds() => HostClocks.StopwatchNanoseconds(Stopwatch.GetTimestamp());

    /// <summary>The host monotonic clock in nanoseconds (Go HostMonotonicNanoseconds).</summary>
    public static long HostMonotonicNanoseconds() => MonotonicNanoseconds();

    /// <summary>Reads the raw host cycle counter (Go Rdtsc).</summary>
    public static long Rdtsc() => HostClocks.Instance.Rdtsc();

    /// <summary>Reads the cycle counter in the guest domain (Go TSC).</summary>
    public static long TSC() => TSC(HostClocks.Instance);

    internal static long TSC(IHostClocks host)
    {
        long tsc = host.Rdtsc();
        if (Volatile.Read(ref s_modeActive) != 0)
        {
            tsc += HostMemory.Ref<long>(s_hostPage);
        }
        return tsc;
    }

    // Go rawHostRdtsc: the guest offset cancels the mode offset.
    private static long RawHostRdtsc(IHostClocks host)
    {
        long tsc = host.Rdtsc();
        if (Volatile.Read(ref s_modeActive) != 0)
        {
            tsc += Volatile.Read(ref HostMemory.Ref<long>(s_hostPage)) - s_tscOffset.Load();
        }
        return tsc;
    }

    /// <summary>
    /// Allocates the host page that holds the TSC offset and a read-only zero
    /// guest page (Go EnableGuestAliasedOffset).
    /// </summary>
    public static Errno EnableGuestAliasedOffset(out nint hostVA, out nint guestVA)
    {
        _ = s_aliasOnce.Value;
        if (s_aliasErr != Errno.NOERRNO)
        {
            hostVA = 0;
            guestVA = 0;
            return s_aliasErr;
        }
        hostVA = Volatile.Read(ref s_hostPage);
        guestVA = s_guestPage;
        return Errno.NOERRNO;
    }

    private static bool InitAliasedOffset()
    {
        ulong pageSize = (ulong)Posix.Getpagesize();
        const int protRead = 1, protWrite = 2, mapPrivate = 2;
        int mapAnonymous = OperatingSystem.IsMacOS() || OperatingSystem.IsIOS() ? 0x1000 : 0x20;
        long host = Posix.Mmap(0, pageSize, protRead | protWrite, mapPrivate | mapAnonymous, -1, 0);
        if (host < 0)
        {
            s_aliasErr = (Errno)(-host);
            return false;
        }
        // The guest page holds zero forever; map it read-only from the start.
        long guest = Posix.Mmap(0, pageSize, protRead, mapPrivate | mapAnonymous, -1, 0);
        if (guest < 0)
        {
            Posix.Munmap((nint)host, pageSize);
            s_aliasErr = (Errno)(-guest);
            return false;
        }
        s_guestPage = (nint)guest;
        Volatile.Write(ref s_hostPage, (nint)host);
        return true;
    }

    /// <summary>
    /// Sets the offset added to guest TSC reads (Go SetTSCOffset). A nonzero
    /// offset needs <see cref="EnableGuestAliasedOffset"/> first; otherwise
    /// this returns EINVAL where Go returns a descriptive error.
    /// </summary>
    public static Errno SetTSCOffset(long offset)
    {
        nint p = Volatile.Read(ref s_hostPage);
        if (offset == 0)
        {
            Volatile.Write(ref s_modeActive, 0);
            s_tscOffset.Store(0);
            if (p != 0)
            {
                Volatile.Write(ref HostMemory.Ref<long>(p), 0);
            }
            return Errno.NOERRNO;
        }
        if (p == 0)
        {
            return Errno.EINVAL;
        }
        Volatile.Write(ref HostMemory.Ref<long>(p), offset);
        s_tscOffset.Store(offset);
        Volatile.Write(ref s_modeActive, 1);
        return Errno.NOERRNO;
    }

    /// <summary>Returns the current guest TSC offset (Go TSCOffset).</summary>
    public static long TSCOffset() => s_tscOffset.Load();

    /// <summary>
    /// Returns a host cycle count and the realtime clock read at that count,
    /// from the tightest of a few samples (Go HostTSCRealtime).
    /// </summary>
    public static bool HostTSCRealtime(out long cycles, out long realtime) =>
        HostTSCRealtime(HostClocks.Instance, out cycles, out realtime);

    internal static bool HostTSCRealtime(IHostClocks host, out long cycles, out long realtime)
    {
        Sample best = default;
        bool found = false;
        for (int i = 0; i < Sampler.MaxSampleLoops; i++)
        {
            long before = RawHostRdtsc(host);
            long r = host.ClockGettime(ClockID.Realtime);
            long after = RawHostRdtsc(host);
            if (before > after)
            {
                Log.Warningf($"TSC went backwards: {before} > {after}");
                continue;
            }
            Sample s = new(before, after, r);
            if (s.Overhead > Sampler.MaxOverheadCycles)
            {
                continue;
            }
            if (!found || s.Overhead < best.Overhead)
            {
                best = s;
                found = true;
            }
        }
        if (!found)
        {
            cycles = 0;
            realtime = 0;
            return false;
        }
        cycles = best.Before + (best.Overhead / 2);
        realtime = best.Ref;
        return true;
    }
}
