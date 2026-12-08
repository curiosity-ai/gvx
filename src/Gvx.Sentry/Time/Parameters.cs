// Port of pkg/sentry/time/parameters.go, clock_id.go, clocks.go, the muldiv64
// assembly (muldiv_amd64.s), and seqatomic_parameters_unsafe.go.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Sync;

namespace Gvx.Sentry.Time;

/// <summary>A Linux clock ID (Go time.ClockID).</summary>
public enum ClockID
{
    /// <summary>CLOCK_REALTIME.</summary>
    Realtime = 0,

    /// <summary>CLOCK_MONOTONIC.</summary>
    Monotonic = 1,

    /// <summary>CLOCK_MONOTONIC_RAW.</summary>
    MonotonicRaw = 4,

    /// <summary>CLOCK_BOOTTIME.</summary>
    Boottime = 7,
}

/// <summary>Methods of <see cref="ClockID"/>.</summary>
public static class ClockIDExtensions
{
    /// <summary>Go's ClockID.String.</summary>
    public static string String(this ClockID c) => c switch
    {
        ClockID.Realtime => "Realtime",
        ClockID.Monotonic => "Monotonic",
        ClockID.MonotonicRaw => "MonotonicRaw",
        ClockID.Boottime => "Boottime",
        _ => ((int)c).ToString(System.Globalization.CultureInfo.InvariantCulture),
    };
}

/// <summary>
/// Timekeeping parameters: a TSC base, the reference time at that base, and
/// the TSC frequency in Hz (Go time.Parameters). BaseCycles is a TSCValue and
/// BaseRef a ReferenceNS, both int64 in Go.
/// </summary>
public record struct Parameters(long BaseCycles, long BaseRef, ulong Frequency)
{
    /// <summary>Returns the reference time in nanoseconds at nowCycles, and false on overflow.</summary>
    public readonly bool ComputeTime(long nowCycles, out long ns)
    {
        long diffCycles = nowCycles - BaseCycles;
        if (diffCycles < 0)
        {
            WarnBackwards(nowCycles, BaseCycles);
            diffCycles = 0;
        }
        bool ok = TimeMath.MulDiv64((ulong)diffCycles, TimeMath.NsPerSec, Frequency, out ulong diffNS);
        ns = (long)((ulong)BaseRef + diffNS);
        return ok;
    }

    /// <summary>Go's %v form, {BaseCycles BaseRef Frequency}.</summary>
    public override readonly string ToString() => $"{{{BaseCycles} {BaseRef} {Frequency}}}";

    /// <summary>Go's %+v form.</summary>
    public readonly string ToStringPlus() => $"{{BaseCycles:{BaseCycles} BaseRef:{BaseRef} Frequency:{Frequency}}}";

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WarnBackwards(long now, long baseCycles) =>
        Log.Warningf($"now cycles {now} < base cycles {baseCycles}");
}

/// <summary>The result of a <see cref="IClocks.Update"/> step (Go time.UpdateResult).</summary>
public struct UpdateResult
{
    public Parameters Monotonic;
    public bool MonotonicOk;
    public Parameters Realtime;
    public bool RealtimeOk;
    public Parameters MonotonicRaw;
    public bool MonotonicRawOk;
}

/// <summary>The realtime clock's base point in the guest TSC domain (Go time.TSCSnapshot).</summary>
public record struct TSCSnapshot(ulong Cycle, ulong RealtimeNsec, ulong Frequency);

/// <summary>Calibrated clocks for the vDSO and the timekeeper (Go time.Clocks).</summary>
public interface IClocks
{
    /// <summary>Performs an update step; call it about every <see cref="TimeMath.ApproxUpdateInterval"/>.</summary>
    UpdateResult Update(bool parked);

    /// <summary>Returns the current time in nanoseconds of clock c.</summary>
    Errno GetTime(ClockID c, out long ns);

    /// <summary>Whether GetTime(MonotonicRaw) tracks the host CLOCK_MONOTONIC_RAW.</summary>
    bool MonotonicRawEnabled();

    /// <summary>Returns the realtime clock's base point, if valid.</summary>
    bool TSCSnapshot(out TSCSnapshot snap);
}

/// <summary>Package-level constants and helpers of pkg/sentry/time.</summary>
public static class TimeMath
{
    /// <summary>Nanoseconds per second.</summary>
    public const ulong NsPerSec = 1_000_000_000;

    /// <summary>The approximate interval between parameter updates, in nanoseconds.</summary>
    public const long ApproxUpdateInterval = 1_000_000_000;

    /// <summary>The largest error, in nanoseconds, that the clocks try to correct.</summary>
    public const long MaxClockError = ApproxUpdateInterval / 4;

    /// <summary>
    /// Computes value * multiplier / divisor with a 128-bit product. Returns
    /// false (and 0) when the quotient does not fit in 64 bits.
    /// </summary>
    /// <remarks>
    /// This follows muldiv_amd64.s, which compares the divisor with the high
    /// product word as signed integers. A divisor of 2^63 or more therefore
    /// reports overflow. When the signed test passes but the unsigned
    /// quotient overflows, DIVQ faults; this throws DivideByZeroException,
    /// the panic Go raises for that fault.
    /// </remarks>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool MulDiv64(ulong value, ulong multiplier, ulong divisor, out ulong result)
    {
        ulong hi = Math.BigMul(value, multiplier, out ulong lo);
        if ((long)divisor <= (long)hi)
        {
            result = 0;
            return false;
        }
        if (hi == 0)
        {
            result = lo / divisor;
            return true;
        }
        if (hi >= divisor)
        {
            ThrowDivide();
        }
        result = (ulong)(new UInt128(hi, lo) / divisor);
        return true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDivide() => throw new DivideByZeroException();

    /// <summary>
    /// Returns parameters that keep the current time of prevParams at now and
    /// reach newParams' time one update interval later, with the current
    /// error (Go errorAdjust). Returns an error message on failure.
    /// </summary>
    internal static string? ErrorAdjust(Parameters prevParams, Parameters newParams, long now, out Parameters adjusted, out long errorNS)
    {
        adjusted = default;
        errorNS = 0;
        if (newParams.BaseCycles < prevParams.BaseCycles)
        {
            return $"TSC went backwards in updated clock params: {newParams.BaseCycles} < {prevParams.BaseCycles}";
        }
        if (newParams.BaseCycles > now)
        {
            return $"parameters contain base cycles later than now: {newParams.BaseCycles} > {now}";
        }

        const long intervalNS = ApproxUpdateInterval;
        if (!prevParams.ComputeTime(now, out long oldNowNS))
        {
            return $"old now time computation overflowed. params = {prevParams.ToStringPlus()}, now = {now}";
        }

        long nextNS = oldNowNS + intervalNS;
        if (nextNS <= newParams.BaseRef)
        {
            return $"unable to correct error in single period. oldNowNS = {oldNowNS}, nextNS = {nextNS}, p = {newParams}";
        }

        if (!MulDiv64(newParams.Frequency, (ulong)(nextNS - newParams.BaseRef), NsPerSec, out ulong c))
        {
            return $"{newParams.Frequency} * ({nextNS} - {newParams.BaseRef}) / {NsPerSec} overflows";
        }

        long cycles = (long)c;
        long next = cycles + newParams.BaseCycles;
        if (next <= now)
        {
            return $"unable to correct error in single period. oldNowNS = {oldNowNS}, nextNS = {nextNS}, now = {now}, next = {next}";
        }

        Parameters adj = new() { BaseCycles = newParams.BaseCycles };
        cycles = next - now;
        if (!MulDiv64((ulong)cycles, NsPerSec, intervalNS, out ulong freq))
        {
            return $"({next} - {now}) * {NsPerSec} / {intervalNS} overflows";
        }
        adj.Frequency = freq;

        if (!MulDiv64((ulong)(now - adj.BaseCycles), NsPerSec, adj.Frequency, out ulong diffNS))
        {
            return $"({now} - {adj.BaseCycles}) * {NsPerSec} / {adj.Frequency} overflows";
        }
        adj.BaseRef = oldNowNS - (long)diffNS;

        if (!newParams.ComputeTime(now, out long newNowNS))
        {
            return $"new now time computation overflowed. params = {newParams.ToStringPlus()}, now = {now}";
        }

        adjusted = adj;
        errorNS = oldNowNS - newNowNS;
        return null;
    }

    /// <summary>Returns |r| (Go ReferenceNS.Magnitude).</summary>
    internal static long Magnitude(long r) => r < 0 ? -r : r;

    /// <summary>Loads parameters under a sequence counter (Go SeqAtomicLoadParameters).</summary>
    public static Parameters SeqAtomicLoadParameters(ref SeqCount seq, ref Parameters ptr)
    {
        while (true)
        {
            SeqCountEpoch epoch = seq.BeginRead();
            Parameters val = ptr;
            if (seq.ReadOk(epoch))
            {
                return val;
            }
        }
    }

    /// <summary>Stores parameters under a sequence counter (Go SeqAtomicStoreParameters).</summary>
    public static void SeqAtomicStoreParameters(ref SeqCount seq, ref Parameters ptr, Parameters val)
    {
        seq.BeginWrite();
        ptr = val;
        seq.EndWrite();
    }
}
