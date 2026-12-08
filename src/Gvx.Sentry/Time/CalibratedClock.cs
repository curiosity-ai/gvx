// Port of pkg/sentry/time/calibrated_clock.go.

using Gvx.Errors;
using Gvx.Sync;
using MetricPkg = Gvx.Metric.Metric;

namespace Gvx.Sentry.Time;

/// <summary>
/// A clock that tracks a reference clock with the cycle counter, as the
/// vDSO does (Go time.CalibratedClock).
/// </summary>
public sealed class CalibratedClock
{
    // Mutable struct; never readonly.
    private RWMutex _mu;

    internal readonly Sampler Ref;

    // Guarded by _mu.
    internal bool Ready;
    internal Parameters Params_;
    internal long ErrorNS;

    /// <summary>Returns a clock calibrated against host clock c.</summary>
    public CalibratedClock(ClockID c)
        : this(c, new SyscallTSCReferenceClocks(HostClocks.Instance))
    {
    }

    internal CalibratedClock(ClockID c, IReferenceClocks clocks) => Ref = new Sampler(c, clocks);

    internal void Lock() => _mu.Lock();

    internal void Unlock() => _mu.Unlock();

    internal void RLock() => _mu.RLock();

    internal void RUnlock() => _mu.RUnlock();

    internal void Warning(string msg) => Log.Warningf($"CalibratedClock({Ref.ClockID.String()}): {msg}");

    /// <summary>Marks the clock not ready and drops its samples (Go resetLocked).</summary>
    internal void ResetLocked(string msg)
    {
        Warning(msg + " Resetting clock; time may jump.");
        Ready = false;
        Ref.Reset();
        MetricPkg.WeirdnessMetric.Increment(MetricPkg.WeirdnessTypeTimeFallback);
    }

    private void UpdateParams(Parameters actual, bool parked)
    {
        if (!Ready || parked)
        {
            Params_ = actual;
            if (!Ready)
            {
                Ready = true;
                Log.Infof($"CalibratedClock({Ref.ClockID.String()}): ready");
            }
            return;
        }

        string? err = TimeMath.ErrorAdjust(Params_, actual, actual.BaseCycles, out Parameters newParams, out long errorNS);
        if (err is not null)
        {
            ResetLocked($"Unable to update params: {err}.");
            return;
        }

        if (TimeMath.Magnitude(errorNS) >= TimeMath.MaxClockError)
        {
            Log.Warningf($"Clock({Ref.ClockID.String()}): error: {errorNS} ns, adjusted frequency from {Params_.Frequency} Hz to {newParams.Frequency} Hz");
            ResetLocked("Extreme clock error.");
            return;
        }

        Params_ = newParams;
        ErrorNS = errorNS;
    }

    /// <summary>Takes a sample and recomputes the parameters. Returns them and whether the clock is ready.</summary>
    public bool Update(bool parked, out Parameters p)
    {
        Lock();
        try
        {
            Errno err = Ref.TakeSample();
            if (err != Errno.NOERRNO)
            {
                ResetLocked($"Unable to update calibrated clock: {ErrText(err)}.");
                p = default;
                return false;
            }

            if (!Ref.Range(out Sample oldest, out Sample newest))
            {
                p = default;
                return false;
            }

            ulong minCount = (ulong)(newest.Before - oldest.After);
            ulong maxCount = (ulong)(newest.After - oldest.Before);
            ulong refInterval = (ulong)(newest.Ref - oldest.Ref);

            if (!TimeMath.MulDiv64(minCount, TimeMath.NsPerSec, refInterval, out ulong minHz))
            {
                ResetLocked($"Unable to update calibrated clock: ({newest.Before} - {oldest.After}) * {TimeMath.NsPerSec} / {refInterval} overflows.");
                p = default;
                return false;
            }
            if (!TimeMath.MulDiv64(maxCount, TimeMath.NsPerSec, refInterval, out ulong maxHz))
            {
                ResetLocked($"Unable to update calibrated clock: ({newest.After} - {oldest.Before}) * {TimeMath.NsPerSec} / {refInterval} overflows.");
                p = default;
                return false;
            }

            UpdateParams(new Parameters(newest.After, newest.Ref, (minHz + maxHz) / 2), parked);
            p = Params_;
            return Ready;
        }
        finally
        {
            Unlock();
        }
    }

    /// <summary>Returns the current time in nanoseconds.</summary>
    public Errno GetTime(out long ns)
    {
        RLock();
        if (!Ready)
        {
            Errno err = Ref.Syscall(out ns);
            RUnlock();
            return err;
        }

        long now = Ref.Cycles();
        if (!Params_.ComputeTime(now, out ns))
        {
            return GetTimeOverflow(now, out ns);
        }
        RUnlock();
        return Errno.NOERRNO;
    }

    // Called with the read lock held; releases it.
    private Errno GetTimeOverflow(long now, out long ns)
    {
        Parameters p = Params_;
        RUnlock();
        Lock();
        if (Ready && Params_ == p)
        {
            ResetLocked($"Time computation overflowed. params = {p.ToStringPlus()}, now = {now}.");
        }
        Errno err = Ref.Syscall(out ns);
        Unlock();
        return err;
    }

    /// <summary>Returns the current parameters and whether they are ready.</summary>
    public bool Params(out Parameters p)
    {
        RLock();
        p = Params_;
        bool ready = Ready;
        RUnlock();
        return ready;
    }

    internal static string ErrText(Errno err) => err == Sampler.ErrOverheadTooHigh ? "time syscall overhead exceeds maximum" : err.ToString();
}

/// <summary>Calibrated monotonic, realtime, and optional raw clocks (Go time.CalibratedClocks).</summary>
public sealed class CalibratedClocks : IClocks
{
    internal readonly CalibratedClock Monotonic;
    internal readonly CalibratedClock Realtime;
    internal readonly CalibratedClock? MonotonicRaw;

    /// <summary>Returns clocks calibrated against the host clocks.</summary>
    public CalibratedClocks(bool monotonicRawEnabled)
        : this(monotonicRawEnabled, new SyscallTSCReferenceClocks(HostClocks.Instance))
    {
    }

    internal CalibratedClocks(bool monotonicRawEnabled, IReferenceClocks clocks)
    {
        Monotonic = new CalibratedClock(ClockID.Monotonic, clocks);
        Realtime = new CalibratedClock(ClockID.Realtime, clocks);
        if (monotonicRawEnabled)
        {
            MonotonicRaw = new CalibratedClock(ClockID.MonotonicRaw, clocks);
        }
    }

    /// <inheritdoc/>
    public UpdateResult Update(bool parked)
    {
        UpdateResult res = default;
        res.MonotonicOk = Monotonic.Update(parked, out res.Monotonic);
        res.RealtimeOk = Realtime.Update(parked, out res.Realtime);
        if (MonotonicRaw is not null)
        {
            res.MonotonicRawOk = MonotonicRaw.Update(parked, out res.MonotonicRaw);
        }
        return res;
    }

    /// <inheritdoc/>
    public bool MonotonicRawEnabled() => MonotonicRaw is not null;

    /// <inheritdoc/>
    public Errno GetTime(ClockID id, out long ns)
    {
        switch (id)
        {
            case ClockID.Monotonic:
                return Monotonic.GetTime(out ns);
            case ClockID.Realtime:
                return Realtime.GetTime(out ns);
            case ClockID.MonotonicRaw when MonotonicRaw is not null:
                return MonotonicRaw.GetTime(out ns);
            default:
                ns = 0;
                return Errno.EINVAL;
        }
    }

    /// <inheritdoc/>
    public bool TSCSnapshot(out TSCSnapshot snap)
    {
        if (!Realtime.Params(out Parameters p))
        {
            snap = default;
            return false;
        }
        snap = new TSCSnapshot((ulong)p.BaseCycles, (ulong)p.BaseRef, p.Frequency);
        return true;
    }
}
