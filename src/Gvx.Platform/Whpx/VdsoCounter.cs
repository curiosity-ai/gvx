// Port of pkg/sentry/platform/whpx/vdso_counter.go: calibration and drift
// checks of the per-partition guest counter offset that the VDSO publishes.

using System.Diagnostics;
using Gvx.Sentry.Platform.Hvcommon;

namespace Gvx.Sentry.Platform.Whpx;

public static partial class Whpx
{
    internal const long CounterCalibIntervalMs = 5;
    internal const int CounterCalibAttempts = 5;
    internal const ulong CounterCalibMaxBracketDiv = 20;
    internal const ulong CounterMaxSkewDiv = 1000;
    internal const ulong CounterDriftMinCyclesX64 = 10_000;
    internal const ulong CounterDriftMinCyclesA64 = 1_000;
    internal const ulong CounterSignedHeadroom = 1UL << 50;

    internal static ulong AbsDiffInt64(long a, long b) => a >= b ? (ulong)(a - b) : (ulong)(b - a);

    internal static bool GuestCounterInSafeSignedRange(ulong guest) => guest < (ulong)(long.MaxValue - (long)CounterSignedHeadroom);
}

/// <summary>An immutable snapshot of the guest counter domain (counterDomainState).</summary>
internal sealed record CounterDomainState(long Offset, ulong Gen, bool Ok, ulong DriftCycles, bool ExactOffset, string Reason);

public sealed partial class WhpxPlatform
{
    private CounterDomainState? _counterState;
    private readonly Lock _counterUpdateMu = new();
    private int _counterCheckDue;

    internal CounterDomainState? CounterState => Volatile.Read(ref _counterState);

    internal bool CounterCheckDue => Volatile.Read(ref _counterCheckDue) != 0;

    internal bool SwapCounterCheckDue() => Interlocked.Exchange(ref _counterCheckDue, 0) != 0;

    private uint GuestCounterReg() => Arm64 ? Whpx.A64RegCntvct : Whpx.X64RegTsc;

    private ulong ReadHostTicks()
    {
        if (Opts.HostCounter is { } f)
        {
            return f();
        }
        return OperatingSystem.IsWindows() && Gvx.Interop.WinHvPlatform.HasHostCounter
            ? Gvx.Interop.WinHvPlatform.ReadHostCounter()
            : (ulong)Stopwatch.GetTimestamp();
    }

    private (ulong HostMid, ulong Guest, ulong Bracket, bool Ok) SampleVPCounter(Vcpu v)
    {
        uint reg = GuestCounterReg();
        RegBatch b = v.Regs;
        ulong bestBracket = ulong.MaxValue;
        ulong hostMid = 0, guest = 0, bracket = 0;
        bool ok = false;
        for (int i = 0; i < Whpx.CounterCalibAttempts; i++)
        {
            b.Reset();
            b.Want(reg);
            ulong h0 = ReadHostTicks();
            Exception? err = Be.GetRegs(v.Index, b);
            ulong h1 = ReadHostTicks();
            if (err is not null || h1 < h0)
            {
                continue;
            }
            ulong br = h1 - h0;
            if (!ok || br < bestBracket)
            {
                bestBracket = br;
                hostMid = h0 + br / 2;
                guest = b.U64(0);
                bracket = br;
                ok = true;
            }
        }
        return (hostMid, guest, bracket, ok);
    }

    private void Store(CounterDomainState st) => Volatile.Write(ref _counterState, st);

    private void SetCounterCalibrationFailed(string reason)
    {
        lock (_counterUpdateMu)
        {
            Store(new CounterDomainState(0, 0, false, 0, false, reason));
        }
    }

    /// <summary>The calibration result text (counterCalibReason).</summary>
    internal string CounterCalibReason() => CounterState?.Reason ?? "not calibrated";

    /// <summary>
    /// Measures the per-partition offset (guest - host) on v at startup and
    /// verifies that both counters advance at one rate (calibrateCounter).
    /// </summary>
    internal void CalibrateCounter(Vcpu v)
    {
        (ulong h1, ulong g1, ulong br1, bool ok) = SampleVPCounter(v);
        if (!ok)
        {
            SetCounterCalibrationFailed("initial counter sample failed");
            return;
        }
        long t1 = Stopwatch.GetTimestamp();
        if (Opts.CounterCalibWait is { } wait)
        {
            wait();
        }
        else
        {
            Thread.Sleep((int)Whpx.CounterCalibIntervalMs);
        }
        (ulong h2, ulong g2, ulong br2, bool ok2) = SampleVPCounter(v);
        long t2 = Stopwatch.GetTimestamp();
        if (!ok2)
        {
            SetCounterCalibrationFailed("second counter sample failed");
            return;
        }
        if (h2 <= h1 || g2 <= g1)
        {
            SetCounterCalibrationFailed("non-monotonic counter during calibration");
            return;
        }
        if (!Whpx.GuestCounterInSafeSignedRange(g2))
        {
            SetCounterCalibrationFailed("guest counter outside safe signed range");
            return;
        }
        ulong dHost = h2 - h1;
        if (dHost < 1000)
        {
            SetCounterCalibrationFailed("insufficient host counter delta");
            return;
        }
        if (br1 >= dHost / Whpx.CounterCalibMaxBracketDiv || br2 >= dHost / Whpx.CounterCalibMaxBracketDiv)
        {
            SetCounterCalibrationFailed("hypercall bracket noise exceeded calibration limit");
            return;
        }

        long delta1 = (long)(g1 - h1);
        long delta2 = (long)(g2 - h2);
        ulong maxSkew = dHost / Whpx.CounterMaxSkewDiv + br1 / 2 + br2 / 2 + 2;
        if (Whpx.AbsDiffInt64(delta2, delta1) > maxSkew)
        {
            SetCounterCalibrationFailed("guest counter rate skew exceeded tolerance");
            return;
        }

        // Average delta1 and delta2 without signed overflow.
        long offset = delta1 + (delta2 - delta1) / 2;
        bool usedExactOffset = false;
        if (!Arm64)
        {
            RegBatch b = v.Regs;
            b.Reset();
            b.Want(Whpx.X64RegTscVirtualOffset);
            if (Be.GetRegs(v.Index, b) is null)
            {
                long voff = (long)b.U64(0);
                if (Whpx.AbsDiffInt64(delta1, voff) <= br1 / 2 + 10_000 && Whpx.AbsDiffInt64(delta2, voff) <= br2 / 2 + 10_000)
                {
                    offset = voff;
                    usedExactOffset = true;
                }
            }
        }

        // Estimate the counter frequency to convert the 50 us drift threshold.
        ulong estFreq = 2_000_000_000;
        ulong minDriftCycles = Whpx.CounterDriftMinCyclesX64;
        if (Arm64)
        {
            estFreq = 24_000_000;
            minDriftCycles = Whpx.CounterDriftMinCyclesA64;
        }
        ulong elapsed = (ulong)(Stopwatch.GetElapsedTime(t1, t2).Ticks * 100);
        if (elapsed >= 1_000_000)
        {
            UInt128 prod = (UInt128)dHost * 1_000_000_000UL;
            if ((ulong)(prod >> 64) < elapsed)
            {
                estFreq = (ulong)(prod / elapsed);
            }
        }
        ulong driftCycles = Math.Max(estFreq / 20_000, minDriftCycles);

        lock (_counterUpdateMu)
        {
            Store(new CounterDomainState(offset, 1, true, driftCycles, usedExactOffset, "ok"));
        }
    }

    /// <summary>Checks that a new secondary processor shares the calibrated offset (verifyNewVPCounter).</summary>
    internal void VerifyNewVPCounter(Vcpu v)
    {
        CounterDomainState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return;
        }
        if (!Arm64 && st.ExactOffset)
        {
            RegBatch b = v.Regs;
            b.Reset();
            b.Want(Whpx.X64RegTscVirtualOffset);
            if (Be.GetRegs(v.Index, b) is not null || (long)b.U64(0) != st.Offset)
            {
                DisableCounterVDSO("secondary VP TSC virtual offset mismatch");
                return;
            }
        }
        (ulong h, ulong g, ulong br, bool ok) = SampleVPCounter(v);
        if (!ok)
        {
            DisableCounterVDSO("secondary VP counter sample failed");
            return;
        }
        long delta = (long)(g - h);
        ulong tol = st.DriftCycles * 2 + br;
        if (!Whpx.GuestCounterInSafeSignedRange(g) || Whpx.AbsDiffInt64(delta, st.Offset) > tol)
        {
            DisableCounterVDSO("secondary VP counter offset diverged");
        }
    }

    private void DisableCounterVDSO(string reason)
    {
        lock (_counterUpdateMu)
        {
            CounterDomainState? prev = CounterState;
            ulong nextGen = 1;
            if (prev is not null)
            {
                if (!prev.Ok)
                {
                    return;
                }
                nextGen = prev.Gen + 1;
            }
            Store(new CounterDomainState(0, nextGen, false, 0, false, reason));
        }
    }

    /// <summary>Whether the partition calibrated a synchronized guest counter offset for the VDSO.</summary>
    public bool SupportsHostVDSO() => CounterState is { Ok: true };

    /// <summary>The guest counter offset, its generation, and whether it is valid (GuestCounterState).</summary>
    public (long Offset, ulong Gen, bool Ok) GuestCounterState()
    {
        CounterDomainState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return (0, st?.Gen ?? 0, false);
        }
        return (st.Offset, st.Gen, true);
    }

    /// <summary>Samples an idle processor now or arms a check on the next exit (CheckCounterDrift).</summary>
    public void CheckCounterDrift()
    {
        if (Closing || !SupportsHostVDSO())
        {
            return;
        }
        if (TryAcquireIdleVP() is { } v)
        {
            CheckVPCounterDrift(v);
            Release(v);
            return;
        }
        Volatile.Write(ref _counterCheckDue, 1);
    }

    /// <summary>Claims an idle processor without blocking, evicting a foreign FP owner (tryAcquireIdleVP).</summary>
    private Vcpu? TryAcquireIdleVP()
    {
        Monitor.Enter(Mu);
        if (_closed || _waitHead is not null)
        {
            Monitor.Exit(Mu);
            return null;
        }
        foreach (Vcpu v in _vps)
        {
            if (!v.Busy && v.FpOwner is null)
            {
                v.Busy = true;
                Monitor.Exit(Mu);
                return v;
            }
        }
        foreach (Vcpu v in _vps)
        {
            if (!v.Busy)
            {
                v.Busy = true;
                WhpxContext owner = v.FpOwner!;
                v.FpOwner = null;
                owner.FpMu.Enter();
                Monitor.Exit(Mu);
                owner.EvictLocked(v);
                owner.FpMu.Exit();
                return v;
            }
        }
        Monitor.Exit(Mu);
        return null;
    }

    /// <summary>Verifies that v's counter still matches host plus offset, updating the offset on a shift (checkVPCounterDrift).</summary>
    internal void CheckVPCounterDrift(Vcpu v)
    {
        CounterDomainState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return;
        }
        (ulong h, ulong g, ulong br, bool ok) = SampleVPCounter(v);
        if (!ok)
        {
            return;
        }
        // Discard preempted host brackets instead of shifting the offset.
        if (br > st.DriftCycles)
        {
            return;
        }
        if (!Whpx.GuestCounterInSafeSignedRange(g))
        {
            DisableCounterVDSO("guest counter exceeded safe signed range");
            return;
        }
        long measured = (long)(g - h);
        if (Whpx.AbsDiffInt64(measured, st.Offset) <= st.DriftCycles + br)
        {
            return;
        }
        long newOffset = measured;
        bool usedExactOffset = false;
        if (!Arm64 && st.ExactOffset)
        {
            RegBatch b = v.Regs;
            b.Reset();
            b.Want(Whpx.X64RegTscVirtualOffset);
            if (Be.GetRegs(v.Index, b) is null)
            {
                long voff = (long)b.U64(0);
                if (Whpx.AbsDiffInt64(measured, voff) <= br / 2 + 10_000)
                {
                    newOffset = voff;
                    usedExactOffset = true;
                }
            }
        }
        lock (_counterUpdateMu)
        {
            CounterDomainState? cur = CounterState;
            if (cur is null || !cur.Ok)
            {
                return;
            }
            if (Whpx.AbsDiffInt64(measured, cur.Offset) <= cur.DriftCycles + br)
            {
                return;
            }
            Store(new CounterDomainState(newOffset, cur.Gen + 1, true, cur.DriftCycles, usedExactOffset, "ok"));
        }
    }
}
