// Port of pkg/sentry/platform/hvf/vdso_counter_darwin_arm64.go: calibration
// of the guest CNTVCT_EL0 domain against mach_absolute_time, the per-vCPU
// checks, and the host-sleep drift handling.

using System.Runtime.Versioning;
using Gvx.Sentry.Platform.Hvcommon;
using HV = Gvx.Sentry.Platform.Hvcommon.Hvcommon;

namespace Gvx.Sentry.Platform.Hvf;

public static partial class Hvf
{
    internal const int CounterCalibIntervalMs = 2;
    internal const int CounterCalibAttempts = 5;
    internal const int CounterCalibMaxRuns = 16;
    internal const ulong CounterCalibMaxBracketDiv = 20;
    internal const ulong CounterMaxSkewDiv = 1000;
    internal const ulong CounterFormulaSlack = 256;
    internal const ulong CounterDriftMinCycles = 1_000;
    internal const ulong CounterSignedHeadroom = 1UL << 50;

    internal static ulong AbsDiffInt64(long a, long b) => a >= b ? (ulong)(a - b) : (ulong)(b - a);

    internal static ulong AbsDiffUint64(ulong a, ulong b) => a >= b ? a - b : b - a;

    internal static bool GuestCounterInSafeSignedRange(ulong guest) => guest < (ulong)(long.MaxValue - (long)CounterSignedHeadroom);
}

/// <summary>An immutable snapshot of the calibrated guest counter domain (counterDomainState).</summary>
internal sealed record HvfCounterState(ulong VtimerOffset, long Offset, long SleepDelta, ulong DriftCycles, ulong Gen, bool Ok, string Reason);

/// <summary>The vCPU side of counter calibration (counterProbe).</summary>
internal interface ICounterProbe
{
    Exception? GetVTimerOffset(out ulong off);

    Exception? SetVTimerOffset(ulong off);

    (ulong MachMid, ulong Guest, ulong Bracket, bool Ok) SampleGuestCNTVCT();
}

/// <summary>The counter probe of a real vCPU (hvCounterProbe).</summary>
[SupportedOSPlatform("macos")]
internal sealed class HvCounterProbe(VmState vm, ulong id, nint exit) : ICounterProbe
{
    public Exception? GetVTimerOffset(out ulong off) => HvCalls.GetVTimerOffset(id, out off);

    public Exception? SetVTimerOffset(ulong off) => HvCalls.SetVTimerOffset(id, off);

    public (ulong MachMid, ulong Guest, ulong Bracket, bool Ok) SampleGuestCNTVCT()
    {
        ulong bestBracket = ulong.MaxValue;
        ulong machMid = 0, guest = 0, bracket = 0;
        bool ok = false;
        int samples = 0;
        for (int run = 0; run < Hvf.CounterCalibMaxRuns; run++)
        {
            if (samples >= Hvf.CounterCalibAttempts)
            {
                break;
            }
            if (HvCalls.SetReg(id, Hvf.HvRegCPSR, HV.PstateEL1h) is not null || HvCalls.SetReg(id, Hvf.HvRegPC, Hvf.CounterProbeAddr) is not null)
            {
                return (0, 0, 0, false);
            }
            ulong m0 = vm.ReadMachAbs();
            Exception? err = HvCalls.VCPURun(id);
            ulong m1 = vm.ReadMachAbs();
            if (err is not null)
            {
                return (0, 0, 0, false);
            }
            Gvx.Interop.HypervisorFramework.ReadExit(exit, out uint reason, out ulong syndrome, out _, out _);
            if (reason == Hvf.HvExitReasonUnknown)
            {
                // A host signal interrupted hv_vcpu_run; retry.
                continue;
            }
            if (reason != Hvf.HvExitReasonException || HV.ESREC(syndrome) != HV.ECHVC64)
            {
                return (0, 0, 0, false);
            }
            if (HvCalls.GetReg(id, Hvf.HvRegX0, out ulong g) is not null)
            {
                return (0, 0, 0, false);
            }
            samples++;
            if (m1 < m0)
            {
                continue;
            }
            ulong br = m1 - m0;
            if (!ok || br < bestBracket)
            {
                bestBracket = br;
                machMid = m0 + br / 2;
                guest = g;
                bracket = br;
                ok = true;
            }
        }
        return (machMid, guest, bracket, ok);
    }
}

internal sealed partial class VmState
{
    private HvfCounterState? _counterState;
    private readonly Lock _counterUpdateMu = new();
    private long _counterCheckGen;

    // Test hooks for deterministic calibration and sleep-shift tests.
    internal Func<ulong>? MachAbsFn;
    internal Func<ulong>? HostCounterFn;
    internal Action? CalibWaitFn;
    internal Func<ulong>? CounterFreqFn;

    internal HvfCounterState? CounterState => Volatile.Read(ref _counterState);

    internal ulong CounterCheckGen => (ulong)Interlocked.Read(ref _counterCheckGen);

    private void StoreCounter(HvfCounterState st) => Volatile.Write(ref _counterState, st);

    /// <summary>Shares another VM state's calibration, as a test of worker verification needs.</summary>
    internal void CopyCounterStateForTest(VmState o) => StoreCounter(o.CounterState!);

    internal ulong ReadMachAbs() => MachAbsFn is { } f ? f() : HvCounters.MachAbsoluteTime();

    internal ulong ReadHostCounter() => HostCounterFn is { } f ? f() : HvCounters.HostVirtualCounter();

    private (ulong HostMid, ulong MachAbs, ulong Bracket, bool Ok) SampleHostAndMachAbs()
    {
        ulong bestBracket = ulong.MaxValue;
        ulong hostMid = 0, machAbs = 0, bracket = 0;
        bool ok = false;
        for (int i = 0; i < Hvf.CounterCalibAttempts; i++)
        {
            ulong h0 = ReadHostCounter();
            ulong ma = ReadMachAbs();
            ulong h1 = ReadHostCounter();
            if (h1 < h0)
            {
                continue;
            }
            ulong br = h1 - h0;
            if (!ok || br < bestBracket)
            {
                bestBracket = br;
                hostMid = h0 + br / 2;
                machAbs = ma;
                bracket = br;
                ok = true;
            }
        }
        return (hostMid, machAbs, bracket, ok);
    }

    internal void SetCounterCalibrationFailed(string reason)
    {
        lock (_counterUpdateMu)
        {
            StoreCounter(new HvfCounterState(0, 0, 0, 0, 0, false, reason));
        }
    }

    internal void DisableCounterVDSO(string reason)
    {
        lock (_counterUpdateMu)
        {
            HvfCounterState? prev = CounterState;
            ulong nextGen = 1;
            if (prev is not null)
            {
                if (!prev.Ok)
                {
                    return;
                }
                nextGen = prev.Gen + 1;
            }
            StoreCounter(new HvfCounterState(0, 0, 0, 0, nextGen, false, reason));
        }
    }

    internal string CounterCalibReason() => CounterState?.Reason ?? "not calibrated";

    /// <summary>Loads the EL1 registers that the counter probe needs (configureProbeVCPU).</summary>
    [SupportedOSPlatform("macos")]
    internal Exception? ConfigureProbeVCPU(ulong id)
    {
        if (HvCalls.GetSysReg(id, Hvf.HvSysRegIDAA64MMFR0, out ulong mmfr0) is { } err)
        {
            return err;
        }
        ulong ips = Math.Min(mmfr0 & 0xf, 5);
        foreach ((uint reg, ulong val) in (ReadOnlySpan<(uint, ulong)>)
            [
                (Hvf.HvSysRegMAIR, HV.MAIRNormalWB),
                (Hvf.HvSysRegTCR, HV.TCR(ips)),
                (Hvf.HvSysRegTTBR1, Kernel.Ttbr1()),
                (Hvf.HvSysRegCNTKCTL, HV.CNTKCTLEL0),
                (Hvf.HvSysRegCNTVCTL, Hvf.CntvCtlMasked),
                (Hvf.HvSysRegVBAR, Hvf.KernelVectorVA),
                (Hvf.HvSysRegSCTLR, Hvf.SctlrEL1),
            ])
        {
            if (HvCalls.SetSysReg(id, reg, val) is { } serr)
            {
                return serr;
            }
        }
        return null;
    }

    /// <summary>Verifies the guest counter on a temporary vCPU during bring-up (calibrateCounter).</summary>
    [SupportedOSPlatform("macos")]
    internal void CalibrateCounter()
    {
        Thread t = new(() =>
        {
            if (HvCalls.VCPUCreate(out ulong id, out nint exit) is not null)
            {
                SetCounterCalibrationFailed("create calibration vCPU failed");
                return;
            }
            try
            {
                if (ConfigureProbeVCPU(id) is not null)
                {
                    SetCounterCalibrationFailed("configure calibration vCPU failed");
                    return;
                }
                CalibrateWithProbe(new HvCounterProbe(this, id, exit));
            }
            finally
            {
                if (HvCalls.VCPUDestroy(id) is { } err)
                {
                    Gvx.Log.Warningf($"hvf: destroy calibration vCPU {id}: {err.Message}");
                }
            }
        })
        {
            IsBackground = true,
            Name = "hvf-calibrate",
        };
        t.Start();
        t.Join();
    }

    /// <summary>
    /// Measures the guest counter twice and verifies the framework formula
    /// (guest = mach_absolute_time - vtimer_offset) and a 1:1 rate
    /// (calibrateWithProbe). Any mismatch fails closed.
    /// </summary>
    internal void CalibrateWithProbe(ICounterProbe probe)
    {
        if (probe.GetVTimerOffset(out ulong voff) is not null)
        {
            SetCounterCalibrationFailed("read vtimer offset failed");
            return;
        }
        (ulong m1, ulong g1, ulong br1, bool ok) = probe.SampleGuestCNTVCT();
        if (!ok)
        {
            SetCounterCalibrationFailed("initial guest counter probe failed");
            return;
        }
        if (CalibWaitFn is { } wait)
        {
            wait();
        }
        else
        {
            Thread.Sleep(Hvf.CounterCalibIntervalMs);
        }
        (ulong m2, ulong g2, ulong br2, bool ok2) = probe.SampleGuestCNTVCT();
        if (!ok2)
        {
            SetCounterCalibrationFailed("second guest counter probe failed");
            return;
        }
        if (m2 <= m1 || g2 <= g1)
        {
            SetCounterCalibrationFailed("non-monotonic counter during calibration");
            return;
        }
        if (m1 < voff || m2 < voff || !Hvf.GuestCounterInSafeSignedRange(g2))
        {
            SetCounterCalibrationFailed("guest counter outside safe signed range");
            return;
        }
        ulong dMach = m2 - m1;
        if (dMach < 1000)
        {
            SetCounterCalibrationFailed("insufficient mach_absolute_time delta");
            return;
        }
        if (br1 >= dMach / Hvf.CounterCalibMaxBracketDiv || br2 >= dMach / Hvf.CounterCalibMaxBracketDiv)
        {
            SetCounterCalibrationFailed("hypervisor bracket noise exceeded calibration limit");
            return;
        }
        ulong dGuest = g2 - g1;
        ulong maxSkew = dMach / Hvf.CounterMaxSkewDiv + br1 / 2 + br2 / 2 + 2;
        if (Hvf.AbsDiffUint64(dGuest, dMach) > maxSkew)
        {
            SetCounterCalibrationFailed("guest counter rate skew exceeded tolerance");
            return;
        }
        ulong expect1 = m1 - voff;
        ulong expect2 = m2 - voff;
        if (Hvf.AbsDiffUint64(g1, expect1) > br1 / 2 + Hvf.CounterFormulaSlack ||
            Hvf.AbsDiffUint64(g2, expect2) > br2 / 2 + Hvf.CounterFormulaSlack)
        {
            SetCounterCalibrationFailed("guest CNTVCT_EL0 disagreed with mach_absolute_time minus vtimer_offset");
            return;
        }
        (ulong hostMid, ulong ma, _, bool sampled) = SampleHostAndMachAbs();
        if (!sampled || ma < voff || !Hvf.GuestCounterInSafeSignedRange(ma - voff))
        {
            SetCounterCalibrationFailed("sample host counter vs mach_absolute_time failed");
            return;
        }
        ulong freq = CounterFreqFn is { } ff ? ff() : HvCounters.CounterFreq();
        if (freq == 0)
        {
            freq = 24_000_000;
        }
        ulong driftCycles = Math.Max(freq / 20_000, Hvf.CounterDriftMinCycles);
        lock (_counterUpdateMu)
        {
            StoreCounter(new HvfCounterState(voff, (long)((ma - voff) - hostMid), (long)(hostMid - ma), driftCycles, 1, true, "ok"));
        }
    }

    /// <summary>Checks that a probe shares the calibrated vtimer offset and epoch, aligning it if needed (verifyProbe).</summary>
    internal void VerifyProbe(ICounterProbe probe)
    {
        HvfCounterState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return;
        }
        if (probe.GetVTimerOffset(out ulong voff) is not null)
        {
            DisableCounterVDSO("read worker vtimer offset failed");
            return;
        }
        if (voff != st.VtimerOffset)
        {
            if (probe.SetVTimerOffset(st.VtimerOffset) is not null)
            {
                DisableCounterVDSO("align worker vtimer offset failed");
                return;
            }
            if (probe.GetVTimerOffset(out ulong voff2) is not null || voff2 != st.VtimerOffset)
            {
                DisableCounterVDSO("worker vtimer offset mismatch after alignment");
                return;
            }
        }
        (ulong m, ulong g, ulong br, bool ok) = probe.SampleGuestCNTVCT();
        if (!ok)
        {
            DisableCounterVDSO("worker guest counter probe failed");
            return;
        }
        if (m < st.VtimerOffset || !Hvf.GuestCounterInSafeSignedRange(g))
        {
            DisableCounterVDSO("worker guest counter outside safe signed range");
            return;
        }
        ulong expect = m - st.VtimerOffset;
        if (Hvf.AbsDiffUint64(g, expect) > st.DriftCycles * 2 + br / 2 + Hvf.CounterFormulaSlack)
        {
            DisableCounterVDSO("worker guest CNTVCT_EL0 diverged from calibrated epoch");
        }
    }


    internal (long Cycles, bool Ok) GuestCycles()
    {
        HvfCounterState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return (0, false);
        }
        ulong ma = ReadMachAbs();
        if (ma < st.VtimerOffset)
        {
            DisableCounterVDSO("mach_absolute_time fell below vtimer_offset");
            return (0, false);
        }
        ulong guest = ma - st.VtimerOffset;
        if (!Hvf.GuestCounterInSafeSignedRange(guest))
        {
            DisableCounterVDSO("guest counter exceeded safe signed range");
            return (0, false);
        }
        return ((long)guest, true);
    }

    /// <summary>Refreshes the offset after host sleep shifted the host counter, and asks workers to check (checkCounterDrift).</summary>
    internal void CheckCounterDrift()
    {
        HvfCounterState? st = CounterState;
        if (st is null || !st.Ok)
        {
            return;
        }
        (ulong hostMid, ulong ma, ulong br, bool ok) = SampleHostAndMachAbs();
        if (!ok)
        {
            return;
        }
        if (ma < st.VtimerOffset || !Hvf.GuestCounterInSafeSignedRange(ma - st.VtimerOffset))
        {
            DisableCounterVDSO("guest counter exceeded safe signed range");
            return;
        }
        if (br > st.DriftCycles)
        {
            return;
        }
        long sleepDelta = (long)(hostMid - ma);
        if (Hvf.AbsDiffInt64(sleepDelta, st.SleepDelta) <= st.DriftCycles + br)
        {
            return;
        }
        lock (_counterUpdateMu)
        {
            HvfCounterState? cur = CounterState;
            if (cur is not null && cur.Ok && Hvf.AbsDiffInt64(sleepDelta, cur.SleepDelta) > cur.DriftCycles + br)
            {
                StoreCounter(cur with { Offset = (long)((ma - cur.VtimerOffset) - hostMid), SleepDelta = sleepDelta });
                Interlocked.Increment(ref _counterCheckGen);
            }
        }
    }

    /// <summary>The guest counter epoch for trapped EL0 counter reads (guestCounterValue).</summary>
    internal ulong GuestCounterValue()
    {
        ulong ma = ReadMachAbs();
        HvfCounterState? st = CounterState;
        if (st is not null && st.Ok && ma >= st.VtimerOffset)
        {
            return ma - st.VtimerOffset;
        }
        return ma;
    }
}

internal sealed partial class VcpuWorker
{
    /// <summary>Checks on the worker thread that the new vCPU shares the calibrated domain (verifyCounter).</summary>
    [SupportedOSPlatform("macos")]
    private void VerifyCounter()
    {
        if (VM is null)
        {
            return;
        }
        ulong gen = VM.CounterCheckGen;
        VM.VerifyProbe(new HvCounterProbe(VM, ID, ExitPtr));
        CheckedCounterGen = gen;
    }

    /// <summary>Confirms after a host-sleep shift that the vtimer offset survived (checkCounterAfterWake).</summary>
    [SupportedOSPlatform("macos")]
    private void CheckCounterAfterWake(ulong gen)
    {
        if (VM is null)
        {
            return;
        }
        CheckedCounterGen = gen;
        HvfCounterState? st = VM.CounterState;
        if (st is null || !st.Ok)
        {
            return;
        }
        if (HvCalls.GetVTimerOffset(ID, out ulong voff) is not null || voff != st.VtimerOffset)
        {
            VM.DisableCounterVDSO("vCPU vtimer offset changed after host sleep");
        }
    }
}

/// <summary>Counter queries that accept a null VM state, as Go's nil *vmState receiver does.</summary>
internal static class VmStateCounterExtensions
{
    /// <summary>Reports whether the host vDSO may read the guest counter (supportsHostVDSO).</summary>
    internal static bool SupportsHostVDSO(this VmState? v) => v?.CounterState is { Ok: true };

    /// <summary>The guest counter offset, its generation, and whether it is valid (guestCounterState).</summary>
    internal static (long Offset, ulong Gen, bool Ok) GuestCounterState(this VmState? v)
    {
        HvfCounterState? st = v?.CounterState;
        if (st is null || !st.Ok)
        {
            return (0, st?.Gen ?? 0, false);
        }
        return (st.Offset, st.Gen, true);
    }
}
