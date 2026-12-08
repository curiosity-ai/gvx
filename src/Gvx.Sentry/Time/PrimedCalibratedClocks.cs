// Port of pkg/sentry/time/prime_xplat.go, prime_amd64_xplat.go, and
// guest_clock_xplat.go.

using Gvx.Errors;

namespace Gvx.Sentry.Time;

/// <summary>A guest counter domain with an additive offset over the host counter (Go GuestCounterDomain).</summary>
public interface IGuestCounterDomain
{
    /// <summary>Returns the offset (guest - host), a generation bumped on any shift, and whether the domain is synchronized.</summary>
    (long Offset, ulong Gen, bool Ok) GuestCounterState();

    /// <summary>Checks for host-sleep or hypervisor counter shifts.</summary>
    void CheckCounterDrift();
}

/// <summary>A domain that reads the guest counter directly (Go GuestCounterReader).</summary>
public interface IGuestCounterReader
{
    /// <summary>Returns the guest counter and whether the domain is synchronized.</summary>
    bool GuestCycles(out long cycles);
}

/// <summary>Reference clocks in a guest counter domain (Go domainReferenceClocks).</summary>
internal sealed class DomainReferenceClocks(IGuestCounterDomain domain, IGuestCounterReader? reader, Func<long>? hostCycles, IHostClocks host) : IReferenceClocks
{
    private long ReadHost() => hostCycles is not null ? hostCycles() : host.Rdtsc();

    /// <inheritdoc/>
    public long Cycles()
    {
        if (reader is not null && reader.GuestCycles(out long cycles))
        {
            return cycles;
        }
        (long offset, _, bool ok) = domain.GuestCounterState();
        if (!ok)
        {
            return ReadHost();
        }
        return ReadHost() + offset;
    }

    /// <inheritdoc/>
    public Errno Sample(ClockID c, out Sample s)
    {
        if (reader is not null && reader.GuestCycles(out long before))
        {
            long r = host.ClockGettime(c);
            if (reader.GuestCycles(out long after))
            {
                s = new Sample(before, after, r);
                return Errno.NOERRNO;
            }
        }
        (long offset, _, bool ok) = domain.GuestCounterState();
        if (!ok)
        {
            offset = 0;
        }
        long b = ReadHost() + offset;
        long rr = host.ClockGettime(c);
        long a = ReadHost() + offset;
        s = new Sample(b, a, rr);
        return Errno.NOERRNO;
    }
}

/// <summary>
/// Calibrated clocks that start from a known or boot-sampled counter
/// frequency, so the first update already yields usable parameters (Go
/// time.PrimedCalibratedClocks).
/// </summary>
public sealed class PrimedCalibratedClocks : IClocks
{
    private const long MinBootSampleInterval = 2_000_000;
    private const long MaxBootSampleAge = 10_000_000_000;
    private const long MinRecalibrationInterval = 500_000_000;
    private const ulong MaxBootRelSpreadDiv = 200;
    private const ulong MaxParkedFreqDeviationDiv = 100;

    internal readonly CalibratedClocks Inner;
    private readonly ulong _knownFreq;
    private readonly IGuestCounterDomain? _domain;
    private readonly IHostClocks _host;
    private ulong _domainGen;

    private readonly Lock _bootMu = new();
    private Sample _bootSample;
    private bool _bootValid;

    /// <summary>Returns primed clocks calibrated against the host clocks.</summary>
    public PrimedCalibratedClocks(bool monotonicRawEnabled)
        : this(new CalibratedClocks(monotonicRawEnabled), KnownCounterFrequency(), HostClocks.Instance)
    {
    }

    internal PrimedCalibratedClocks(CalibratedClocks inner, ulong knownFreq, IHostClocks host)
    {
        Inner = inner;
        _knownFreq = knownFreq;
        _host = host;
        if (knownFreq == 0)
        {
            SetBoot(CaptureBootSample(inner.Monotonic));
        }
    }

    private PrimedCalibratedClocks(CalibratedClocks inner, ulong knownFreq, IGuestCounterDomain domain, IHostClocks host)
    {
        Inner = inner;
        _knownFreq = knownFreq;
        _domain = domain;
        _host = host;
    }

    /// <summary>
    /// Returns primed clocks that read the counter in domain (Go
    /// NewPrimedCalibratedClocksForDomain). A null domain gives host clocks.
    /// </summary>
    public static PrimedCalibratedClocks ForDomain(bool monotonicRawEnabled, IGuestCounterDomain? domain)
    {
        if (domain is null)
        {
            return new PrimedCalibratedClocks(monotonicRawEnabled);
        }
        return ForDomain(monotonicRawEnabled, domain, null, KnownCounterFrequency(), HostClocks.Instance);
    }

    internal static PrimedCalibratedClocks ForDomain(bool monotonicRawEnabled, IGuestCounterDomain domain, Func<long>? hostCycles, ulong knownFreq, IHostClocks host)
    {
        IGuestCounterReader? reader = hostCycles is null ? domain as IGuestCounterReader : null;
        var refClocks = new DomainReferenceClocks(domain, reader, hostCycles, host);
        var inner = new CalibratedClocks(monotonicRawEnabled, refClocks);
        var p = new PrimedCalibratedClocks(inner, knownFreq, domain, host);
        (_, ulong gen, bool ok) = domain.GuestCounterState();
        Volatile.Write(ref p._domainGen, gen);
        if (ok && knownFreq == 0)
        {
            p.SetBoot(CaptureBootSample(inner.Monotonic));
        }
        return p;
    }

    // Go knownCounterFrequency on amd64: no fixed frequency register.
    private static ulong KnownCounterFrequency() => 0;

    private void SetBoot((Sample S, bool Valid) b)
    {
        lock (_bootMu)
        {
            _bootSample = b.S;
            _bootValid = b.Valid;
        }
    }

    private static (Sample, bool) CaptureBootSample(CalibratedClock c)
    {
        c.Lock();
        Errno err = c.Ref.LowOverheadSample(out Sample samp);
        c.Unlock();
        return err != Errno.NOERRNO ? (default, false) : (samp, true);
    }

    private (Sample S, bool Valid) TakeBootMonotonic()
    {
        lock (_bootMu)
        {
            var b = (_bootSample, _bootValid);
            _bootSample = default;
            _bootValid = false;
            return b;
        }
    }

    /// <inheritdoc/>
    public UpdateResult Update(bool parked)
    {
        ulong domainGenBefore = 0;
        if (_domain is not null)
        {
            _domain.CheckCounterDrift();
            (_, ulong gen, bool ok) = _domain.GuestCounterState();
            if (!ok)
            {
                ResetAll("guest counter domain unavailable");
                Volatile.Write(ref _domainGen, gen);
                return default;
            }
            ulong prev = Volatile.Read(ref _domainGen);
            if (prev != 0 && prev != gen)
            {
                ResetAll("guest counter offset shifted");
                Volatile.Write(ref _domainGen, gen);
                return default;
            }
            if (prev == 0)
            {
                Volatile.Write(ref _domainGen, gen);
            }
            domainGenBefore = gen;
        }

        UpdateResult res = default;
        res.MonotonicOk = UpdateMonotonic(parked, out res.Monotonic);

        ulong seedFreq = _knownFreq;
        if (seedFreq == 0 && res.MonotonicOk)
        {
            seedFreq = res.Monotonic.Frequency;
        }
        res.RealtimeOk = UpdateClockWithSeedFreq(Inner.Realtime, parked, seedFreq, out res.Realtime);
        if (Inner.MonotonicRaw is not null)
        {
            res.MonotonicRawOk = UpdateClockWithSeedFreq(Inner.MonotonicRaw, parked, seedFreq, out res.MonotonicRaw);
        }

        if (_domain is not null)
        {
            (_, ulong genAfter, bool okAfter) = _domain.GuestCounterState();
            if (!okAfter || genAfter != domainGenBefore)
            {
                ResetAll("guest counter domain changed during update");
                Volatile.Write(ref _domainGen, genAfter);
                return default;
            }
        }
        return res;
    }

    private void ResetAll(string reason)
    {
        _ = TakeBootMonotonic();
        ResetClockIfPopulated(Inner.Monotonic, reason);
        ResetClockIfPopulated(Inner.Realtime, reason);
        ResetClockIfPopulated(Inner.MonotonicRaw, reason);
    }

    private static void ResetClockIfPopulated(CalibratedClock? c, string reason)
    {
        if (c is null)
        {
            return;
        }
        c.Lock();
        if (c.Ready || c.Ref.Count > 0)
        {
            c.ResetLocked(reason);
        }
        c.Unlock();
    }

    private bool UpdateMonotonic(bool parked, out Parameters p)
    {
        CalibratedClock c = Inner.Monotonic;
        if (ReuseRecentSingleSample(c, out p, out bool ok))
        {
            return ok;
        }
        if (c.Update(parked, out p))
        {
            if (parked && _knownFreq > 0 && FreqDeviatesBeyond(p.Frequency, _knownFreq, MaxParkedFreqDeviationDiv))
            {
                return ReprimeClockWithSeedFreq(c, _knownFreq, p.Frequency, out p);
            }
            return true;
        }
        if (_knownFreq > 0)
        {
            return PrimeOrReprimeWithSeedFreq(c, parked, _knownFreq, out p);
        }
        (Sample boot, bool valid) = TakeBootMonotonic();
        if (!valid)
        {
            p = default;
            return false;
        }
        return PrimeClockFromBootSample(c, boot, out p);
    }

    private static bool UpdateClockWithSeedFreq(CalibratedClock c, bool parked, ulong seedFreq, out Parameters p)
    {
        if (ReuseRecentSingleSample(c, out p, out bool ok))
        {
            return ok;
        }
        if (c.Update(parked, out p))
        {
            if (parked && seedFreq > 0 && FreqDeviatesBeyond(p.Frequency, seedFreq, MaxParkedFreqDeviationDiv))
            {
                return ReprimeClockWithSeedFreq(c, seedFreq, p.Frequency, out p);
            }
            return true;
        }
        if (seedFreq == 0)
        {
            p = default;
            return false;
        }
        return PrimeOrReprimeWithSeedFreq(c, parked, seedFreq, out p);
    }

    /// <summary>Whether got differs from ref by more than ref/maxRelDiv (Go freqDeviatesBeyond).</summary>
    internal static bool FreqDeviatesBeyond(ulong got, ulong refFreq, ulong maxRelDiv)
    {
        if (refFreq == 0)
        {
            return false;
        }
        ulong diff = got >= refFreq ? got - refFreq : refFreq - got;
        return diff > refFreq / maxRelDiv;
    }

    private static bool ReprimeClockWithSeedFreq(CalibratedClock c, ulong seedFreq, ulong measuredFreq, out Parameters p)
    {
        c.Lock();
        try
        {
            c.ResetLocked($"Parked clock frequency {measuredFreq} Hz diverged from reference frequency {seedFreq} Hz.");
            Errno err = c.Ref.TakeSample();
            if (err != Errno.NOERRNO)
            {
                c.Warning($"Unable to resample clock after parked reset: {CalibratedClock.ErrText(err)}.");
                p = default;
                return false;
            }
            if (c.Ref.Count != 1)
            {
                p = default;
                return false;
            }
            Sample newest = c.Ref[0];
            c.Params_ = new Parameters(newest.After, newest.Ref, seedFreq);
            c.ErrorNS = 0;
            c.Ready = true;
            p = c.Params_;
            return true;
        }
        finally
        {
            c.Unlock();
        }
    }

    // Returns true (skip) when the caller should return p and ok as is.
    private static bool ReuseRecentSingleSample(CalibratedClock c, out Parameters p, out bool ok)
    {
        p = default;
        ok = false;
        c.RLock();
        try
        {
            if (c.Ref.Count != 1)
            {
                return false;
            }
            Sample newest = c.Ref[0];
            if (c.Ready && c.Params_.Frequency > 0)
            {
                long nowCycles = c.Ref.Cycles();
                if (nowCycles < newest.After)
                {
                    return false;
                }
                ulong elapsedCycles = (ulong)(nowCycles - newest.After);
                bool mulOK = TimeMath.MulDiv64(elapsedCycles, TimeMath.NsPerSec, c.Params_.Frequency, out ulong elapsedNS);
                if (mulOK && elapsedNS < MinRecalibrationInterval)
                {
                    if (c.Ref.ClockID == ClockID.Realtime)
                    {
                        Errno e = c.Ref.Syscall(out long nowRef);
                        if (e != Errno.NOERRNO || nowRef < newest.Ref || (ulong)(nowRef - newest.Ref) >= MinRecalibrationInterval)
                        {
                            return false;
                        }
                    }
                    p = c.Params_;
                    ok = true;
                    return true;
                }
                return false;
            }

            Errno err = c.Ref.Syscall(out long nr);
            return err == Errno.NOERRNO && nr >= newest.Ref && (ulong)(nr - newest.Ref) < MinRecalibrationInterval;
        }
        finally
        {
            c.RUnlock();
        }
    }

    private static bool PrimeOrReprimeWithSeedFreq(CalibratedClock c, bool parked, ulong freq, out Parameters p)
    {
        p = default;
        if (freq == 0)
        {
            return false;
        }
        c.Lock();
        try
        {
            if (c.Ready)
            {
                p = c.Params_;
                return true;
            }
            if (c.Ref.Count == 0)
            {
                if (!parked)
                {
                    return false;
                }
                Errno err = c.Ref.TakeSample();
                if (err != Errno.NOERRNO)
                {
                    c.Warning($"Unable to resample clock after parked reset: {CalibratedClock.ErrText(err)}.");
                    return false;
                }
            }
            if (c.Ref.Count != 1)
            {
                return false;
            }
            Sample newest = c.Ref[0];
            c.Params_ = new Parameters(newest.After, newest.Ref, freq);
            c.ErrorNS = 0;
            c.Ready = true;
            p = c.Params_;
            return true;
        }
        finally
        {
            c.Unlock();
        }
    }

    private static bool PrimeClockFromBootSample(CalibratedClock c, Sample boot, out Parameters p)
    {
        c.Lock();
        try
        {
            if (c.Ready || c.Ref.Count != 1)
            {
                p = c.Params_;
                return c.Ready;
            }
            p = default;
            Sample newest = c.Ref[0];
            if (newest.Before <= boot.After || newest.Ref <= boot.Ref)
            {
                return false;
            }
            ulong refInterval = (ulong)(newest.Ref - boot.Ref);
            if (refInterval < MinBootSampleInterval || refInterval > MaxBootSampleAge)
            {
                return false;
            }
            ulong minCount = (ulong)(newest.Before - boot.After);
            ulong maxCount = (ulong)(newest.After - boot.Before);
            if (!TimeMath.MulDiv64(minCount, TimeMath.NsPerSec, refInterval, out ulong minHz) || minHz == 0)
            {
                return false;
            }
            if (!TimeMath.MulDiv64(maxCount, TimeMath.NsPerSec, refInterval, out ulong maxHz) || maxHz < minHz || maxHz - minHz > minHz / MaxBootRelSpreadDiv)
            {
                return false;
            }
            c.Params_ = new Parameters(newest.After, newest.Ref, minHz + ((maxHz - minHz) / 2));
            c.Ready = true;
            p = c.Params_;
            return true;
        }
        finally
        {
            c.Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno GetTime(ClockID c, out long ns)
    {
        if (_domain is null)
        {
            return Inner.GetTime(c, out ns);
        }
        switch (c)
        {
            case ClockID.Monotonic:
            case ClockID.Realtime:
                break;
            case ClockID.MonotonicRaw when Inner.MonotonicRaw is not null:
                break;
            default:
                return Inner.GetTime(c, out ns);
        }
        ulong calibratedGen = Volatile.Read(ref _domainGen);
        (_, ulong gen1, bool ok1) = _domain.GuestCounterState();
        if (!ok1 || calibratedGen == 0 || gen1 != calibratedGen)
        {
            ns = _host.ClockGettime(c);
            return Errno.NOERRNO;
        }
        Errno err = Inner.GetTime(c, out long v);
        if (err != Errno.NOERRNO)
        {
            ns = 0;
            return err;
        }
        (_, ulong gen2, bool ok2) = _domain.GuestCounterState();
        if (!ok2 || gen2 != gen1 || Volatile.Read(ref _domainGen) != calibratedGen)
        {
            ns = _host.ClockGettime(c);
            return Errno.NOERRNO;
        }
        ns = v;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool MonotonicRawEnabled() => Inner.MonotonicRawEnabled();

    /// <inheritdoc/>
    public bool TSCSnapshot(out TSCSnapshot snap)
    {
        snap = default;
        if (_domain is null)
        {
            return Inner.TSCSnapshot(out snap);
        }
        ulong calibratedGen = Volatile.Read(ref _domainGen);
        (_, ulong gen1, bool ok1) = _domain.GuestCounterState();
        if (!ok1 || calibratedGen == 0 || gen1 != calibratedGen)
        {
            return false;
        }
        if (!Inner.TSCSnapshot(out TSCSnapshot s))
        {
            return false;
        }
        (_, ulong gen2, bool ok2) = _domain.GuestCounterState();
        if (!ok2 || gen2 != gen1 || Volatile.Read(ref _domainGen) != calibratedGen)
        {
            return false;
        }
        snap = s;
        return true;
    }
}
