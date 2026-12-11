// Port of pkg/sentry/time/sampler.go, sampler_amd64.go, and sampler_arm64.go.

using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Sentry.Time;

/// <summary>A reference clock reading bracketed by two cycle counter readings (Go time.sample).</summary>
internal record struct Sample(long Before, long After, long Ref)
{
    /// <summary>The cycles spent taking the sample.</summary>
    public readonly long Overhead => After - Before;
}

/// <summary>A source of cycle counts and reference clock samples (Go referenceClocks).</summary>
internal interface IReferenceClocks
{
    /// <summary>Returns a count value from the cycle counter.</summary>
    long Cycles();

    /// <summary>Returns one sample of clock c, or an error.</summary>
    Errno Sample(ClockID c, out Sample s);
}

/// <summary>Collects samples of a reference clock against the cycle counter (Go time.sampler).</summary>
internal sealed class Sampler(ClockID clockID, IReferenceClocks clocks)
{
    /// <summary>The most tries to get a sample under the expected overhead.</summary>
    internal const int MaxSampleLoops = 5;

    /// <summary>The most samples kept.</summary>
    internal const int MaxSamples = 10;

    /// <summary>
    /// The default estimated sample overhead in cycles (Go
    /// defaultOverheadCycles): 1000 TSC cycles on amd64, and the same time in
    /// counter ticks on arm64 (Go getDefaultArchOverheadCycles), whose
    /// counter runs at CNTFRQ_EL0, usually 1 to 50 MHz.
    /// </summary>
    internal static readonly long DefaultOverheadCycles = DefaultOverheadCyclesFor(
        RuntimeInformation.ProcessArchitecture == Architecture.Arm64,
        OperatingSystem.IsLinux() ? CycleCounter.Frequency() : 0);

    /// <summary>The largest allowed sample overhead in cycles.</summary>
    internal static readonly long MaxOverheadCycles = 100 * DefaultOverheadCycles;

    /// <summary>
    /// Go defaultOverheadCycles for an architecture and counter frequency. A
    /// frequency of 0 (unknown) keeps the amd64 value.
    /// </summary>
    internal static long DefaultOverheadCyclesFor(bool arm64, ulong cntfrq)
    {
        if (!arm64 || cntfrq == 0)
        {
            return 1 * 1000;
        }
        // Go: frqRatio := 1000000000 / float64(cntfrq);
        // overheadCycles := (1 * 1000) / frqRatio; TSCValue(overheadCycles).
        double frqRatio = 1000000000 / (double)cntfrq;
        double overheadCycles = 1 * 1000 / frqRatio;
        return (long)overheadCycles;
    }

    /// <summary>The error Go reports as errOverheadTooHigh.</summary>
    internal const Errno ErrOverheadTooHigh = (Errno)(GoErr.Base + 0x7101);

    // Go appends to and reslices a slice; a ring of MaxSamples + 1 entries
    // keeps the same window without allocating per sample.
    private readonly Sample[] _ring = new Sample[MaxSamples + 1];
    private int _head;
    private int _count;

    public ClockID ClockID { get; } = clockID;

    /// <summary>The estimated sample overhead in cycles.</summary>
    public long Overhead { get; private set; } = DefaultOverheadCycles;

    /// <summary>The number of samples held.</summary>
    public int Count => _count;

    /// <summary>Returns sample i, oldest first.</summary>
    public Sample this[int i] => _ring[(_head + i) % _ring.Length];

    /// <summary>Discards all samples and restores the default overhead.</summary>
    public void Reset()
    {
        Overhead = DefaultOverheadCycles;
        _head = 0;
        _count = 0;
    }

    /// <summary>Returns a sample whose overhead is within the current estimate, raising it as needed.</summary>
    public Errno LowOverheadSample(out Sample samp)
    {
        while (true)
        {
            for (int i = 0; i < MaxSampleLoops; i++)
            {
                Errno err = clocks.Sample(ClockID, out samp);
                if (err != Errno.NOERRNO)
                {
                    samp = default;
                    return err;
                }
                if (samp.Before > samp.After)
                {
                    Log.Warningf($"TSC went backwards: {samp.Before} > {samp.After}");
                    continue;
                }
                if (samp.Overhead <= Overhead)
                {
                    return Errno.NOERRNO;
                }
            }

            long newOverhead = 2 * Overhead;
            if (newOverhead > MaxOverheadCycles)
            {
                if (Overhead == MaxOverheadCycles)
                {
                    samp = default;
                    return ErrOverheadTooHigh;
                }
                newOverhead = MaxOverheadCycles;
            }
            Overhead = newOverhead;
            Log.Debugf($"Time: Adjusting syscall overhead up to {Overhead}");
        }
    }

    /// <summary>Takes a new sample (Go sampler.Sample).</summary>
    public Errno TakeSample()
    {
        Errno err = LowOverheadSample(out Sample s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _ring[(_head + _count) % _ring.Length] = s;
        _count++;
        if (_count > MaxSamples)
        {
            _head = (_head + 1) % _ring.Length;
            _count--;
        }

        if (_count < 4)
        {
            return Errno.NOERRNO;
        }
        for (int i = _count - 4; i < _count; i++)
        {
            if (this[i].Overhead > Overhead / 2)
            {
                return Errno.NOERRNO;
            }
        }
        Overhead -= Overhead / 8;
        Log.Debugf($"Time: Adjusting syscall overhead down to {Overhead}");
        return Errno.NOERRNO;
    }

    /// <summary>Returns one reference clock reading without overhead checks.</summary>
    public Errno Syscall(out long now)
    {
        Errno err = clocks.Sample(ClockID, out Sample s);
        now = err == Errno.NOERRNO ? s.Ref : 0;
        return err;
    }

    /// <summary>Returns the current cycle count.</summary>
    public long Cycles() => clocks.Cycles();

    /// <summary>Returns the oldest and newest samples, if there are at least two.</summary>
    public bool Range(out Sample oldest, out Sample newest)
    {
        if (_count < 2)
        {
            oldest = default;
            newest = default;
            return false;
        }
        oldest = this[0];
        newest = this[_count - 1];
        return true;
    }
}
