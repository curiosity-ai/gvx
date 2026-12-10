// Pins two host behaviors the sandbox depends on. The Sentry calibrates the
// guest vDSO clocks against its cycle counter, and the guest vDSO reads the
// counter itself, so on Linux the counter must be the TSC on amd64 and
// CNTVCT_EL0 on arm64 (pkg/sentry/time/tsc_amd64.s, tsc_arm64.s). Task
// goroutines must run on host threads that outlive them, as Go's runtime
// threads do (ptrace tracers).

using System.Runtime.InteropServices;
using Gvx.Interop;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Time;

namespace Gvx.Tests;

public sealed class HostThreadsAndCyclesTests
{
    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    public void LinuxCycleCounterIsTheTsc()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the TSC reader is linux/amd64");
        Assert.True(CycleCounter.Available);
        // The TSC is monotonic on one thread, so a read through the host
        // clocks lies between two direct reads.
        for (int i = 0; i < 100; i++)
        {
            ulong before = CycleCounter.Read();
            long mid = HostClocks.Instance.Rdtsc();
            ulong after = CycleCounter.Read();
            Assert.InRange((ulong)mid, before, after);
        }
    }

    [Fact]
    [System.Runtime.Versioning.SupportedOSPlatform("linux")]
    public void LinuxCycleCounterIsTheVirtualCounter()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.Arm64, "the CNTVCT_EL0 reader is linux/arm64");
        // Without the reader the Sentry fell back to Stopwatch ticks, which
        // the guest vDSO's CNTVCT_EL0 reads did not match: CLOCK_MONOTONIC
        // stood still in the sandbox.
        Assert.True(CycleCounter.Available);
        ulong freq = CycleCounter.Frequency();
        Assert.True(freq > 0);
        ulong start = CycleCounter.Read();
        long t0 = System.Diagnostics.Stopwatch.GetTimestamp();
        for (int i = 0; i < 100; i++)
        {
            ulong before = CycleCounter.Read();
            long mid = HostClocks.Instance.Rdtsc();
            ulong after = CycleCounter.Read();
            Assert.InRange((ulong)mid, before, after);
        }
        Thread.Sleep(200);
        double seconds = System.Diagnostics.Stopwatch.GetElapsedTime(t0).TotalSeconds;
        double ticks = CycleCounter.Read() - start;
        // The counter advances at CNTFRQ_EL0; allow for slow emulated hosts.
        Assert.InRange(ticks / freq / seconds, 0.5, 2.0);
        Assert.Equal(Sampler.DefaultOverheadCyclesFor(true, freq), Sampler.DefaultOverheadCycles);
    }

    [Fact]
    public void SamplerOverheadFollowsTheCounterFrequency()
    {
        // Go getDefaultArchOverheadCycles (sampler_arm64.go): 1000 cycles of
        // a 1 GHz clock, in ticks of the arm64 counter.
        Assert.Equal(1000, Sampler.DefaultOverheadCyclesFor(false, 0));
        Assert.Equal(1000, Sampler.DefaultOverheadCyclesFor(false, 62_500_000));
        Assert.Equal(62, Sampler.DefaultOverheadCyclesFor(true, 62_500_000));
        Assert.Equal(25, Sampler.DefaultOverheadCyclesFor(true, 25_000_000));
        Assert.Equal(24, Sampler.DefaultOverheadCyclesFor(true, 24_000_000));
        Assert.Equal(1000, Sampler.DefaultOverheadCyclesFor(true, 1_000_000_000));
        Assert.Equal(100 * Sampler.DefaultOverheadCycles, Sampler.MaxOverheadCycles);
        if (RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            Assert.Equal(1000, Sampler.DefaultOverheadCycles);
        }
    }

    [Fact]
    public void GoroutineThreadsReuseFinishedThreads()
    {
        // A finished goroutine's thread runs the next one instead of exiting,
        // so sequential goroutines share a few threads. Other tests may take
        // a parked thread, so allow some spread; without reuse all 20 differ.
        var seen = new HashSet<int>();
        for (int i = 0; i < 20; i++)
        {
            seen.Add(RunOnGoroutineThread());
        }
        Assert.True(seen.Count < 10, $"{seen.Count} distinct threads ran 20 sequential goroutines");
    }

    private static int RunOnGoroutineThread()
    {
        using var done = new ManualResetEventSlim();
        int id = 0;
        GoroutineThreads.Go(() =>
        {
            id = Environment.CurrentManagedThreadId;
            done.Set();
        }, "test goroutine");
        Assert.True(done.Wait(TimeSpan.FromSeconds(30)));
        // Let the thread park before the next start.
        Thread.Sleep(10);
        return id;
    }
}
