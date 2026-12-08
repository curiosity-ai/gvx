// Pins two host behaviors the sandbox depends on. The Sentry calibrates the
// guest vDSO clocks against its cycle counter, and the guest vDSO reads the
// TSC itself, so on Linux amd64 the counter must be the TSC
// (pkg/sentry/time/tsc_amd64.s). Task goroutines must run on host threads
// that outlive them, as Go's runtime threads do (ptrace tracers).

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
