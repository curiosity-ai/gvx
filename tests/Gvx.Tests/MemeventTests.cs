// Tests of Gvx.Sentry.Kernel.Memevent (pkg/sentry/kernel/memevent). The Go
// package has no importer and its events report host memory usage, so the
// tests check the event against the same sources rather than a golden.

using Google.Protobuf;
using Gvx.Errors;
using Gvx.Metric;
using Gvx.Sentry.Kernel.Memevent;
using MemoryUsageEvent = Gvx.Sentry.Kernel.Memevent.Proto.MemoryUsageEvent;

namespace Gvx.Tests;

public sealed class MemeventTests
{
    [Fact]
    public void EventsReportMappedAndTotalUsage()
    {
        // The syscalls fixture runs linux/amd64 guest binaries.
        Assert.SkipUnless(OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
            System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096, "the fixture runs linux/amd64 guest binaries");
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            var events = new List<MemoryUsageEvent>();
            var metrics = new MemoryEvents.Metrics(new MetricSet(new MetricGoldenTests.Capture()));
            void Collect(IMessage m)
            {
                lock (events)
                {
                    events.Add((MemoryUsageEvent)m);
                }
            }

            // A zero period starts nothing.
            var off = new MemoryEvents(f.K, 0, metrics, Collect);
            off.Start();
            off.Stop();
            Assert.Empty(events);
            Assert.Equal(0UL, metrics.TotalTicks.Value());

            var me = new MemoryEvents(f.K, 0, metrics, Collect);
            me.Emit();
            var mf = f.K.MemoryFile()!;
            Assert.Equal(Errno.NOERRNO, mf.TotalUsage(out ulong platform));
            ulong mapped = mf.Accounting().Copy().Stats.Mapped;
            Assert.Single(events);
            Assert.Equal(mapped, events[0].Mapped);
            Assert.Equal(platform + mapped, events[0].Total);
            Assert.Equal(1UL, metrics.TotalEvents.Value());

            // A running emitter emits at once and then once per period.
            var run = new MemoryEvents(f.K, 1_000_000, metrics, Collect);
            run.Start();
            var deadline = DateTime.UtcNow.AddSeconds(20);
            while (DateTime.UtcNow < deadline)
            {
                lock (events)
                {
                    if (events.Count >= 4)
                    {
                        break;
                    }
                }
                Thread.Sleep(1);
            }
            run.Stop();
            ulong ticks = metrics.TotalTicks.Value();
            Assert.True(ticks >= 3, $"ticks {ticks}");
            Assert.Equal(ticks + 1, metrics.TotalEvents.Value());
        }
        finally
        {
            f.Close();
        }
    }
}
