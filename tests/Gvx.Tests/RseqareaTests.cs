// Consistency tests for pkg/sentry/platform/systrap/rseqarea. The area is
// per thread and per process, so there is no golden data.

using System.Runtime.InteropServices;
using Gvx.Sentry.Platform.Systrap.Rseqarea;

namespace Gvx.Tests;

public sealed class RseqareaTests
{
    [Fact]
    public void AreaHoldsTheCurrentCpu()
    {
        (ulong area, uint size) = Rseqarea.Thread();
        if (area == 0)
        {
            // No C library registration: the result of Go's nocgo build.
            Assert.Equal(0u, size);
            return;
        }
        Assert.True(size >= 20, $"size {size}");
        // struct rseq starts with u32 cpu_id_start and u32 cpu_id. A
        // registered thread holds a CPU number in both.
        int cpuIdStart = Marshal.ReadInt32((nint)area);
        int cpuId = Marshal.ReadInt32((nint)area + 4);
        Assert.InRange(cpuIdStart, 0, 1 << 16);
        Assert.InRange(cpuId, 0, 1 << 16);

        // Another thread has its own area.
        ulong other = 0;
        var t = new Thread(() => other = Rseqarea.Thread().Area);
        t.Start();
        t.Join();
        Assert.NotEqual(0UL, other);
        Assert.NotEqual(area, other);
    }
}
