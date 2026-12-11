using System.Runtime;

namespace Gvx.Tests;

/// <summary>Checks the runtime settings that allocation tests rely on.</summary>
public class AllocTests
{
    /// <summary>
    /// A background GC voids every thread's allocation context at the end of
    /// its mark phase without crediting the unused remainder, so a thread that
    /// allocated nothing appears to allocate up to 8 KB. The test project
    /// therefore turns concurrent GC off (Batch latency mode).
    /// </summary>
    [Fact]
    public void BackgroundGcIsOff()
    {
        Assert.False(GCSettings.IsServerGC);
        Assert.Equal(GCLatencyMode.Batch, GCSettings.LatencyMode);
    }

    [Fact]
    public void MinKeepsTheSmallestWindow()
    {
        int calls = 0;
        long bytes = Alloc.MinWindows(() => ++calls == 3 ? 0 : 100);
        Assert.Equal(0, bytes);
        Assert.Equal(3, calls);
        Assert.Equal(0, Alloc.Min(static () => { }));
        Assert.True(Alloc.Min(static () => GC.KeepAlive(new byte[64])) >= 64);
    }
}
