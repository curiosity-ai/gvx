// Tests for Gvx.Interop.HostThread (Go: pkg/hosttid, pkg/goid).

using Gvx.Interop;

namespace Gvx.Tests;

public sealed class HostThreadTests
{
    [Fact]
    public void IdsAreStablePerThreadAndDistinctAcrossThreads()
    {
        ulong a = HostThread.Current();
        Assert.NotEqual(0UL, a);
        Assert.Equal(a, HostThread.Current());
        if (OperatingSystem.IsLinux())
        {
            // The main thread of a process has tid == pid; others differ.
            Assert.True(File.Exists($"/proc/self/task/{a}/stat"));
        }
        ulong other = 0;
        long otherManaged = 0;
        var t = new Thread(() =>
        {
            other = HostThread.Current();
            otherManaged = HostThread.ManagedId();
        });
        t.Start();
        t.Join();
        Assert.NotEqual(a, other);
        Assert.NotEqual(HostThread.ManagedId(), otherManaged);
    }
}
