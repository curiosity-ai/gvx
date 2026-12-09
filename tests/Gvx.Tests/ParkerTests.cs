// Tests of Gvx.Sync.Parker, the gopark and goready replacement, with the
// futex that Gvx.Host installs on Linux and with the monitor fallback.

using Gvx.Sync;

namespace Gvx.Tests;

public class ParkerTests
{
    // Touching a Gvx.Host type runs its module initializer, which installs
    // the futex on Linux.
    private static readonly bool s_futex = InstallFutex();

    private static bool InstallFutex()
    {
        _ = typeof(Futex).TypeHandle;
        System.Runtime.CompilerServices.RuntimeHelpers.RunModuleConstructor(typeof(Futex).Module.ModuleHandle);
        return ParkerHost.Word is not null;
    }

    [Fact]
    public void FutexIsInstalledOnLinux() => Assert.Equal(OperatingSystem.IsLinux(), s_futex);

    [Fact]
    public void PermitBeforeParkReturnsAtOnce()
    {
        var p = new Parker();
        p.Unpark();
        Assert.True(p.Park(0));
        Assert.False(p.Park(0));
    }

    [Fact]
    public void ParkTimesOut()
    {
        var p = new Parker();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.False(p.Park(30));
        Assert.True(sw.ElapsedMilliseconds >= 25, sw.ElapsedMilliseconds.ToString(System.Globalization.CultureInfo.InvariantCulture));
        // A late Unpark leaves a permit.
        p.Unpark();
        Assert.True(p.Park(0));
    }

    [Fact]
    public void UnparkWakesABlockedThread()
    {
        // Rounds of a ping-pong between two threads, long enough apart that
        // the spin budget runs out and each Park blocks.
        Parker? a = null, b = null;
        var ready = new ManualResetEventSlim();
        const int rounds = 50;
        int seen = 0;
        var t = new Thread(() =>
        {
            b = Parker.Current;
            ready.Set();
            for (int i = 0; i < rounds; i++)
            {
                b.Park();
                Interlocked.Increment(ref seen);
                Thread.Sleep(1);
                a!.Unpark();
            }
        });
        a = Parker.Current;
        t.Start();
        ready.Wait(TestContext.Current.CancellationToken);
        for (int i = 0; i < rounds; i++)
        {
            Thread.Sleep(1);
            b!.Unpark();
            Assert.True(a.Park(10_000));
        }
        t.Join();
        Assert.Equal(rounds, seen);
    }
}
