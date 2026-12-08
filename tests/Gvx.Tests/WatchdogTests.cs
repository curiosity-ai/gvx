// Tests of the watchdog port (pkg/sentry/watchdog/watchdog.go): action
// parsing, the stuck goroutine filter over Go's stack dump format, and the
// start and stop of the monitor loop on a running kernel.

using Gvx.Abi;
using Gvx.Sentry;

namespace Gvx.Tests;

public sealed class WatchdogTests
{
    [Fact]
    public void ActionsParseAndFormatAsGo()
    {
        Assert.Equal(Watchdog.Action.LogWarning, Watchdog.ParseAction("log"));
        Assert.Equal(Watchdog.Action.LogWarning, Watchdog.ParseAction("logwarning"));
        Assert.Equal(Watchdog.Action.Panic, Watchdog.ParseAction("panic"));
        var e = Assert.Throws<FormatException>(() => Watchdog.ParseAction("Panic"));
        Assert.Equal("invalid watchdog action \"Panic\"", e.Message);
        Assert.Equal("logWarning", Watchdog.ActionString(Watchdog.Action.LogWarning));
        Assert.Equal("panic", Watchdog.ActionString(Watchdog.Action.Panic));
        Assert.Throws<InvalidOperationException>(() => Watchdog.ActionString((Watchdog.Action)7));
        Assert.Equal(180_000_000_000, Watchdog.DefaultOpts.TaskTimeout);
        Assert.Equal(30_000_000_000, Watchdog.DefaultOpts.StartupTimeout);
    }

    [Fact]
    public void StuckGoroutinesAreFilteredFromGoStacks()
    {
        const string stacks =
            "goroutine 1 [running]:\n" +
            "main.main()\n" +
            "\n" +
            "goroutine 7 [semacquire, 5 minutes]:\n" +
            "sync.runtime_Semacquire(...)\n" +
            "\n" +
            "goroutine 9 [select]:\n" +
            "kernel.(*Task).run()\n" +
            "\n" +
            "goroutine 12 [sync.RWMutex.RLock]:\n" +
            "vfs.(*Mount).x()\n" +
            "goroutine 13 [chan receive]:\n" +
            "foo()";
        string got = Watchdog.StuckGoroutineStacks(stacks, [9]);
        Assert.Equal(
            "\n" +
            "goroutine 7 [semacquire, 5 minutes]:\n" +
            "sync.runtime_Semacquire(...)\n" +
            "\n" +
            "goroutine 9 [select]:\n" +
            "kernel.(*Task).run()\n" +
            "\n" +
            "goroutine 12 [sync.RWMutex.RLock]:\n" +
            "vfs.(*Mount).x()\n",
            got);
        Assert.Equal("\n", Watchdog.StuckGoroutineStacks("goroutine 3 [running]:\nx\n", null));
    }

    [Fact]
    public void StartsAndStopsOnARunningKernel()
    {
        if (!OperatingSystem.IsLinux() || System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture !=
            System.Runtime.InteropServices.Architecture.X64)
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        try
        {
            var w = Watchdog.New(f.K, new Watchdog.Opts { TaskTimeout = 40_000_000, TaskTimeoutAction = Watchdog.Action.LogWarning });
            w.Start();
            w.Start();
            Thread.Sleep(100);
            w.Stop();
            w.Stop();
            w.Start();
            w.Stop();
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }
}
