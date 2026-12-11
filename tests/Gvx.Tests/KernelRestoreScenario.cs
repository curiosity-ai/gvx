// The restore half of oracle/kernelgolden/kernel_save_test.go: loads a
// SaveTo stream into a fresh kernel on the fixture's platform, as Go's
// kernelRestore does, and gives a fixture that drives the restored tasks.

using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using MemutilPkg = Gvx.Memutil.Memutil;

namespace Gvx.Tests;

internal sealed partial class KernelTestFixture
{
    /// <summary>
    /// Loads state into a fresh kernel with Kernel.LoadFrom (Go: kernelRestore)
    /// and returns a fixture for it. The restored tasks do not run until
    /// K.Start. from gives the alternate stack address and pipe count;
    /// context adds values to the context of the load (host files).
    /// </summary>
    public static KernelTestFixture Restore(byte[] state, KernelTestFixture? from, Func<IContext, IContext>? context = null) =>
        Restore(new MemoryStream(state), from, context, null);

    /// <summary>
    /// Loads the object streams of r into a fresh kernel. With makeLoader,
    /// the memory files come from the AsyncMFLoader it returns for the new
    /// main MemoryFile, as runsc's restore of split pages files does.
    /// </summary>
    public static KernelTestFixture Restore(Stream r, KernelTestFixture? from, Func<IContext, IContext>? context, Func<MemoryFile, AsyncMFLoader>? makeLoader)
    {
        // Go restores in the bubble that saved, whose clock goes on.
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler(from?.Sched?.Now ?? 0) };
        if (from is not null)
        {
            f._alt = from._alt;
            f._pipes = from._pipes;
            f._creds = from._creds;
        }
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        MemutilPkg.CreateMemFD("kernel-golden-restore", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        f.K = new KernelT(f.Plat);
        if (f.Sched is { } sched)
        {
            // Go's CPU meters and budgets read the bubble's clock.
            f.K.BandwidthClock = BandwidthClock.FromScheduler(() => sched.Now, sched);
        }
        lock (s_tableMu)
        {
            s_table ??= BuildTable();
        }
        TestSyscallRouter.Use(f.K, s_table);
        s_fixtures.Add(f.K, f);
        f.K.SetMemoryFile(mf!);
        Func<Gvx.Tcpip.MonotonicTime, Gvx.Tcpip.IClock>? oldClock = Gvx.Sentry.Socket.Netstack.TcpipLoad.ClockFactory;
        Gvx.Sentry.Socket.Netstack.TcpipLoad.ClockFactory = KernelSaveNet.RestoredClock(f.Sched);
        // Go restores inside the golden step's random source of zeros, which
        // seeds the restored netstack's random source.
        using IDisposable zeros = Rand.UseLocalReader(new KernelSaveScenario.ZeroStream());
        try
        {
            IContext ctx = f.K.SupervisorContext();
            ctx = context is null ? ctx : context(ctx);
            AsyncMFLoader? loader = makeLoader?.Invoke(mf!);
            f.K.LoadFrom(ctx, r, loader, new BubbleClocks(f.Sched), f.Sched, new KernelSaveNet.LoNetworkArgs());
            if (loader is not null)
            {
                loader.KickoffPrivate(ctx, MemoryFile.MemoryFileMapFromContext(ctx));
                if (loader.Wait() is { } lerr)
                {
                    throw lerr;
                }
            }
        }
        finally
        {
            Gvx.Sentry.Socket.Netstack.TcpipLoad.ClockFactory = oldClock;
        }
        return f;
    }
}
