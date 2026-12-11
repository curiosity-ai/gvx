// Tests of the deferred host wakeups of the futex manager (Futex.cs): a wake
// sets the waiter's signal and dequeues it under the bucket lock, and the
// thread blocked on the signal is unparked once the waker holds no bucket
// lock. Every wake path must still wake a blocked thread.

using Gvx.Errors;
using Gvx.Sentry.Kernel.Futex;
using Gvx.Sync;
using FakeTarget = Gvx.Tests.FutexGoldenTests.FakeTarget;
using FxWaiter = Gvx.Sentry.Kernel.Futex.Waiter;

namespace Gvx.Tests;

public sealed class FutexDeferredWakeTests
{
    // Queues a waiter on addr and blocks a thread on it; wake must make that
    // thread return. Returns whether the waiter was signalled by the time
    // wake returned.
    private static bool BlockedThreadWakes(ulong addr, uint tid, Func<Manager, FakeTarget, Errno> wake, bool priv = true)
    {
        var t = new FakeTarget();
        t.Mem[addr] = 0;
        Manager m = Manager.NewManager();
        FxWaiter w = FxWaiter.NewWaiter();
        if (tid == 0)
        {
            Assert.Equal(Errno.NOERRNO, m.WaitPrepare(w, t, new Addr(addr), priv, 0, ~0u));
        }
        else
        {
            // Another owner holds the PI futex, so the waiter queues.
            t.Mem[addr] = 7;
            Assert.Equal(Errno.NOERRNO, m.LockPI(w, t, new Addr(addr), tid, true, false, out bool success));
            Assert.False(success);
        }
        var parked = new ManualResetEventSlim();
        var never = new Notification();
        int got = -2;
        var thread = new Thread(() =>
        {
            parked.Set();
            got = Notification.ReceiveAny(w.C, never, 10_000_000_000);
        });
        thread.Start();
        parked.Wait(TestContext.Current.CancellationToken);
        // Let the thread spin out and block on its futex.
        Thread.Sleep(20);
        Assert.Equal(Errno.NOERRNO, wake(m, t));
        // The receiver can take the signal before it stores the result, so
        // read the result only after the thread has finished. The receive
        // waits 10 s, so 0 means the wake reached the blocked thread.
        Assert.True(thread.Join(10_000));
        m.WaitComplete(w, t);
        return Volatile.Read(ref got) == 0;
    }

    [Fact]
    public void WakeWakesBlockedThread() =>
        Assert.True(BlockedThreadWakes(0x1000, 0, (m, t) => m.Wake(t, new Addr(0x1000), true, ~0u, 1, out _)));

    [Fact]
    public void WakeOpWakesBlockedThread() =>
        // op 0 sets addr2 to 0 and compares with 0 for equality.
        Assert.True(BlockedThreadWakes(0x1000, 0, (m, t) => m.WakeOp(t, new Addr(0x1000), new Addr(0x2000), true, 1, 1, 0, out _)));

    [Fact]
    public void RequeueWakesBlockedThread() =>
        Assert.True(BlockedThreadWakes(0x1000, 0, (m, t) => m.Requeue(t, new Addr(0x1000), new Addr(0x9000), true, 1, 1, out _)));

    [Fact]
    public void SharedKeyWakeWakesBlockedThread() =>
        Assert.True(BlockedThreadWakes(0x10040, 0, (m, t) => m.Wake(t, new Addr(0x10040), false, ~0u, 1, out _), priv: false));

    [Fact]
    public void UnlockPIWakesBlockedThread() =>
        Assert.True(BlockedThreadWakes(0x1000, 9, (m, t) =>
        {
            // The owner (7) unlocks; the waiter becomes the owner.
            Errno e = m.UnlockPI(t, new Addr(0x1000), 7, true);
            Assert.Equal(9u, t.Get(0x1000) & 0x3fffffff);
            return e;
        }));

    [Fact]
    public void DeferredWakeDoesNotAllocate()
    {
        // A peer thread blocks on its waiter in a loop; the measured thread
        // wakes it through the deferred path each round.
        var t = new FakeTarget();
        t.Mem[0x1000] = 0;
        Manager m = Manager.NewManager();
        FxWaiter w = FxWaiter.NewWaiter();
        var ready = new Notification();
        var stop = new Notification();
        var peer = new Thread(() =>
        {
            while (true)
            {
                ready.Notify();
                if (Notification.ReceiveAny(w.C, stop, -1) == 1)
                {
                    return;
                }
            }
        });
        peer.Start();
        long woken = 0;
        long allocated = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                ready.Receive();
                m.WaitPrepare(w, t, new Addr(0x1000), true, 0, ~0u);
                m.Wake(t, new Addr(0x1000), true, ~0u, 1, out long c);
                woken += c;
                m.WaitComplete(w, t);
            }
        });
        stop.Notify();
        Assert.True(peer.Join(10_000));
        Assert.Equal(0, allocated);
        Assert.True(woken > 0);
    }

    [Fact]
    public void WakeSignalsBeforeItReturns()
    {
        // The signal is set and the waiter dequeued under the lock; only the
        // host wakeup waits. A waiter that polls sees the wake at once.
        var t = new FakeTarget();
        t.Mem[0x1000] = 0;
        Manager m = Manager.NewManager();
        FxWaiter a = FxWaiter.NewWaiter();
        FxWaiter b = FxWaiter.NewWaiter();
        Assert.Equal(Errno.NOERRNO, m.WaitPrepare(a, t, new Addr(0x1000), true, 0, ~0u));
        Assert.Equal(Errno.NOERRNO, m.WaitPrepare(b, t, new Addr(0x1000), true, 0, ~0u));
        Assert.Equal(Errno.NOERRNO, m.Wake(t, new Addr(0x1000), true, ~0u, 1, out long n));
        Assert.Equal(1, n);
        Assert.True(a.C.Pending);
        Assert.False(b.C.Pending);
        m.WaitComplete(a, t);
        m.WaitComplete(b, t);
    }
}
