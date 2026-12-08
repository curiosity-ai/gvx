using Gvx.Errors;
using Gvx.Sync;
using Gvx.Waiter;

namespace Gvx.Tests;

/// <summary>Behavior tests for pkg/waiter and pkg/context, mirroring waiter_test.go.</summary>
public sealed class WaiterContextTests
{
    private sealed class Recorder : IEventListener
    {
        public readonly List<EventMask> Got = [];

        public void NotifyEvent(EventMask mask) => Got.Add(mask);
    }

    private sealed class QueueWaitable : IWaitable
    {
        public readonly Queue Q = new();
        public EventMask Ready { get; set; }

        public EventMask Readiness(EventMask mask) => Ready & mask;

        public Errno EventRegister(Entry e)
        {
            Q.EventRegister(e);
            return Errno.NOERRNO;
        }

        public void EventUnregister(Entry e) => Q.EventUnregister(e);
    }

    [Fact]
    public void EventMaskMatchesLinuxPollBits()
    {
        Assert.Equal(0x2000UL | 0x100 | 0x40 | 0x1f, (ulong)EventMask.AllEvents);
        Assert.Equal(EventMask.EventIn | EventMask.EventHUp, EventMasks.FromLinux(0x1011));
        Assert.Equal(0x41u, (EventMask.ReadableEvents).ToLinux());
    }

    [Fact]
    public void QueueNotifiesMatchingEntriesInOrder()
    {
        var q = new Queue();
        var a = new Recorder();
        var b = new Recorder();
        var ea = new Entry(a, EventMask.EventIn);
        var eb = new Entry(b, EventMask.EventIn | EventMask.EventOut);
        Assert.True(q.IsEmpty);
        q.EventRegister(ea);
        q.EventRegister(eb);
        Assert.Equal(EventMask.EventIn | EventMask.EventOut, q.Events());
        q.Notify(EventMask.EventOut | EventMask.EventErr);
        q.Notify(EventMask.EventIn);
        Assert.Equal([EventMask.EventIn], a.Got);
        Assert.Equal([EventMask.EventOut, EventMask.EventIn], b.Got);
        eb.SetQueuedMask(q, EventMask.EventPri);
        q.EventUnregister(ea);
        q.Notify(EventMask.AllEvents);
        Assert.Single(a.Got);
        Assert.Equal(EventMask.EventPri, b.Got[^1]);
        q.EventUnregister(eb);
        Assert.True(q.IsEmpty);
        Assert.Equal(EventMask.None, q.Events());
    }

    [Fact]
    public void NotificationKeepsOneSignal()
    {
        var n = new Notification();
        Assert.False(n.TryReceive());
        n.Notify();
        n.Notify();
        Assert.True(n.Pending);
        Assert.True(n.TryReceive());
        Assert.False(n.TryReceive());
        Assert.False(n.Receive(10));
        var t = new Thread(() =>
        {
            Thread.Sleep(20);
            n.Notify();
        });
        t.Start();
        Assert.True(n.Receive(5000));
        t.Join();
    }

    [Fact]
    public void NoTaskBlocksInterruptsAndTimesOut()
    {
        var ctx = Context.Background();
        var c = new Notification();
        c.Notify();
        Assert.Equal(Errno.NOERRNO, ctx.Block(c));

        var nt = new NoTask();
        nt.Interrupt();
        Assert.True(nt.Interrupted());
        Assert.Equal(Errno.EINTR, nt.Block(new Notification()));
        Assert.False(nt.Interrupted());

        Assert.Equal(Errno.ETIMEDOUT, nt.BlockWithTimeout(new Notification(), true, 20_000_000, out long left));
        Assert.Equal(0, left);

        // Notify until the waiter wakes. A single notification can fire before
        // the waiter registers when the machine is loaded, and waiter queues
        // are edge-triggered, so it would be lost.
        var w = new QueueWaitable();
        var woke = new ManualResetEventSlim();
        var t = new Thread(() =>
        {
            do
            {
                w.Q.Notify(EventMask.EventIn);
            }
            while (!woke.Wait(20));
        });
        t.Start();
        Assert.True(nt.BlockWithTimeoutOn(w, EventMask.EventIn, 30_000_000_000, out left));
        woke.Set();
        Assert.True(left > 0 && left < 30_000_000_000);
        t.Join();
        Assert.True(w.Q.IsEmpty);
    }

    [Fact]
    public void ContextValuesChain()
    {
        var bg = Context.Background();
        Assert.Same(bg, Context.Background());
        var c1 = Context.WithValue(bg, "a", 1);
        var c2 = Context.WithValues(c1, new Dictionary<object, object?> { ["b"] = 2, [3] = "three" });
        Assert.Same(c1, Context.WithValues(c1, new Dictionary<object, object?>()));
        Assert.Equal(1, c2.Value("a"));
        Assert.Equal(2, c2.Value("b"));
        Assert.Equal("three", c2.Value(3));
        Assert.Null(c2.Value("missing"));
    }
}
