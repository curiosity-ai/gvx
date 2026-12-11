// Differential tests for Gvx.Fdnotifier (Go: pkg/fdnotifier) against
// tests/golden/fdnotifier.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sync;
using Gvx.Waiter;
using FN = Gvx.Fdnotifier.Fdnotifier;

namespace Gvx.Tests;

// The notifier is process-wide, so these tests never run in parallel with each other.
[CollectionDefinition("fdnotifier", DisableParallelization = true)]
public sealed class FdnotifierCollection;

[Collection("fdnotifier")]
public sealed class FdnotifierGoldenTests
{
    private sealed class RecordingQueue : IEventListener
    {
        public readonly Queue Q = new();
        public readonly Entry E;
        public readonly Notification Wake = new();
        private readonly Lock _mu = new();
        private EventMask _got;

        public RecordingQueue(EventMask mask)
        {
            E = new Entry(this, mask);
            Q.EventRegister(E);
        }

        public void NotifyEvent(EventMask mask)
        {
            lock (_mu)
            {
                _got |= mask;
            }
            Wake.Notify();
        }

        public EventMask Take()
        {
            lock (_mu)
            {
                EventMask g = _got;
                _got = 0;
                return g;
            }
        }
    }

    private static RecordingQueue Q(HostScript s, string name) => (RecordingQueue)s.Extra[name];

    private static string Hex(EventMask m) => $"0x{(ulong)m:x}";

    internal static readonly Dictionary<string, HostOp> Ops = new()
    {
        ["nqueue"] = (s, a) =>
        {
            s.Extra[a[0]] = new RecordingQueue((EventMask)HostScript.Atoi(a[1]));
            return "0";
        },
        ["setmask"] = (s, a) =>
        {
            RecordingQueue h = Q(s, a[0]);
            h.E.SetQueuedMask(h.Q, (EventMask)HostScript.Atoi(a[1]));
            return "0";
        },
        ["waitev"] = (s, a) =>
        {
            RecordingQueue h = Q(s, a[0]);
            if (h.Wake.Receive(HostScript.Atoi(a[1])))
            {
                Thread.Sleep(20);
            }
            h.Wake.TryReceive();
            EventMask got = h.Take();
            return got == 0 ? "none" : Hex(got);
        },
        ["addfd"] = (s, a) =>
        {
            try
            {
                return HostScript.Err(FN.AddFD(s.Raw(a[0]), Q(s, a[1]).Q));
            }
            catch (InvalidOperationException)
            {
                return "panic";
            }
        },
        ["updatefd"] = (s, a) => HostScript.Err(FN.UpdateFD(s.Raw(a[0]))),
        ["removefd"] = (s, a) =>
        {
            try
            {
                FN.RemoveFD(s.Raw(a[0]));
                return "0";
            }
            catch (NullReferenceException)
            {
                return "panic";
            }
        },
        ["hasfd"] = (s, a) => FN.HasFD(s.Raw(a[0])) ? "true" : "false",
        ["nbpoll"] = (s, a) => Hex(FN.NonBlockingPoll(s.Raw(a[0]), (EventMask)HostScript.Atoi(a[1]))),
        ["pause"] = (s, a) =>
        {
            FN.Pause();
            return "0";
        },
        ["resume"] = (s, a) =>
        {
            FN.Resume();
            return "0";
        },
    };

    [Fact]
    public void Script() => HostScript.Run("fdnotifier", "script.txt", Ops);

    [Fact]
    public async Task ReadinessWaiterPendingAndInline()
    {
        var w = new Gvx.Fdnotifier.ReadinessWaiter();
        // An event with no waiter stays pending and completes the next wait at once.
        w.NotifyEvent(EventMask.EventIn);
        w.NotifyEvent(EventMask.EventOut);
        ValueTask<EventMask> t = w.WaitAsync();
        Assert.True(t.IsCompletedSuccessfully);
        Assert.Equal(EventMask.EventIn | EventMask.EventOut, await t);
        // A waiting continuation runs on the notifying thread.
        int ranOn = -1;
        EventMask got = 0;
        async Task Waiter()
        {
            got = await w.WaitAsync();
            ranOn = Environment.CurrentManagedThreadId;
        }
        Task waiter = Waiter();
        Assert.False(waiter.IsCompleted);
        Assert.Throws<InvalidOperationException>(() => w.WaitAsync());
        var notifier = new Thread(() => w.NotifyEvent(EventMask.EventHUp));
        notifier.Start();
        notifier.Join();
        Assert.True(waiter.IsCompleted);
        Assert.Equal(notifier.ManagedThreadId, ranOn);
        Assert.Equal(EventMask.EventHUp, got);
    }

    [Fact]
    public async Task ReadinessWaiterThroughEpoll()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "epoll");
        Assert.Equal(0, Posix.Pipe2(HostScript.OCloexec | HostScript.ONonblock, out int r, out int w));
        var q = new Queue();
        var ready = new Gvx.Fdnotifier.ReadinessWaiter();
        q.EventRegister(new Entry(ready, EventMask.EventIn));
        Assert.Equal(Errno.NOERRNO, FN.AddFD(r, q));
        try
        {
            byte[] buf = new byte[1];
            for (int i = 0; i < 100; i++)
            {
                Posix.Write(w, buf);
                Assert.Equal(EventMask.EventIn, await ready.WaitAsync());
                Assert.Equal(1, Posix.Read(r, buf));
            }
            // Leave the notifier thread before cleanup and the test runner's code.
            await Task.Yield();
        }
        finally
        {
            FN.RemoveFD(r);
            Posix.Close(r);
            Posix.Close(w);
        }
    }

    [Fact]
    public void WakeupDoesNotAllocate()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "epoll");
        Assert.Equal(0, Posix.Pipe2(HostScript.OCloexec | HostScript.ONonblock, out int r, out int w));
        var q = new Queue();
        var entry = Entry.NewChannelEntry(EventMask.EventIn, out Notification ch);
        q.EventRegister(entry);
        Assert.Equal(Errno.NOERRNO, FN.AddFD(r, q));
        try
        {
            byte[] buf = new byte[1];
            long bytes = Alloc.Min(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    Posix.Write(w, buf);
                    if (!ch.Receive(5000))
                    {
                        throw new TimeoutException();
                    }
                    Posix.Read(r, buf);
                }
            });
            Assert.Equal(0, bytes);
        }
        finally
        {
            FN.RemoveFD(r);
            Posix.Close(r);
            Posix.Close(w);
        }
    }
}
