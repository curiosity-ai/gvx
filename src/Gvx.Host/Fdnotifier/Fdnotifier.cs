// Port of pkg/fdnotifier: fdnotifier.go and poll_unsafe.go (Linux),
// fdnotifier_portable_xplat.go, fdnotifier_darwin.go, and fdnotifier_windows.go.
//
// Linux registers descriptors with one epoll instance in edge-triggered
// mode. A dedicated background thread waits on it and notifies the waiter
// queues. macOS and Windows keep the table of observed descriptors but never
// report events, as in Go.

using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Waiter;

namespace Gvx.Fdnotifier;

/// <summary>Translates host descriptor readiness into waiter notifications (Go: package fdnotifier).</summary>
public static class Fdnotifier
{
    private static readonly bool s_epoll = OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();

    private static readonly Notifier s_shared = new();

    /// <summary>Adds fd to the observed set. Throws if fd is already observed, as Go panics.</summary>
    public static Errno AddFD(int fd, Queue queue) => s_shared.AddFD(fd, queue);

    /// <summary>Updates the events fd is observed for from its queue.</summary>
    public static Errno UpdateFD(int fd) => s_shared.UpdateFD(fd);

    /// <summary>
    /// Removes fd from the observed set. On Linux an fd that is not observed
    /// throws NullReferenceException, as Go's nil dereference panics.
    /// </summary>
    public static void RemoveFD(int fd) => s_shared.RemoveFD(fd);

    /// <summary>Reports whether fd is observed. For tests.</summary>
    public static bool HasFD(int fd) => s_shared.HasFD(fd);

    /// <summary>Suspends notifications until Resume. Any thread may call Resume.</summary>
    public static void Pause() => s_shared.PauseMu.Wait();

    /// <summary>Ends a Pause.</summary>
    public static void Resume() => s_shared.PauseMu.Release();

    /// <summary>Polls fd without blocking and returns its ready events within mask.</summary>
    public static EventMask NonBlockingPoll(int fd, EventMask mask)
    {
        if (OperatingSystem.IsWindows())
        {
            return mask;
        }
        bool darwin = OperatingSystem.IsMacOS();
        Span<PollEvent> e = stackalloc PollEvent[1];
        e[0] = new PollEvent { FD = fd, Events = darwin ? ToDarwinPoll(mask) : (short)mask.ToLinux() };
        ReadOnlySpan<Timespec> zero = [default];
        while (true)
        {
            int n = darwin ? Posix.Poll(e, 0) : Posix.Ppoll(e, zero);
            if (n < 0 && HostErrno.FromResult(n) == Errno.EINTR)
            {
                continue;
            }
            if (n < 0)
            {
                return mask;
            }
            if (n == 0)
            {
                return 0;
            }
            return darwin ? FromDarwinPoll(e[0].Revents, mask) : EventMasks.FromLinux((uint)(ushort)e[0].Revents);
        }
    }

    // macOS poll(2) bits differ from Linux: POLLWRNORM equals POLLOUT, and there is no POLLRDHUP.
    private const short DarwinPollIn = 0x1, DarwinPollPri = 0x2, DarwinPollOut = 0x4, DarwinPollErr = 0x8, DarwinPollHUp = 0x10, DarwinPollRdNorm = 0x40;

    internal static short ToDarwinPoll(EventMask mask)
    {
        short ev = 0;
        if ((mask & EventMask.EventIn) != 0)
        {
            ev |= DarwinPollIn;
        }
        if ((mask & EventMask.EventPri) != 0)
        {
            ev |= DarwinPollPri;
        }
        if ((mask & (EventMask.EventOut | EventMask.EventWrNorm)) != 0)
        {
            ev |= DarwinPollOut;
        }
        if ((mask & EventMask.EventRdNorm) != 0)
        {
            ev |= DarwinPollRdNorm;
        }
        return ev;
    }

    internal static EventMask FromDarwinPoll(short revents, EventMask mask)
    {
        EventMask outm = 0;
        if ((revents & DarwinPollIn) != 0)
        {
            outm |= mask & EventMask.EventIn;
        }
        if ((revents & DarwinPollPri) != 0)
        {
            outm |= mask & EventMask.EventPri;
        }
        if ((revents & DarwinPollOut) != 0)
        {
            outm |= mask & (EventMask.EventOut | EventMask.EventWrNorm);
        }
        if ((revents & DarwinPollRdNorm) != 0)
        {
            outm |= mask & EventMask.EventRdNorm;
        }
        if ((revents & DarwinPollErr) != 0)
        {
            outm |= EventMask.EventErr;
        }
        if ((revents & DarwinPollHUp) != 0)
        {
            outm |= EventMask.EventHUp;
        }
        return outm;
    }

    private sealed class FdInfo(Queue queue)
    {
        public readonly Queue Queue = queue;

        // The current epoll registration id, or 0 (Linux); whether the queue waits (other hosts).
        public ulong Id;
        public bool Waiting;
    }

    /// <summary>Go: notifier. Lock order: PauseMu, then _mu.</summary>
    private sealed class Notifier
    {
        private const int EpollCtlAdd = 1, EpollCtlDel = 2, EpollCtlMod = 3;
        private const uint EpollEt = 0x80000000;

        // Go's sync.Mutex may be unlocked by another goroutine, so Pause uses a semaphore.
        public readonly SemaphoreSlim PauseMu = new(1, 1);
        private readonly Lock _mu = new();
        private int _epFD = -1;
        private Dictionary<int, FdInfo>? _fdMap;
        private Dictionary<ulong, Queue>? _queues;
        private ulong _lastID;

        // Go: waitFD. Caller holds _mu.
        private Errno WaitFD(int fd, FdInfo fi, EventMask mask)
        {
            if (mask == 0)
            {
                if (fi.Id != 0)
                {
                    Posix.EpollCtlDel(_epFD, EpollCtlDel, fd);
                    _queues!.Remove(fi.Id);
                    fi.Id = 0;
                }
                return Errno.NOERRNO;
            }
            int op = EpollCtlMod;
            ulong id = fi.Id;
            if (id == 0)
            {
                op = EpollCtlAdd;
                id = _lastID + 1;
                if (id == 0)
                {
                    return Errno.EOVERFLOW;
                }
            }
            int r = Posix.EpollCtl(_epFD, op, fd, mask.ToLinux() | EpollEt, id);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            if (op == EpollCtlAdd)
            {
                _lastID = id;
                fi.Id = id;
                _queues![id] = fi.Queue;
            }
            return Errno.NOERRNO;
        }

        public Errno AddFD(int fd, Queue queue)
        {
            lock (_mu)
            {
                if (_fdMap is null)
                {
                    if (s_epoll)
                    {
                        int epfd = Posix.EpollCreate1(0);
                        if (epfd < 0)
                        {
                            return HostErrno.FromResult(epfd);
                        }
                        _epFD = epfd;
                        _queues = [];
                        var t = new Thread(WaitAndNotify) { IsBackground = true, Name = "fdnotifier" };
                        _fdMap = [];
                        t.Start();
                    }
                    else
                    {
                        _fdMap = [];
                    }
                }
                if (_fdMap.ContainsKey(fd))
                {
                    throw new InvalidOperationException($"File descriptor {fd} added twice");
                }
                var info = new FdInfo(queue);
                if (!s_epoll)
                {
                    info.Waiting = queue.Events() != 0;
                    _fdMap[fd] = info;
                    return Errno.NOERRNO;
                }
                Errno err = WaitFD(fd, info, queue.Events());
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _fdMap[fd] = info;
                return Errno.NOERRNO;
            }
        }

        public Errno UpdateFD(int fd)
        {
            lock (_mu)
            {
                if (_fdMap is not null && _fdMap.TryGetValue(fd, out FdInfo? fi))
                {
                    if (!s_epoll)
                    {
                        fi.Waiting = fi.Queue.Events() != 0;
                        return Errno.NOERRNO;
                    }
                    return WaitFD(fd, fi, fi.Queue.Events());
                }
                return Errno.NOERRNO;
            }
        }

        public void RemoveFD(int fd)
        {
            lock (_mu)
            {
                if (!s_epoll)
                {
                    _fdMap?.Remove(fd);
                    return;
                }
                FdInfo? fi = null;
                _fdMap?.TryGetValue(fd, out fi);
                WaitFD(fd, fi!, 0);
                _fdMap!.Remove(fd);
            }
        }

        public bool HasFD(int fd)
        {
            lock (_mu)
            {
                return _fdMap is not null && _fdMap.ContainsKey(fd);
            }
        }

        private void WaitAndNotify()
        {
            int size = Posix.EpollEventSize;
            byte[] events = new byte[100 * size];
            while (true)
            {
                int v = Posix.EpollPwait(_epFD, events, -1);
                if (v < 0)
                {
                    if (HostErrno.FromResult(v) == Errno.EINTR)
                    {
                        continue;
                    }
                    return;
                }
                // Go calls sync.Goyield here so woken goroutines run before the
                // next wait. That yield stays inside the Go scheduler. The
                // host-level twin, sched_yield, hands the CPU to other
                // processes on a busy host and costs about 10 us per event,
                // while woken threads run anyway once this thread blocks in
                // epoll_pwait. So nothing yields here.
                Notify(events, v);
            }
        }

        private bool Notify(byte[] events, int count)
        {
            PauseMu.Wait();
            try
            {
                lock (_mu)
                {
                    bool notified = false;
                    for (int i = 0; i < count; i++)
                    {
                        Posix.EpollEventAt(events, i, out uint mask, out ulong id);
                        if (_queues!.TryGetValue(id, out Queue? q))
                        {
                            q.Notify(EventMasks.FromLinux(mask));
                            notified = true;
                        }
                    }
                    return notified;
                }
            }
            finally
            {
                PauseMu.Release();
            }
        }
    }
}
