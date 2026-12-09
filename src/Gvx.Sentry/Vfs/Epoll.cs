// Port of pkg/sentry/vfs/epoll.go, epoll_interest_list.go, and the epoll
// lock wrappers (epoll_mutex.go, epoll_instance_mutex.go).

using System.Buffers;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Waiter;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// Event storage for EpollInstance.ReadEvents: a caller span (usually on
/// the stack) that grows into an array rented from the shared pool, as Go's
/// append grows the slice. Dispose returns the array.
/// </summary>
public ref struct EpollEventBuffer
{
    /// <summary>The current storage.</summary>
    public Span<EpollEvent> Span;

    private EpollEvent[]? _rented;
    private readonly bool _grow;

    public EpollEventBuffer(Span<EpollEvent> initial, bool grow = true)
    {
        Span = initial;
        _grow = grow;
    }

    /// <summary>Makes room for more than n events, keeping the first n.</summary>
    internal void Grow(int n, int maxEvents)
    {
        if (!_grow)
        {
            throw new IndexOutOfRangeException();
        }
        int size = (int)Math.Min(maxEvents, Math.Max(2L * n, 64L));
        var next = ArrayPool<EpollEvent>.Shared.Rent(size);
        Span[..n].CopyTo(next);
        if (_rented is not null)
        {
            ArrayPool<EpollEvent>.Shared.Return(_rented);
        }
        _rented = next;
        Span = next;
    }

    /// <summary>Returns a rented array to the pool.</summary>
    public void Dispose()
    {
        if (_rented is not null)
        {
            ArrayPool<EpollEvent>.Shared.Return(_rented);
            _rented = null;
            Span = default;
        }
    }
}

/// <summary>Links epoll interests into ready lists.</summary>
internal struct EpollInterestLinker : ILinker<EpollInterest>
{
    public static ref Entry<EpollInterest> Links(EpollInterest elem) => ref elem.ReadyEntry;
}

/// <summary>The key of an epoll interest: a file and a file descriptor number.</summary>
internal readonly partial record struct EpollInterestKey(FileDescription File, int Num);

/// <summary>An interest of an epoll instance in one file (Go epollInterest).</summary>
internal sealed partial class EpollInterest(EpollInstance epoll, EpollInterestKey key) : IEventListener
{
    public readonly EpollInstance Epoll = epoll;
    public readonly EpollInterestKey Key = key;
    public readonly Waiter.Entry WaiterEntry = new();

    // Mask is the epoll event mask; protected by Epoll.InterestMu.
    public uint Mask;

    // Ready, ReadyEntry, and ReadySeq are protected by Epoll.ReadyMu.
    public bool Ready;
    public Entry<EpollInterest> ReadyEntry;
    public uint ReadySeq;

    public int UserData0;
    public int UserData1;

    /// <summary>Marks the interest ready (Go epollInterest.NotifyEvent).</summary>
    public void NotifyEvent(EventMask mask)
    {
        bool newReady = false;
        lock (Epoll.ReadyMu)
        {
            if (!Ready)
            {
                newReady = true;
                Ready = true;
                Epoll.ReadyList.PushBack(this);
            }
            ReadySeq = Epoll.ReadySeqValue;
        }
        if (newReady)
        {
            Epoll.Q.Notify(EventMask.ReadableEvents);
        }
    }
}

/// <summary>An epoll instance (Go vfs.EpollInstance).</summary>
public sealed partial class EpollInstance : FileDescriptionImpl
{
    // epollCycleMu serializes cycle checks across instances.
    private static readonly Lock s_epollCycleMu = new();

    private readonly FileDescription _vfsfd = new();

    internal readonly Queue Q = new();

    internal readonly Lock InterestMu = new();
    internal Dictionary<EpollInterestKey, EpollInterest>? Interest = [];

    internal readonly Lock ReadyMu = new();
    internal Ilist.List<EpollInterest, EpollInterestLinker> ReadyList;
    internal uint ReadySeqValue;

    /// <summary>The epoll file description.</summary>
    public FileDescription VFSFileDescription() => _vfsfd;

    public override void Release(IContext ctx)
    {
        lock (InterestMu)
        {
            if (Interest is not null)
            {
                foreach (var (key, epi) in Interest)
                {
                    FileDescription file = key.File;
                    file.EventUnregister(epi.WaiterEntry);
                    epi.Mask = 0;
                    lock (file.EpollMu)
                    {
                        file.Epolls?.Remove(epi);
                    }
                }
            }
            Interest = null;
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override EventMask Readiness(EventMask mask)
    {
        if ((mask & EventMask.ReadableEvents) == 0)
        {
            return 0;
        }
        lock (InterestMu)
        {
            Ilist.List<EpollInterest, EpollInterestLinker> ready = default, notReady = default;
            lock (ReadyMu)
            {
                ready.PushBackList(ref ReadyList);
                ReadySeqValue++;
            }
            if (ready.Empty())
            {
                return 0;
            }
            try
            {
                EpollInterest? next;
                for (EpollInterest? epi = ready.Front(); epi is not null; epi = next)
                {
                    next = epi.ReadyEntry.Next;
                    EventMask wmask = EventMasks.FromLinux(epi.Mask);
                    if ((epi.Key.File.Readiness(wmask) & wmask) != 0)
                    {
                        return EventMask.ReadableEvents;
                    }
                    ready.Remove(epi);
                    notReady.PushBack(epi);
                }
                return 0;
            }
            finally
            {
                Requeue(ref ready, ref notReady, default);
            }
        }
    }

    // Requeue puts ready back at the front of the ready list and keeps the
    // interests in notReady that became ready during the scan.
    private void Requeue(ref Ilist.List<EpollInterest, EpollInterestLinker> ready, ref Ilist.List<EpollInterest, EpollInterestLinker> notReady, Ilist.List<EpollInterest, EpollInterestLinker> requeue)
    {
        bool notify = false;
        lock (ReadyMu)
        {
            ReadyList.PushFrontList(ref ready);
            EpollInterest? next;
            for (EpollInterest? epi = notReady.Front(); epi is not null; epi = next)
            {
                next = epi.ReadyEntry.Next;
                notReady.Remove(epi);
                if (epi.ReadySeq == ReadySeqValue)
                {
                    ReadyList.PushBack(epi);
                    notify = true;
                }
                else
                {
                    epi.Ready = false;
                }
            }
            ReadyList.PushBackList(ref requeue);
        }
        if (notify)
        {
            Q.Notify(EventMask.ReadableEvents);
        }
    }

    public override Errno EventRegister(Waiter.Entry e)
    {
        Q.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Waiter.Entry e) => Q.EventUnregister(e);

    public override bool Epollable() => true;

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        return Errno.NOERRNO;
    }

    /// <summary>Adds an interest in (file, num) (EPOLL_CTL_ADD).</summary>
    public Errno AddInterest(FileDescription file, int num, EpollEvent ev)
    {
        EpollInstance? subep = file.Impl() as EpollInstance;
        if ((ev.Events & Linux.EPOLLEXCLUSIVE) != 0)
        {
            if (subep is not null || (ev.Events & ~Linux.EPOLLEXCLUSIVE_OK_BITS) != 0)
            {
                return Errno.EINVAL;
            }
        }
        if (subep is not null)
        {
            lock (s_epollCycleMu)
            {
                if (subep.MightPoll(this))
                {
                    return Errno.ELOOP;
                }
                return AddInterestLocked(file, num, ev);
            }
        }
        return AddInterestLocked(file, num, ev);
    }

    private Errno AddInterestLocked(FileDescription file, int num, EpollEvent ev)
    {
        lock (InterestMu)
        {
            var key = new EpollInterestKey(file, num);
            if (Interest!.ContainsKey(key))
            {
                return Errno.EEXIST;
            }
            uint mask = ev.Events | Linux.EPOLLERR | Linux.EPOLLHUP;
            var epi = new EpollInterest(this, key) { Mask = mask, UserData0 = ev.Data0, UserData1 = ev.Data1 };
            Interest[key] = epi;
            EventMask wmask = EventMasks.FromLinux(mask);
            epi.WaiterEntry.Init(epi, wmask);
            Errno err = file.EventRegister(epi.WaiterEntry);
            if (err != Errno.NOERRNO)
            {
                RemoveLocked(epi);
                return err;
            }
            EventMask m = file.Readiness(wmask) & wmask;
            if (m != 0)
            {
                epi.NotifyEvent(m);
            }
            lock (file.EpollMu)
            {
                (file.Epolls ??= [])[epi] = 0;
            }
            return Errno.NOERRNO;
        }
    }

    private bool MightPoll(EpollInstance ep2) => MightPollRecursive(ep2, 4); // Linux: fs/eventpoll.c:EP_MAX_NESTS

    private bool MightPollRecursive(EpollInstance ep2, int remainingRecursion)
    {
        lock (InterestMu)
        {
            if (Interest is null)
            {
                return false;
            }
            foreach (EpollInterestKey key in Interest.Keys)
            {
                if (key.File.Impl() is not EpollInstance nextep)
                {
                    continue;
                }
                if (ReferenceEquals(nextep, ep2) || remainingRecursion == 0)
                {
                    return true;
                }
                if (nextep.MightPollRecursive(ep2, remainingRecursion - 1))
                {
                    return true;
                }
            }
            return false;
        }
    }

    /// <summary>Changes the interest in (file, num) (EPOLL_CTL_MOD).</summary>
    public Errno ModifyInterest(FileDescription file, int num, EpollEvent ev)
    {
        if ((ev.Events & Linux.EPOLLEXCLUSIVE) != 0)
        {
            return Errno.EINVAL;
        }
        lock (InterestMu)
        {
            if (Interest is null || !Interest.TryGetValue(new EpollInterestKey(file, num), out EpollInterest? epi))
            {
                return Errno.ENOENT;
            }
            if ((epi.Mask & Linux.EPOLLEXCLUSIVE) != 0)
            {
                return Errno.EINVAL;
            }
            uint mask = ev.Events | Linux.EPOLLERR | Linux.EPOLLHUP;
            epi.Mask = mask;
            epi.UserData0 = ev.Data0;
            epi.UserData1 = ev.Data1;
            file.EventUnregister(epi.WaiterEntry);
            EventMask wmask = EventMasks.FromLinux(mask);
            epi.WaiterEntry.Init(epi, wmask);
            Errno err = file.EventRegister(epi.WaiterEntry);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            EventMask m = file.Readiness(wmask) & wmask;
            if (m != 0)
            {
                epi.NotifyEvent(m);
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Removes the interest in (file, num) (EPOLL_CTL_DEL).</summary>
    public Errno DeleteInterest(FileDescription file, int num)
    {
        lock (InterestMu)
        {
            if (Interest is null || !Interest.TryGetValue(new EpollInterestKey(file, num), out EpollInterest? epi))
            {
                return Errno.ENOENT;
            }
            file.EventUnregister(epi.WaiterEntry);
            RemoveLocked(epi);
            lock (file.EpollMu)
            {
                file.Epolls?.Remove(epi);
            }
            return Errno.NOERRNO;
        }
    }

    internal void RemoveLocked(EpollInterest epi)
    {
        Interest!.Remove(epi.Key);
        epi.Mask = 0;
        lock (ReadyMu)
        {
            if (epi.Ready)
            {
                epi.Ready = false;
                ReadyList.Remove(epi);
            }
        }
    }

    /// <summary>
    /// Writes up to maxEvents ready events into events (Go ReadEvents, which
    /// appends to a slice). Returns the number written. Allocates nothing;
    /// events must hold every ready event up to maxEvents.
    /// </summary>
    public int ReadEvents(Span<EpollEvent> events, int maxEvents)
    {
        var buf = new EpollEventBuffer(events, grow: false);
        return ReadEvents(ref buf, maxEvents);
    }

    /// <summary>
    /// Writes up to maxEvents ready events into buf, growing it from the
    /// array pool when its span fills, as Go's append grows the slice.
    /// Returns the number written; the events are buf.Span[..n].
    /// </summary>
    public int ReadEvents(ref EpollEventBuffer buf, int maxEvents)
    {
        lock (InterestMu)
        {
            Ilist.List<EpollInterest, EpollInterestLinker> ready = default, notReady = default, requeue = default;
            lock (ReadyMu)
            {
                ready.PushBackList(ref ReadyList);
                ReadySeqValue++;
            }
            if (ready.Empty())
            {
                return 0;
            }
            int i = 0;
            try
            {
                EpollInterest? next;
                for (EpollInterest? epi = ready.Front(); epi is not null; epi = next)
                {
                    next = epi.ReadyEntry.Next;
                    ready.Remove(epi);
                    EventMask wmask = EventMasks.FromLinux(epi.Mask);
                    EventMask ievents = epi.Key.File.Readiness(wmask) & wmask;
                    if (ievents == 0)
                    {
                        notReady.PushBack(epi);
                        continue;
                    }
                    if ((epi.Mask & Linux.EPOLLONESHOT) != 0)
                    {
                        epi.Mask &= Linux.EP_PRIVATE_BITS;
                        notReady.PushBack(epi);
                    }
                    else if ((epi.Mask & Linux.EPOLLET) != 0)
                    {
                        notReady.PushBack(epi);
                    }
                    else
                    {
                        requeue.PushBack(epi);
                    }
                    if (i == buf.Span.Length)
                    {
                        buf.Grow(i, maxEvents);
                    }
                    buf.Span[i] = new EpollEvent { Events = ievents.ToLinux(), Data0 = epi.UserData0, Data1 = epi.UserData1 };
                    i++;
                    if (i == maxEvents)
                    {
                        break;
                    }
                }
                return i;
            }
            finally
            {
                Requeue(ref ready, ref notReady, requeue);
            }
        }
    }

    /// <summary>Creates an epoll file description (epoll_create(2)).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfs, out FileDescription? fd)
    {
        fd = null;
        VirtualDentry vd = vfs.NewAnonVirtualDentry("[eventpoll]");
        try
        {
            var ep = new EpollInstance();
            Errno err = ep._vfsfd.Init(ep, Linux.O_RDWR, Auth.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                DenyPRead = true,
                DenyPWrite = true,
                UseDentryMetadata = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = ep._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }
}

public sealed partial class VirtualFilesystem
{
    /// <summary>Creates an epoll file description (Go NewEpollInstanceFD).</summary>
    public Errno NewEpollInstanceFD(IContext ctx, out FileDescription? fd) => EpollInstance.New(ctx, this, out fd);
}
