// Port of pkg/sentry/vfs/inotify.go, event_list.go, and the inotify lock
// wrappers (inotify_mutex.go, inotify_event_mutex.go).

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Ilist;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Usermem;
using Gvx.Waiter;

namespace Gvx.Sentry.Vfs;

/// <summary>Whether an inotify event concerns a path or an inode (Go EventType).</summary>
public enum EventType : byte
{
    /// <summary>The event is about a path, such as an open or a read.</summary>
    PathEvent,

    /// <summary>The event is about the inode itself, such as a deletion.</summary>
    InodeEvent,
}

/// <summary>Links inotify events into a queue.</summary>
internal struct InotifyEventLinker : ILinker<InotifyEvent>
{
    public static ref Entry<InotifyEvent> Links(InotifyEvent elem) => ref elem.Link;
}

/// <summary>An inotify instance (Go vfs.Inotify).</summary>
public sealed partial class Inotify : FileDescriptionImpl
{
    private const int InotifyEventBaseSize = 16;

    private readonly FileDescription _vfsfd = new();

    // _id identifies this instance in Watches maps.
    private readonly ulong _id;

    private readonly Queue _queue = new();

    // _evMu protects _events.
    private readonly Lock _evMu = new();
    private Ilist.List<InotifyEvent, InotifyEventLinker> _events;

    private readonly byte[] _scratch = new byte[InotifyEventBaseSize];

    // _mu protects _nextWatchMinusOne and _watches.
    private readonly Lock _mu = new();
    private int _nextWatchMinusOne;
    private readonly Dictionary<int, Watch> _watches = [];

    private Inotify(ulong id) => _id = id;

    internal ulong ID => _id;

    /// <summary>Creates an inotify file description (inotify_init1(2)).</summary>
    public static Errno New(IContext ctx, VirtualFilesystem vfsObj, uint flags, out FileDescription? fd)
    {
        fd = null;
        flags &= ~(uint)Linux.O_CLOEXEC;
        if ((flags & ~(uint)Linux.O_NONBLOCK) != 0)
        {
            return Errno.EINVAL;
        }
        ulong id = UniqueId.UniqueId.GlobalFromContext(ctx);
        VirtualDentry vd = vfsObj.NewAnonVirtualDentry($"[inotifyfd:{id}]");
        try
        {
            var i = new Inotify(id);
            Errno err = i._vfsfd.Init(i, flags, Auth.CredentialsFromContext(ctx), vd.Mount, vd.Dentry, new FileDescriptionOptions
            {
                UseDentryMetadata = true,
                DenyPRead = true,
                DenyPWrite = true,
            });
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = i._vfsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    public override void Release(IContext ctx)
    {
        var ds = new List<Dentry>();
        lock (_mu)
        {
            foreach (Watch w in _watches.Values)
            {
                Dentry d = w.Target;
                Watches ws = d.Watches() ?? throw new InvalidOperationException("Cannot remove watch from an unwatchable dentry");
                if (ws.Remove(this) == 0)
                {
                    ds.Add(d);
                }
            }
        }
        foreach (Dentry d in ds)
        {
            d.OnZeroWatches(ctx);
        }
    }

    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) =>
        throw new InvalidOperationException("Allocate should not be called on read-only inotify fds");

    public override Errno EventRegister(Waiter.Entry e)
    {
        _queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    public override void EventUnregister(Waiter.Entry e) => _queue.EventUnregister(e);

    public override EventMask Readiness(EventMask mask)
    {
        lock (_evMu)
        {
            return _events.Empty() ? 0 : mask & EventMask.ReadableEvents;
        }
    }

    public override bool Epollable() => true;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.ESPIPE;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EBADF;
    }

    /// <summary>Reads queued events into dst (read(2) on an inotify fd).</summary>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if (dst.NumBytes < InotifyEventBaseSize)
        {
            return Errno.EINVAL;
        }
        lock (_evMu)
        {
            if (_events.Empty())
            {
                return Errno.EAGAIN;
            }
            long writeLen = 0;
            for (InotifyEvent? it = _events.Front(); it is not null;)
            {
                InotifyEvent ev = it;
                it = it.Link.Next;
                if (dst.NumBytes < ev.SizeOf())
                {
                    if (writeLen > 0)
                    {
                        n = writeLen;
                        return Errno.NOERRNO;
                    }
                    return Errno.EINVAL;
                }
                _events.Remove(ev);
                Errno err = ev.CopyTo(ctx, _scratch, dst, out long w);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                writeLen += w;
                dst = dst.DropFirst(w);
            }
            n = writeLen;
            return Errno.NOERRNO;
        }
    }

    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (args[1].Int() != Linux.FIONREAD)
        {
            return Errno.ENOTTY;
        }
        uint n = 0;
        lock (_evMu)
        {
            for (InotifyEvent? e = _events.Front(); e is not null; e = e.Link.Next)
            {
                n += (uint)e.SizeOf();
            }
        }
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(buf, n);
        return uio.CopyOut(ctx, args[2].Pointer(), buf, default, out _);
    }

    internal void QueueEvent(InotifyEvent ev)
    {
        lock (_evMu)
        {
            InotifyEvent? last = _events.Back();
            if (last is not null && ev.EqualsEvent(last))
            {
                return;
            }
            _events.PushBack(ev);
        }
        _queue.Notify(EventMask.ReadableEvents);
    }

    private Watch NewWatchLocked(Dentry d, Watches ws, uint mask)
    {
        var w = new Watch(this, NextWatchIDLocked(), d, mask);
        _watches[w.Wd] = w;
        (ws.Ws ??= [])[_id] = w;
        return w;
    }

    private int NextWatchIDLocked() => ++_nextWatchMinusOne;

    /// <summary>Adds or updates a watch on target. Returns the watch descriptor.</summary>
    public int AddWatch(Dentry target, uint mask)
    {
        lock (_mu)
        {
            Watches ws = target.Watches()!;
            ws.Mu.EnterWriteLock();
            try
            {
                if (ws.Ws is not null && ws.Ws.TryGetValue(_id, out Watch? existing))
                {
                    uint newmask = mask;
                    if ((mask & Linux.IN_MASK_ADD) != 0)
                    {
                        newmask |= existing.Mask;
                    }
                    existing.Mask = newmask;
                    return existing.Wd;
                }
                return NewWatchLocked(target, ws, mask).Wd;
            }
            finally
            {
                ws.Mu.ExitWriteLock();
            }
        }
    }

    /// <summary>Removes the watch with descriptor wd and queues IN_IGNORED.</summary>
    public Errno RmWatch(IContext ctx, int wd)
    {
        Watch? w;
        int remaining;
        lock (_mu)
        {
            if (!_watches.Remove(wd, out w))
            {
                return Errno.EINVAL;
            }
            Watches ws = w.Target.Watches() ?? throw new InvalidOperationException("Watched dentry cannot have nil watch set");
            remaining = ws.Remove(this);
        }
        if (remaining == 0)
        {
            w.Target.OnZeroWatches(ctx);
        }
        QueueEvent(new InotifyEvent(wd, default, Linux.IN_IGNORED, 0));
        return Errno.NOERRNO;
    }

    internal bool RemoveWatchForDeletion(int wd)
    {
        lock (_mu)
        {
            return _watches.Remove(wd);
        }
    }
}

/// <summary>The inotify watches on a file (Go vfs.Watches).</summary>
public sealed partial class Watches
{
    internal readonly ReaderWriterLockSlim Mu = new(LockRecursionPolicy.SupportsRecursion);

    // Ws maps inotify instance IDs to watches.
    internal Dictionary<ulong, Watch>? Ws;

    /// <summary>The number of watches.</summary>
    public int Size()
    {
        Mu.EnterWriteLock();
        try
        {
            return Ws?.Count ?? 0;
        }
        finally
        {
            Mu.ExitWriteLock();
        }
    }

    internal int Remove(Inotify i)
    {
        Mu.EnterWriteLock();
        try
        {
            Ws?.Remove(i.ID);
            return Ws?.Count ?? 0;
        }
        finally
        {
            Mu.ExitWriteLock();
        }
    }

    /// <summary>Queues events for every watch that wants them. name is empty for events on the file itself.</summary>
    public void Notify(IContext ctx, ReadOnlySpan<byte> name, uint events, uint cookie, EventType et, bool unlinked)
    {
        bool hasExpired = false;
        Mu.EnterReadLock();
        try
        {
            if (Ws is not null)
            {
                foreach (Watch watch in Ws.Values)
                {
                    if (unlinked && watch.ExcludeUnlinked() && et == EventType.PathEvent)
                    {
                        continue;
                    }
                    if (watch.Notify(name, events, cookie))
                    {
                        hasExpired = true;
                    }
                }
            }
        }
        finally
        {
            Mu.ExitReadLock();
        }
        if (hasExpired)
        {
            CleanupExpiredWatches(ctx);
        }
    }

    private void CleanupExpiredWatches(IContext ctx)
    {
        var toRemove = new List<Watch>();
        Mu.EnterReadLock();
        try
        {
            if (Ws is not null)
            {
                foreach (Watch watch in Ws.Values)
                {
                    if (watch.Expired)
                    {
                        toRemove.Add(watch);
                    }
                }
            }
        }
        finally
        {
            Mu.ExitReadLock();
        }
        foreach (Watch watch in toRemove)
        {
            watch.Owner.RmWatch(ctx, watch.Wd);
        }
    }

    /// <summary>Queues IN_DELETE_SELF and IN_IGNORED and drops every watch, for a deleted file.</summary>
    public void HandleDeletion(IContext ctx)
    {
        Notify(ctx, default, Linux.IN_DELETE_SELF, 0, EventType.InodeEvent, true);
        Dictionary<ulong, Watch>? ws;
        Mu.EnterWriteLock();
        ws = Ws;
        Ws = null;
        Mu.ExitWriteLock();
        if (ws is null)
        {
            return;
        }
        foreach (Watch watch in ws.Values)
        {
            Inotify i = watch.Owner;
            if (i.RemoveWatchForDeletion(watch.Wd))
            {
                i.QueueEvent(new InotifyEvent(watch.Wd, default, Linux.IN_IGNORED, 0));
            }
        }
    }
}

/// <summary>One inotify watch on one file (Go vfs.Watch).</summary>
public sealed partial class Watch
{
    internal readonly Inotify Owner;
    internal readonly int Wd;
    internal readonly Dentry Target;
    private uint _mask;
    private int _expired;

    internal Watch(Inotify owner, int wd, Dentry target, uint mask)
    {
        Owner = owner;
        Wd = wd;
        Target = target;
        _mask = mask;
    }

    internal uint Mask
    {
        get => Volatile.Read(ref _mask);
        set => Volatile.Write(ref _mask, value);
    }

    internal bool Expired => Volatile.Read(ref _expired) == 1;

    /// <summary>Reports whether the watch ignores events on unlinked files.</summary>
    public bool ExcludeUnlinked() => (Mask & Linux.IN_EXCL_UNLINK) != 0;

    /// <summary>Queues an event if the watch wants it. Returns true if a oneshot watch expired.</summary>
    public bool Notify(ReadOnlySpan<byte> name, uint events, uint cookie)
    {
        if (Expired)
        {
            return false;
        }
        uint mask = Mask;
        if ((mask & events) == 0)
        {
            return false;
        }
        uint unmaskableBits = ~0u & ~(uint)Linux.IN_ALL_EVENTS;
        uint effectiveMask = unmaskableBits | mask;
        uint matchedEvents = effectiveMask & events;
        Owner.QueueEvent(new InotifyEvent(Wd, name, matchedEvents, cookie));
        if ((mask & Linux.IN_ONESHOT) != 0)
        {
            Volatile.Write(ref _expired, 1);
            return true;
        }
        return false;
    }
}

/// <summary>A queued inotify event (Go vfs.Event).</summary>
internal sealed partial class InotifyEvent
{
    private const int BaseSize = 16;

    public Entry<InotifyEvent> Link;
    private readonly int _wd;
    private readonly uint _mask;
    private readonly uint _cookie;
    private readonly uint _len;
    private readonly byte[]? _name;

    // A restored event.
    private InotifyEvent(int wd, uint mask, uint cookie, uint len, byte[]? name)
    {
        _wd = wd;
        _mask = mask;
        _cookie = cookie;
        _len = len;
        _name = name;
    }

    public InotifyEvent(int wd, ReadOnlySpan<byte> name, uint events, uint cookie)
    {
        _wd = wd;
        _mask = events;
        _cookie = cookie;
        if (!name.IsEmpty)
        {
            int unpaddedLen = name.Length + 1;
            _len = (uint)((unpaddedLen + BaseSize - 1) & ~(BaseSize - 1));
            _name = new byte[_len];
            name.CopyTo(_name);
        }
    }

    public int SizeOf() => BaseSize + (int)_len;

    public Errno CopyTo(IContext ctx, byte[] buf, IOSequence dst, out long n)
    {
        n = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0), (uint)_wd);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4), _mask);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(8), _cookie);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(12), _len);
        Errno err = dst.CopyOut(ctx, buf, out int c);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        int writeLen = c;
        dst = dst.DropFirst(c);
        if (_len > 0)
        {
            err = dst.CopyOut(ctx, _name, out c);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            writeLen += c;
        }
        if (writeLen != SizeOf())
        {
            throw new InvalidOperationException($"Serialized unexpected amount of data for an event, expected {SizeOf()}, wrote {writeLen}.");
        }
        n = writeLen;
        return Errno.NOERRNO;
    }

    public bool EqualsEvent(InotifyEvent other) =>
        _wd == other._wd && _mask == other._mask && _cookie == other._cookie && _len == other._len &&
        _name.AsSpan().SequenceEqual(other._name);
}

public static partial class Vfs
{
    /// <summary>Returns the inotify events implied by a setstat mask.</summary>
    public static uint InotifyEventFromStatMask(uint mask)
    {
        uint ev = 0;
        if ((mask & (Linux.STATX_UID | Linux.STATX_GID | Linux.STATX_MODE)) != 0)
        {
            ev |= Linux.IN_ATTRIB;
        }
        if ((mask & Linux.STATX_SIZE) != 0)
        {
            ev |= Linux.IN_MODIFY;
        }
        if ((mask & (Linux.STATX_ATIME | Linux.STATX_MTIME)) == (Linux.STATX_ATIME | Linux.STATX_MTIME))
        {
            ev |= Linux.IN_ATTRIB;
        }
        else if ((mask & Linux.STATX_ATIME) != 0)
        {
            ev |= Linux.IN_ACCESS;
        }
        else if ((mask & Linux.STATX_MTIME) != 0)
        {
            ev |= Linux.IN_MODIFY;
        }
        return ev;
    }

    /// <summary>Generates the events for removing child name from parent.</summary>
    public static void InotifyRemoveChild(IContext ctx, Watches? self, Watches? parent, ReadOnlySpan<byte> name)
    {
        self?.Notify(ctx, default, Linux.IN_ATTRIB, 0, EventType.InodeEvent, true);
        parent?.Notify(ctx, name, Linux.IN_DELETE, 0, EventType.InodeEvent, true);
    }

    /// <summary>Generates the events for a rename.</summary>
    public static void InotifyRename(IContext ctx, Watches? renamed, Watches? oldParent, Watches? newParent, ReadOnlySpan<byte> oldName, ReadOnlySpan<byte> newName, bool isDir)
    {
        uint dirEv = isDir ? Linux.IN_ISDIR : 0u;
        uint cookie = UniqueId.UniqueId.InotifyCookie(ctx);
        oldParent?.Notify(ctx, oldName, dirEv | Linux.IN_MOVED_FROM, cookie, EventType.InodeEvent, false);
        newParent?.Notify(ctx, newName, dirEv | Linux.IN_MOVED_TO, cookie, EventType.InodeEvent, false);
        renamed?.Notify(ctx, default, Linux.IN_MOVE_SELF, 0, EventType.InodeEvent, false);
    }
}

public sealed partial class VirtualFilesystem
{
    /// <summary>Creates an inotify file description (Go NewInotifyFD).</summary>
    public Errno NewInotifyFD(IContext ctx, uint flags, out FileDescription? fd) => Inotify.New(ctx, this, flags, out fd);
}
