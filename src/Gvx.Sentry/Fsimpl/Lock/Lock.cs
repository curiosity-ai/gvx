// Port of pkg/sentry/fsimpl/lock: lock.go, lock_range.go, and
// lock_set_functions.go. POSIX and BSD style file locks over a segment set
// (Go's generated lock_set.go is the generic SegmentSet).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Segment;
using Gvx.Waiter;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl;

/// <summary>The type of a file lock (Go lock.LockType).</summary>
public enum LockType : long
{
    /// <summary>A shared lock.</summary>
    ReadLock,

    /// <summary>An exclusive lock.</summary>
    WriteLock,
}

/// <summary>Describes the owner of a lock (Go lock.OwnerInfo).</summary>
public readonly record struct OwnerInfo(int PID);

/// <summary>
/// The state of one locked range (Go lock.Lock): either readers or one
/// writer. Owners are compared with <see cref="object.Equals(object, object)"/>,
/// as Go compares UniqueID interface values with ==.
/// </summary>
public struct Lock
{
    /// <summary>The end of a lock that extends to the end of the file.</summary>
    public const ulong LockEOF = long.MaxValue;

    /// <summary>The read lock owners; empty or null when there is a writer.</summary>
    public Dictionary<object, OwnerInfo>? Readers;

    /// <summary>The write lock owner, or null.</summary>
    public object? Writer;

    /// <summary>The writer's owner information.</summary>
    public OwnerInfo WriterInfo;

    internal static Lock Make(object uid, int ownerPID, LockType t)
    {
        // Go always makes the readers map; the port makes it only for readers.
        var value = default(Lock);
        switch (t)
        {
            case LockType.ReadLock:
                value.Readers = new Dictionary<object, OwnerInfo> { [uid] = new OwnerInfo(ownerPID) };
                break;
            case LockType.WriteLock:
                value.Writer = uid;
                value.WriterInfo = new OwnerInfo(ownerPID);
                break;
            default:
                throw new InvalidOperationException($"makeLock: invalid lock type {(long)t}");
        }
        return value;
    }

    internal readonly int ReaderCount => Readers?.Count ?? 0;

    internal readonly bool HasReader(object uid) => Readers is not null && Readers.ContainsKey(uid);

    internal readonly bool IsHeld(object uid) => HasReader(uid) || Equals(Writer, uid);

    internal readonly bool IsOnlyReader(object uid) => ReaderCount == 1 && HasReader(uid);

    // Go: (*Lock).lock. Upgrades or downgrades in place.
    internal void Acquire(object uid, int ownerPID, LockType t)
    {
        switch (t)
        {
            case LockType.ReadLock:
                if (HasReader(uid))
                {
                    return;
                }
                if (Writer is not null)
                {
                    if (!Equals(Writer, uid))
                    {
                        throw new InvalidOperationException($"lock: cannot downgrade write lock to read lock for uid {uid}, writer is {Writer}");
                    }
                    Readers?.Clear();
                    Writer = null;
                }
                Readers ??= [];
                Readers[uid] = new OwnerInfo(ownerPID);
                return;
            case LockType.WriteLock:
                if (Equals(Writer, uid))
                {
                    return;
                }
                int readers = ReaderCount;
                if (readers > 0)
                {
                    if (readers != 1)
                    {
                        throw new InvalidOperationException($"lock: cannot upgrade read lock to write lock for uid {uid}, too many readers");
                    }
                    if (!HasReader(uid))
                    {
                        throw new InvalidOperationException($"lock: cannot upgrade read lock to write lock for uid {uid}, conflicting reader");
                    }
                }
                Readers?.Clear();
                Writer = uid;
                WriterInfo = new OwnerInfo(ownerPID);
                return;
            default:
                throw new InvalidOperationException($"lock: invalid lock type {(long)t}");
        }
    }

    /// <summary>
    /// Computes the range of a lock that starts at start plus offset and has
    /// the given length (Go ComputeRange). A zero length extends to
    /// <see cref="LockEOF"/>; a negative length ends at the start.
    /// </summary>
    public static Errno ComputeRange(long start, long length, long offset, out Range<ulong> r)
    {
        r = default;
        offset += start;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }
        ulong end = LockEOF;
        if (length > 0)
        {
            end = (ulong)(offset + length);
        }
        else if (length < 0)
        {
            long signedEnd = offset;
            offset += length;
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            if (signedEnd < offset)
            {
                return Errno.EOVERFLOW;
            }
            end = (ulong)signedEnd;
        }
        r = new Range<ulong>((ulong)offset, end);
        return Errno.NOERRNO;
    }
}

/// <summary>Set parameters of LockSet (minDegree 3, no gap tracking).</summary>
public readonly struct LockSetFunctions : ISetFunctions<ulong, Lock>
{
    public static ulong MinKey => 0;

    public static ulong MaxKey => ulong.MaxValue;

    public static void ClearValue(ref Lock value) => value = default;

    public static bool Merge(Range<ulong> r1, Lock v1, Range<ulong> r2, Lock v2, out Lock merged)
    {
        merged = default;
        if (v1.ReaderCount != v2.ReaderCount)
        {
            return false;
        }
        if (v1.Readers is not null)
        {
            foreach (object k in v1.Readers.Keys)
            {
                if (!v2.HasReader(k))
                {
                    return false;
                }
            }
        }
        if (!Equals(v1.Writer, v2.Writer))
        {
            return false;
        }
        merged = v1;
        return true;
    }

    public static void Split(Range<ulong> r, Lock v, ulong split, out Lock v1, out Lock v2)
    {
        var copy = new Lock { Readers = v.Readers is null or { Count: 0 } ? null : new Dictionary<object, OwnerInfo>(v.Readers), Writer = v.Writer, WriterInfo = v.WriterInfo };
        v1 = v;
        v2 = copy;
    }
}

/// <summary>A set of file locks keyed by byte range (Go lock.LockSet).</summary>
public sealed class LockSet : SegmentSet<ulong, Lock, LockSetFunctions>
{
    // Go: lockable.
    private bool CanLock(object uid, LockType t, Range<ulong> r)
    {
        if (t is not (LockType.ReadLock or LockType.WriteLock))
        {
            throw new InvalidOperationException($"canLock: invalid lock type {(long)t}");
        }
        for (Iterator seg = LowerBoundSegment(r.Start); seg.Ok && seg.Start < r.End; seg = seg.NextSegment())
        {
            ref Lock value = ref seg.ValueRef;
            bool ok = t == LockType.ReadLock
                ? value.Writer is null || Equals(value.Writer, uid)
                : value.Writer is null ? value.IsOnlyReader(uid) : Equals(value.Writer, uid);
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    // Go: (*LockSet).lock.
    internal Errno LockRange(object uid, int ownerPID, LockType t, Range<ulong> r)
    {
        if (r.Start > r.End)
        {
            throw new InvalidOperationException($"lock: r.Start {r.Start} > r.End {r.End}");
        }
        if (r.Length() == 0)
        {
            return Errno.NOERRNO;
        }
        if (!CanLock(uid, t, r))
        {
            return Errno.EAGAIN;
        }
        (Iterator seg, GapIterator gap) = Find(r.Start);
        if (gap.Ok)
        {
            seg = Insert(gap, gap.Range.Intersect(r), Lock.Make(uid, ownerPID, t)).NextSegment();
        }
        else if (seg.Start < r.Start)
        {
            (_, seg) = Split(seg, r.Start);
        }
        while (seg.Ok && seg.Start < r.End)
        {
            if (seg.End > r.End)
            {
                (seg, _) = SplitUnchecked(seg, r.End);
            }
            seg.ValueRef.Acquire(uid, ownerPID, t);
            gap = seg.NextGap();
            Range<ulong> gr = gap.Range.Intersect(r);
            seg = gr.Length() > 0 ? Insert(gap, gr, Lock.Make(uid, ownerPID, t)).NextSegment() : gap.NextSegment();
        }
        return Errno.NOERRNO;
    }
}

/// <summary>
/// The file locks of one file (Go lock.Locks). Save and restore are not
/// ported.
/// </summary>
public sealed class Locks
{
    private readonly HostLock _mu = new();
    private LockSet? _locks;
    private readonly Queue _blockedQueue = new();

    /// <summary>The lock set; null until the first lock. For tests and debugging.</summary>
    internal LockSet? Set => _locks;

    /// <summary>
    /// Locks r for uid. With block set, waits until the range can be locked;
    /// returns EINTR if the wait is interrupted. Without it, returns EAGAIN
    /// (Go linuxerr.ErrWouldBlock) on conflict.
    /// </summary>
    public Errno LockRegion(IBlocker ctx, object uid, int ownerPID, LockType t, Range<ulong> r, bool block)
    {
        lock (_mu)
        {
            _locks ??= new LockSet();
            while (true)
            {
                Errno err = _locks.LockRange(uid, ownerPID, t, r);
                if (err != Errno.EAGAIN || !block)
                {
                    return err;
                }
                if (WaitForUnlock(ctx) != Errno.NOERRNO)
                {
                    return Errno.EINTR;
                }
            }
        }
    }

    // Go: waitForUnlock. Called with _mu held; releases it while blocked.
    private Errno WaitForUnlock(IBlocker ctx)
    {
        Entry e = Entry.NewChannelEntry(EventMask.EventIn, out Sync.Notification ch);
        _blockedQueue.EventRegister(e);
        _mu.Exit();
        try
        {
            return ctx.Block(ch);
        }
        finally
        {
            _blockedQueue.EventUnregister(e);
            _mu.Enter();
        }
    }

    /// <summary>Releases uid's locks on r and wakes blocked lockers.</summary>
    public void UnlockRegion(object uid, Range<ulong> r)
    {
        lock (_mu)
        {
            Unlock(uid, r);
            _blockedQueue.Notify(EventMask.EventIn);
        }
    }

    private void Unlock(object uid, Range<ulong> r)
    {
        if (r.Start > r.End)
        {
            throw new InvalidOperationException($"unlock: r.Start {r.Start} > r.End {r.End}");
        }
        if (r.Length() == 0 || _locks is null)
        {
            return;
        }
        LockSet.Iterator seg = _locks.LowerBoundSegment(r.Start);
        while (seg.Ok && seg.Start < r.End)
        {
            if (!seg.Value.IsHeld(uid))
            {
                seg = seg.NextSegment();
                continue;
            }
            seg = _locks.Isolate(seg, r);
            Lock value = seg.Value;
            bool remove = false;
            if (Equals(value.Writer, uid))
            {
                remove = true;
            }
            else if (value.HasReader(uid))
            {
                if (value.Readers!.Count == 1)
                {
                    remove = true;
                }
                else
                {
                    var readers = new Dictionary<object, OwnerInfo>();
                    foreach ((object k, OwnerInfo v) in value.Readers)
                    {
                        if (!Equals(k, uid))
                        {
                            readers[k] = v;
                        }
                    }
                    seg.SetValue(new Lock { Readers = readers });
                }
            }
            seg = remove ? _locks.Remove(seg).NextSegment() : seg.NextSegment();
        }
    }

    /// <summary>
    /// Reports the first lock that would block uid from taking a lock of type
    /// t on r, or F_UNLCK. With several conflicting readers in one range, Go
    /// names one in map order; the port names the earliest added.
    /// </summary>
    public Flock TestRegion(object uid, LockType t, Range<ulong> r)
    {
        var f = new Flock { Type = (short)Linux.F_UNLCK };
        if (t is not (LockType.ReadLock or LockType.WriteLock))
        {
            throw new InvalidOperationException($"TestRegion: invalid lock type {(long)t}");
        }
        lock (_mu)
        {
            if (_locks is null)
            {
                return f;
            }
            for (LockSet.Iterator seg = _locks.LowerBoundSegment(r.Start); seg.Ok && seg.Start < r.End; seg = seg.NextSegment())
            {
                Lock l = seg.Value;
                long start = (long)seg.Start, length = (long)(seg.End - seg.Start);
                if (l.Writer is null)
                {
                    if (t == LockType.ReadLock || l.Readers is null)
                    {
                        continue;
                    }
                    foreach ((object reader, OwnerInfo owner) in l.Readers)
                    {
                        if (!Equals(reader, uid))
                        {
                            return new Flock { Type = (short)Linux.F_RDLCK, PID = owner.PID, Start = start, Len = length };
                        }
                    }
                    continue;
                }
                if (Equals(l.Writer, uid))
                {
                    continue;
                }
                return new Flock { Type = (short)Linux.F_WRLCK, PID = l.WriterInfo.PID, Start = start, Len = length };
            }
        }
        return f;
    }
}
