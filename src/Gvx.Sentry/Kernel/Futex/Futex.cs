// Port of pkg/sentry/kernel/futex: futex.go, waiter_list.go, and
// atomicptr_bucket_unsafe.go. The generated futex_mutex.go lock becomes a
// plain Lock. futex_state_autogen.go is not ported.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Memmap;
using Gvx.Sync;

namespace Gvx.Sentry.Kernel.Futex;

/// <summary>The kind of a futex key (Go: futex.KeyKind).</summary>
public enum KeyKind : long
{
    /// <summary>A futex private to one address space; Offset is the address.</summary>
    KindPrivate,

    /// <summary>A shared futex in private memory; Offset is the address.</summary>
    KindSharedPrivate,

    /// <summary>A shared futex in a Mappable; Offset is the offset into it.</summary>
    KindSharedMappable,
}

/// <summary>Identifies a futex (Go: futex.Key).</summary>
public struct Key
{
    public KeyKind Kind;

    /// <summary>The Mappable of a KindSharedMappable key.</summary>
    public IMappable? Mappable;

    /// <summary>A reference holding Mappable alive, if any.</summary>
    public IMappingIdentity? MappingIdentity;

    public ulong Offset;

    internal void Release(IContext t)
    {
        MappingIdentity?.DecRef(t);
        Mappable = null;
        MappingIdentity = null;
    }

    internal readonly Key Clone()
    {
        MappingIdentity?.IncRef();
        return this;
    }

    internal readonly Addr AddrOf() => new(Offset);

    internal readonly bool Matches(in Key k2) => Kind == k2.Kind && ReferenceEquals(Mappable, k2.Mappable) && Offset == k2.Offset;
}

/// <summary>The task-side operations futexes need (Go: futex.Target).</summary>
public interface ITarget : IContext
{
    /// <summary>Atomically swaps the uint32 at addr.</summary>
    Errno SwapUint32(Addr addr, uint value, out uint old);

    /// <summary>Atomically compares and swaps the uint32 at addr; prev is the old value.</summary>
    Errno CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev);

    /// <summary>Atomically loads the uint32 at addr.</summary>
    Errno LoadUint32(Addr addr, out uint value);

    /// <summary>Returns the key of a shared futex at addr.</summary>
    Errno GetSharedKey(Addr addr, out Key key);
}

/// <summary>A task waiting on a futex (Go: futex.Waiter).</summary>
public sealed class Waiter
{
    // Intrusive list links (Go: waiterEntry).
    internal Waiter? NextW;
    internal Waiter? PrevW;

    // The bucket this waiter is queued in, or null (Go: AtomicPtrBucket).
    private Bucket? _bucket;

    /// <summary>Notified when the waiter is woken.</summary>
    public Notification C { get; } = new();

    internal Key KeyV;
    internal uint Bitmask;
    internal uint Tid;

    internal Bucket? LoadBucket() => Volatile.Read(ref _bucket);

    internal void StoreBucket(Bucket? b) => Volatile.Write(ref _bucket, b);

    /// <summary>Returns a new waiter (Go: NewWaiter).</summary>
    public static Waiter NewWaiter() => new();

    internal bool Woken() => C.Pending;

    internal bool IsPI() => Tid != 0;
}

/// <summary>An intrusive list of waiters (Go: waiterList).</summary>
internal struct WaiterList
{
    private Waiter? _head;
    private Waiter? _tail;

    public readonly Waiter? Front() => _head;

    public readonly bool Empty() => _head is null;

    public void PushBack(Waiter e)
    {
        e.NextW = null;
        e.PrevW = _tail;
        if (_tail is not null)
        {
            _tail.NextW = e;
        }
        else
        {
            _head = e;
        }
        _tail = e;
    }

    public void Remove(Waiter e)
    {
        Waiter? prev = e.PrevW;
        Waiter? next = e.NextW;
        if (prev is not null)
        {
            prev.NextW = next;
        }
        else if (_head == e)
        {
            _head = next;
        }
        if (next is not null)
        {
            next.PrevW = prev;
        }
        else if (_tail == e)
        {
            _tail = prev;
        }
        e.NextW = null;
        e.PrevW = null;
    }
}

/// <summary>A hash bucket of waiters (Go: futex.bucket).</summary>
internal sealed class Bucket
{
    internal readonly Lock Mu = new();
    internal WaiterList Waiters;

    internal static Waiter? FirstMatchingLocked(Waiter? w, in Key key)
    {
        for (; w is not null; w = w.NextW)
        {
            if (w.KeyV.Matches(key))
            {
                return w;
            }
        }
        return null;
    }

    internal Errno WakeLocked(in Key key, uint bitmask, long n, out long done)
    {
        done = 0;
        Waiter? next;
        for (Waiter? w = Waiters.Front(); done < n && w is not null; w = next)
        {
            next = w.NextW;
            if (!w.KeyV.Matches(key))
            {
                continue;
            }
            // Non-PI waiters cannot be woken by a PI wake.
            if (w.IsPI())
            {
                done = 0;
                return Errno.EINVAL;
            }
            if ((w.Bitmask & bitmask) != 0)
            {
                WakeWaiterLocked(w);
                done++;
            }
        }
        return Errno.NOERRNO;
    }

    internal void WakeWaiterLocked(Waiter w)
    {
        Waiters.Remove(w);
        // Go sends on w.C here, which only readies the goroutine. Here the
        // signal is set now and the host wakeup waits until Unlock, so the
        // woken thread does not run into the bucket lock the waker holds.
        DeferredWake d = w.C.NotifyDeferred();
        // The waiter may free its key once it sees the null bucket, so this is last.
        w.StoreBucket(null);
        if (!d.IsEmpty)
        {
            DeferWake(d);
        }
    }

    // Wakeups of waiters that the calling thread dequeued while it held
    // bucket locks; Unlock runs them once the thread holds none.
    [ThreadStatic]
    private static DeferredWake[]? t_wakes;

    [ThreadStatic]
    private static int t_nwakes;

    [ThreadStatic]
    private static int t_locked;

    private static void DeferWake(DeferredWake d)
    {
        DeferredWake[] a = t_wakes ??= new DeferredWake[8];
        if (t_nwakes == a.Length)
        {
            Array.Resize(ref t_wakes, a.Length * 2);
            a = t_wakes;
        }
        a[t_nwakes++] = d;
    }

    /// <summary>Locks the bucket.</summary>
    internal void Lock()
    {
        Mu.Enter();
        t_locked++;
    }

    /// <summary>Unlocks the bucket, then wakes the waiters it dequeued if the thread holds no other bucket.</summary>
    internal void Unlock()
    {
        Mu.Exit();
        if (--t_locked == 0 && t_nwakes != 0)
        {
            FlushWakes();
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void FlushWakes()
    {
        DeferredWake[] a = t_wakes!;
        int n = t_nwakes;
        t_nwakes = 0;
        for (int i = 0; i < n; i++)
        {
            a[i].Wake();
            a[i] = default;
        }
    }

    internal Errno RequeueLocked(ITarget t, Bucket to, in Key key, in Key nkey, long n)
    {
        long done = 0;
        for (Waiter? w = Waiters.Front(); done < n && w is not null;)
        {
            if (!w.KeyV.Matches(key))
            {
                w = w.NextW;
                continue;
            }
            if (w.IsPI())
            {
                return Errno.EINVAL;
            }
            Waiter requeued = w;
            w = w.NextW;
            Waiters.Remove(requeued);
            requeued.KeyV.Release(t);
            requeued.KeyV = nkey.Clone();
            to.Waiters.PushBack(requeued);
            requeued.StoreBucket(to);
            done++;
        }
        return Errno.NOERRNO;
    }
}

/// <summary>Holds futex state for an address space (Go: futex.Manager).</summary>
public sealed partial class Manager
{
    private const int BucketCountBits = 10;
    private const int BucketCount = 1 << BucketCountBits;

    private readonly Bucket[] _privateBuckets;
    private readonly Bucket _sharedBucket;

    private Manager(Bucket shared)
    {
        _privateBuckets = new Bucket[BucketCount];
        for (int i = 0; i < BucketCount; i++)
        {
            _privateBuckets[i] = new Bucket();
        }
        _sharedBucket = shared;
    }

    /// <summary>Returns a new Manager (Go: NewManager).</summary>
    public static Manager NewManager() => new(new Bucket());

    /// <summary>Returns a Manager for a forked address space; shared futexes stay shared.</summary>
    public Manager Fork() => new(_sharedBucket);

    /// <summary>Returns the private bucket index of addr (Go: bucketIndexForAddr).</summary>
    public static ulong BucketIndexForAddr(Addr addr)
    {
        ulong a = addr.Value;
        ulong h1 = (a >> 2) + (a >> 12) + (a >> 22);
        ulong h2 = (a >> 32) + (a >> 42);
        return (h1 + h2) % BucketCount;
    }

    private static Errno GetKey(ITarget t, Addr addr, bool priv, out Key key)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        if ((addr.Value & 0x3) != 0)
        {
            key = default;
            return Errno.EINVAL;
        }
        if (priv)
        {
            key = new Key { Kind = KeyKind.KindPrivate, Offset = addr.Value };
            return Errno.NOERRNO;
        }
        return t.GetSharedKey(addr, out key);
    }

    private static Errno Check(ITarget t, Addr addr, uint val)
    {
        Errno err = t.LoadUint32(addr, out uint cur);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return cur != val ? Errno.EAGAIN : Errno.NOERRNO;
    }

    /// <summary>Applies a FUTEX_WAKE_OP operation to addr and evaluates its comparison (Go: atomicOp).</summary>
    internal static Errno AtomicOp(ITarget t, Addr addr, uint opIn, out bool cond)
    {
        cond = false;
        uint opType = (opIn >> 28) & 0xf;
        uint cmp = (opIn >> 24) & 0xf;
        uint opArg = (uint)((int)(opIn << 8) >> 20);
        int cmpArg = (int)(opIn << 20) >> 20;
        if ((opType & Linux.FUTEX_OP_OPARG_SHIFT) != 0)
        {
            opArg = 1u << (int)(opArg & 31);
            opType &= ~(uint)Linux.FUTEX_OP_OPARG_SHIFT;
        }
        uint oldVal;
        Errno err;
        if (opType == Linux.FUTEX_OP_SET)
        {
            err = t.SwapUint32(addr, opArg, out oldVal);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            while (true)
            {
                err = t.LoadUint32(addr, out oldVal);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                uint newVal;
                switch (opType)
                {
                    case Linux.FUTEX_OP_ADD: newVal = oldVal + opArg; break;
                    case Linux.FUTEX_OP_OR: newVal = oldVal | opArg; break;
                    case Linux.FUTEX_OP_ANDN: newVal = oldVal & ~opArg; break;
                    case Linux.FUTEX_OP_XOR: newVal = oldVal ^ opArg; break;
                    default: return Errno.ENOSYS;
                }
                err = t.CompareAndSwapUint32(addr, oldVal, newVal, out uint prev);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (prev == oldVal)
                {
                    break;
                }
            }
        }
        switch (cmp)
        {
            case Linux.FUTEX_OP_CMP_EQ: cond = (int)oldVal == cmpArg; break;
            case Linux.FUTEX_OP_CMP_NE: cond = (int)oldVal != cmpArg; break;
            case Linux.FUTEX_OP_CMP_LT: cond = (int)oldVal < cmpArg; break;
            case Linux.FUTEX_OP_CMP_LE: cond = (int)oldVal <= cmpArg; break;
            case Linux.FUTEX_OP_CMP_GT: cond = (int)oldVal > cmpArg; break;
            case Linux.FUTEX_OP_CMP_GE: cond = (int)oldVal >= cmpArg; break;
            default: return Errno.ENOSYS;
        }
        return Errno.NOERRNO;
    }

    private Bucket BucketFor(in Key k) =>
        k.Kind == KeyKind.KindSharedMappable ? _sharedBucket : _privateBuckets[BucketIndexForAddr(k.AddrOf())];

    private Bucket LockBucket(in Key k)
    {
        Bucket b = BucketFor(k);
        b.Lock();
        return b;
    }

    // Locks the buckets of k1 and k2 in a fixed order. Returns the buckets and
    // the locks taken (second is null when both keys share a bucket).
    private void LockBuckets(in Key k1, in Key k2, out Bucket b1, out Bucket b2, out Bucket lockedFirst, out Bucket? lockedSecond)
    {
        if (k1.Kind != KeyKind.KindSharedMappable && k2.Kind != KeyKind.KindSharedMappable)
        {
            ulong i1 = BucketIndexForAddr(k1.AddrOf());
            ulong i2 = BucketIndexForAddr(k2.AddrOf());
            b1 = _privateBuckets[i1];
            b2 = _privateBuckets[i2];
            if (i1 < i2)
            {
                b1.Lock();
                b2.Lock();
                (lockedFirst, lockedSecond) = (b1, b2);
            }
            else if (i2 < i1)
            {
                b2.Lock();
                b1.Lock();
                (lockedFirst, lockedSecond) = (b2, b1);
            }
            else
            {
                b1.Lock();
                (lockedFirst, lockedSecond) = (b1, null);
            }
            return;
        }
        // At least one key is shared; private buckets lock before the shared one.
        b1 = _sharedBucket;
        b2 = _sharedBucket;
        if (k1.Kind != KeyKind.KindSharedMappable)
        {
            b1 = LockBucket(k1);
            b2.Lock();
            (lockedFirst, lockedSecond) = (b1, b2);
            return;
        }
        if (k2.Kind != KeyKind.KindSharedMappable)
        {
            b2 = LockBucket(k2);
            b1.Lock();
            (lockedFirst, lockedSecond) = (b2, b1);
            return;
        }
        b1.Lock();
        (lockedFirst, lockedSecond) = (b1, null);
    }

    private static void UnlockBuckets(Bucket lockedFirst, Bucket? lockedSecond)
    {
        lockedSecond?.Unlock();
        lockedFirst.Unlock();
    }

    /// <summary>Wakes up to n waiters on addr whose bitmask overlaps bitmask.</summary>
    public Errno Wake(ITarget t, Addr addr, bool priv, uint bitmask, long n, out long woken)
    {
        woken = 0;
        Errno err = GetKey(t, addr, priv, out Key k);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Bucket b = LockBucket(k);
        err = b.WakeLocked(k, bitmask, n, out woken);
        b.Unlock();
        k.Release(t);
        return err;
    }

    private Errno DoRequeue(ITarget t, Addr addr, Addr naddr, bool priv, bool checkval, uint val, long nwake, long nreq, out long woken)
    {
        woken = 0;
        Errno err = GetKey(t, addr, priv, out Key k1);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = GetKey(t, naddr, priv, out Key k2);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                LockBuckets(k1, k2, out Bucket b1, out Bucket b2, out Bucket lf, out Bucket? ls);
                try
                {
                    if (checkval && Check(t, addr, val) is var cerr && cerr != Errno.NOERRNO)
                    {
                        return cerr;
                    }
                    err = b1.WakeLocked(k1, ~0u, nwake, out long done);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    woken = done;
                    return b1.RequeueLocked(t, b2, k1, k2, nreq);
                }
                finally
                {
                    UnlockBuckets(lf, ls);
                }
            }
            finally
            {
                k2.Release(t);
            }
        }
        finally
        {
            k1.Release(t);
        }
    }

    /// <summary>Wakes up to nwake waiters on addr and moves up to nreq others to naddr.</summary>
    public Errno Requeue(ITarget t, Addr addr, Addr naddr, bool priv, long nwake, long nreq, out long woken) =>
        DoRequeue(t, addr, naddr, priv, false, 0, nwake, nreq, out woken);

    /// <summary>Like Requeue, but first checks that addr holds val.</summary>
    public Errno RequeueCmp(ITarget t, Addr addr, Addr naddr, bool priv, uint val, long nwake, long nreq, out long woken) =>
        DoRequeue(t, addr, naddr, priv, true, val, nwake, nreq, out woken);

    /// <summary>Implements FUTEX_WAKE_OP.</summary>
    public Errno WakeOp(ITarget t, Addr addr1, Addr addr2, bool priv, long nwake1, long nwake2, uint op, out long woken)
    {
        woken = 0;
        Errno err = GetKey(t, addr1, priv, out Key k1);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = GetKey(t, addr2, priv, out Key k2);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                LockBuckets(k1, k2, out Bucket b1, out Bucket b2, out Bucket lf, out Bucket? ls);
                try
                {
                    err = AtomicOp(t, addr2, op, out bool cond);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = b1.WakeLocked(k1, ~0u, nwake1, out long done);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (cond)
                    {
                        err = b2.WakeLocked(k2, ~0u, nwake2, out long n);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        done += n;
                    }
                    woken = done;
                    return Errno.NOERRNO;
                }
                finally
                {
                    UnlockBuckets(lf, ls);
                }
            }
            finally
            {
                k2.Release(t);
            }
        }
        finally
        {
            k1.Release(t);
        }
    }

    /// <summary>Queues w on addr if addr holds val. Wait on w.C, then call WaitComplete.</summary>
    public Errno WaitPrepare(Waiter w, ITarget t, Addr addr, bool priv, uint val, uint bitmask)
    {
        Errno err = GetKey(t, addr, priv, out Key k);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Drain a stale wakeup from an earlier use of w.
        w.C.TryReceive();
        w.KeyV = k;
        w.Bitmask = bitmask;
        w.Tid = 0;
        Bucket b = LockBucket(k);
        // The value must be checked under the bucket lock to avoid lost wakeups.
        if (Check(t, addr, val) is var cerr && cerr != Errno.NOERRNO)
        {
            b.Unlock();
            w.KeyV.Release(t);
            return cerr;
        }
        b.Waiters.PushBack(w);
        w.StoreBucket(b);
        b.Unlock();
        return Errno.NOERRNO;
    }

    /// <summary>Dequeues w if a wake did not, and releases its key.</summary>
    public void WaitComplete(Waiter w, ITarget t)
    {
        while (true)
        {
            Bucket? b = w.LoadBucket();
            if (b is null)
            {
                break;
            }
            b.Lock();
            // A requeue may have moved w; retry with the new bucket.
            if (b != w.LoadBucket())
            {
                b.Unlock();
                continue;
            }
            b.Waiters.Remove(w);
            w.StoreBucket(null);
            b.Unlock();
            break;
        }
        w.KeyV.Release(t);
    }

    /// <summary>Locks the PI futex at addr for tid, or queues w if another owner holds it.</summary>
    public Errno LockPI(Waiter w, ITarget t, Addr addr, uint tid, bool priv, bool tryLock, out bool success)
    {
        success = false;
        Errno err = GetKey(t, addr, priv, out Key k);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        w.C.TryReceive();
        w.KeyV = k;
        w.Tid = tid;
        Bucket b = LockBucket(k);
        err = LockPILocked(w, t, addr, tid, b, tryLock, out success);
        if (err != Errno.NOERRNO)
        {
            w.KeyV.Release(t);
            b.Unlock();
            success = false;
            return err;
        }
        if (success || tryLock)
        {
            // w was not queued.
            w.KeyV.Release(t);
        }
        b.Unlock();
        return Errno.NOERRNO;
    }

    private static Errno LockPILocked(Waiter w, ITarget t, Addr addr, uint tid, Bucket b, bool tryLock, out bool success)
    {
        success = false;
        while (true)
        {
            Errno err = t.LoadUint32(addr, out uint cur);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((cur & Linux.FUTEX_TID_MASK) == tid)
            {
                return Errno.EDEADLK;
            }
            if (Bucket.FirstMatchingLocked(b.Waiters.Front(), w.KeyV) is { } top && !top.IsPI())
            {
                return Errno.EINVAL;
            }
            if ((cur & Linux.FUTEX_TID_MASK) == 0)
            {
                // Unowned: take it, keeping FUTEX_OWNER_DIED.
                uint val = tid | (cur & Linux.FUTEX_OWNER_DIED);
                err = t.CompareAndSwapUint32(addr, cur, val, out uint prev);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (prev != cur)
                {
                    continue;
                }
                success = true;
                return Errno.NOERRNO;
            }
            if (tryLock)
            {
                return Errno.NOERRNO;
            }
            if ((cur & Linux.FUTEX_WAITERS) == 0)
            {
                err = t.CompareAndSwapUint32(addr, cur, cur | Linux.FUTEX_WAITERS, out uint prev);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (prev != cur)
                {
                    continue;
                }
            }
            b.Waiters.PushBack(w);
            w.StoreBucket(b);
            return Errno.NOERRNO;
        }
    }

    /// <summary>Unlocks the PI futex at addr held by tid and hands it to the next waiter.</summary>
    public Errno UnlockPI(ITarget t, Addr addr, uint tid, bool priv)
    {
        Errno err = GetKey(t, addr, priv, out Key k);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Bucket b = LockBucket(k);
        err = UnlockPILocked(t, addr, tid, b, k);
        k.Release(t);
        b.Unlock();
        return err;
    }

    private static Errno UnlockPILocked(ITarget t, Addr addr, uint tid, Bucket b, in Key key)
    {
        Errno err = t.LoadUint32(addr, out uint cur);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((cur & Linux.FUTEX_TID_MASK) != tid)
        {
            return Errno.EPERM;
        }
        Waiter? next = Bucket.FirstMatchingLocked(b.Waiters.Front(), key);
        if (next is null)
        {
            err = t.CompareAndSwapUint32(addr, cur, 0, out uint prev0);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return prev0 != cur ? Errno.EAGAIN : Errno.NOERRNO;
        }
        if (!next.IsPI())
        {
            return Errno.EINVAL;
        }
        uint val = next.Tid;
        if (Bucket.FirstMatchingLocked(next.NextW, key) is not null)
        {
            val |= Linux.FUTEX_WAITERS;
        }
        err = t.CompareAndSwapUint32(addr, cur, val, out uint prev);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (prev != cur)
        {
            return Errno.EINVAL;
        }
        b.WakeWaiterLocked(next);
        return Errno.NOERRNO;
    }
}
