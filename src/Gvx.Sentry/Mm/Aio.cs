// Port of pkg/sentry/mm/aio_context.go, aio_mappable_refs.go, and io_list.go
// (the intrusive result list becomes a LinkedList).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sync;
using Gvx.Usermem;

namespace Gvx.Sentry.Mm;

/// <summary>The AIO contexts of a memory manager (Go: mm.aioManager).</summary>
internal sealed class AioManager
{
    /// <summary>Guards Contexts.</summary>
    public readonly Lock Mu = new();

    /// <summary>The contexts, keyed by the address of their ring buffer.</summary>
    public Dictionary<ulong, AIOContext> Contexts = [];

    /// <summary>Creates a context with id; returns false if the id is in use.</summary>
    public bool NewAIOContext(uint events, ulong id)
    {
        lock (Mu)
        {
            if (Contexts.ContainsKey(id))
            {
                return false;
            }
            Contexts[id] = new AIOContext(events);
            return true;
        }
    }

    public bool LookupAIOContext(ulong id, out AIOContext? ctx)
    {
        lock (Mu)
        {
            return Contexts.TryGetValue(id, out ctx);
        }
    }
}

/// <summary>A context of the Linux AIO interface (Go: mm.AIOContext).</summary>
public sealed class AIOContext
{
    // Signals that requests are ready or that the context is dead. Go uses
    // a channel that destroy closes; the port notifies and drops it.
    private Notification? _requestReady = new();

    private readonly Lock _mu = new();

    // Completed requests, waiting to be read.
    private readonly LinkedList<object?> _results = new();

    // The maximum number of outstanding requests.
    private readonly uint _maxOutstanding;

    // The number of requests submitted and not yet read.
    private uint _outstanding;

    // Set when the context is destroyed. No new requests may be submitted.
    private bool _dead;

    internal AIOContext(uint maxOutstanding) => _maxOutstanding = maxOutstanding;

    /// <summary>Marks the context dead. Outstanding requests can still be read.</summary>
    internal void Destroy()
    {
        lock (_mu)
        {
            _dead = true;
            CheckForDone();
        }
    }

    // Wakes waiters for the last time once the context is dead and empty.
    private void CheckForDone()
    {
        if (_dead && _outstanding == 0 && _requestReady is not null)
        {
            _requestReady.Notify();
            _requestReady = null;
        }
    }

    /// <summary>Reserves space for a new request; EAGAIN if full, EINVAL if dead.</summary>
    public Errno Prepare()
    {
        lock (_mu)
        {
            if (_dead)
            {
                // Context died after the caller looked it up.
                return Errno.EINVAL;
            }
            if (_outstanding >= _maxOutstanding)
            {
                // Context is busy.
                return Errno.EAGAIN;
            }
            _outstanding++;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns a completed request, if any.</summary>
    public bool PopRequest(out object? data)
    {
        lock (_mu)
        {
            LinkedListNode<object?>? e = _results.First;
            if (e is not null)
            {
                if (_outstanding == 0)
                {
                    throw new InvalidOperationException("AIOContext outstanding is going negative");
                }
                _outstanding--;
                _results.RemoveFirst();
                CheckForDone();
                data = e.Value;
                return true;
            }
            data = null;
            return false;
        }
    }

    /// <summary>Queues a completed request and wakes a waiter.</summary>
    public void FinishRequest(object? data)
    {
        lock (_mu)
        {
            // Go's send on the channel panics after destroy closed it.
            _results.AddLast(data);
            _requestReady?.Notify();
        }
    }

    /// <summary>Returns the notification that signals ready requests, or null once the context is dead and empty.</summary>
    public Notification? WaitChannel()
    {
        lock (_mu)
        {
            return _requestReady;
        }
    }

    /// <summary>Reports whether the context was destroyed.</summary>
    public bool Dead()
    {
        lock (_mu)
        {
            return _dead;
        }
    }

    /// <summary>Releases a slot reserved by Prepare when submission fails.</summary>
    public void CancelPendingRequest()
    {
        lock (_mu)
        {
            if (_outstanding == 0)
            {
                throw new InvalidOperationException("AIOContext outstanding is going negative");
            }
            _outstanding--;
            CheckForDone();
        }
    }

    /// <summary>Drops every completed request.</summary>
    public void Drain()
    {
        lock (_mu)
        {
            if (_outstanding == 0)
            {
                return;
            }
            uint size = (uint)_results.Count;
            if (_outstanding < size)
            {
                throw new InvalidOperationException("AIOContext outstanding is going negative");
            }
            _outstanding -= size;
            _results.Clear();
            CheckForDone();
        }
    }

    /// <summary>The number of outstanding requests, for tests.</summary>
    internal uint Outstanding
    {
        get
        {
            lock (_mu)
            {
                return _outstanding;
            }
        }
    }
}

/// <summary>The Mappable of an AIO ring buffer (Go: mm.aioMappable).</summary>
internal sealed class AioMappable : IMappable, IMappingIdentity, ICheckedObject
{
    /// <summary>The size of the ring buffer, rounded up to a page.</summary>
    internal static readonly ulong AioRingBufferSize = new Addr(Linux.AIORingSize).MustRoundUp().Value;

    private AtomicRefCount _refs;
    private readonly MemoryFile _mf;
    private readonly FileRange _fr;

    private AioMappable(MemoryFile mf, FileRange fr)
    {
        _mf = mf;
        _fr = fr;
        _refs.InitRefs(this);
    }

    public static Errno New(IContext ctx, MemoryFile mf, out AioMappable? m)
    {
        m = null;
        Errno err = mf.Allocate(AioRingBufferSize, new AllocOpts { Kind = MemoryKind.Anonymous, MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx) }, out FileRange fr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        m = new AioMappable(mf, fr);
        return Errno.NOERRNO;
    }

    public long ReadRefs() => _refs.ReadRefs();

    public void IncRef() => _refs.IncRef(this);

    public void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            _mf.DecRef(_fr);
        }
    }

    public string RefType() => "mm.aioMappable";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, ReadRefs());

    public bool LogRefs() => false;

    public string MappedName(IContext ctx) => "[aio]";

    public ulong DeviceID() => 0;

    public ulong InodeID() => 0;

    public Errno Msync(IContext ctx, MappableRange mr) =>
        // Linux: aio_ring_fops = {}, which is equivalent to a NULL
        // file_operations::fsync, so vfs_fsync_range() => ... => msync(2)
        // fail with EINVAL.
        Errno.EINVAL;

    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        // Don't allow mappings to be expanded (in Linux, fs/aio.c:aio_ring_mmap()
        // sets VM_DONTEXPAND).
        if (offset != 0 || ar.Length() != AioRingBufferSize)
        {
            return Errno.EFAULT;
        }
        return Errno.NOERRNO;
    }

    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
    }

    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable)
    {
        // Don't allow mappings to be expanded (in Linux, fs/aio.c:aio_ring_mmap()
        // sets VM_DONTEXPAND).
        if (offset != 0 || dstAR.Length() != AioRingBufferSize)
        {
            return Errno.EFAULT;
        }
        // Require that the mapping correspond to a live AIOContext. Compare
        // Linux's fs/aio.c:aio_ring_mremap().
        if (ms is not MemoryManager mm)
        {
            return Errno.EINVAL;
        }
        AioManager am = mm.AioManagerForMappable;
        lock (am.Mu)
        {
            ulong oldID = srcAR.Start.Value;
            if (!am.Contexts.TryGetValue(oldID, out AIOContext? aioCtx))
            {
                return Errno.EINVAL;
            }
            if (aioCtx.Dead())
            {
                return Errno.EINVAL;
            }
            // Use the new ID for the AIOContext.
            am.Contexts[dstAR.Start.Value] = aioCtx;
            am.Contexts.Remove(oldID);
            return Errno.NOERRNO;
        }
    }

    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError) =>
        SpecialMappable.TranslateRange(_mf, _fr, required, optional, out ts, out busError);

    public bool MayUseHugepages() => false;

    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

public sealed partial class MemoryManager
{
    internal AioManager AioManagerForMappable => _aioManager;

    /// <summary>Destroys every AIO context.</summary>
    private void DestroyAIOManager(IContext ctx)
    {
        lock (_aioManager.Mu)
        {
            // Go deletes from the map while ranging over it.
            foreach (ulong id in _aioManager.Contexts.Keys.ToArray())
            {
                DestroyAIOContextLocked(ctx, id);
            }
        }
    }

    /// <summary>Removes and destroys the context id. Preconditions: aioManager.Mu is held.</summary>
    private AIOContext? DestroyAIOContextLocked(IContext ctx, ulong id)
    {
        if (!_aioManager.Contexts.Remove(id, out AIOContext? aioCtx))
        {
            return null;
        }
        aioCtx.Destroy();
        return aioCtx;
    }

    /// <summary>Creates an AIO context for events requests and returns its ID, the address of its ring buffer.</summary>
    public Errno NewAIOContext(IContext ctx, uint events, out ulong id)
    {
        id = 0;
        // libaio get_ioevents() expects context "handle" to be a valid address.
        // libaio peeks inside looking for a magic number. This function
        // allocates a page per context and keeps it set to zeroes to ensure it
        // will not match AIO_RING_MAGIC and make libaio happy.
        Errno err = AioMappable.New(ctx, _mf, out AioMappable? m);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = MMap(ctx, new MMapOpts
            {
                Length = AioMappable.AioRingBufferSize,
                MappingIdentity = m,
                Mappable = m,
                // Linux uses "do_mmap_pgoff(..., PROT_READ | PROT_WRITE, ...)" in
                // aio_setup_ring(). Since we don't have an AIO ring, we use
                // read-only mappings.
                Perms = AccessType.ReadOnly,
                MaxPerms = AccessType.ReadOnly,
            }, out Addr addr);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong nid = addr.Value;
            // Ensure the returned AIO context ID is unique.
            if (!_aioManager.NewAIOContext(events, nid))
            {
                MUnmap(ctx, addr, AioMappable.AioRingBufferSize);
                return Errno.EINVAL;
            }
            id = nid;
            return Errno.NOERRNO;
        }
        finally
        {
            m!.DecRef(ctx);
        }
    }

    /// <summary>Destroys the context id and returns it, or null if there is none.</summary>
    public AIOContext? DestroyAIOContext(IContext ctx, ulong id)
    {
        if (!IsValidAddr(ctx, id))
        {
            return null;
        }

        // Only unmaps after it is ensured that the address is valid.
        MUnmap(ctx, id, AioMappable.AioRingBufferSize);

        lock (_aioManager.Mu)
        {
            return DestroyAIOContextLocked(ctx, id);
        }
    }

    /// <summary>Returns the context id if it exists and its ring buffer is still mapped.</summary>
    public bool LookupAIOContext(IContext ctx, ulong id, out AIOContext? aioCtx)
    {
        if (!_aioManager.LookupAIOContext(id, out aioCtx))
        {
            return false;
        }

        // Protect against 'id' that is inaccessible.
        if (!IsValidAddr(ctx, id))
        {
            aioCtx = null;
            return false;
        }
        return true;
    }

    /// <summary>Reports whether id is a readable address.</summary>
    private bool IsValidAddr(IContext ctx, ulong id)
    {
        Span<byte> buf = stackalloc byte[4];
        return CopyIn(ctx, id, buf, default(IOOpts), out _) == Errno.NOERRNO;
    }
}
