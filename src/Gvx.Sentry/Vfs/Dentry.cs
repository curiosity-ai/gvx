// Port of pkg/sentry/vfs/dentry.go.

using Gvx.Errors;
using Gvx.Refs;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// A node in a Filesystem tree at which a file exists (Go vfs.Dentry).
/// Filesystem implementations embed one per dentry and call Init.
/// </summary>
public sealed partial class Dentry : IRefCounter
{
    // Mu synchronizes deletion, invalidation, and mounting over this Dentry.
    internal readonly Lock Mu = new();

    // Dead is true if the file represented by this Dentry has been deleted
    // or invalidated. Protected by Mu.
    internal bool Dead;

    // _evictable is set by filesystems that do not cache dentries.
    private bool _evictable;

    // Mounts is the number of Mounts for which this Dentry is the mount point.
    internal uint Mounts;

    private IDentryImpl _impl = null!;

    /// <summary>Initializes d to represent a newly created file.</summary>
    public void Init(IDentryImpl impl) => _impl = impl;

    /// <summary>The implementation passed to Init.</summary>
    public IDentryImpl Impl() => _impl;

    /// <summary>Takes a reference on the implementation.</summary>
    public void IncRef() => _impl.IncRef();

    /// <summary>Takes a reference unless none is held.</summary>
    public bool TryIncRef() => _impl.TryIncRef();

    /// <summary>Drops a reference.</summary>
    public void DecRef(IContext ctx) => _impl.DecRef(ctx);

    /// <summary>Reports whether the file has been deleted or invalidated.</summary>
    public bool IsDead()
    {
        lock (Mu)
        {
            return Dead;
        }
    }

    /// <summary>Reports whether the dentry may be evicted.</summary>
    public bool IsEvictable()
    {
        lock (Mu)
        {
            return _evictable;
        }
    }

    /// <summary>Marks the dentry evictable.</summary>
    public void MarkEvictable()
    {
        lock (Mu)
        {
            _evictable = true;
        }
    }

    internal bool IsMounted() => Volatile.Read(ref Mounts) != 0;

    /// <summary>Notifies watches on this file and its parent.</summary>
    public void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et) => _impl.InotifyWithParent(ctx, events, cookie, et);

    /// <summary>The inotify watches on this file, or null if it cannot be watched.</summary>
    public Watches? Watches() => _impl.Watches();

    /// <summary>Called when the last watch is removed.</summary>
    public void OnZeroWatches(IContext ctx) => _impl.OnZeroWatches(ctx);
}

/// <summary>Filesystem-specific behavior of a Dentry (Go vfs.DentryImpl).</summary>
public interface IDentryImpl
{
    void IncRef();

    bool TryIncRef();

    void DecRef(IContext ctx);

    /// <summary>Notifies the watches on the dentry and its parent.</summary>
    void InotifyWithParent(IContext ctx, uint events, uint cookie, EventType et);

    /// <summary>The watches on the dentry, or null if it cannot be watched.</summary>
    Watches? Watches();

    /// <summary>Called when the last watch on the dentry is removed.</summary>
    void OnZeroWatches(IContext ctx);

    /// <summary>
    /// The slot of the Landlock object of the dentry's file, or null if
    /// Landlock rules cannot name the file (Go: DentryImpl.LandlockSlot).
    /// </summary>
    ILandlockSlot? LandlockSlot() => null;
}

/// <summary>Tracks an in-progress rename (Go vfs.RenameHandle).</summary>
public struct RenameHandle
{
    internal byte Flags;
}

public sealed partial class VirtualFilesystem
{
    private const ulong RenameInProgressMask = (1UL << 32) - 1;
    private const byte RenameFlagRenameBegan = 1;

    private static ulong PackRenameState(uint seq, uint inProgress) => ((ulong)seq << 32) | inProgress;

    /// <summary>
    /// Checks that d may be deleted in mntns. On success d.Mu is locked;
    /// the caller must call AbortDeleteDentry or CommitDeleteDentry.
    /// </summary>
    public Errno PrepareDeleteDentry(MountNamespace mntns, Dentry d)
    {
        LockMounts();
        try
        {
            if (mntns.Mountpoints.TryGetValue(d, out uint n) && n != 0)
            {
                return Errno.EBUSY;
            }
            d.Mu.Enter();
            return Errno.NOERRNO;
        }
        finally
        {
            UnlockMounts(Context.Background());
        }
    }

    /// <summary>Aborts a deletion started by PrepareDeleteDentry.</summary>
    public void AbortDeleteDentry(Dentry d) => d.Mu.Exit();

    /// <summary>
    /// Commits a deletion started by PrepareDeleteDentry. Returns references
    /// the caller must drop once it holds no filesystem locks.
    /// </summary>
    public List<IRefCounter>? CommitDeleteDentry(IContext ctx, Dentry d)
    {
        d.Dead = true;
        d.Mu.Exit();
        return d.IsMounted() ? ForgetDeadMountpoint(ctx, d) : null;
    }

    /// <summary>Marks d dead after the filesystem found it invalid.</summary>
    public List<IRefCounter>? InvalidateDentry(IContext ctx, Dentry d)
    {
        lock (d.Mu)
        {
            d.Dead = true;
        }
        return d.IsMounted() ? ForgetDeadMountpoint(ctx, d) : null;
    }

    private void RenameEnd()
    {
        while (true)
        {
            ulong old = Volatile.Read(ref RenameStateField);
            uint oldSeq = (uint)(old >> 32), oldInProgress = (uint)(old & RenameInProgressMask);
            if (oldInProgress == 0)
            {
                throw new InvalidOperationException("VirtualFilesystem.renameEnd: no renames currently in-progress");
            }
            if (Interlocked.CompareExchange(ref RenameStateField, PackRenameState(oldSeq, oldInProgress - 1), old) == old)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Checks that from may be renamed over to (which may be null) in mntns.
    /// On success the dentries' Mu locks are held.
    /// </summary>
    public Errno PrepareRenameDentry(MountNamespace mntns, Dentry from, Dentry? to, out RenameHandle handle)
    {
        handle = default;
        LockMounts();
        try
        {
            if (mntns.Mountpoints.TryGetValue(from, out uint n) && n != 0)
            {
                return Errno.EBUSY;
            }
            if (to is not null)
            {
                if (mntns.Mountpoints.TryGetValue(to, out n) && n != 0)
                {
                    return Errno.EBUSY;
                }
                to.Mu.Enter();
            }
            from.Mu.Enter();
            return Errno.NOERRNO;
        }
        finally
        {
            UnlockMounts(Context.Background());
        }
    }

    /// <summary>Marks the start of the rename for scoped resolution.</summary>
    public void RenameBegin(ref RenameHandle handle)
    {
        if ((handle.Flags & RenameFlagRenameBegan) != 0)
        {
            throw new InvalidOperationException("VirtualFilesystem.RenameBegin: called twice during the same rename operation");
        }
        handle.Flags |= RenameFlagRenameBegan;
        while (true)
        {
            ulong old = Volatile.Read(ref RenameStateField);
            uint oldSeq = (uint)(old >> 32), oldInProgress = (uint)(old & RenameInProgressMask);
            if (oldInProgress == uint.MaxValue)
            {
                throw new InvalidOperationException("VirtualFilesystem.renameBegin: too many renames currently in-progress");
            }
            if (Interlocked.CompareExchange(ref RenameStateField, PackRenameState(oldSeq + 1, oldInProgress + 1), old) == old)
            {
                break;
            }
        }
    }

    /// <summary>Aborts a rename started by PrepareRenameDentry.</summary>
    public void AbortRenameDentry(ref RenameHandle handle, Dentry from, Dentry? to)
    {
        if ((handle.Flags & RenameFlagRenameBegan) != 0)
        {
            RenameEnd();
        }
        from.Mu.Exit();
        to?.Mu.Exit();
    }

    /// <summary>Commits a rename that may replace to. Returns references to drop later.</summary>
    public List<IRefCounter>? CommitRenameReplaceDentry(IContext ctx, ref RenameHandle handle, Dentry from, Dentry? to)
    {
        if ((handle.Flags & RenameFlagRenameBegan) != 0)
        {
            RenameEnd();
        }
        from.Mu.Exit();
        if (to is not null)
        {
            to.Dead = true;
            to.Mu.Exit();
            if (to.IsMounted())
            {
                return ForgetDeadMountpoint(ctx, to);
            }
        }
        return null;
    }

    /// <summary>Commits an exchanging rename.</summary>
    public void CommitRenameExchangeDentry(ref RenameHandle handle, Dentry from, Dentry to)
    {
        if ((handle.Flags & RenameFlagRenameBegan) != 0)
        {
            RenameEnd();
        }
        from.Mu.Exit();
        to.Mu.Exit();
    }

    private List<IRefCounter> ForgetDeadMountpoint(IContext ctx, Dentry d)
    {
        LockMounts();
        try
        {
            if (_mountpoints.TryGetValue(d, out var set))
            {
                foreach (Mount mnt in set.Keys)
                {
                    if (mnt.Umounted)
                    {
                        Mounts.Seq.BeginWrite();
                        VirtualDentry key = DisconnectLocked(mnt);
                        DelayDecRef(key.Dentry);
                        DelayDecRef(mnt);
                        Mounts.Seq.EndWrite();
                    }
                    else
                    {
                        UmountTreeLocked(mnt, new UmountRecursiveOptions());
                    }
                }
            }
            return PopDelayedDecRefs();
        }
        finally
        {
            UnlockMounts(ctx);
        }
    }
}
