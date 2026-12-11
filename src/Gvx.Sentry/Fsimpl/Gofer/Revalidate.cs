// Port of pkg/sentry/fsimpl/gofer/revalidate.go: revalidation of cached
// dentries under InteropModeShared.
//
// Go signals partial revalidation and stopping with two error types; the
// port returns a RevalidateStep value instead.

using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Vfs;

namespace Gvx.Sentry.Fsimpl.Gofer;

/// <summary>The outcome of one revalidation step.</summary>
internal enum RevalidateStep
{
    // Continue stepping.
    Continue,

    // Revalidate the state gathered so far, then continue (Go errPartialRevalidation).
    Partial,

    // Stop stepping (Go errRevalidationStepDone).
    Done,
}

/// <summary>
/// The {name, dentry} list being revalidated, in ancestry order (Go
/// revalidateState). Instances are pooled per thread.
/// </summary>
internal sealed class RevalidateState
{
    [ThreadStatic]
    private static RevalidateState? t_cached;

    // Start is the dentry where revalidation starts.
    public Dentry? Start;

    // RefreshStart refreshes the attributes of Start too.
    public bool RefreshStart;

    // Names holds the names for the WalkStat RPC.
    public readonly List<byte[]> Names = [];

    // Dentries holds the dentries to revalidate; each is a child of the previous.
    public readonly List<Dentry> Dentries = [];

    public static RevalidateState Make(Dentry start, bool refreshStart)
    {
        RevalidateState r = t_cached ?? new RevalidateState();
        t_cached = null;
        r.Start = start;
        r.RefreshStart = refreshStart;
        return r;
    }

    /// <summary>Releases resources (Go release).</summary>
    public void Release()
    {
        Reset(null, false);
        t_cached = this;
    }

    public void Add(Dentry d) => Dentries.Add(d);

    public void Reset(Dentry? start, bool refreshStart)
    {
        Start = start;
        RefreshStart = refreshStart;
        Names.Clear();
        Dentries.Clear();
    }

    /// <summary>
    /// Revalidates the dentries of this state (Go doRevalidation).
    /// Preconditions: RenameMu is locked; InteropModeShared is in effect.
    /// </summary>
    public Errno DoRevalidation(IContext ctx, VirtualFilesystem vfsObj, ref DropList? ds)
    {
        // Skip synthetic dentries: nothing can walk the remote filesystem
        // from them. A start dentry cannot be replaced.
        if (Start!.Inode.IsSynthetic())
        {
            return Errno.NOERRNO;
        }
        return Start.Inode.DoRevalidation(ctx, vfsObj, this, ref ds);
    }
}

internal sealed partial class Filesystem
{
    /// <summary>
    /// Checks cached dentries on rpOrig's path for external modification
    /// (Go revalidatePath). Stops at symlinks and mount points.
    /// Preconditions: RenameMu is locked.
    /// </summary>
    internal Errno RevalidatePath(IContext ctx, ResolvingPathGofer rpOrig, Dentry start, ref DropList? ds)
    {
        // Revalidate even if start is synthetic, for paths like ../real_file.
        if (Opts.Interop != InteropMode.InteropModeShared)
        {
            return Errno.NOERRNO;
        }
        // Copy the resolving path to walk the path for revalidation.
        ResolvingPathGofer rp = rpOrig.Copy();
        Errno err = Revalidate(ctx, rp, start, ref ds);
        rp.Rp.Release(ctx);
        return err;
    }

    /// <summary>
    /// Revalidates one cached child (Go revalidateOne). Preconditions:
    /// RenameMu is locked; parent's metadata is up to date.
    /// </summary>
    internal Errno RevalidateOne(IContext ctx, VirtualFilesystem vfsObj, Dentry parent, ByteString name, ref DropList? ds)
    {
        // Skip revalidation outside InteropModeShared or in synthetic parents.
        if (parent.Inode.CachedMetadataAuthoritative())
        {
            return Errno.NOERRNO;
        }
        Dentry? child;
        lock (parent.ChildrenMu)
        {
            if (parent.Children is null || !parent.Children.TryGetValue(name, out child))
            {
                return Errno.NOERRNO;
            }
        }

        RevalidateState state = RevalidateState.Make(parent, false);
        try
        {
            // No negative entries are cached under InteropModeShared.
            state.Add(child!);
            return state.DoRevalidation(ctx, vfsObj, ref ds);
        }
        finally
        {
            state.Release();
        }
    }

    // Revalidates components of rp until it is done or reaches a mount
    // point or symlink (Go revalidate). Preconditions: RenameMu is locked;
    // InteropModeShared is in effect.
    private Errno Revalidate(IContext ctx, ResolvingPathGofer rp, Dentry start, ref DropList? ds)
    {
        RevalidateState state = RevalidateState.Make(start, true);
        try
        {
            Dentry? cur = start;
            while (!rp.Done())
            {
                RevalidateStep step = RevalidateStepOnce(ctx, rp, cur!, state, out cur);
                if (step == RevalidateStep.Partial)
                {
                    Errno err = state.DoRevalidation(ctx, rp.Rp.VirtualFilesystem(), ref ds);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Restart from where stepping stopped.
                    state.Reset(cur, true);
                }
                else if (step == RevalidateStep.Done)
                {
                    break;
                }
            }
            return state.DoRevalidation(ctx, rp.Rp.VirtualFilesystem(), ref ds);
        }
        finally
        {
            state.Release();
        }
    }

    // Walks one component of the path and records the dentry if needed (Go
    // revalidateStep). Preconditions: !rp.Done(); InteropModeShared.
    private static RevalidateStep RevalidateStepOnce(IContext ctx, ResolvingPathGofer rpg, Dentry d, RevalidateState state, out Dentry? next)
    {
        next = null;
        ResolvingPath rp = rpg.Rp;
        ReadOnlySpan<byte> name = rp.Component;
        if (name.Length == 1 && name[0] == '.')
        {
            // Do nothing.
        }
        else if (name.Length == 2 && name[0] == '.' && name[1] == '.')
        {
            // Partial revalidation is required at ".." because metadata locks
            // can only be acquired from parent to child.
            Dentry? parent = d.Parent;
            if (rp.CheckRoot(ctx, d.Vfsd, out bool isRoot) != Errno.NOERRNO)
            {
                return RevalidateStep.Done;
            }
            if (isRoot || parent is null)
            {
                rp.Advance();
                next = d;
                return RevalidateStep.Partial;
            }
            // Assume d.Parent is correct; check the mount before updating its
            // metadata, since another mount makes it irrelevant.
            if (rp.CheckMount(ctx, parent.Vfsd) != Errno.NOERRNO)
            {
                return RevalidateStep.Done;
            }
            rp.Advance();
            next = parent;
            return RevalidateStep.Partial;
        }
        else
        {
            Dentry? child;
            lock (d.ChildrenMu)
            {
                if (d.Children is null || !d.Children.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out child))
                {
                    // The child is not cached; no need to validate further.
                    return RevalidateStep.Done;
                }
            }
            // No negative entries are cached under InteropModeShared.
            state.Add(child!);
            // Symlinks must be resolved before continuing.
            if (child!.Inode.IsSymlink())
            {
                return RevalidateStep.Done;
            }
            d = child;
        }
        rp.Advance();
        next = d;
        return RevalidateStep.Continue;
    }
}

internal sealed partial class Dentry
{
    /// <summary>Invalidates the dentry and its descendants (Go dentry.invalidate). RenameMu is locked.</summary>
    public void Invalidate(IContext ctx, VirtualFilesystem vfsObj, ref DropList? ds)
    {
        // Remove the dentry from its parent.
        ByteString name = Name;
        bool removed = false;
        Dentry parent = Parent!;
        parent.OpMu.RLock();
        try
        {
            lock (parent.ChildrenMu)
            {
                // OpMu was just reacquired; check that the parent's child with
                // this name is still this dentry.
                if (parent.Children is not null && parent.Children.TryGetValue(name, out Dentry? c) && c == this)
                {
                    // Invalidate the dentry so it is reloaded next time.
                    parent.Children.Remove(name);
                    if (Inode.IsSynthetic())
                    {
                        // Synthetic files become unreachable when invalidated,
                        // so treat their invalidation as deletion.
                        DeleteSynthetic(parent, ref ds);
                    }
                    removed = true;
                }
            }
        }
        finally
        {
            parent.OpMu.RUnlock();
        }

        // Invalidate the dentry and its descendants.
        var toInvalidate = new List<Dentry> { this };
        while (toInvalidate.Count != 0)
        {
            Dentry d = toInvalidate[^1];
            toInvalidate.RemoveAt(toInvalidate.Count - 1);

            // InvalidateDentry may drop the last reference on a mountpoint,
            // recursing into locks; hold a reference across it.
            d.IncRef();
            List<IRefCounter>? rcs = vfsObj.InvalidateDentry(ctx, d.Vfsd);
            if (rcs is not null)
            {
                foreach (IRefCounter rc in rcs)
                {
                    rc.DecRef(ctx);
                }
            }
            d.DecRefNoCaching();

            // Drop the extra reference described by Dentry.Refs, unless the
            // dentry was racily removed by unlink or another revalidation.
            if (removed && (d.Inode.IsSynthetic() || d.Inode.Endpoint is not null))
            {
                d.DecRefNoCaching();
            }

            // Re-evaluate its caching status; it is reloaded when next accessed.
            DropList.Append(ref ds, d);

            if (d.IsDir())
            {
                d.DisownAllChildrenForInvalidation(toInvalidate, ref ds);
            }
        }
    }

    /// <summary>Preconditions: parent.ChildrenMu is locked.</summary>
    public void DeleteSynthetic(Dentry parent, ref DropList? ds)
    {
        SetDeleted();
        DropList.Append(ref ds, this);
        parent.SyntheticChildren--;
        parent.ClearDirentsLocked();
    }

    // Removes all children, appending them to children (Go
    // disownAllChildrenForInvalidation). Removed synthetic children are
    // marked deleted. Preconditions: RenameMu is locked.
    private void DisownAllChildrenForInvalidation(List<Dentry> children, ref DropList? ds)
    {
        OpMu.RLock();
        try
        {
            lock (ChildrenMu)
            {
                if (Children is null)
                {
                    return;
                }
                foreach (KeyValuePair<ByteString, Dentry?> kv in Children)
                {
                    Dentry? child = kv.Value;
                    // Go appends negative entries too; they are skipped
                    // below, since a null dentry has nothing to invalidate.
                    if (child is null)
                    {
                        continue;
                    }
                    children.Add(child);
                    if (child.Inode.IsSynthetic())
                    {
                        child.DeleteSynthetic(this, ref ds);
                    }
                }
                Children.Clear();
            }
        }
        finally
        {
            OpMu.RUnlock();
        }
    }
}
