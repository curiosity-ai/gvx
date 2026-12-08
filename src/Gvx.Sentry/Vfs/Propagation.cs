// Port of pkg/sentry/vfs/propagation.go: shared, slave, private, and
// unbindable mounts and peer groups.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;

namespace Gvx.Sentry.Vfs;

public sealed partial class VirtualFilesystem
{
    // Clone types; they mirror Linux's CL_* flags.
    internal const int MakeSharedClone = 1 << 0;
    internal const int MakeFollowerClone = 1 << 1;
    internal const int MakePrivateClone = 1 << 2;
    internal const int SharedToFollowerClone = 1 << 3;
    internal const int CopyMntNSFile = 1 << 4;

    private const uint PropagationFlags = Linux.MS_SHARED | Linux.MS_PRIVATE | Linux.MS_SLAVE | Linux.MS_UNBINDABLE;

    private void CommitChildren(IContext ctx, Mount mnt)
    {
        if (mnt.Children is null)
        {
            return;
        }
        foreach (Mount c in mnt.Children.Keys)
        {
            if (c.NeverConnected())
            {
                CommitMount(ctx, c);
            }
        }
    }

    private void CommitMount(IContext ctx, Mount mnt)
    {
        VirtualDentry mp = mnt.GetKey();
        Mount? child = Mounts.Lookup(mp.Mount, mp.Dentry);
        Mounts.Seq.BeginWrite();
        if (child is not null)
        {
            DelayDecRef(DisconnectLocked(child));
        }
        mp.Dentry.Mu.Enter();
        ConnectLocked(mnt, mp, mp.Mount.Ns!);
        mp.Dentry.Mu.Exit();
        DelayDecRef(mnt);
        if (child is not null)
        {
            var newmp = new VirtualDentry(mnt, mnt.RootDentry);
            newmp.IncRef();
            newmp.Dentry.Mu.Enter();
            ConnectLocked(child, newmp, newmp.Mount.Ns!);
            newmp.Dentry.Mu.Exit();
            DelayDecRef(child);
        }
        Mounts.Seq.EndWrite();
        CommitChildren(ctx, mnt);
    }

    private void AbortUncomittedChildren(IContext ctx, Mount mnt)
    {
        if (mnt.Children is null)
        {
            return;
        }
        foreach (Mount c in mnt.Children.Keys)
        {
            if (c.NeverConnected())
            {
                AbortUncommitedMount(ctx, c);
                mnt.Children.Remove(c);
            }
        }
    }

    private void AbortUncommitedMount(IContext ctx, Mount mnt)
    {
        DelayDecRef(mnt);
        VirtualDentry key = mnt.GetKey();
        if (key.Ok())
        {
            DelayDecRef(key);
            mnt.SetKey(default);
        }
        SetPropagation(mnt, Linux.MS_PRIVATE);
        AbortUncomittedChildren(ctx, mnt);
    }

    /// <summary>Changes the propagation type of the mount at pop (mount(2) with MS_SHARED and friends).</summary>
    public Errno SetMountPropagationAt(IContext ctx, Credentials creds, ref PathOperation pop, uint propFlag)
    {
        bool recursive = (propFlag & Linux.MS_REC) != 0;
        propFlag &= PropagationFlags;
        if (!Bits.IsPowerOfTwo(propFlag))
        {
            return Errno.EINVAL;
        }
        Errno err = GetMountpoint(ctx, creds, ref pop, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            // Go ignores the error of SetMountPropagation here.
            SetMountPropagation(vd.Mount, propFlag, recursive);
            return Errno.NOERRNO;
        }
        finally
        {
            vd.DecRef(ctx);
        }
    }

    /// <summary>Changes the propagation type of mnt and, if recursive, its submounts.</summary>
    public Errno SetMountPropagation(Mount mnt, uint propFlag, bool recursive)
    {
        LockMounts();
        try
        {
            if (propFlag == Linux.MS_SHARED)
            {
                Errno err = AllocMountGroupIDs(mnt, recursive);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (!recursive)
            {
                SetPropagation(mnt, propFlag);
                return Errno.NOERRNO;
            }
            foreach (Mount m in mnt.SubmountsLocked())
            {
                SetPropagation(m, propFlag);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            UnlockMounts(Context.Background());
        }
    }

    internal void SetPropagation(Mount mnt, uint propFlags)
    {
        if (propFlags == Linux.MS_SHARED)
        {
            mnt.IsShared = true;
            return;
        }
        // mnt is no longer shared: pick a new leader for its followers.
        Mount? leader;
        if (mnt.SharedEmpty())
        {
            if (mnt.IsShared)
            {
                FreeGroupID(mnt);
                mnt.IsShared = false;
            }
            leader = mnt.Leader;
            if (leader is null)
            {
                while (!mnt.FollowerList.Empty())
                {
                    Mount f = mnt.FollowerList.Front()!;
                    mnt.FollowerList.Remove(f);
                    f.Leader = null;
                }
            }
        }
        else
        {
            leader = mnt.SharedNext;
            for (Mount m = mnt.SharedNext; !ReferenceEquals(m, mnt); m = m.SharedNext)
            {
                if (ReferenceEquals(m.RootDentry, mnt.RootDentry))
                {
                    leader = m;
                    break;
                }
            }
            mnt.SharedRemove();
            mnt.GroupID = 0;
            mnt.IsShared = false;
        }
        for (Mount? f = mnt.FollowerList.Front(); f is not null; f = f.FollowerEntry.Next)
        {
            f.Leader = leader;
        }
        mnt.Leader?.FollowerList.Remove(mnt);
        if (leader is not null && propFlags == Linux.MS_SLAVE)
        {
            leader.FollowerList.PushFront(mnt);
            mnt.Leader = leader;
        }
        else
        {
            mnt.Leader = null;
        }
        if (!mnt.FollowerList.Empty() && leader is not null)
        {
            leader.FollowerList.PushBackList(ref mnt.FollowerList);
        }
    }

    private sealed class PropState
    {
        public Mount OrigSrc = null!;
        public Mount PrevSrc = null!;
        public Mount PrevDst = null!;
        public Mount? DstLeader;
        public readonly Dictionary<Mount, byte> PropList = [];
        public readonly HashSet<Mount?> VisitedLeaders = [];
    }

    // DoPropagation clones src to every mount that receives propagation from
    // dst. The clones are returned uncommitted.
    private Errno DoPropagation(IContext ctx, Mount src, VirtualDentry dst, out Dictionary<Mount, byte>? propList)
    {
        propList = null;
        if (!dst.Mount.IsShared)
        {
            return Errno.NOERRNO;
        }
        var s = new PropState { OrigSrc = src, PrevSrc = src, PrevDst = dst.Mount, DstLeader = dst.Mount.Leader };
        propList = s.PropList;
        for (Mount peer = dst.Mount.SharedNext; !ReferenceEquals(peer, dst.Mount); peer = peer.SharedNext)
        {
            Errno err = PropagateMount(ctx, peer, dst.Dentry, s);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        for (Mount? follower = NextFollowerPeerGroup(dst.Mount, dst.Mount); follower is not null; follower = NextFollowerPeerGroup(follower, dst.Mount))
        {
            Mount peer = follower;
            while (true)
            {
                Errno err = PropagateMount(ctx, peer, dst.Dentry, s);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                peer = peer.SharedNext;
                if (ReferenceEquals(peer, follower))
                {
                    break;
                }
            }
        }
        return Errno.NOERRNO;
    }

    private static bool Peers(Mount m1, Mount m2) => m1.GroupID == m2.GroupID && m1.GroupID != 0;

    private Errno PropagateMount(IContext ctx, Mount dstMnt, Dentry dstPoint, PropState state)
    {
        if (dstMnt.NeverConnected() || dstMnt.Umounted)
        {
            return Errno.NOERRNO;
        }
        if (dstMnt.Ns is { Anon: true })
        {
            return Errno.NOERRNO;
        }
        var mp = new VirtualDentry(dstMnt, dstPoint);
        if (!mp.Mount.Fs.Impl().IsDescendant(new VirtualDentry(dstMnt, dstMnt.RootDentry), mp))
        {
            return Errno.NOERRNO;
        }
        int cloneType;
        if (Peers(dstMnt, state.PrevDst))
        {
            cloneType = MakeSharedClone;
        }
        else
        {
            Mount? leader, underLeader;
            for (underLeader = dstMnt; ; underLeader = leader)
            {
                leader = underLeader!.Leader;
                if (state.VisitedLeaders.Contains(leader) || ReferenceEquals(leader, state.DstLeader))
                {
                    break;
                }
            }
            while (true)
            {
                Mount? parent = state.PrevSrc.Parent();
                if (Peers(state.PrevSrc, state.OrigSrc))
                {
                    break;
                }
                bool done = ReferenceEquals(parent!.Leader, leader);
                if (done && Peers(underLeader!, parent))
                {
                    break;
                }
                state.PrevSrc = state.PrevSrc.Leader!;
                if (done)
                {
                    break;
                }
            }
            cloneType = MakeFollowerClone;
            if (dstMnt.IsShared)
            {
                cloneType |= MakeSharedClone;
            }
        }
        Errno err = CloneMountTree(ctx, state.PrevSrc, state.PrevSrc.RootDentry, cloneType, null, out Mount? clone);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mp.IncRef();
        clone!.SetKey(mp);
        state.PropList[clone] = 0;
        if (!ReferenceEquals(dstMnt.Leader, state.DstLeader))
        {
            state.VisitedLeaders.Add(dstMnt.Leader);
        }
        state.PrevDst = dstMnt;
        state.PrevSrc = clone;
        return dstMnt.Ns!.CheckMountCount(ctx, clone);
    }

    private static Mount? NextFollowerPeerGroup(Mount mnt, Mount start)
    {
        while (true)
        {
            // Proceed to the first follower of mnt or of a peer of mnt.
            while (true)
            {
                if (!mnt.NeverConnected() && !mnt.FollowerList.Empty())
                {
                    return mnt.FollowerList.Front();
                }
                Mount next = mnt.SharedNext;
                if (mnt.GroupID == start.GroupID)
                {
                    if (ReferenceEquals(next, start))
                    {
                        return null;
                    }
                }
                else if (mnt.IsFollower() && !ReferenceEquals(mnt.FollowerEntry.Next, next))
                {
                    break;
                }
                mnt = next;
            }
            // Walk back up to the next peer group of followers.
            while (true)
            {
                Mount leader = mnt.Leader!;
                if (mnt.FollowerEntry.Next is not null)
                {
                    return mnt.FollowerEntry.Next;
                }
                mnt = leader.SharedNext;
                if (leader.GroupID == start.GroupID)
                {
                    break;
                }
                if (ReferenceEquals(leader.FollowerEntry.Next, mnt))
                {
                    break;
                }
                mnt = leader;
            }
            if (ReferenceEquals(mnt, start))
            {
                return null;
            }
        }
    }

    private static Mount? NextPropMount(Mount mnt, Mount start)
    {
        Mount m = mnt;
        if (!m.NeverConnected() && !m.FollowerList.Empty())
        {
            return m.FollowerList.Front();
        }
        while (true)
        {
            Mount? leader = m.Leader;
            if (ReferenceEquals(leader, start.Leader))
            {
                Mount next = m.SharedNext;
                return ReferenceEquals(next, start) ? null : next;
            }
            if (m.FollowerEntry.Next is not null)
            {
                return m.FollowerEntry.Next;
            }
            m = leader!;
        }
    }

    private bool ArePropMountsBusy(Mount mnt)
    {
        Mount? parent = mnt.Parent();
        if (parent is null)
        {
            return !MountHasExpectedRefs(mnt, 1);
        }
        if (mnt.Children is { Count: > 0 } || !MountHasExpectedRefs(mnt, 1))
        {
            return true;
        }
        for (Mount? m = NextPropMount(parent, parent); m is not null; m = NextPropMount(m, parent))
        {
            Mount? child = Mounts.Lookup(m, mnt.Point());
            if (child is null)
            {
                continue;
            }
            if (child.Children is { Count: > 0 } && child.CoveringMount() is null)
            {
                continue;
            }
            if (!MountHasExpectedRefs(child, 0))
            {
                return true;
            }
        }
        return false;
    }

    private Errno AllocateGroupID(Mount mnt)
    {
        if (!_groupIDBitmap.TryFirstZero(1, out uint groupID))
        {
            if (!_groupIDBitmap.TryGrow((uint)_groupIDBitmap.Size()))
            {
                return Errno.ENOSPC;
            }
            if (!_groupIDBitmap.TryFirstZero(1, out groupID))
            {
                return Errno.ENOSPC;
            }
        }
        _groupIDBitmap.Add(groupID);
        mnt.GroupID = groupID;
        return Errno.NOERRNO;
    }

    private void FreeGroupID(Mount mnt)
    {
        _groupIDBitmap.Remove(mnt.GroupID);
        mnt.GroupID = 0;
    }

    private void CleanupGroupIDs(List<Mount> mnts)
    {
        foreach (Mount m in mnts)
        {
            if (m.GroupID != 0 && !m.IsShared)
            {
                FreeGroupID(m);
            }
        }
    }

    private Errno AllocMountGroupIDs(Mount mnt, bool recursive)
    {
        List<Mount> mnts = recursive ? mnt.SubmountsLocked() : [mnt];
        foreach (Mount m in mnts)
        {
            if (m.GroupID == 0 && !m.IsShared)
            {
                Errno err = AllocateGroupID(m);
                if (err != Errno.NOERRNO)
                {
                    CleanupGroupIDs(mnts);
                    return err;
                }
            }
        }
        return Errno.NOERRNO;
    }

    private const int UmountVisited = 0;
    private const int UmountRestore = 1;

    // PropagateUmount umounts the mounts that received propagation of mnts
    // and returns them.
    private List<Mount> PropagateUmount(List<Mount> mnts)
    {
        var toUmount = new List<Mount>();
        var noChildren = new HashSet<Mount>();
        var processed = new Dictionary<Mount, int>();
        for (int i = mnts.Count - 1; i >= 0; i--)
        {
            Mount mnt = mnts[i];
            if (processed.ContainsKey(mnt))
            {
                continue;
            }
            processed[mnt] = UmountVisited;
            Mount? parent = mnt.Parent();
            if (parent is null)
            {
                continue;
            }
            for (Mount? m = NextPropMount(parent, parent); m is not null; m = NextPropMount(m, parent))
            {
                Mount? child = Mounts.Lookup(m, mnt.Point());
                if (child is null)
                {
                    continue;
                }
                if (processed.ContainsKey(child))
                {
                    if (!child.FollowerList.Empty())
                    {
                        m = child.FollowerList.Back()!;
                    }
                    continue;
                }
                if (child.Umounted)
                {
                    processed[child] = UmountVisited;
                    continue;
                }
                while (true)
                {
                    if (noChildren.Contains(child) || child.Umounted)
                    {
                        break;
                    }
                    bool restore = false;
                    if (child.Children is not null)
                    {
                        foreach (Mount gchild in child.Children.Keys)
                        {
                            if (ReferenceEquals(gchild.Point(), child.RootDentry))
                            {
                                continue;
                            }
                            if (processed.ContainsKey(gchild) && noChildren.Contains(gchild))
                            {
                                continue;
                            }
                            processed[child] = UmountRestore;
                            restore = true;
                            break;
                        }
                    }
                    if (restore)
                    {
                        break;
                    }
                    if (child.Locked)
                    {
                        processed[child] = UmountRestore;
                        noChildren.Add(child);
                    }
                    else
                    {
                        Umount(child);
                        toUmount.Add(child);
                    }
                    child = child.Parent()!;
                    if (!processed.ContainsKey(child))
                    {
                        break;
                    }
                }
            }
        }
        // Umount the children of the mounts above, except mounts stacked on
        // their roots, which move to the original mount point.
        for (int i = 0; i < toUmount.Count; i++)
        {
            Mount umount = toUmount[i];
            if (umount.Children is null)
            {
                continue;
            }
            foreach (Mount child in umount.Children.Keys)
            {
                if (ReferenceEquals(child.Point(), umount.RootDentry))
                {
                    processed[child] = UmountRestore;
                }
                else
                {
                    Umount(child);
                    toUmount.Add(child);
                }
            }
        }
        Mounts.Seq.BeginWrite();
        foreach (var (m, status) in processed)
        {
            if (status == UmountVisited)
            {
                continue;
            }
            VirtualDentry mp = m.GetKey();
            while (mp.Mount.Umounted)
            {
                mp = mp.Mount.GetKey();
            }
            if (mp != m.GetKey())
            {
                ChangeMountpoint(m, mp);
            }
        }
        Mounts.Seq.EndWrite();
        return toUmount;
    }

    private void UnlockPropagationMounts(Mount mnt)
    {
        Mount? parent = mnt.Parent();
        if (parent is null)
        {
            return;
        }
        for (Mount? m = NextPropMount(parent, parent); m is not null; m = NextPropMount(m, parent))
        {
            Mount? child = Mounts.Lookup(m, mnt.Point());
            if (child is not null)
            {
                child.Locked = false;
            }
        }
    }

    private Mount? PeerUnderRoot(IContext ctx, Mount mnt, MountNamespace? ns, VirtualDentry root)
    {
        Mount m = mnt;
        while (true)
        {
            if (ReferenceEquals(m.Ns, ns) && IsPathReachable(ctx, root, new VirtualDentry(mnt, mnt.RootDentry)))
            {
                return m;
            }
            m = m.SharedNext;
            if (ReferenceEquals(m, mnt))
            {
                return null;
            }
        }
    }

    internal bool IsPathReachable(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd)
    {
        while (!ReferenceEquals(vd.Mount, vfsroot.MountOrNull) && vd.Mount.Parent() is not null)
        {
            vd = vd.Mount.GetKey();
        }
        return ReferenceEquals(vd.Mount, vfsroot.MountOrNull) && vd.Mount.Fs.Impl().IsDescendant(vfsroot, vd);
    }
}
