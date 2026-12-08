// Port of Setns and Unshare from pkg/sentry/kernel/task_clone.go
// (namespaceSet, initFromTask, initFromNS). As in Go, CLONE_NEWCGROUP
// fails with EINVAL until cgroup2fs has been mounted.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using NsfsPkg = Gvx.Sentry.Fsimpl.Nsfs.Nsfs;

namespace Gvx.Sentry.Kernel;

// Namespaces gathered for setns(2), each with a reference (Go: namespaceSet).
internal sealed class NamespaceSet
{
    public UserNamespace? UserNS;
    public PIDNamespace? ChildPIDNS;
    public InetNamespace? NetNS;
    public UTSNamespace? UtsNS;
    public IPCNamespace? IpcNS;
    public CgroupNamespace? CgroupNS;
    public MountNamespace? MountNS;
    public FSContext? FsContext;

    public void Release(IContext ctx)
    {
        UserNS?.DecRef(ctx);
        ChildPIDNS?.DecRef(ctx);
        NetNS?.DecRef(ctx);
        UtsNS?.DecRef(ctx);
        IpcNS?.DecRef(ctx);
        CgroupNS?.DecRef(ctx);
        MountNS?.DecRef(ctx);
        FsContext?.DecRef(ctx);
    }

    // Takes the namespaces of target named by flags (Go: initFromTask).
    public Errno InitFromTask(Task t, Task target, int flags)
    {
        int supported = (int)(Linux.CLONE_NEWPID | Linux.CLONE_NEWNET | Linux.CLONE_NEWUTS | Linux.CLONE_NEWIPC | Linux.CLONE_NEWNS | Linux.CLONE_NEWUSER);
        if (target.K.Cgroup2FS().EverMounted())
        {
            supported |= (int)Linux.CLONE_NEWCGROUP;
        }
        if ((flags & ~supported) != 0 || flags == 0)
        {
            return Errno.EINVAL;
        }
        if (!t.CanTrace(target, false))
        {
            return Errno.EPERM;
        }
        if ((flags & Linux.CLONE_NEWPID) != 0)
        {
            // Lock the TaskSet so that a dying target cannot race with the
            // reference on its PID namespace.
            ChildPIDNS = target.Tg.Pidns;
            target.Tg.Pidns.Owner.Mu.RLock();
            try
            {
                if (target.ExitState() >= TaskExitState.TaskExitInitiated)
                {
                    ChildPIDNS = null;
                    return Errno.ESRCH;
                }
                ChildPIDNS.IncRef();
            }
            finally
            {
                target.Tg.Pidns.Owner.Mu.RUnlock();
            }
        }
        lock (target.Mu)
        {
            if ((flags & Linux.CLONE_NEWUSER) != 0)
            {
                // User namespaces live in credentials, which outlive the
                // other namespace fields that exit clears.
                if (target.ExitState() >= TaskExitState.TaskExitInitiated)
                {
                    return Errno.ESRCH;
                }
                UserNS = target.Credentials().UserNamespace;
                UserNS.IncRef();
            }
            if ((flags & Linux.CLONE_NEWNET) != 0)
            {
                NetNS = target.NetNamespaceLocked;
                if (NetNS is null)
                {
                    return Errno.ESRCH;
                }
                NetNS.IncRef();
            }
            if ((flags & Linux.CLONE_NEWUTS) != 0)
            {
                UtsNS = target.UtsNamespaceLocked;
                if (UtsNS is null)
                {
                    return Errno.ESRCH;
                }
                UtsNS.IncRef();
            }
            if ((flags & Linux.CLONE_NEWIPC) != 0)
            {
                IpcNS = target.IpcNamespaceLocked;
                if (IpcNS is null)
                {
                    return Errno.ESRCH;
                }
                IpcNS.IncRef();
            }
            if ((flags & Linux.CLONE_NEWCGROUP) != 0)
            {
                CgroupNS = target.CgroupNamespaceLocked;
                if (CgroupNS is null)
                {
                    return Errno.ESRCH;
                }
                CgroupNS.IncRef();
            }
            if ((flags & Linux.CLONE_NEWNS) != 0)
            {
                MountNS = target.MountNamespaceLocked;
                if (MountNS is null)
                {
                    return Errno.ESRCH;
                }
                MountNS.IncRef();
            }
        }
        return Errno.NOERRNO;
    }

    // Takes the namespace of an nsfs file (Go: initFromNS).
    public Errno InitFromNS(INamespace ns, int flags)
    {
        bool Want(long f) => flags == 0 || flags == f;
        switch (ns)
        {
            case PIDNamespace p:
                if (!Want(Linux.CLONE_NEWPID))
                {
                    return Errno.EINVAL;
                }
                ChildPIDNS = p;
                p.IncRef();
                break;
            case InetNamespace n:
                if (!Want(Linux.CLONE_NEWNET))
                {
                    return Errno.EINVAL;
                }
                NetNS = n;
                n.IncRef();
                break;
            case UTSNamespace u:
                if (!Want(Linux.CLONE_NEWUTS))
                {
                    return Errno.EINVAL;
                }
                UtsNS = u;
                u.IncRef();
                break;
            case IPCNamespace i:
                if (!Want(Linux.CLONE_NEWIPC))
                {
                    return Errno.EINVAL;
                }
                IpcNS = i;
                i.IncRef();
                break;
            case CgroupNamespace c:
                if (!Want(Linux.CLONE_NEWCGROUP))
                {
                    return Errno.EINVAL;
                }
                CgroupNS = c;
                c.IncRef();
                break;
            case MountNamespace m:
                if (!Want(Linux.CLONE_NEWNS))
                {
                    return Errno.EINVAL;
                }
                MountNS = m;
                m.IncRef();
                break;
            case UserNamespaceAdapter a:
                if (!Want(Linux.CLONE_NEWUSER))
                {
                    return Errno.EINVAL;
                }
                UserNS = a.UserNamespace();
                UserNS.IncRef();
                break;
            default:
                return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }
}

public sealed partial class Task
{
    internal InetNamespace? NetNamespaceLocked => _netns;

    internal UTSNamespace? UtsNamespaceLocked => _utsns;

    internal IPCNamespace? IpcNamespaceLocked => _ipcns;

    internal MountNamespace? MountNamespaceLocked => _mountNamespace;

    private static bool AdminIn(Credentials c, UserNamespace ns) =>
        c.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), ns) && c.HasSelfCapability(new Capability(Linux.CAP_SYS_ADMIN));

    /// <summary>
    /// Moves the task into the namespaces of a pidfd's task or of an nsfs
    /// file (Go: Setns). The caller must not hold the mutex of a pidfd's task.
    /// </summary>
    public Errno Setns(FileDescription fd, int flags)
    {
        if (!K.Cgroup2FS().EverMounted() && (flags & Linux.CLONE_NEWCGROUP) != 0)
        {
            return Errno.EINVAL;
        }
        var nss = new NamespaceSet();
        try
        {
            var err = PIDFDTask(fd, out var target);
            if (err == Errno.NOERRNO)
            {
                // fd is a pidfd of a live task.
                err = nss.InitFromTask(this, target!, flags);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else if (err == Errno.EBADF)
            {
                // Not a pidfd: try an nsfs file. Linux returns EINVAL otherwise.
                if (fd.Dentry().Impl() is not KDentry d || d.Inode() is not NsfsInode i)
                {
                    return Errno.EINVAL;
                }
                if (i.Namespace() is CgroupNamespace && !K.Cgroup2FS().EverMounted())
                {
                    return Errno.EINVAL;
                }
                err = nss.InitFromNS(i.Namespace(), flags);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                return err;
            }
            var creds = Credentials();
            var checkCreds = creds;
            if (nss.UserNS is not null)
            {
                if (nss.UserNS == creds.UserNamespace)
                {
                    return Errno.EINVAL;
                }
                lock (Tg.SignalHandlersField.Mu)
                {
                    if (Tg.TasksCount != 1)
                    {
                        return Errno.EINVAL;
                    }
                }
                if (FSContext().ReadRefs() != 1)
                {
                    return Errno.EINVAL;
                }
                if (!creds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), nss.UserNS))
                {
                    return Errno.EPERM;
                }
                checkCreds = creds.ForkIntoUserNamespace(nss.UserNS);
            }
            if (nss.ChildPIDNS is not null)
            {
                if (!AdminIn(checkCreds, nss.ChildPIDNS.UserNamespace()))
                {
                    return Errno.EPERM;
                }
                // Only the current PID namespace or a descendant.
                var current = PIDNamespace();
                var ancestor = nss.ChildPIDNS;
                while (ancestor is not null && ancestor != current)
                {
                    ancestor = ancestor.Parent;
                }
                if (ancestor is null)
                {
                    return Errno.EINVAL;
                }
            }
            if (nss.NetNS is not null && !AdminIn(checkCreds, nss.NetNS.UserNamespace()))
            {
                return Errno.EPERM;
            }
            if (nss.UtsNS is not null && !AdminIn(checkCreds, nss.UtsNS.UserNamespace()))
            {
                return Errno.EPERM;
            }
            if (nss.IpcNS is not null && !AdminIn(checkCreds, nss.IpcNS.UserNamespace()))
            {
                return Errno.EPERM;
            }
            if (nss.CgroupNS is not null && !AdminIn(checkCreds, nss.CgroupNS.UserNamespace()))
            {
                return Errno.EPERM;
            }
            if (nss.MountNS is not null)
            {
                if (!checkCreds.HasCapabilityIn(new Capability(Linux.CAP_SYS_ADMIN), nss.MountNS.UserNamespace()) ||
                    !checkCreds.HasSelfCapability(new Capability(Linux.CAP_SYS_CHROOT)) ||
                    !checkCreds.HasSelfCapability(new Capability(Linux.CAP_SYS_ADMIN)))
                {
                    return Errno.EPERM;
                }
                var oldFSContext = FSContext();
                // The task must own its fs context exclusively.
                if (oldFSContext.ReadRefs() != 1)
                {
                    return Errno.EINVAL;
                }
                nss.FsContext = oldFSContext.Fork();
                nss.FsContext.RootField.DecRef(this);
                nss.FsContext.CwdField.DecRef(this);
                var vd = nss.MountNS.Root(this);
                nss.FsContext.RootField = vd;
                vd.IncRef();
                nss.FsContext.CwdField = vd;
            }
            // Swap in the new namespaces; nss keeps the replaced ones for release.
            lock (Mu)
            {
                if (nss.UserNS is not null)
                {
                    StoreCredentials(checkCreds);
                    nss.UserNS = creds.UserNamespace;
                }
                if (nss.ChildPIDNS is not null)
                {
                    (ChildPIDNamespace, nss.ChildPIDNS) = (nss.ChildPIDNS, ChildPIDNamespace);
                }
                if (nss.NetNS is not null)
                {
                    (_netns, nss.NetNS) = (nss.NetNS, _netns);
                }
                if (nss.UtsNS is not null)
                {
                    (_utsns, nss.UtsNS) = (nss.UtsNS, _utsns);
                }
                if (nss.IpcNS is not null)
                {
                    (_ipcns, nss.IpcNS) = (nss.IpcNS, _ipcns);
                }
                if (nss.CgroupNS is not null)
                {
                    nss.CgroupNS = SwapCgroupNamespaceLocked(nss.CgroupNS);
                }
                if (nss.MountNS is not null)
                {
                    (_mountNamespace, nss.MountNS) = (nss.MountNS, _mountNamespace);
                    var tmp = FSContext();
                    SetFSContext(nss.FsContext!);
                    nss.FsContext = tmp;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            nss.Release(this);
        }
    }

    /// <summary>Changes the resources the task shares, as unshare(2) (Go: Unshare). Runs on the task goroutine.</summary>
    public Errno Unshare(int flags)
    {
        // As kernel/fork.c:ksys_unshare(), rather than unshare(2): CLONE_VM and
        // CLONE_SIGHAND are rejected, since sharing is not counted.
        if ((flags & (Linux.CLONE_VM | Linux.CLONE_SIGHAND)) != 0)
        {
            return Errno.EINVAL;
        }
        if (!K.Cgroup2FS().EverMounted() && (flags & Linux.CLONE_NEWCGROUP) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & Linux.CLONE_THREAD) != 0)
        {
            lock (Tg.SignalHandlersField.Mu)
            {
                if (Tg.TasksCount != 1)
                {
                    return Errno.EINVAL;
                }
            }
        }
        var creds = Credentials();
        var originalUserNS = creds.UserNamespace;
        FSContext? newFSContext = null;
        FSContext? oldFSContextToDestroy = null;
        FDTable? newFDTable = null;
        bool newCreds = false;
        UserNamespace? newUserNS = null;
        PIDNamespace? newChildPIDNS = null;
        InetNamespace? newNetNS = null;
        UTSNamespace? newUTSNS = null;
        IPCNamespace? newIPCNS = null;
        CgroupNamespace? newCgroupNS = null;
        MountNamespace? newMountNS = null;
        try
        {
            if ((flags & Linux.CLONE_FS) != 0 || (flags & Linux.CLONE_NEWNS) != 0)
            {
                newFSContext = FSContext().Fork();
            }
            if ((flags & Linux.CLONE_FILES) != 0)
            {
                newFDTable = FdTable!.Fork(this, KernelConsts.MaxFdLimit);
            }
            if ((flags & Linux.CLONE_NEWUSER) != 0)
            {
                if (IsChrooted())
                {
                    return Errno.EPERM;
                }
                var err = creds.NewChildUserNamespace(out newUserNS);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                newUserNS!.SetInode(NsfsPkg.NewInode(this, K.NsfsMount, new UserNamespaceAdapter(newUserNS)));
                creds = Credentials().ForkIntoUserNamespace(newUserNS);
                newCreds = true;
            }
            if ((flags & (Linux.CLONE_NEWPID | Linux.CLONE_NEWNET | Linux.CLONE_NEWUTS | Linux.CLONE_NEWIPC | Linux.CLONE_NEWCGROUP | Linux.CLONE_NEWNS)) != 0 &&
                !creds.HasSelfCapability(new Capability(Linux.CAP_SYS_ADMIN)))
            {
                return Errno.EPERM;
            }
            if ((flags & Linux.CLONE_NEWPID) != 0)
            {
                newChildPIDNS = Tg.Pidns.NewChild(this, K, creds.UserNamespace);
            }
            if ((flags & Linux.CLONE_NEWNET) != 0)
            {
                newNetNS = InetNamespace.NewNamespace(_netns!, creds.UserNamespace);
                newNetNS.SetInode(NsfsPkg.NewInode(this, K.NsfsMount, newNetNS));
            }
            if ((flags & Linux.CLONE_NEWUTS) != 0)
            {
                newUTSNS = _utsns!.Clone(creds.UserNamespace);
                newUTSNS.SetInode(NsfsPkg.NewInode(this, K.NsfsMount, newUTSNS));
            }
            if ((flags & Linux.CLONE_NEWIPC) != 0)
            {
                newIPCNS = new IPCNamespace(creds.UserNamespace);
                newIPCNS.InitPosixQueues(this, K.VFS(), creds);
                newIPCNS.SetInode(NsfsPkg.NewInode(this, K.NsfsMount, newIPCNS));
            }
            if ((flags & Linux.CLONE_NEWCGROUP) != 0)
            {
                newCgroupNS = K.NewCgroupNamespace(this, Cgroup2(), creds.UserNamespace);
            }
            if ((flags & Linux.CLONE_NEWNS) != 0)
            {
                // The fork above is private until it is installed below.
                var root = newFSContext!.RootField;
                var cwd = newFSContext.CwdField;
                var err = K.VFS().CloneMountNamespace(this, creds.UserNamespace, _mountNamespace!, ref root, ref cwd, K, out newMountNS);
                newFSContext.RootField = root;
                newFSContext.CwdField = cwd;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            // Switch; the new* variables keep the replaced resources for release.
            lock (Mu)
            {
                if (newCreds)
                {
                    StoreCredentials(creds);
                    newUserNS = originalUserNS;
                }
                if (newFSContext is not null)
                {
                    var oldFSContext = FSContext();
                    // unshareFromTask: the old context loses this task's
                    // reference; destroy it if that was the last one.
                    if (oldFSContext.UnshareFromTask(this, newFSContext))
                    {
                        oldFSContextToDestroy = oldFSContext;
                    }
                    newFSContext = null;
                }
                if (newFDTable is not null)
                {
                    (FdTable, newFDTable) = (newFDTable, FdTable);
                }
                if (newChildPIDNS is not null)
                {
                    ChildPIDNamespace = newChildPIDNS;
                }
                if (newNetNS is not null)
                {
                    (_netns, newNetNS) = (newNetNS, _netns);
                }
                if (newUTSNS is not null)
                {
                    (_utsns, newUTSNS) = (newUTSNS, _utsns);
                }
                if (newIPCNS is not null)
                {
                    (_ipcns, newIPCNS) = (newIPCNS, _ipcns);
                }
                if (newCgroupNS is not null)
                {
                    newCgroupNS = SwapCgroupNamespaceLocked(newCgroupNS);
                }
                if (newMountNS is not null)
                {
                    (_mountNamespace, newMountNS) = (newMountNS, _mountNamespace);
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            newFSContext?.DecRef(this);
            oldFSContextToDestroy?.Destroy(this);
            newFDTable?.DecRef(this);
            newUserNS?.DecRef(this);
            newNetNS?.DecRef(this);
            newUTSNS?.DecRef(this);
            newIPCNS?.DecRef(this);
            newCgroupNS?.DecRef(this);
            newMountNS?.DecRef(this);
        }
    }
}
