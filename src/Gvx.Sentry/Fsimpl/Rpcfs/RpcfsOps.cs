// Port of the filesystem operations of pkg/sentry/fsimpl/rpcfs/rpcfs.go:
// path resolution through Stat RPCs, the vfs.FilesystemImpl methods, and
// the cache eviction helpers.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsPkg = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Rpcfs;

internal sealed partial class RpcfsFilesystem
{
    private static readonly Capability CapFowner = new(Linux.CAP_FOWNER);

    private static bool IsDot(ReadOnlySpan<byte> name) => name.SequenceEqual("."u8);

    private static bool IsDotDot(ReadOnlySpan<byte> name) => name.SequenceEqual(".."u8);

    private static Errno CheckEntry(Credentials creds, AccessTypes ats, in Entry e) =>
        VfsPkg.GenericCheckPermissions(creds, ats, new FileMode((ushort)e.Mode), null, new KUID(e.UID), new KGID(e.GID));

    // DoRPC helpers with typed results.
    private Errno RpcStat(IContext ctx, string rel, out Entry e)
    {
        Entry r = default;
        Errno err = DoRPC(ctx, (ct, cli) => cli.Stat(ct, rel, out r));
        e = r;
        return err;
    }

    private Errno RpcReadlink(IContext ctx, string rel, out string target)
    {
        string r = "";
        Errno err = DoRPC(ctx, (ct, cli) => cli.Readlink(ct, rel, out r));
        target = r ?? "";
        return err;
    }

    // Go: lookupChild.
    private Errno LookupChild(IContext ctx, RpcfsDentry parent, string name, out RpcfsDentry? child, out Entry e)
    {
        child = null;
        string rel = Rpcfs.JoinRel(parent.Path(), name);
        Errno err = RpcStat(ctx, rel, out e);
        List<RpcfsDentry>? evicted = null;
        if (err != Errno.NOERRNO)
        {
            if (err == Errno.ENOENT)
            {
                lock (Mu)
                {
                    if (parent.Children is not null && parent.Children.Remove(name, out RpcfsDentry? old))
                    {
                        DetachSubtreeLocked(old, ref evicted);
                    }
                }
                DropEvicted(ctx, evicted);
            }
            e = default;
            return err;
        }
        lock (Mu)
        {
            parent.Children ??= [];
            if (parent.Children.TryGetValue(name, out RpcfsDentry? existing))
            {
                AncestryMu.RLock();
                bool isDead = existing.Dead;
                AncestryMu.RUnlock();
                if (!isDead && (existing.Mode & Linux.S_IFMT) == (e.Mode & Linux.S_IFMT))
                {
                    existing.UpdateAttr(e);
                    existing.IncRef();
                    child = existing;
                    return Errno.NOERRNO;
                }
                parent.Children.Remove(name);
                DetachSubtreeLocked(existing, ref evicted);
            }
            child = NewDentry(parent, name, e);
            child.SetRefs(2); // One for the cache, one for the caller.
            parent.Children[name] = child;
        }
        DropEvicted(ctx, evicted);
        return Errno.NOERRNO;
    }

    private void DropEvicted(IContext ctx, List<RpcfsDentry>? evicted)
    {
        if (evicted is null)
        {
            return;
        }
        UnwatchDentries(evicted);
        foreach (RpcfsDentry d in evicted)
        {
            d.DecRef(ctx);
        }
    }

    // Go: step. On success next holds a reference.
    private Errno Step(IContext ctx, ResolvingPath rp, RpcfsDentry cur, out RpcfsDentry? next, out Entry e, out bool followed)
    {
        next = null;
        e = default;
        followed = false;
        if (!cur.IsDir())
        {
            return Errno.ENOTDIR;
        }
        Errno err = cur.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> comp = rp.Component;
        if (IsDot(comp))
        {
            rp.Advance();
            cur.IncRef();
            next = cur;
            e = cur.Snapshot();
            return Errno.NOERRNO;
        }
        if (IsDotDot(comp))
        {
            err = rp.CheckRoot(ctx, cur.Vfsd, out bool isRoot);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (isRoot)
            {
                rp.Advance();
                cur.IncRef();
                next = cur;
                e = cur.Snapshot();
                return Errno.NOERRNO;
            }
            AncestryMu.RLock();
            RpcfsDentry? parent = cur.Parent;
            bool gotParent = parent is not null && parent.TryIncRef();
            AncestryMu.RUnlock();
            if (!gotParent)
            {
                rp.Advance();
                cur.IncRef();
                next = cur;
                e = cur.Snapshot();
                return Errno.NOERRNO;
            }
            err = rp.CheckMount(ctx, parent!.Vfsd);
            if (err != Errno.NOERRNO)
            {
                parent.DecRef(ctx);
                return err;
            }
            rp.Advance();
            next = parent;
            e = parent.Snapshot();
            return Errno.NOERRNO;
        }
        string name = Rpcfs.FromBytes(comp);
        err = LookupChild(ctx, cur, name, out RpcfsDentry? child, out Entry ce);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = rp.CheckMount(ctx, child!.Vfsd);
        if (err != Errno.NOERRNO)
        {
            child.DecRef(ctx);
            return err;
        }
        if ((ce.Mode & Linux.S_IFMT) == Linux.S_IFLNK && rp.ShouldFollowSymlink())
        {
            err = FollowSymlink(ctx, rp, child, ce, out bool f);
            if (err != Errno.NOERRNO)
            {
                child.DecRef(ctx);
                return err;
            }
            if (f)
            {
                child.DecRef(ctx);
                cur.IncRef();
                next = cur;
                followed = true;
                return Errno.NOERRNO;
            }
        }
        rp.Advance();
        next = child;
        e = ce;
        return Errno.NOERRNO;
    }

    // Reads the target of the symlink child (from the entry or a Readlink
    // RPC) and hands it to rp.
    private Errno FollowSymlink(IContext ctx, ResolvingPath rp, RpcfsDentry child, in Entry ce, out bool followed)
    {
        followed = false;
        string? target = ce.LinkTarget;
        if (string.IsNullOrEmpty(target))
        {
            Errno rlErr = RpcReadlink(ctx, child.Path(), out target);
            if (rlErr != Errno.NOERRNO)
            {
                return rlErr;
            }
        }
        return rp.HandleSymlink(Rpcfs.ToBytes(target), out followed);
    }

    // Go: resolve. On success d holds a reference.
    private Errno Resolve(IContext ctx, ResolvingPath rp, out RpcfsDentry? d, out Entry lastEntry)
    {
        d = null;
        lastEntry = default;
        var cur = (RpcfsDentry)rp.Start().Impl();
        cur.IncRef();
        bool haveEntry = false;
        while (!rp.Done())
        {
            Errno err = Step(ctx, rp, cur, out RpcfsDentry? next, out Entry e, out bool followed);
            cur.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            cur = next!;
            if (!followed)
            {
                lastEntry = e;
                haveEntry = true;
            }
        }
        if (rp.MustBeDir() && !cur.IsDir())
        {
            cur.DecRef(ctx);
            return Errno.ENOTDIR;
        }
        if (!haveEntry)
        {
            Errno err = RpcStat(ctx, cur.Path(), out Entry e);
            if (err != Errno.NOERRNO)
            {
                cur.DecRef(ctx);
                return err;
            }
            cur.UpdateAttr(e);
            lastEntry = e;
        }
        d = cur;
        return Errno.NOERRNO;
    }

    // Go: resolveParent. On success parent holds a reference.
    private Errno ResolveParent(IContext ctx, ResolvingPath rp, out RpcfsDentry? parent)
    {
        parent = null;
        var cur = (RpcfsDentry)rp.Start().Impl();
        cur.IncRef();
        while (!rp.Final())
        {
            Errno err = Step(ctx, rp, cur, out RpcfsDentry? next, out _, out _);
            cur.DecRef(ctx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            cur = next!;
        }
        if (!cur.IsDir())
        {
            cur.DecRef(ctx);
            return Errno.ENOTDIR;
        }
        Errno perr = cur.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
        if (perr != Errno.NOERRNO)
        {
            cur.DecRef(ctx);
            return perr;
        }
        parent = cur;
        return Errno.NOERRNO;
    }

    public Errno AccessAt(IContext ctx, ResolvingPath rp, Credentials creds, AccessTypes ats)
    {
        Errno err = Resolve(ctx, rp, out RpcfsDentry? d, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if (ats.MayWrite() && IsReadOnly(rp.Mount()))
            {
                return Errno.EROFS;
            }
            return CheckEntry(creds, ats, e);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno GetDentryAt(IContext ctx, ResolvingPath rp, GetDentryOptions opts, out VfsDentry? vd)
    {
        vd = null;
        Errno err;
        // Resolve the mount root without an RPC, so UmountAt can detach a
        // mount even after the client disconnects.
        if (rp.Done())
        {
            var start = (RpcfsDentry)rp.Start().Impl();
            if (opts.CheckSearchable)
            {
                if (!start.IsDir())
                {
                    return Errno.ENOTDIR;
                }
                err = start.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            start.IncRef();
            vd = start.Vfsd;
            return Errno.NOERRNO;
        }
        err = Resolve(ctx, rp, out RpcfsDentry? d, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.CheckSearchable)
        {
            if (!d!.IsDir())
            {
                d.DecRef(ctx);
                return Errno.ENOTDIR;
            }
            err = CheckEntry(rp.Credentials(), AccessTypes.MayExec, e);
            if (err != Errno.NOERRNO)
            {
                d.DecRef(ctx);
                return err;
            }
        }
        vd = d!.Vfsd;
        return Errno.NOERRNO;
    }

    public Errno GetParentDentryAt(IContext ctx, ResolvingPath rp, out VfsDentry? vd)
    {
        vd = null;
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        vd = parent!.Vfsd;
        return Errno.NOERRNO;
    }

    public Errno LinkAt(IContext ctx, ResolvingPath rp, VirtualDentry vd) => Errno.EOPNOTSUPP;

    public Errno MkdirAt(IContext ctx, ResolvingPath rp, MkdirOptions opts)
    {
        if (IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> comp = rp.Component;
            if (IsDot(comp) || IsDotDot(comp))
            {
                return Errno.EEXIST;
            }
            byte[] name = comp.ToArray();
            string rel = Rpcfs.JoinRel(parent.Path(), Rpcfs.FromBytes(name));
            uint perm = opts.Mode.Permissions();
            err = DoRPC(ctx, (ct, cli) => cli.Mkdir(ct, rel, perm));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parent.WatchesSet.Notify(ctx, name, Linux.IN_CREATE | Linux.IN_ISDIR, 0, EventType.InodeEvent, false);
            return Errno.NOERRNO;
        }
        finally
        {
            parent!.DecRef(ctx);
        }
    }

    public Errno MknodAt(IContext ctx, ResolvingPath rp, MknodOptions opts) => Errno.EOPNOTSUPP;

    public Errno OpenAt(IContext ctx, ResolvingPath rp, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        if ((opts.Flags & Linux.O_TMPFILE) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        bool mustCreate = (opts.Flags & (Linux.O_CREAT | Linux.O_EXCL)) == (Linux.O_CREAT | Linux.O_EXCL);
        bool mayCreate = (opts.Flags & Linux.O_CREAT) != 0;
        bool writable = VfsPkg.MayWriteFileWithOpenFlags(opts.Flags);

        RpcfsDentry? d;
        Entry e;
        bool createdHere = false;
        Errno err;
        if (mayCreate && !rp.Done())
        {
            err = OpenCreate(ctx, rp, opts, mustCreate, out d, out e, out createdHere);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        else
        {
            if (mustCreate)
            {
                return Errno.EEXIST;
            }
            err = Resolve(ctx, rp, out d, out e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        try
        {
            return OpenDentry(ctx, rp, opts, d!, e, writable, createdHere, out fd);
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    // The O_CREAT walk of Go's OpenAt. On success d holds a reference.
    private Errno OpenCreate(IContext ctx, ResolvingPath rp, OpenOptions opts, bool mustCreate, out RpcfsDentry? d, out Entry e, out bool createdHere)
    {
        d = null;
        e = default;
        createdHere = false;
        var cur = (RpcfsDentry)rp.Start().Impl();
        cur.IncRef();
        Errno err;
        while (true)
        {
            while (!rp.Final())
            {
                err = Step(ctx, rp, cur, out RpcfsDentry? next, out _, out _);
                cur.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                cur = next!;
            }
            if (!cur.IsDir())
            {
                cur.DecRef(ctx);
                return Errno.ENOTDIR;
            }
            err = cur.CheckPermissions(rp.Credentials(), AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                cur.DecRef(ctx);
                return err;
            }
            ReadOnlySpan<byte> comp = rp.Component;
            if (IsDot(comp) || IsDotDot(comp))
            {
                if (mustCreate)
                {
                    cur.DecRef(ctx);
                    return Errno.EEXIST;
                }
                err = Step(ctx, rp, cur, out RpcfsDentry? next, out Entry ne, out _);
                cur.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                d = next;
                e = ne;
                return Errno.NOERRNO;
            }
            byte[] nameBytes = comp.ToArray();
            string name = Rpcfs.FromBytes(nameBytes);
            Errno lErr = LookupChild(ctx, cur, name, out RpcfsDentry? child, out Entry ce);
            if (lErr == Errno.NOERRNO)
            {
                if (mustCreate)
                {
                    child!.DecRef(ctx);
                    cur.DecRef(ctx);
                    return Errno.EEXIST;
                }
                err = rp.CheckMount(ctx, child!.Vfsd);
                if (err != Errno.NOERRNO)
                {
                    child.DecRef(ctx);
                    cur.DecRef(ctx);
                    return err;
                }
                if ((ce.Mode & Linux.S_IFMT) == Linux.S_IFLNK && rp.ShouldFollowSymlink())
                {
                    err = FollowSymlink(ctx, rp, child, ce, out bool followed);
                    if (err != Errno.NOERRNO)
                    {
                        child.DecRef(ctx);
                        cur.DecRef(ctx);
                        return err;
                    }
                    if (followed)
                    {
                        child.DecRef(ctx);
                        if (rp.Done())
                        {
                            err = RpcStat(ctx, cur.Path(), out Entry se);
                            if (err != Errno.NOERRNO)
                            {
                                cur.DecRef(ctx);
                                return err;
                            }
                            cur.UpdateAttr(se);
                            d = cur;
                            e = se;
                            return Errno.NOERRNO;
                        }
                        continue;
                    }
                }
                cur.DecRef(ctx);
                d = child;
                e = ce;
                return Errno.NOERRNO;
            }
            if (lErr != Errno.ENOENT)
            {
                cur.DecRef(ctx);
                return lErr;
            }
            if (IsReadOnly(rp.Mount()))
            {
                cur.DecRef(ctx);
                return Errno.EROFS;
            }
            err = cur.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                cur.DecRef(ctx);
                return err;
            }
            string rel = Rpcfs.JoinRel(cur.Path(), name);
            uint perm = opts.Mode.Permissions();
            uint flags = opts.Flags;
            Entry created = default;
            err = DoRPC(ctx, (ct, cli) => cli.Create(ct, rel, perm, flags, out created));
            if (err != Errno.NOERRNO)
            {
                cur.DecRef(ctx);
                return err;
            }
            if ((created.Mode & Linux.S_IFMT) == 0)
            {
                created.Mode |= Linux.S_IFREG | perm;
            }
            RpcfsDentry nd = NewDentry(cur, name, created);
            nd.SetRefs(2);
            List<RpcfsDentry>? evicted = null;
            lock (Mu)
            {
                cur.Children ??= [];
                if (cur.Children.Remove(name, out RpcfsDentry? old))
                {
                    DetachSubtreeLocked(old, ref evicted);
                }
                cur.Children[name] = nd;
            }
            DropEvicted(ctx, evicted);
            cur.WatchesSet.Notify(ctx, nameBytes, Linux.IN_CREATE, 0, EventType.InodeEvent, false);
            cur.DecRef(ctx);
            d = nd;
            e = created;
            createdHere = true;
            return Errno.NOERRNO;
        }
    }

    // The tail of Go's OpenAt: checks the type and permissions of d and
    // makes the file description.
    private Errno OpenDentry(IContext ctx, ResolvingPath rp, OpenOptions opts, RpcfsDentry d, in Entry e, bool writable, bool createdHere, out FileDescription? fd)
    {
        fd = null;
        Errno err;
        if ((e.Mode & Linux.S_IFMT) == Linux.S_IFDIR)
        {
            if (writable)
            {
                return Errno.EISDIR;
            }
            if (!createdHere)
            {
                err = CheckEntry(rp.Credentials(), VfsPkg.AccessTypesForOpenFlags(opts), e);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            var dfd = new DirFD(d);
            err = dfd.Vfsfd.Init(dfd, opts.Flags, rp.Credentials(), rp.Mount(), d.Vfsd, new FileDescriptionOptions());
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            fd = dfd.Vfsfd;
            return Errno.NOERRNO;
        }
        if ((opts.Flags & Linux.O_DIRECTORY) != 0 || rp.MustBeDir())
        {
            return Errno.ENOTDIR;
        }
        // Reject non-regular files: symlinks under O_NOFOLLOW give ELOOP, and
        // FIFOs, sockets, and devices never open on the synchronous peer.
        if ((e.Mode & Linux.S_IFMT) == Linux.S_IFLNK)
        {
            return Errno.ELOOP;
        }
        if ((e.Mode & Linux.S_IFMT) != Linux.S_IFREG)
        {
            return Errno.ENXIO;
        }
        if (writable && IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        if (!createdHere)
        {
            err = CheckEntry(rp.Credentials(), VfsPkg.AccessTypesForOpenFlags(opts), e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if ((opts.Flags & Linux.O_TRUNC) != 0 && writable)
        {
            string rel = d.Path();
            err = DoRPC(ctx, (ct, cli) => cli.Truncate(ct, rel, 0));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        var rfd = new RegularFD(d);
        err = rfd.Vfsfd.Init(rfd, opts.Flags, rp.Credentials(), rp.Mount(), d.Vfsd, new FileDescriptionOptions());
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = rfd.Vfsfd;
        return Errno.NOERRNO;
    }

    public Errno ReadlinkAt(IContext ctx, ResolvingPath rp, out ByteString target)
    {
        target = default;
        Errno err = Resolve(ctx, rp, out RpcfsDentry? d, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            if ((e.Mode & Linux.S_IFMT) != Linux.S_IFLNK)
            {
                return Errno.EINVAL;
            }
            if (!string.IsNullOrEmpty(e.LinkTarget))
            {
                target = new ByteString(Rpcfs.ToBytes(e.LinkTarget));
                return Errno.NOERRNO;
            }
            err = RpcReadlink(ctx, d!.Path(), out string t);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            target = new ByteString(Rpcfs.ToBytes(t));
            return Errno.NOERRNO;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno RenameAt(IContext ctx, ResolvingPath rp, VirtualDentry oldParentVD, ByteString oldNameBS, RenameOptions opts)
    {
        if (opts.Flags != 0)
        {
            return Errno.EINVAL;
        }
        if (IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        if (!ReferenceEquals(rp.Mount(), oldParentVD.Mount))
        {
            return Errno.EXDEV;
        }
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? newParent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return RenameIn(ctx, rp, newParent!, (RpcfsDentry)oldParentVD.Dentry.Impl(), oldNameBS);
        }
        finally
        {
            newParent!.DecRef(ctx);
        }
    }

    private Errno RenameIn(IContext ctx, ResolvingPath rp, RpcfsDentry newParent, RpcfsDentry oldParent, ByteString oldNameBS)
    {
        Errno err = newParent.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReadOnlySpan<byte> comp = rp.Component;
        if (IsDot(comp) || IsDotDot(comp))
        {
            return Errno.EBUSY;
        }
        byte[] newNameBytes = comp.ToArray();
        string newName = Rpcfs.FromBytes(newNameBytes);
        err = oldParent.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        string oldName = Rpcfs.FromBytes(oldNameBS.Span);
        string oldRel = Rpcfs.JoinRel(oldParent.Path(), oldName);
        string newRel = Rpcfs.JoinRel(newParent.Path(), newName);
        if (oldRel == newRel)
        {
            return Errno.NOERRNO;
        }
        if (oldRel == "." || newRel.StartsWith(oldRel + "/", StringComparison.Ordinal))
        {
            return Errno.EINVAL;
        }
        bool cycleBefore = false;
        lock (Mu)
        {
            if (oldParent.Children is not null && oldParent.Children.TryGetValue(oldName, out RpcfsDentry? moved))
            {
                AncestryMu.RLock();
                cycleBefore = IsAncestorLocked(moved, newParent);
                AncestryMu.RUnlock();
            }
        }
        if (cycleBefore)
        {
            return Errno.EINVAL;
        }
        err = DoRPC(ctx, (ct, cli) => cli.Rename(ct, oldRel, newRel));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        List<RpcfsDentry>? evicted = null;
        bool cycleAfter = false;
        RpcfsDentry? movedDentry = null;
        bool movedIsDir = false;
        lock (Mu)
        {
            if (newParent.Children is not null && newParent.Children.TryGetValue(newName, out RpcfsDentry? existing))
            {
                if (oldParent.Children is null || !oldParent.Children.TryGetValue(oldName, out RpcfsDentry? same) || !ReferenceEquals(same, existing))
                {
                    newParent.Children.Remove(newName);
                    DetachSubtreeLocked(existing, ref evicted);
                }
            }
            if (oldParent.Children is not null && oldParent.Children.Remove(oldName, out RpcfsDentry? moved))
            {
                AncestryMu.Lock();
                if (IsAncestorLocked(moved, newParent))
                {
                    AncestryMu.Unlock();
                    DetachSubtreeLocked(moved, ref evicted);
                    cycleAfter = true;
                }
                else
                {
                    newParent.Children ??= [];
                    moved.Parent = newParent;
                    moved.Name = newName;
                    newParent.Children[newName] = moved;
                    moved.IncRef();
                    movedDentry = moved;
                    movedIsDir = moved.IsDir();
                    AncestryMu.Unlock();
                }
            }
        }
        DropEvicted(ctx, evicted);
        if (cycleAfter)
        {
            return Errno.EINVAL;
        }
        RebaseWatchedPaths(oldRel, newRel);
        if (movedDentry is not null)
        {
            if (movedDentry.WatchesSet.Size() > 0 || oldParent.WatchesSet.Size() > 0 || newParent.WatchesSet.Size() > 0)
            {
                VfsPkg.InotifyRename(ctx, movedDentry.WatchesSet, oldParent.WatchesSet, newParent.WatchesSet, oldNameBS.Span, newNameBytes, movedIsDir);
            }
            movedDentry.DecRef(ctx);
        }
        else if (oldParent.WatchesSet.Size() > 0 || newParent.WatchesSet.Size() > 0)
        {
            VfsPkg.InotifyRename(ctx, null, oldParent.WatchesSet, newParent.WatchesSet, oldNameBS.Span, newNameBytes, false);
        }
        return Errno.NOERRNO;
    }

    public Errno RmdirAt(IContext ctx, ResolvingPath rp)
    {
        if (IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> comp = rp.Component;
            if (IsDot(comp))
            {
                return Errno.EINVAL;
            }
            if (IsDotDot(comp))
            {
                return Errno.ENOTEMPTY;
            }
            byte[] nameBytes = comp.ToArray();
            string name = Rpcfs.FromBytes(nameBytes);
            string rel = Rpcfs.JoinRel(parent.Path(), name);
            err = RpcStat(ctx, rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((e.Mode & Linux.S_IFMT) != Linux.S_IFDIR)
            {
                return Errno.ENOTDIR;
            }
            err = DoRPC(ctx, (ct, cli) => cli.Rmdir(ct, rel));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            DropChild(ctx, parent, name);
            parent.WatchesSet.Notify(ctx, nameBytes, Linux.IN_DELETE | Linux.IN_ISDIR, 0, EventType.InodeEvent, true);
            return Errno.NOERRNO;
        }
        finally
        {
            parent!.DecRef(ctx);
        }
    }

    public Errno UnlinkAt(IContext ctx, ResolvingPath rp)
    {
        if (IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> comp = rp.Component;
            if (IsDot(comp) || IsDotDot(comp))
            {
                return Errno.EISDIR;
            }
            byte[] nameBytes = comp.ToArray();
            string name = Rpcfs.FromBytes(nameBytes);
            string rel = Rpcfs.JoinRel(parent.Path(), name);
            err = RpcStat(ctx, rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if ((e.Mode & Linux.S_IFMT) == Linux.S_IFDIR)
            {
                return Errno.EISDIR;
            }
            err = DoRPC(ctx, (ct, cli) => cli.Unlink(ct, rel));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            RpcfsDentry? removed = TakeChild(parent, name);
            VfsPkg.InotifyRemoveChild(ctx, removed?.WatchesSet, parent.WatchesSet, nameBytes);
            if (removed is not null)
            {
                EvictDetached(ctx, removed);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            parent!.DecRef(ctx);
        }
    }

    // Go: takeChild.
    private RpcfsDentry? TakeChild(RpcfsDentry parent, string name)
    {
        lock (Mu)
        {
            if (parent.Children is null)
            {
                return null;
            }
            parent.Children.Remove(name, out RpcfsDentry? old);
            return old;
        }
    }

    // Go: evictDetached.
    private void EvictDetached(IContext ctx, RpcfsDentry d)
    {
        List<RpcfsDentry>? evicted = null;
        lock (Mu)
        {
            DetachSubtreeLocked(d, ref evicted);
        }
        DropEvicted(ctx, evicted);
    }

    // Go: dropChild.
    private void DropChild(IContext ctx, RpcfsDentry parent, string name)
    {
        List<RpcfsDentry>? evicted = null;
        lock (Mu)
        {
            if (parent.Children is not null && parent.Children.Remove(name, out RpcfsDentry? old))
            {
                DetachSubtreeLocked(old, ref evicted);
            }
        }
        DropEvicted(ctx, evicted);
    }

    public Errno SymlinkAt(IContext ctx, ResolvingPath rp, ByteString target)
    {
        if (IsReadOnly(rp.Mount()))
        {
            return Errno.EROFS;
        }
        Errno err = ResolveParent(ctx, rp, out RpcfsDentry? parent);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = parent!.CheckPermissions(rp.Credentials(), AccessTypes.MayWrite | AccessTypes.MayExec);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<byte> comp = rp.Component;
            if (IsDot(comp) || IsDotDot(comp))
            {
                return Errno.EEXIST;
            }
            byte[] nameBytes = comp.ToArray();
            string rel = Rpcfs.JoinRel(parent.Path(), Rpcfs.FromBytes(nameBytes));
            string t = Rpcfs.FromBytes(target.Span);
            err = DoRPC(ctx, (ct, cli) => cli.Symlink(ct, t, rel));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            parent.WatchesSet.Notify(ctx, nameBytes, Linux.IN_CREATE, 0, EventType.InodeEvent, false);
            return Errno.NOERRNO;
        }
        finally
        {
            parent!.DecRef(ctx);
        }
    }

    // Go: setStatDentry.
    internal Errno SetStatDentry(IContext ctx, Credentials? creds, RpcfsDentry d, Mount? mnt, SetStatOptions opts)
    {
        if (IsReadOnly(mnt))
        {
            return Errno.EROFS;
        }
        uint mask = opts.Stat.Mask;
        Errno err;
        if (creds is not null)
        {
            var owner = new KUID(d.Uid);
            bool isOwner = creds.EffectiveKUID == owner || creds.HasCapabilityIn(CapFowner, creds.UserNamespace);
            if ((mask & Linux.STATX_SIZE) != 0)
            {
                err = d.CheckPermissions(creds, AccessTypes.MayWrite);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if ((mask & Linux.STATX_MODE) != 0 && !isOwner)
            {
                return Errno.EPERM;
            }
            if ((mask & (Linux.STATX_ATIME | Linux.STATX_MTIME)) != 0 && !isOwner)
            {
                if (d.CheckPermissions(creds, AccessTypes.MayWrite) != Errno.NOERRNO)
                {
                    return Errno.EPERM;
                }
            }
        }
        string rel = d.Path();
        if ((mask & Linux.STATX_SIZE) != 0)
        {
            long size = (long)opts.Stat.Size;
            err = DoRPC(ctx, (ct, cli) => cli.Truncate(ct, rel, size));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if ((mask & Linux.STATX_MODE) != 0)
        {
            uint newPerm = opts.Stat.Mode & 0xFFFu /* 07777 */;
            err = DoRPC(ctx, (ct, cli) => cli.Chmod(ct, rel, newPerm));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            d.Mode = (d.Mode & Linux.S_IFMT) | newPerm;
        }
        bool setA = (mask & Linux.STATX_ATIME) != 0;
        bool setM = (mask & Linux.STATX_MTIME) != 0;
        if (setA || setM)
        {
            long atime = opts.Stat.Atime.ToNsec();
            long mtime = opts.Stat.Mtime.ToNsec();
            err = DoRPC(ctx, (ct, cli) => cli.Utimens(ct, rel, atime, mtime, setA, setM));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    public Errno SetStatAt(IContext ctx, ResolvingPath rp, SetStatOptions opts)
    {
        Errno err = Resolve(ctx, rp, out RpcfsDentry? d, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = SetStatDentry(ctx, rp.Credentials(), d!, rp.Mount(), opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            uint ev = VfsPkg.InotifyEventFromStatMask(opts.Stat.Mask);
            if (ev != 0)
            {
                d!.InotifyWithParent(ctx, ev, 0, EventType.InodeEvent);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            d!.DecRef(ctx);
        }
    }

    public Errno StatAt(IContext ctx, ResolvingPath rp, StatOptions opts, out Statx stat)
    {
        stat = default;
        Errno err = Resolve(ctx, rp, out RpcfsDentry? d, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        stat = StatxFor(e, d!.Path());
        rp.AddMountRootAttr(d.Vfsd, ref stat);
        d.DecRef(ctx);
        return Errno.NOERRNO;
    }

    public Errno StatFSAt(IContext ctx, ResolvingPath rp, out Statfs statfs)
    {
        statfs = StatFS();
        return Errno.NOERRNO;
    }

    internal static Statfs StatFS() => new()
    {
        Type = Rpcfs.RpcfsMagic,
        BlockSize = 4096,
        FragmentSize = 4096,
        NameLength = 255,
        Blocks = 1 << 20,
        BlocksFree = 1 << 19,
        BlocksAvailable = 1 << 19,
    };

    public Errno ListXattrAt(IContext ctx, ResolvingPath rp, ulong size, out List<string>? names)
    {
        names = null;
        return Errno.EOPNOTSUPP;
    }

    public Errno GetXattrAt(IContext ctx, ResolvingPath rp, GetXattrOptions opts, out ByteString value)
    {
        value = default;
        return Errno.EOPNOTSUPP;
    }

    public Errno SetXattrAt(IContext ctx, ResolvingPath rp, SetXattrOptions opts) => Errno.EOPNOTSUPP;

    public Errno RemoveXattrAt(IContext ctx, ResolvingPath rp, string name) => Errno.EOPNOTSUPP;

    public Errno GetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, out PosixACL? acl)
    {
        acl = null;
        return Errno.EOPNOTSUPP;
    }

    public Errno SetPosixACLAt(IContext ctx, ResolvingPath rp, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        result = null;
        mode = default;
        return Errno.EOPNOTSUPP;
    }

    public Errno BoundEndpointAt(IContext ctx, ResolvingPath rp, BoundEndpointOptions opts, out IBoundEndpoint? bep)
    {
        bep = null;
        return Errno.ECONNREFUSED;
    }

    public Errno PrependPath(IContext ctx, VirtualDentry vfsroot, VirtualDentry vd, ref Fspath.Builder b)
    {
        AncestryMu.RLock();
        try
        {
            Mount mnt = vd.Mount;
            var d = (RpcfsDentry)vd.Dentry.Impl();
            while (true)
            {
                if (ReferenceEquals(mnt, vfsroot.Mount) && ReferenceEquals(d.Vfsd, vfsroot.Dentry))
                {
                    return VfsPkg.PrependPathAtVFSRootError;
                }
                if (mnt is not null && ReferenceEquals(d.Vfsd, mnt.Root()))
                {
                    return Errno.NOERRNO;
                }
                if (d.Dead)
                {
                    return VfsPkg.PrependPathSyntheticError;
                }
                if (d.Parent is null)
                {
                    return VfsPkg.PrependPathAtNonMountRootError;
                }
                b.PrependComponent(Rpcfs.ToBytes(d.Name));
                d = d.Parent;
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public bool IsDescendant(VirtualDentry vfsroot, VirtualDentry vd)
    {
        if (!ReferenceEquals(vfsroot.Mount, vd.Mount))
        {
            return false;
        }
        AncestryMu.RLock();
        try
        {
            return IsAncestorLocked((RpcfsDentry)vfsroot.Dentry.Impl(), (RpcfsDentry)vd.Dentry.Impl());
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }

    public void WalkAncestors(VfsDentry d, Func<VfsDentry, bool> visit)
    {
        AncestryMu.RLock();
        try
        {
            for (RpcfsDentry? cur = (RpcfsDentry)d.Impl(); cur is not null; cur = cur.Parent)
            {
                if (!visit(cur.Vfsd))
                {
                    return;
                }
            }
        }
        finally
        {
            AncestryMu.RUnlock();
        }
    }
}
