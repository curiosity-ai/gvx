// Port of pkg/sentry/fsimpl/hostfs workspace_open.go, workspace_mutate.go,
// special_node.go (mknod), xattr.go (the workspace half), symlink_rules.go,
// and the single-link demotion of symlink_demote.go, for directory
// workspaces with virtual permissions and virtual symlinks on Linux.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Fsutilx;
using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>A host symlink that a rename moved into the table (Go: demotedSymlink).</summary>
internal readonly record struct DemotedSymlink(string Rel, Entry Entry);

/// <summary>The file whose xattrs change (Go: xattrTarget). Rel is empty for an unlinked file.</summary>
internal readonly record struct XattrTarget(Inode Ino, string Rel, HostHandle? H);

public sealed partial class Workspace
{
    private const int MaxSymlinkHops = 40;
    private const int MaxTargetWalkComponents = 4096;

    /// <summary>maxXattrBytes: the per-file cap of xattrs kept in the table.</summary>
    internal const long MaxXattrBytes = 4096;

    private Errno CheckWritableLocked(string rel) => CheckWritableLocked(rel, null);

    private Errno CheckWritableLocked(string rel, string? rel2)
    {
        if (_readOnly)
        {
            return ErrReadOnly;
        }
        if (Closed || _closing)
        {
            return ErrClosed;
        }
        if ((_single.Length != 0 && (rel != "." || (rel2 is not null && rel2 != "."))))
        {
            return ErrNotExist;
        }
        if (IsReservedPath(rel) || (rel2 is not null && IsReservedPath(rel2)))
        {
            return ErrReservedName;
        }
        return Errno.NOERRNO;
    }

    private Errno CheckParentDirLocked(string rel)
    {
        Errno err = ParentPinLocked(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ReleasePin(pin!);
        return Errno.NOERRNO;
    }

    /// <summary>createTargetLocked: the host leaf of a new entry at rel, or ErrExist.</summary>
    private Errno CreateTargetLocked(string rel, out string leaf) => CreateTargetLocked(rel, out _, out leaf);

    /// <summary>createTargetLocked: the host path and leaf of a new entry at rel, or ErrExist.</summary>
    private Errno CreateTargetLocked(string rel, out string hostRel, out string leaf)
    {
        leaf = "";
        hostRel = "";
        if (VirtualAtLocked(rel).Rec is not null)
        {
            return ErrExist;
        }
        Errno err = LocateLocked(rel, out HostProbe p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (p.Found)
        {
            if (!p.Clutter)
            {
                return ErrExist;
            }
            // Host clutter under the name gives way to the guest entry.
            err = HostPath(rel, out hostRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            leaf = LeafOf(hostRel);
            err = ParentPinLocked(rel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                leaf = "";
                return err;
            }
            try
            {
                err = Host.UnlinkAt(pin!.H, leaf);
                if (err != Errno.NOERRNO && !IsGone(err))
                {
                    leaf = "";
                    return err;
                }
                return Errno.NOERRNO;
            }
            finally
            {
                ReleasePin(pin!);
            }
        }
        if (p.Collided && !Stateful)
        {
            return ErrExist;
        }
        (string parent, _) = SplitParent(rel);
        err = HostPath(parent, out string hostDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        leaf = p.Create;
        hostRel = HostChild(hostDir, leaf);
        return Errno.NOERRNO;
    }

    /// <summary>openRegularWithAttrLocked: opens the regular file rel whose entry is e.</summary>
    internal Errno OpenRegularWithAttrLocked(string rel, in Entry e, int flags, out int fd)
    {
        fd = -1;
        if (Closed)
        {
            return ErrClosed;
        }
        if (_readOnly && (flags & (HostRoot.O_WRONLY | HostRoot.O_RDWR | HostRoot.O_APPEND | HostRoot.O_TRUNC)) != 0)
        {
            return ErrReadOnly;
        }
        if (e.IsDir())
        {
            return ErrIsDir;
        }
        if (e.IsSymlink())
        {
            return ErrPathTraversal;
        }
        if (rel == ".")
        {
            return Host.Open(rel, flags & ~(HostRoot.O_CREAT | HostRoot.O_EXCL), 0, out fd, out _);
        }
        (string parent, string name) = SplitParent(rel);
        Errno err = HostLeaf(parent, name, out string leaf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = AcquirePin(parent, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return Host.OpenChildAt(pin!.H, leaf, flags & ~(HostRoot.O_CREAT | HostRoot.O_EXCL), 0, out fd, out _);
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    /// <summary>openHandleWithAttr (handle_open.go).</summary>
    internal Errno OpenHandleWithAttr(string rel, in Entry e, int flags, out HostHandle? h)
    {
        h = null;
        Mu.RLock();
        try
        {
            Errno err = OpenRegularWithAttrLocked(rel, e, flags, out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(rel, fd, flags);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>wrapLocked (handle_open.go): wraps fd, opened for the guest path rel, and registers the handle. The caller holds Mu.</summary>
    internal HostHandle WrapLocked(string rel, int fd, int flags)
    {
        var h = new HostHandle(fd, flags);
        Handles?.Add(h, rel);
        return h;
    }

    /// <summary>openHandle: openRegular that returns a handle.</summary>
    /// <summary>openSingle: opens the bound file of a single-file workspace again by its host name.</summary>
    internal Errno OpenSingle(int flags, out HostHandle? h)
    {
        h = null;
        if (_readOnly && (flags & (HostRoot.O_WRONLY | HostRoot.O_RDWR | HostRoot.O_TRUNC)) != 0)
        {
            return ErrReadOnly;
        }
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            Errno err = Host.Open(".", flags, 0, out int fd, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(".", fd, flags);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal Errno OpenHandle(string rel, int flags, out HostHandle? h)
    {
        h = null;
        Mu.RLock();
        try
        {
            Errno err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (e.IsDir())
            {
                return ErrIsDir;
            }
            err = OpenRegularWithAttrLocked(rel, e, flags, out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(rel, fd, flags);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>createHandle: creates the regular file rel, open for reading and writing.</summary>
    internal Errno CreateHandle(string rel, uint perm, uint uid, uint gid, out HostHandle? h, out Entry e)
    {
        WatchNoteRel(rel);
        h = null;
        Mu.Lock();
        try
        {
            Errno err = CreateFileLocked(rel, perm, uid, gid, out int fd, out e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            h = WrapLocked(rel, fd, HostRoot.O_RDWR);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>createFile: creates rel and returns the open host file.</summary>
    internal Errno CreateFile(string rel, uint perm, uint uid, uint gid, out int fd, out Entry e)
    {
        WatchNoteRel(rel);
        Mu.Lock();
        try
        {
            return CreateFileLocked(rel, perm, uid, gid, out fd, out e);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno CreateFileLocked(string rel, uint perm, uint uid, uint gid, out int fd, out Entry e)
    {
        fd = -1;
        e = default;
        Errno err = CheckWritableLocked(rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (rel == ".")
        {
            return ErrIsDir;
        }
        // With plain names, try the create before any lookup.
        if (PlainNames() && CreateFirstLocked(rel, perm, uid, gid, out fd, out e, out err))
        {
            return err;
        }
        err = CreateTargetLocked(rel, out string leaf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CheckMetaRoom(default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ParentPinLocked(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = OpenNewFileLocked(pin!, leaf, perm, out fd, out HostInfo info, out uint hostPerm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return FinishCreateLocked(rel, leaf, pin!, ref fd, info, hostPerm, perm, uid, gid, out e);
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    // createFirstLocked: reports whether the attempt decided the result.
    private bool CreateFirstLocked(string rel, uint perm, uint uid, uint gid, out int fd, out Entry e, out Errno err)
    {
        fd = -1;
        e = default;
        err = Errno.NOERRNO;
        if (VirtualAtLocked(rel).Rec is not null)
        {
            err = ErrExist;
            return true;
        }
        if (CheckMetaRoom(default) != Errno.NOERRNO)
        {
            return false;
        }
        (string parent, string name) = SplitParent(rel);
        if (HostLeaf(parent, name, out string leaf) != Errno.NOERRNO)
        {
            return false;
        }
        if (ParentPinLocked(rel, out DirPin? pin) != Errno.NOERRNO)
        {
            return false;
        }
        try
        {
            Errno oerr = OpenNewFileLocked(pin!, leaf, perm, out fd, out HostInfo info, out uint hostPerm);
            if (oerr != Errno.NOERRNO)
            {
                if (IsExist(oerr) && !Clutter.Candidate(leaf))
                {
                    err = ErrExist;
                    return true;
                }
                return false;
            }
            err = FinishCreateLocked(rel, leaf, pin!, ref fd, info, hostPerm, perm, uid, gid, out e);
            return true;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    /// <summary>openNewFileLocked: an exclusive create; PermHost creates with the sanitized guest mode.</summary>
    private Errno OpenNewFileLocked(DirPin pin, string leaf, uint perm, out int fd, out HostInfo info, out uint hostPerm)
    {
        uint openPerm = 0x180;
        hostPerm = 0;
        if (PermModeValue == PermHost)
        {
            hostPerm = SanitizeHostMode(perm, false);
            openPerm = hostPerm;
        }
        return Host.OpenChildAt(pin.H, leaf, HostRoot.O_RDWR | HostRoot.O_CREAT | HostRoot.O_EXCL, openPerm, out fd, out info);
    }

    /// <summary>
    /// finishCreateLocked: records a new file. PermHost applies the guest
    /// mode despite the host umask and keeps no record. On failure the file
    /// is closed and removed.
    /// </summary>
    private Errno FinishCreateLocked(string rel, string leaf, DirPin pin, ref int fd, HostInfo info, uint hostPerm, uint perm, uint uid, uint gid, out Entry e)
    {
        e = default;
        RecKey key = KeyOf(rel, info);
        POSIXAttr attr;
        if (PermModeValue == PermHost)
        {
            if ((info.Perm & 0x1FF) != hostPerm)
            {
                Errno err = Host.ChmodAt(pin.H, leaf, hostPerm, fd);
                if (err == Errno.NOERRNO)
                {
                    err = HostRoot.FstatInfo(fd, out info);
                }
                if (err != Errno.NOERRNO)
                {
                    HostRoot.Ignore(HostRoot.CloseFd(fd));
                    fd = -1;
                    HostRoot.Ignore(Host.UnlinkAt(pin.H, leaf));
                    return err;
                }
            }
            attr = new POSIXAttr { Mode = Linux.S_IFREG | DefaultPerm(info), UID = info.Uid, GID = info.Gid };
        }
        else
        {
            attr = new POSIXAttr { Mode = Linux.S_IFREG | (perm & 0xFFF), UID = uid, GID = gid };
            PutRec(key, attr, rel);
        }
        (string parent, string name) = SplitParent(rel);
        SetAlt(parent, name, leaf);
        AddDirNameLocked(parent, name, leaf);
        e = new Entry { Attr = attr, Info = info, Key = key };
        return Errno.NOERRNO;
    }

    /// <summary>mkdir: the host directory is 0700, and the record holds the guest mode.</summary>
    internal Errno Mkdir(string rel, uint mode, uint uid, uint gid)
    {
        WatchNoteRel(rel);
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrExist;
            }
            err = CheckMetaRoom(default);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CreateTargetLocked(rel, out string leaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = ParentPinLocked(rel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                if (PermModeValue == PermHost)
                {
                    err = MkdirHostLocked(pin!, leaf, mode);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                else
                {
                    err = Host.MkdirAt(pin!.H, leaf);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    RecKey key = RecKey.OfPath(rel);
                    if (!PathKeys)
                    {
                        err = Host.LstatAt(pin.H, leaf, out HostInfo info);
                        if (err != Errno.NOERRNO)
                        {
                            Host.RmdirAt(pin.H, leaf);
                            return err;
                        }
                        key = KeyOf(rel, info);
                    }
                    PutRec(key, new POSIXAttr { Mode = Linux.S_IFDIR | (mode & 0xFFF), UID = uid, GID = gid }, rel);
                }
                (string parent, string name) = SplitParent(rel);
                SetAlt(parent, name, leaf);
                AddDirNameLocked(parent, name, leaf);
                return Errno.NOERRNO;
            }
            finally
            {
                ReleasePin(pin!);
            }
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // mkdir in PermHost mode: the host directory carries the guest mode.
    private Errno MkdirHostLocked(DirPin pin, string leaf, uint mode)
    {
        uint hostPerm = SanitizeHostMode(mode, true);
        uint createPerm = hostPerm & 0x1FF;
        if ((createPerm & 0x140) != 0x140)
        {
            // Create owner-accessible first so the directory can be pinned before a restrictive mode applies.
            createPerm = 0x1C0;
        }
        Errno err = Host.MkdirModeAt(pin.H, leaf, createPerm);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Host.OpenDirAt(pin.H, leaf, out int child, out HostInfo info);
        if (err != Errno.NOERRNO)
        {
            HostRoot.Ignore(Host.RmdirAt(pin.H, leaf));
            return err;
        }
        try
        {
            uint want = hostPerm | (info.Perm & Linux.S_ISGID);
            if ((info.Perm & 0x7FF) != want)
            {
                Errno cerr = Host.ChmodAt(child, ".", want, -1);
                if (cerr != Errno.NOERRNO && (want & Linux.S_ISGID) != 0 && TranslateHostError(cerr) == Errno.EPERM)
                {
                    uint plain = want & ~(uint)Linux.S_ISGID;
                    cerr = (info.Perm & 0x7FF) != plain ? Host.ChmodAt(child, ".", plain, -1) : Errno.NOERRNO;
                }
                if (cerr != Errno.NOERRNO)
                {
                    HostRoot.Ignore(Host.CloseDir(child));
                    child = -1;
                    HostRoot.Ignore(Host.RmdirAt(pin.H, leaf));
                    return cerr;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (child >= 0)
            {
                HostRoot.Ignore(Host.CloseDir(child));
            }
        }
    }

    // setHostAttrLocked: PermHost applies mode and owner to the host entry.
    private Errno SetHostAttrLocked(string rel, uint? mode, uint? uid, uint? gid, int openFD)
    {
        Errno err = LookupProbeLocked(rel, out Entry e, out HostProbe probe);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (uid == uint.MaxValue || gid == uint.MaxValue)
        {
            return ErrInvalid;
        }
        if (e.IsDir() || e.IsSymlink())
        {
            openFD = -1;
        }
        int dir = -1;
        string leaf = "";
        DirPin? pin = null;
        try
        {
            if (openFD < 0)
            {
                if (rel == ".")
                {
                    dir = Host.RootFD;
                    leaf = ".";
                }
                else
                {
                    err = ParentPinLocked(rel, out pin);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    dir = pin!.H;
                    leaf = probe.Leaf;
                }
            }
            if (uid is not null || gid is not null)
            {
                err = Host.ChownAt(dir, leaf, uid is { } u ? (int)u : -1, gid is { } g ? (int)g : -1, openFD);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (mode is { } m && !e.IsSymlink())
            {
                uint hostMode = SanitizeHostMode(m, e.IsDir());
                if (e.IsDir() && (hostMode & 0x600) != 0 && leaf != ".")
                {
                    err = Host.OpenDirAt(dir, leaf, out int child, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = Host.ChmodAt(child, ".", hostMode, -1);
                    HostRoot.Ignore(Host.CloseDir(child));
                    return err;
                }
                return Host.ChmodAt(dir, leaf, hostMode, openFD);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (pin is not null)
            {
                ReleasePin(pin);
            }
        }
    }

    /// <summary>setAttrWithHandle: mode and owner live in the record.</summary>
    internal Errno SetAttr(string rel, uint? mode, uint? uid, uint? gid)
    {
        MaybeRefreshMeta(false);
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (PermModeValue == PermHost)
            {
                return SetHostAttrLocked(rel, mode, uid, gid, -1);
            }
            err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            long now = NowWall();
            POSIXAttr cur = e.Attr;
            if (e.Virtual)
            {
                cur.UID = uid ?? cur.UID;
                cur.GID = gid ?? cur.GID;
                cur.Ctime = now;
                PutRec(e.Key, cur, rel);
                return Errno.NOERRNO;
            }
            if (e.IsSymlink())
            {
                cur.UID = uid ?? cur.UID;
                cur.GID = gid ?? cur.GID;
                cur.Mode = Linux.S_IFLNK | 0x1FF;
                cur.Symlink = "";
                cur.Ctime = now;
                err = CheckMetaRoom(e.Key);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                PutRec(e.Key, cur, rel);
                return Errno.NOERRNO;
            }
            if (mode is { } m)
            {
                cur.Mode = (cur.Mode & Linux.S_IFMT) | (m & 0xFFF);
            }
            cur.UID = uid ?? cur.UID;
            cur.GID = gid ?? cur.GID;
            cur.Ctime = now;
            err = CheckMetaRoom(e.Key);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            PutRec(e.Key, cur, rel);
            if (e.Key.IsPath && e.Info.Nlink > 1 && !e.IsDir())
            {
                return PropagateLinkAttrLocked(rel, e.Info.Id, cur);
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>time.Now().UnixNano().</summary>
    internal static long WallNow() => (DateTime.UtcNow.Ticks - DateTime.UnixEpoch.Ticks) * 100;

    /// <summary>The wall clock of guest-visible times; tests pin it to Go's synctest bubble.</summary>
    internal Func<long>? WallClockForTest;

    /// <summary>time.Now().UnixNano() of the workspace's guest-visible times.</summary>
    internal long NowWall() => WallClockForTest is { } c ? c() : WallNow();

    private Errno PropagateLinkAttrLocked(string skip, HostID id, POSIXAttr attr)
    {
        if (id == default)
        {
            return Errno.NOERRNO;
        }
        foreach (RecKey k in Meta.Keys())
        {
            if (k.Kind != RecKind.Path || k.Path == skip)
            {
                continue;
            }
            if (HostPath(k.Path!, out string hostRel) != Errno.NOERRNO)
            {
                continue;
            }
            Errno err = Host.Lstat(hostRel, out HostInfo info);
            if (err != Errno.NOERRNO)
            {
                if (IsNotExist(err) || err == ErrNotDir || err == Errno.ENOTDIR)
                {
                    continue;
                }
                return err;
            }
            if (info.Id == id && info.Kind == HostKind.Regular)
            {
                PutRec(k, attr, k.Path!);
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>symlink: SymlinkVirtual stores every guest link in the table.</summary>
    internal Errno Symlink(string target, string rel, uint uid, uint gid)
    {
        WatchNoteRel(rel);
        MaybeRefreshMeta(false);
        Errno err = ValidateGuestSymlinkTarget(target);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Mu.Lock();
        try
        {
            err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrExist;
            }
            err = CheckParentDirLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CreateTargetLocked(rel, out string leaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (PermModeValue == PermHost && SymlinkModeValue == SymlinkHost)
            {
                return HostSymlinkVerbatimLocked(target, rel, leaf);
            }
            if (CanMaterializeSymlinkLocked(rel, leaf, target))
            {
                err = MaterializeSymlinkLocked(target, rel, leaf, uid, gid);
                if (err == Errno.NOERRNO || PermModeValue == PermHost || err != ErrFallbackVirtual)
                {
                    return err;
                }
            }
            else if (PermModeValue == PermHost)
            {
                return ErrPathTraversal;
            }
            err = CheckMetaRoom(default);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = NameKeyLocked(rel, out RecKey key);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            long now = NowWall();
            PutRec(key, new POSIXAttr { Mode = Linux.S_IFLNK | 0x1FF, UID = uid, GID = gid, Symlink = target, Atime = now, Mtime = now, Ctime = now }, rel);
            TouchDirLocked(SplitParent(rel).Parent, now);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // --- Symlink rules (symlink_rules.go) ---

    internal static Errno ValidateGuestSymlinkTarget(string target) =>
        target.Length == 0 ? ErrSymlinkEmpty : target.Contains('\0') ? ErrSymlinkNUL : Errno.NOERRNO;

    /// <summary>hostSymlinkVisible: SymlinkHost shows every non-empty target; other modes show targets that stay inside.</summary>
    internal bool HostSymlinkVisible(string rel, string target) =>
        SymlinkModeValue == SymlinkHost ? target.Length != 0 : ValidateSymlinkTarget(rel, target) == Errno.NOERRNO;

    /// <summary>isSymlinkFallbackError: a host refusal that a virtual link replaces.</summary>
    private static bool IsSymlinkFallbackError(Errno err) =>
        err == ErrHostUnsupported || err is Errno.ENAMETOOLONG or Errno.EILSEQ or Errno.EOPNOTSUPP;

    /// <summary>
    /// canMaterializeSymlinkLocked: only SymlinkContained and SymlinkHost
    /// materialize, never on Windows, and on macOS only targets that APFS
    /// stores (at most darwinMaxSymlinkTargetLen bytes).
    /// </summary>
    private bool CanMaterializeSymlinkLocked(string rel, string leaf, string target) =>
        (SymlinkModeValue == SymlinkContained || SymlinkModeValue == SymlinkHost) && !OperatingSystem.IsWindows() &&
        !(HostSys.Darwin && target.Length > DarwinLayout.MaxSymlinkTargetLen) &&
        HostSymlinkSafeAtLocked(rel, leaf, target, null, null);

    /// <summary>hostSymlinkVerbatimLocked: PermHost with SymlinkHost writes the target unchanged.</summary>
    private Errno HostSymlinkVerbatimLocked(string target, string rel, string leaf)
    {
        (string parent, string name) = SplitParent(rel);
        if (leaf != name || TargetsHiddenPath(rel) || !ValidPlainComponent(parent, name))
        {
            return ErrPathTraversal;
        }
        Errno err = ParentFreshPinLocked(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = Host.SymlinkAt(pin!.H, leaf, target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            SetAlt(parent, name, leaf);
            AddDirNameLocked(parent, name, leaf);
            return Errno.NOERRNO;
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    /// <summary>materializeSymlinkLocked: a contained host link under the metadata lock. Callers hold Mu for writing.</summary>
    private Errno MaterializeSymlinkLocked(string target, string rel, string leaf, uint uid, uint gid)
    {
        if (uid != 0 || gid != 0)
        {
            Errno rerr = CheckMetaRoom(default);
            if (rerr != Errno.NOERRNO)
            {
                return rerr;
            }
        }
        return WithMetaExclusiveLocked(lf =>
        {
            Errno err = SyncMetaIfChangedLocked(lf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (VirtualAtLocked(rel).Rec is not null)
            {
                return ErrExist;
            }
            if (!CanMaterializeSymlinkLocked(rel, leaf, target))
            {
                return PermModeValue == PermHost ? ErrPathTraversal : ErrFallbackVirtual;
            }
            err = ParentFreshPinLocked(rel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = Host.SymlinkAt(pin!.H, leaf, target);
                if (err != Errno.NOERRNO)
                {
                    if (PermModeValue != PermHost && IsSymlinkFallbackError(err) && leaf.Length <= MaxFilenameLen)
                    {
                        return ErrFallbackVirtual;
                    }
                    return err;
                }
                if (PermModeValue != PermHost && (uid != 0 || gid != 0))
                {
                    Errno lerr = Host.LstatAt(pin.H, leaf, out HostInfo info);
                    if (lerr != Errno.NOERRNO)
                    {
                        HostRoot.Ignore(Host.UnlinkAt(pin.H, leaf));
                        return lerr;
                    }
                    PutRec(KeyOf(rel, info), new POSIXAttr { Mode = Linux.S_IFLNK | 0x1FF, UID = uid, GID = gid }, rel);
                }
                (string parent, string name) = SplitParent(rel);
                SetAlt(parent, name, leaf);
                AddDirNameLocked(parent, name, leaf);
                return Errno.NOERRNO;
            }
            finally
            {
                ReleasePin(pin!);
            }
        });
    }

    /// <summary>validateSymlinkTarget (workspace_open.go).</summary>
    internal static Errno ValidateSymlinkTarget(string linkRel, string target)
    {
        if (HostRoot.SeparatorIsBackslash)
        {
            target = target.Replace('\\', '/');
        }
        if (target.StartsWith('/'))
        {
            return ErrPathTraversal;
        }
        string linkDir = GoPath.Dir(linkRel);
        string joined = GoPath.Clean(GoPath.Join(linkDir, target));
        if (joined == ".." || joined.StartsWith("../", StringComparison.Ordinal) || joined.StartsWith('/'))
        {
            return ErrPathTraversal;
        }
        return Errno.NOERRNO;
    }

    private static int RelDepth(string dirRel) => dirRel.Length == 0 || dirRel == "." ? 0 : dirRel.Count(c => c == '/') + 1;

    private readonly record struct ContainedTarget(int LeadingParents, string BaseDir, List<string> Comps, string Resolved);

    private static bool ClassifyContainedTarget(string linkRel, string target, out ContainedTarget ct)
    {
        ct = default;
        if (ValidateGuestSymlinkTarget(target) != Errno.NOERRNO)
        {
            return false;
        }
        if (target.StartsWith('/') || target.IndexOfAny(['\\', ':']) >= 0)
        {
            return false;
        }
        bool seenName = false;
        int leadingParents = 0;
        var comps = new List<string>();
        foreach (string seg in target.Split('/'))
        {
            switch (seg)
            {
                case "" or ".":
                    continue;
                case "..":
                    if (seenName)
                    {
                        return false;
                    }
                    leadingParents++;
                    break;
                default:
                    seenName = true;
                    comps.Add(seg);
                    break;
            }
        }
        if (comps.Count == 0 || comps.Count <= leadingParents)
        {
            return false;
        }
        string parentRel = SplitParent(linkRel).Parent;
        if (leadingParents > RelDepth(parentRel))
        {
            return false;
        }
        string baseDir = ClimbRel(parentRel, leadingParents);
        string resolved = baseDir;
        foreach (string c in comps)
        {
            resolved = JoinRelPath(resolved, c);
        }
        if (resolved.Length == 0 || resolved == ".")
        {
            return false;
        }
        ct = new ContainedTarget(leadingParents, baseDir, comps, resolved);
        return true;
    }

    private static string ClimbRel(string dirRel, int k)
    {
        if (k == 0 || dirRel == ".")
        {
            return dirRel;
        }
        string[] parts = dirRel.Split('/');
        return k >= parts.Length ? "." : string.Join('/', parts[..^k]);
    }

    private static bool IsReservedRootNameFold(string name)
    {
        string lower = name.ToLowerInvariant();
        return lower == MetaFileName || lower == MetaLockFileName || lower == MetaTempName || lower.StartsWith(MetaTempPrefix, StringComparison.Ordinal);
    }

    private static bool IsInternalNameFold(string name)
    {
        string lower = name.ToLowerInvariant();
        return lower.StartsWith(CodecPrefix, StringComparison.Ordinal) || lower.StartsWith(UnlinkedTmpPrefix, StringComparison.Ordinal);
    }

    private bool TargetsHiddenPath(string resolved)
    {
        if (resolved.Length == 0 || resolved == ".")
        {
            return true;
        }
        string[] comps = resolved.Split('/');
        for (int i = 0; i < comps.Length; i++)
        {
            if ((i == 0 && !_externalMeta && !_ignoreMeta && IsReservedRootNameFold(comps[i])) || IsInternalNameFold(comps[i]))
            {
                return true;
            }
        }
        return false;
    }

    private static bool RemapPath(string rel, Dictionary<string, string>? overrides, out string mapped)
    {
        mapped = rel;
        if (overrides is null || overrides.Count == 0 || rel == ".")
        {
            return true;
        }
        foreach ((string dst, string src) in overrides)
        {
            if (rel == dst || rel.StartsWith(dst + "/", StringComparison.Ordinal))
            {
                if (src.Length == 0)
                {
                    return false;
                }
                mapped = src + rel[dst.Length..];
                return true;
            }
        }
        return true;
    }

    private bool ValidPlainComponent(string curLogicalDir, string comp)
    {
        if (comp.Length == 0 || comp == "." || comp == "..")
        {
            return false;
        }
        if (curLogicalDir == "." && !_externalMeta && !_ignoreMeta && IsReservedRootNameFold(comp))
        {
            return false;
        }
        if (IsInternalNameFold(comp))
        {
            return false;
        }
        if (Caps.UnicodeNormalized && !IsASCII(comp))
        {
            return false;
        }
        return Codec.LeafForm(comp, out string form0) == Errno.NOERRNO && form0 == comp;
    }

    private bool VerifyHostTargetChainLocked(ContainedTarget ct, Dictionary<string, string>? overrides, HashSet<string>? badDstLeaf)
    {
        if (TargetsHiddenPath(ct.Resolved))
        {
            return false;
        }
        string curDir = ct.BaseDir;
        List<string> comps = ct.Comps;
        int idx = 0, hops = 0, visited = 0;
        bool existsOnHost = true;
        while (idx < comps.Count)
        {
            visited++;
            if (visited > MaxTargetWalkComponents)
            {
                return false;
            }
            string comp = comps[idx];
            if (!ValidPlainComponent(curDir, comp))
            {
                return false;
            }
            string nextLogical = JoinRelPath(curDir, comp);
            if (badDstLeaf is not null && badDstLeaf.Contains(nextLogical))
            {
                return false;
            }
            if (!existsOnHost)
            {
                curDir = nextLogical;
                idx++;
                continue;
            }
            if (!RemapPath(nextLogical, overrides, out string physNext))
            {
                existsOnHost = false;
                curDir = nextLogical;
                idx++;
                continue;
            }
            (string physDir, string physComp) = SplitParent(physNext);
            if (Stateful && AltLeaf(physDir, physComp, out string alt) && alt != physComp)
            {
                return false;
            }
            Errno err = AcquireFreshPin(physDir, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                if (IsGone(err) || err == ErrNotDir)
                {
                    existsOnHost = false;
                    curDir = nextLogical;
                    idx++;
                    continue;
                }
                return false;
            }
            err = LocateIn(physDir, physComp, pin!, out HostProbe probe);
            if (err != Errno.NOERRNO)
            {
                ReleasePin(pin!);
                if (IsGone(err))
                {
                    existsOnHost = false;
                    curDir = nextLogical;
                    idx++;
                    continue;
                }
                return false;
            }
            if (!probe.Found)
            {
                ReleasePin(pin!);
                if (probe.Collided || !IsGone(probe.Err))
                {
                    return false;
                }
                existsOnHost = false;
                curDir = nextLogical;
                idx++;
                continue;
            }
            if (probe.Hidden || probe.Leaf != physComp)
            {
                ReleasePin(pin!);
                return false;
            }
            switch (probe.Info.Kind)
            {
                case HostKind.Dir:
                    ReleasePin(pin!);
                    curDir = nextLogical;
                    idx++;
                    break;
                case HostKind.Symlink:
                {
                    Errno rerr = Host.ReadlinkAt(pin!.H, probe.Leaf, out string subTarget);
                    ReleasePin(pin);
                    if (rerr != Errno.NOERRNO)
                    {
                        return false;
                    }
                    if (!ClassifyContainedTarget(nextLogical, subTarget, out ContainedTarget sub) || TargetsHiddenPath(sub.Resolved))
                    {
                        return false;
                    }
                    hops++;
                    if (hops > MaxSymlinkHops)
                    {
                        return false;
                    }
                    List<string> rest = comps.GetRange(idx + 1, comps.Count - idx - 1);
                    if (sub.Comps.Count + rest.Count > MaxTargetWalkComponents)
                    {
                        return false;
                    }
                    var next = new List<string>(sub.Comps.Count + rest.Count);
                    next.AddRange(sub.Comps);
                    next.AddRange(rest);
                    curDir = sub.BaseDir;
                    comps = next;
                    idx = 0;
                    existsOnHost = true;
                    break;
                }
                default:
                    ReleasePin(pin!);
                    existsOnHost = false;
                    curDir = nextLogical;
                    idx++;
                    break;
            }
        }
        return true;
    }

    /// <summary>
    /// hostSymlinkKeptAtLocked: in SymlinkHost mode an absolute target (or
    /// any target with PermHost) stays verbatim; other links must stay safe.
    /// </summary>
    private bool HostSymlinkKeptAtLocked(string destRel, string destLeaf, string target, Dictionary<string, string>? overrides, HashSet<string>? badDstLeaf)
    {
        if (SymlinkModeValue == SymlinkHost && (PermModeValue == PermHost || target.StartsWith('/')))
        {
            (string p, string n) = SplitParent(destRel);
            return destLeaf == n && !TargetsHiddenPath(destRel) && ValidPlainComponent(p, n);
        }
        return HostSymlinkSafeAtLocked(destRel, destLeaf, target, overrides, badDstLeaf);
    }

    /// <summary>hostSymlinkSafeAtLocked.</summary>
    private bool HostSymlinkSafeAtLocked(string destRel, string destLeaf, string target, Dictionary<string, string>? overrides, HashSet<string>? badDstLeaf)
    {
        (string parentRel, string destName) = SplitParent(destRel);
        if (destLeaf != destName || !ValidPlainComponent(parentRel, destName))
        {
            return false;
        }
        return ClassifyContainedTarget(destRel, target, out ContainedTarget ct) && VerifyHostTargetChainLocked(ct, overrides, badDstLeaf);
    }

    private static POSIXAttr BuildVirtualSymlinkAttr(in POSIXAttr attr, in HostInfo info, long now) => new()
    {
        Mode = Linux.S_IFLNK | 0x1FF,
        UID = attr.UID,
        GID = attr.GID,
        Symlink = attr.Symlink,
        Xattrs = attr.Xattrs,
        Atime = info.Atime,
        Mtime = info.Mtime,
        Ctime = now,
    };

    // --- Rename (workspace_mutate.go) ---

    internal Errno Rename(string oldRel, string newRel, out List<DemotedSymlink>? demoted)
    {
        WatchNoteRel(oldRel);
        WatchNoteRel(newRel);
        MaybeRefreshMeta(false);
        demoted = null;
        Mu.Lock();
        try
        {
            return RenameLocked(oldRel, newRel, 0, out demoted);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // renameLocked: haveLock tells that the caller holds the metadata locks
    // on lockedLf already.
    private Errno RenameLocked(string oldRel, string newRel, long extraMetaBytes, out List<DemotedSymlink>? demoted, bool haveLock = false, int lockedLf = -1)
    {
        demoted = null;
        Errno err = CheckWritableLocked(oldRel, newRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (oldRel == "." || newRel == ".")
        {
            return ErrInvalid;
        }
        if (oldRel == newRel)
        {
            return LookupLocked(oldRel, out _);
        }
        List<DemotedSymlink>? moved = null;
        err = WithMetaExclusiveOrReuseLocked(haveLock, lockedLf, lf =>
        {
            Errno serr = SyncMetaIfChangedLocked(lf);
            if (serr != Errno.NOERRNO)
            {
                return serr;
            }
            if (Meta.HasNames())
            {
                (RecKey k, Rec? r) = VirtualAtLocked(oldRel);
                if (r is not null)
                {
                    Errno verr = RenameVirtualSrcLocked(oldRel, newRel, VirtualEntry(k, r));
                    if (verr == Errno.NOERRNO)
                    {
                        FlushMetaLocked(lf);
                    }
                    return verr;
                }
            }
            _flushAfterRename = false;
            Errno herr = RenameHostEntryLocked(oldRel, newRel, extraMetaBytes, out moved);
            if (herr == Errno.NOERRNO && (_flushAfterRename || moved is { Count: > 0 }))
            {
                FlushMetaLocked(lf);
            }
            return herr;
        });
        demoted = moved;
        return err;
    }

    // Set by MoveRecordLocked when a host rename replaced a virtual entry,
    // which Go makes durable at once. Mu protects it.
    private bool _flushAfterRename;

    private Errno RenameVirtualSrcLocked(string oldRel, string newRel, Entry src)
    {
        Errno err = CheckParentDirLocked(newRel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno dstErr = LookupProbeLocked(newRel, out Entry dst, out HostProbe dstProbe);
        bool dstExists = dstErr == Errno.NOERRNO;
        if (dstErr != Errno.NOERRNO && !IsNotExist(dstErr))
        {
            return dstErr;
        }
        err = ResolveRenameHostPathsLocked(oldRel, newRel, src, dstProbe, dstExists, out _, out string dstPath, out string dstLeaf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = ValidateRenameDestinationLocked(newRel, dstPath, src, dst, dstExists, out bool noop);
        if (err != Errno.NOERRNO || noop)
        {
            return err;
        }
        (string oldParent, string oldName) = SplitParent(oldRel);
        (string newParent, string newName) = SplitParent(newRel);
        if (dstExists && !dst.Virtual)
        {
            err = Host.Unlink(dstPath);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            RemoveDirNameLocked(newParent, newName, dstLeaf);
        }
        DropAltTree(newRel);
        MoveAltTree(oldRel, newRel);
        DropAlt(oldParent, oldName);
        long now = NowWall();
        MoveRecordLocked(src, dst, dstExists, oldRel, newRel, now);
        TouchDirLocked(oldParent, now);
        if (!dstExists || dst.Virtual)
        {
            TouchDirLocked(newParent, now);
        }
        return Errno.NOERRNO;
    }

    private Errno ProbeRenameSourceLocked(string oldParent, string oldName, string oldRel, DirPin pin, out Entry src, out string leaf)
    {
        src = default;
        leaf = "";
        Errno err = LocateIn(oldParent, oldName, pin, out HostProbe probe);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!probe.Found || probe.Hidden)
        {
            return probe.MissingError();
        }
        err = EntryFromInfoAt(oldRel, probe.Leaf, pin, probe.Info, out src);
        leaf = probe.Leaf;
        return err;
    }

    private Errno RenameHostEntryLocked(string oldRel, string newRel, long extraMetaBytes, out List<DemotedSymlink>? demoted)
    {
        demoted = null;
        (string oldParent, string oldName) = SplitParent(oldRel);
        (string newParent, string newName) = SplitParent(newRel);
        Errno err = oldParent == newParent ? AcquirePin(oldParent, out DirPin? oldPin) : AcquireFreshPin(oldParent, out oldPin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = ProbeRenameSourceLocked(oldParent, oldName, oldRel, oldPin!, out Entry src, out string srcLeaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (oldParent == newParent && (src.IsSymlink() || src.IsDir()))
            {
                ReleasePin(oldPin!);
                oldPin = null;
                err = AcquireFreshPin(oldParent, out oldPin);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = ProbeRenameSourceLocked(oldParent, oldName, oldRel, oldPin!, out src, out srcLeaf);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (src.IsDir() && newRel.StartsWith(oldRel + "/", StringComparison.Ordinal))
            {
                return ErrInvalidMove;
            }
            if (oldParent != newParent)
            {
                err = CheckParentDirLocked(newRel);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            Errno dstErr = LookupProbeLocked(newRel, out Entry dst, out HostProbe dstProbe);
            bool dstExists = dstErr == Errno.NOERRNO;
            if (dstErr != Errno.NOERRNO && !IsNotExist(dstErr))
            {
                return dstErr;
            }
            err = ResolveRenameHostPathsLocked(oldRel, newRel, src, dstProbe, dstExists, out string srcPath, out string dstPath, out string dstLeaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = ValidateRenameDestinationLocked(newRel, dstPath, src, dst, dstExists, out bool noop);
            if (err != Errno.NOERRNO || noop)
            {
                return err;
            }
            if (oldParent == newParent && !src.IsSymlink() && !src.IsDir())
            {
                err = Host.RenameAt(oldPin!.H, srcLeaf, oldPin.H, dstLeaf);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                FinishNonDirHostRenameLocked(oldRel, newRel, srcLeaf, dstLeaf, src, dst, dstExists);
                return Errno.NOERRNO;
            }
            HashSet<string>? badDstLeaf = dstLeaf != newName ? [newRel] : null;
            switch (src.Info.Kind)
            {
                case HostKind.Symlink:
                {
                    bool safe = !(dstExists && dst.Virtual && DstVirtualHostCollidesLocked(newRel));
                    if (safe)
                    {
                        safe = HostSymlinkKeptAtLocked(newRel, dstLeaf, src.Attr.Symlink, null, badDstLeaf);
                    }
                    if (!safe)
                    {
                        return DemoteSingleSymlinkRenameLocked(oldRel, newRel, srcLeaf, dstLeaf, src, dst, dstExists, extraMetaBytes, out demoted);
                    }
                    return RenameToFreshParent(newParent, oldPin!, srcLeaf, dstLeaf, src, dst, dstExists, oldRel, newRel);
                }
                case HostKind.Dir:
                {
                    var overrides = new Dictionary<string, string>(StringComparer.Ordinal) { [newRel] = oldRel, [oldRel] = "" };
                    err = ScanDirHostSymlinksLocked(oldRel, newRel, overrides, badDstLeaf, out List<HostSymlinkCandidate>? cands);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = DemoteCandidatesInPlaceLocked(cands!, extraMetaBytes, out List<DemotedRecord>? demotedRecs, out List<DemotedSymlink>? partial);
                    if (err != Errno.NOERRNO)
                    {
                        demoted = partial;
                        return err;
                    }
                    CloseSubtreeHandlesLocked(oldRel);
                    if (dstExists && dst.IsDir() && !dst.Virtual)
                    {
                        CloseSubtreeHandlesLocked(newRel);
                    }
                    err = AcquireFreshPin(newParent, out DirPin? newPin);
                    if (err != Errno.NOERRNO)
                    {
                        demoted = RollbackDemotedLocked(demotedRecs);
                        return err;
                    }
                    try
                    {
                        if (dstExists && dst.IsDir() && !dst.Virtual && !HostRoot.RenameReplacesDir)
                        {
                            err = Host.RmdirAt(newPin!.H, dstLeaf);
                            if (err != Errno.NOERRNO)
                            {
                                demoted = RollbackDemotedLocked(demotedRecs);
                                return err;
                            }
                        }
                        QuiescedTree? quiesced = Handles?.Quiesce(oldRel);
                        err = Host.RenameAt(oldPin!.H, srcLeaf, newPin!.H, dstLeaf);
                        if (err != Errno.NOERRNO)
                        {
                            quiesced?.Finish(false, "");
                            demoted = RollbackDemotedLocked(demotedRecs);
                            return err;
                        }
                        RemoveDirNameLocked(oldParent, oldName, srcLeaf);
                        AddDirNameLocked(newParent, newName, dstLeaf);
                        DropDirNamesLocked(oldRel);
                        if (dstExists && dst.IsDir())
                        {
                            DropDirNamesLocked(newRel);
                        }
                        DropAltTree(newRel);
                        MoveAltTree(oldRel, newRel);
                        DropAlt(oldParent, oldName);
                        SetAlt(newParent, newName, dstLeaf);
                        quiesced?.Finish(true, newRel);
                        MoveRecordLocked(src, dst, dstExists, oldRel, newRel, NowWall());
                        if (demotedRecs is { Count: > 0 })
                        {
                            demoted = FinalizeDemotedLocked(demotedRecs);
                        }
                        return Errno.NOERRNO;
                    }
                    finally
                    {
                        ReleasePin(newPin!);
                    }
                }
                case HostKind.Regular:
                case HostKind.Special:
                    return RenameToFreshParent(newParent, oldPin!, srcLeaf, dstLeaf, src, dst, dstExists, oldRel, newRel);
                default:
                    return ErrPathTraversal;
            }
        }
        finally
        {
            if (oldPin is not null)
            {
                ReleasePin(oldPin);
            }
        }
    }

    /// <summary>A visible host symlink that cannot stay on the host after a move (Go: hostSymlinkCandidate).</summary>
    private sealed record HostSymlinkCandidate(string SrcRel, string DestRel, string ParentRel, string GuestName, string Leaf, string Target, HostInfo Info, POSIXAttr Attr, RecKey OldKey);

    /// <summary>A candidate moved into the table (Go: demotedRecord).</summary>
    private sealed class DemotedRecord(HostSymlinkCandidate cand, RecKey virtKey, POSIXAttr virtAttr, Rec? prevVirt, Rec? prevHost)
    {
        public readonly HostSymlinkCandidate Cand = cand;
        public readonly RecKey VirtKey = virtKey;
        public readonly POSIXAttr VirtAttr = virtAttr;
        public readonly Rec? PrevVirt = prevVirt;
        public readonly Rec? PrevHost = prevHost;
        public bool HostUnlink;
    }

    // openRawHostDirLocked: walks host names without the pin cache.
    private Errno OpenRawHostDirLocked(string rawHostRel, out int h, out bool owned)
    {
        h = Host.RootFD;
        owned = false;
        if (rawHostRel.Length == 0 || rawHostRel == ".")
        {
            return Errno.NOERRNO;
        }
        int cur = Host.RootFD;
        bool curOwned = false;
        foreach (string part in rawHostRel.Split('/'))
        {
            Errno oerr = Host.OpenDirAt(cur, part, out int next, out _);
            if (curOwned)
            {
                Host.CloseDir(cur);
            }
            if (oerr != Errno.NOERRNO)
            {
                return oerr;
            }
            cur = next;
            curOwned = true;
        }
        h = cur;
        owned = curOwned;
        return Errno.NOERRNO;
    }

    // scanDirHostSymlinksLocked: the host symlinks below srcDir that a move
    // to dstDir would leave uncontained.
    private Errno ScanDirHostSymlinksLocked(string srcDir, string dstDir, Dictionary<string, string> overrides, HashSet<string>? badDstLeaf, out List<HostSymlinkCandidate>? cands)
    {
        cands = [];
        Errno herr = HostPath(srcDir, out string srcHostRel);
        if (herr != Errno.NOERRNO)
        {
            cands = null;
            return herr;
        }
        var stack = new List<(string Raw, string Guest, bool Hidden)> { (srcHostRel, srcDir, false) };
        while (stack.Count > 0)
        {
            (string raw, string guestRel, bool hiddenSubtree) = stack[^1];
            stack.RemoveAt(stack.Count - 1);
            DirPin? pin = null;
            int dirH = -1;
            bool owned = false;
            RecKey dirKey;
            if (!hiddenSubtree && AcquireFreshPin(guestRel, out DirPin? p) == Errno.NOERRNO)
            {
                pin = p!;
                dirH = pin.H;
                dirKey = DirKeyOf(pin, guestRel);
            }
            else
            {
                Errno oerr = OpenRawHostDirLocked(raw, out dirH, out owned);
                if (oerr != Errno.NOERRNO)
                {
                    if (IsGone(oerr))
                    {
                        continue;
                    }
                    cands = null;
                    return oerr;
                }
                Errno ferr = Host.FstatDir(dirH, out HostInfo dirInfo);
                if (ferr != Errno.NOERRNO)
                {
                    if (owned)
                    {
                        Host.CloseDir(dirH);
                    }
                    cands = null;
                    return ferr;
                }
                dirKey = KeyOf(guestRel, dirInfo);
            }
            Errno err = ScanOneDirLocked(srcDir, dstDir, overrides, badDstLeaf, raw, guestRel, hiddenSubtree, dirH, dirKey, cands, stack);
            if (pin is not null)
            {
                ReleasePin(pin);
            }
            else if (owned)
            {
                Host.CloseDir(dirH);
            }
            if (err != Errno.NOERRNO)
            {
                cands = null;
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    private Errno ScanOneDirLocked(string srcDir, string dstDir, Dictionary<string, string> overrides, HashSet<string>? badDstLeaf, string raw, string guestRel, bool hiddenSubtree, int dirH, RecKey dirKey, List<HostSymlinkCandidate> cands, List<(string Raw, string Guest, bool Hidden)> stack)
    {
        Errno rerr = Host.ReadDirAt(dirH, out List<HostDirEntry> entries);
        if (rerr != Errno.NOERRNO)
        {
            return rerr;
        }
        var subDirs = new List<(string, string, bool)>();
        foreach (HostDirEntry e in entries)
        {
            if (e.Kind == HostKind.Regular && raw == "." && IsReservedPath(e.Name))
            {
                continue;
            }
            bool hiddenName = HiddenByName(e.Name);
            string guest = e.Kind is HostKind.Dir or HostKind.Symlink ? ListName(guestRel, e.Name) : e.Name;
            switch (e.Kind)
            {
                case HostKind.Dir:
                {
                    bool shadowed = Meta.Has(dirKey.WithName(guest));
                    subDirs.Add((JoinRelPath(raw, e.Name), JoinRelPath(guestRel, guest), hiddenSubtree || hiddenName || shadowed));
                    break;
                }
                case HostKind.Symlink:
                {
                    string subRel = JoinRelPath(guestRel, guest);
                    Errno lerr = Host.ReadlinkAt(dirH, e.Name, out string target);
                    if (lerr != Errno.NOERRNO)
                    {
                        if (IsGone(lerr))
                        {
                            continue;
                        }
                        return lerr;
                    }
                    if (!HostSymlinkVisible(subRel, target))
                    {
                        return ErrPathTraversal;
                    }
                    string destSubRel = dstDir + (subRel.StartsWith(srcDir, StringComparison.Ordinal) ? subRel[srcDir.Length..] : subRel);
                    bool safe = HostSymlinkKeptAtLocked(destSubRel, e.Name, target, overrides, badDstLeaf);
                    if (hiddenSubtree || hiddenName || Meta.Has(dirKey.WithName(guest)))
                    {
                        if (!safe)
                        {
                            return ErrPathTraversal;
                        }
                        continue;
                    }
                    if (safe)
                    {
                        continue;
                    }
                    Errno serr = Host.LstatAt(dirH, e.Name, out HostInfo info);
                    if (serr != Errno.NOERRNO)
                    {
                        if (IsGone(serr))
                        {
                            continue;
                        }
                        return serr;
                    }
                    POSIXAttr attr = EffectiveSymlinkAttr(subRel, info, target);
                    cands.Add(new HostSymlinkCandidate(subRel, destSubRel, guestRel, guest, e.Name, target, info, attr, KeyOf(subRel, info)));
                    break;
                }
            }
        }
        stack.AddRange(subDirs);
        return Errno.NOERRNO;
    }

    // demoteCandidatesInPlaceLocked: moves the candidates into the table and
    // unlinks the host links.
    private Errno DemoteCandidatesInPlaceLocked(List<HostSymlinkCandidate> cands, long extraMetaBytes, out List<DemotedRecord>? recs, out List<DemotedSymlink>? remaining)
    {
        recs = null;
        remaining = null;
        if (cands.Count == 0)
        {
            return Errno.NOERRNO;
        }
        long now = NowWall();
        var list = new List<DemotedRecord>(cands.Count);
        long needBytes = extraMetaBytes;
        foreach (HostSymlinkCandidate c in cands)
        {
            Errno err = AcquireFreshPin(c.ParentRel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            RecKey vk = DirKeyOf(pin!, c.ParentRel).WithName(c.GuestName);
            ReleasePin(pin!);
            POSIXAttr vAttr = BuildVirtualSymlinkAttr(c.Attr, c.Info, now);
            if (!Meta.Has(vk))
            {
                needBytes += Rec.Size(vk, new Rec { Attr = vAttr, Hint = c.SrcRel });
            }
            Rec? prevHost = c.OldKey != default ? Meta.Get(c.OldKey) : null;
            list.Add(new DemotedRecord(c, vk, vAttr, Meta.Get(vk), prevHost));
        }
        Errno rerr = CheckMetaRoomBytes(needBytes);
        if (rerr != Errno.NOERRNO)
        {
            return rerr;
        }
        foreach (DemotedRecord r in list)
        {
            PutRec(r.VirtKey, r.VirtAttr, r.Cand.SrcRel);
        }
        foreach (DemotedRecord r in list)
        {
            Errno err = AcquireFreshPin(r.Cand.ParentRel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                remaining = RollbackDemotedLocked(list);
                return err;
            }
            Errno uerr = Host.UnlinkAt(pin!.H, r.Cand.Leaf);
            ReleasePin(pin);
            if (uerr != Errno.NOERRNO && !IsGone(uerr))
            {
                remaining = RollbackDemotedLocked(list);
                return uerr;
            }
            r.HostUnlink = true;
            RemoveDirNameLocked(r.Cand.ParentRel, r.Cand.GuestName, r.Cand.Leaf);
            DropAlt(r.Cand.ParentRel, r.Cand.GuestName);
            if (r.Cand.OldKey != default && r.Cand.OldKey != r.VirtKey && (r.Cand.OldKey.IsPath || r.Cand.Info.Nlink <= 1))
            {
                Meta.Del(r.Cand.OldKey);
            }
        }
        recs = list;
        return Errno.NOERRNO;
    }

    private List<DemotedSymlink> FinalizeDemotedLocked(List<DemotedRecord> recs)
    {
        var outList = new List<DemotedSymlink>(recs.Count);
        foreach (DemotedRecord r in recs)
        {
            if (NameKeyLocked(r.Cand.DestRel, out RecKey vk) != Errno.NOERRNO)
            {
                vk = r.VirtKey;
            }
            Rec vr = Meta.Get(vk) ?? new Rec { Attr = r.VirtAttr, Hint = r.Cand.DestRel };
            outList.Add(new DemotedSymlink(r.Cand.DestRel, VirtualEntry(vk, vr)));
        }
        return outList;
    }

    private List<DemotedSymlink>? RollbackDemotedLocked(List<DemotedRecord>? recs)
    {
        if (recs is null || recs.Count == 0)
        {
            return null;
        }
        var updates = new List<DemotedSymlink>();
        foreach (DemotedRecord r in recs)
        {
            if (!r.HostUnlink)
            {
                if (r.PrevVirt is not null)
                {
                    Meta.Put(r.VirtKey, r.PrevVirt);
                }
                else
                {
                    Meta.Del(r.VirtKey);
                }
                continue;
            }
            bool restored = false;
            HostInfo newInfo = default;
            RecKey newKey = default;
            if (AcquireFreshPin(r.Cand.ParentRel, out DirPin? pin) == Errno.NOERRNO)
            {
                if (Host.SymlinkAt(pin!.H, r.Cand.Leaf, r.Cand.Target) == Errno.NOERRNO)
                {
                    if (Host.LstatAt(pin.H, r.Cand.Leaf, out HostInfo info) == Errno.NOERRNO)
                    {
                        restored = true;
                        newInfo = info;
                        newKey = KeyOf(r.Cand.SrcRel, info);
                        SetAlt(r.Cand.ParentRel, r.Cand.GuestName, r.Cand.Leaf);
                        AddDirNameLocked(r.Cand.ParentRel, r.Cand.GuestName, r.Cand.Leaf);
                        if (r.PrevHost is not null)
                        {
                            PutRec(newKey, r.PrevHost.Attr, r.Cand.SrcRel);
                        }
                    }
                    else
                    {
                        Host.UnlinkAt(pin.H, r.Cand.Leaf);
                    }
                }
                ReleasePin(pin);
            }
            if (restored)
            {
                if (r.PrevVirt is not null)
                {
                    Meta.Put(r.VirtKey, r.PrevVirt);
                }
                else
                {
                    Meta.Del(r.VirtKey);
                }
                updates.Add(new DemotedSymlink(r.Cand.SrcRel, new Entry { Attr = EffectiveSymlinkAttr(r.Cand.SrcRel, newInfo, r.Cand.Target), Info = newInfo, Key = newKey }));
                continue;
            }
            updates.Add(new DemotedSymlink(r.Cand.SrcRel, VirtualEntry(r.VirtKey, new Rec { Attr = r.VirtAttr, Hint = r.Cand.SrcRel })));
        }
        return updates;
    }

    private Errno RenameToFreshParent(string newParent, DirPin oldPin, string srcLeaf, string dstLeaf, Entry src, Entry dst, bool dstExists, string oldRel, string newRel)
    {
        Errno err = AcquireFreshPin(newParent, out DirPin? newPin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = Host.RenameAt(oldPin.H, srcLeaf, newPin!.H, dstLeaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            FinishNonDirHostRenameLocked(oldRel, newRel, srcLeaf, dstLeaf, src, dst, dstExists);
            return Errno.NOERRNO;
        }
        finally
        {
            ReleasePin(newPin!);
        }
    }

    private bool DstVirtualHostCollidesLocked(string newRel) =>
        LocateLocked(newRel, out HostProbe p) != Errno.NOERRNO || p.Found || p.Collided;

    // demoteSingleSymlinkRenameLocked: the moved host link becomes a virtual record.
    private Errno DemoteSingleSymlinkRenameLocked(string oldRel, string newRel, string srcLeaf, string dstLeaf, Entry src, Entry dst, bool dstExists, long extraMetaBytes, out List<DemotedSymlink>? demoted)
    {
        demoted = null;
        (string oldParent, string oldName) = SplitParent(oldRel);
        (string newParent, string newName) = SplitParent(newRel);
        Errno err = AcquireFreshPin(oldParent, out DirPin? oldPin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = AcquireFreshPin(newParent, out DirPin? newPin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                long now = NowWall();
                RecKey newKey = DirKeyOf(newPin!, newParent).WithName(newName);
                POSIXAttr vAttr = BuildVirtualSymlinkAttr(src.Attr, src.Info, now);
                long needBytes = extraMetaBytes;
                if (!Meta.Has(newKey))
                {
                    needBytes += Rec.Size(newKey, new Rec { Attr = vAttr, Hint = newRel });
                }
                err = CheckMetaRoomBytes(needBytes);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                Rec? prevNew = Meta.Get(newKey);
                PutRec(newKey, vAttr, newRel);
                err = Host.UnlinkAt(oldPin!.H, srcLeaf);
                if (err != Errno.NOERRNO)
                {
                    if (prevNew is not null)
                    {
                        Meta.Put(newKey, prevNew);
                    }
                    else
                    {
                        Meta.Del(newKey);
                    }
                    return err;
                }
                if (dstExists && !dst.Virtual)
                {
                    err = Host.UnlinkAt(newPin!.H, dstLeaf);
                    if (err != Errno.NOERRNO && !IsGone(err))
                    {
                        // Go restores the source link here; the port reports the error.
                        return err;
                    }
                    RemoveDirNameLocked(newParent, newName, dstLeaf);
                    Handles?.Detach(newRel);
                }
                if (dstExists && dst.Key != newKey)
                {
                    if (dst.Key.IsPath || dst.Virtual || dst.IsDir() || dst.Info.Nlink <= 1)
                    {
                        Meta.Del(dst.Key);
                    }
                    DirTimes.Remove(dst.Key);
                }
                if (src.Key != default && src.Key != newKey && (src.Key.IsPath || src.Info.Nlink <= 1))
                {
                    Meta.Del(src.Key);
                }
                DirTimes.Remove(src.Key);
                RemoveDirNameLocked(oldParent, oldName, srcLeaf);
                DropAlt(oldParent, oldName);
                DropAlt(newParent, newName);
                TouchDirLocked(oldParent, now);
                if (!dstExists || dst.Virtual)
                {
                    TouchDirLocked(newParent, now);
                }
                demoted = [new DemotedSymlink(newRel, VirtualEntry(newKey, new Rec { Attr = vAttr, Hint = newRel }))];
                return Errno.NOERRNO;
            }
            finally
            {
                ReleasePin(newPin!);
            }
        }
        finally
        {
            ReleasePin(oldPin!);
        }
    }

    /// <summary>
    /// resolveRenameHostPathsLocked: the host path of the source and the host
    /// path and stored name of the destination. A rename that changes only the
    /// case of a name keeps the source's stored name as its occupant.
    /// </summary>
    private Errno ResolveRenameHostPathsLocked(string oldRel, string newRel, in Entry src, in HostProbe dstProbe, bool dstExists, out string srcPath, out string dstPath, out string dstLeaf)
    {
        srcPath = "";
        dstPath = "";
        (string oldParent, _) = SplitParent(oldRel);
        (string newParent, string newName) = SplitParent(newRel);
        Errno err;
        if (!src.Virtual)
        {
            err = HostPath(oldRel, out srcPath);
            if (err != Errno.NOERRNO)
            {
                dstLeaf = "";
                return err;
            }
        }
        dstLeaf = dstProbe.Create ?? "";
        if (!dstExists && dstProbe.Collided)
        {
            string occupant = dstProbe.Occupant ?? "";
            if (occupant.Length != 0 && !src.Virtual && EqualFoldHost(oldParent, newParent) && occupant == LeafOf(srcPath))
            {
                err = Codec.LeafForm(newName, out dstLeaf);
                if (err != Errno.NOERRNO)
                {
                    dstLeaf = "";
                    return err;
                }
            }
            else if (occupant.Length == 0 && !EqualFoldHost(oldRel, newRel))
            {
                dstLeaf = "";
                return ErrExist;
            }
        }
        if (dstExists || dstLeaf.Length == 0)
        {
            err = HostLeaf(newParent, newName, out dstLeaf);
            if (err != Errno.NOERRNO)
            {
                dstLeaf = "";
                return err;
            }
        }
        err = HostPath(newParent, out string newHostDir);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        dstPath = HostChild(newHostDir, dstLeaf);
        return Errno.NOERRNO;
    }

    /// <summary>finishNonDirHostRenameLocked: the bookkeeping after a host rename of a non-directory.</summary>
    private void FinishNonDirHostRenameLocked(string oldRel, string newRel, string srcLeaf, string dstLeaf, in Entry src, in Entry dst, bool dstExists)
    {
        (string oldParent, string oldName) = SplitParent(oldRel);
        (string newParent, string newName) = SplitParent(newRel);
        RemoveDirNameLocked(oldParent, oldName, srcLeaf);
        AddDirNameLocked(newParent, newName, dstLeaf);
        DropAltTree(newRel);
        MoveAltTree(oldRel, newRel);
        DropAlt(oldParent, oldName);
        SetAlt(newParent, newName, dstLeaf);
        if (dstExists)
        {
            Handles?.Detach(newRel);
        }
        Handles?.MoveFile(oldRel, newRel);
        MoveRecordLocked(src, dst, dstExists, oldRel, newRel, NowWall());
    }

    private Errno ValidateRenameDestinationLocked(string newRel, string dstPath, in Entry src, in Entry dst, bool dstExists, out bool noop)
    {
        noop = false;
        if (!dstExists)
        {
            return Errno.NOERRNO;
        }
        if (!src.Virtual && !dst.Virtual && src.Info.Id == dst.Info.Id && !src.IsDir())
        {
            noop = true;
            return Errno.NOERRNO;
        }
        if (src.IsDir() && !dst.IsDir())
        {
            return ErrNotDir;
        }
        if (!src.IsDir() && dst.IsDir())
        {
            return ErrIsDir;
        }
        return src.IsDir() ? PurgeEmptyDirLocked(newRel, dstPath) : Errno.NOERRNO;
    }

    private void MoveRecordLocked(in Entry src, in Entry dst, bool dstExists, string oldRel, string newRel, long now)
    {
        if (dstExists && dst.Virtual)
        {
            _flushAfterRename = true;
        }
        if (dstExists)
        {
            if (dst.Key.IsPath || dst.Virtual || dst.IsDir() || dst.Info.Nlink <= 1)
            {
                Meta.Del(dst.Key);
            }
            DirTimes.Remove(dst.Key);
        }
        if (src.Key.IsPath)
        {
            Meta.Del(RecKey.OfPath(newRel));
        }
        DirTimes.Remove(src.Key);
        if (src.Virtual)
        {
            Meta.Del(src.Key);
            if (NameKeyLocked(newRel, out RecKey nk) == Errno.NOERRNO)
            {
                POSIXAttr attr = src.Attr;
                attr.Ctime = now;
                PutRec(nk, attr, newRel);
            }
            return;
        }
        Rec? r = Meta.Get(src.Key);
        if (r is not null)
        {
            POSIXAttr attr = r.Attr;
            attr.Ctime = now;
            RecKey nk = src.Key;
            if (nk.IsPath)
            {
                Meta.Del(src.Key);
                nk = RecKey.OfPath(newRel);
            }
            PutRec(nk, attr, newRel);
        }
        if (src.IsDir() && Meta.HasPathRecs())
        {
            Meta.MoveTree(oldRel, newRel);
        }
    }

    /// <summary>link: hard links of regular host files only.</summary>
    internal Errno Link(string oldRel, string newRel)
    {
        WatchNoteRel(newRel);
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(oldRel, newRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (oldRel == ".")
            {
                return ErrNotPermitted;
            }
            if (newRel == ".")
            {
                return ErrExist;
            }
            return WithMetaExclusiveLocked(lf =>
            {
                Errno serr = SyncMetaIfChangedLocked(lf);
                return serr != Errno.NOERRNO ? serr : LinkUnderMetaLockLocked(oldRel, newRel);
            });
        }
        finally
        {
            Mu.Unlock();
        }
    }

    // The body of link under the cross-sandbox metadata lock. Callers hold Mu for writing.
    private Errno LinkUnderMetaLockLocked(string oldRel, string newRel)
    {
        {
            Errno err;
            if (Meta.HasNames() && VirtualAtLocked(oldRel).Rec is not null)
            {
                return ErrNotPermitted;
            }
            (string oldParent, string oldName) = SplitParent(oldRel);
            (string newParent, string newName) = SplitParent(newRel);
            err = oldParent == newParent ? AcquirePin(oldParent, out DirPin? oldPin) : AcquireFreshPin(oldParent, out oldPin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = LocateIn(oldParent, oldName, oldPin!, out HostProbe probe);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (!probe.Found || probe.Hidden)
                {
                    return probe.MissingError();
                }
                if (probe.Info.Kind == HostKind.Other)
                {
                    return ErrPathTraversal;
                }
                if (probe.Info.Kind != HostKind.Regular)
                {
                    return ErrNotPermitted;
                }
                err = EntryFromInfoAt(oldRel, probe.Leaf, oldPin, probe.Info, out Entry src);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (src.IsDir() || src.Virtual || src.IsSymlink())
                {
                    return ErrNotPermitted;
                }
                DirPin newPin = oldPin!;
                bool releaseNew = false;
                if (oldParent != newParent)
                {
                    err = CheckParentDirLocked(newRel);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = AcquireFreshPin(newParent, out DirPin? np);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    newPin = np!;
                    releaseNew = true;
                }
                try
                {
                    if (src.Key.IsPath)
                    {
                        err = CheckMetaRoom(default);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                    }
                    err = CreateTargetLocked(newRel, out string leaf);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = Host.LinkAt(oldPin!.H, probe.Leaf, newPin.H, leaf);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (src.Key.IsPath)
                    {
                        PutRec(RecKey.OfPath(newRel), src.Attr, newRel);
                    }
                    SetAlt(newParent, newName, leaf);
                    AddDirNameLocked(newParent, newName, leaf);
                    return Errno.NOERRNO;
                }
                finally
                {
                    if (releaseNew)
                    {
                        ReleasePin(newPin);
                    }
                }
            }
            finally
            {
                ReleasePin(oldPin!);
            }
        }
    }

    /// <summary>unlinkLast: removes rel and reports whether it was the last link.</summary>
    internal Errno UnlinkLast(string rel, out bool last)
    {
        WatchNoteRel(rel);
        MaybeRefreshMeta(false);
        last = false;
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrIsDir;
            }
            err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return e.IsDir() ? ErrIsDir : UnlinkEntryLocked(rel, e, out last);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>unlinkLastKnown: unlink with the entry the caller just looked up.</summary>
    internal Errno UnlinkLastKnown(string rel, Entry e, out bool last)
    {
        WatchNoteRel(rel);
        MaybeRefreshMeta(false);
        last = false;
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrIsDir;
            }
            if (VirtualAtLocked(rel).Rec is not null || e.Virtual)
            {
                err = LookupLocked(rel, out e);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                e.Key = KeyOf(rel, e.Info);
            }
            return e.IsDir() ? ErrIsDir : UnlinkEntryLocked(rel, e, out last);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno UnlinkEntryLocked(string rel, in Entry e, out bool last)
    {
        last = false;
        if (!e.Virtual)
        {
            (string parent, string name) = SplitParent(rel);
            Errno err = HostLeaf(parent, name, out string leaf);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = UnlinkHostLocked(rel, leaf, false);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            last = e.Info.Nlink <= 1;
            Handles?.Detach(rel);
            RemoveDirNameLocked(parent, name, leaf);
            DropAlt(parent, name);
            if (last || e.Key.IsPath)
            {
                Meta.Del(e.Key);
            }
            return Errno.NOERRNO;
        }
        TouchDirLocked(SplitParent(rel).Parent, NowWall());
        Meta.Del(e.Key);
        return Errno.NOERRNO;
    }

    /// <summary>rmdir: removes the directory at the clean path rel.</summary>
    internal Errno RmdirRel(string rel)
    {
        WatchNoteRel(rel);
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (rel == ".")
            {
                return ErrInvalid;
            }
            err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (!e.IsDir())
            {
                return ErrNotDir;
            }
            err = HostPath(rel, out string hostRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = PurgeEmptyDirLocked(rel, hostRel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            CloseSubtreeHandlesLocked(rel);
            err = UnlinkHostLocked(rel, LeafOf(hostRel), true);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            Meta.Del(e.Key);
            DirTimes.Remove(e.Key);
            (string parent, string name) = SplitParent(rel);
            RemoveDirNameLocked(parent, name, LeafOf(hostRel));
            DropDirNamesLocked(rel);
            DropAltTree(rel);
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal Errno SyncDir(string rel)
    {
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return ErrClosed;
            }
            Errno err = AcquirePin(rel, out DirPin? pin);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return Host.SyncDirAt(pin!.H);
            }
            finally
            {
                ReleasePin(pin!);
            }
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    /// <summary>chtimes: virtual links keep their times in the record.</summary>
    internal Errno ChtimesRel(string rel, long? atime, long? mtime)
    {
        Mu.Lock();
        try
        {
            Errno err = CheckWritableLocked(rel);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = LookupLocked(rel, out Entry e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (e.Virtual)
            {
                POSIXAttr m = e.Attr;
                m.Atime = atime ?? m.Atime;
                m.Mtime = mtime ?? m.Mtime;
                m.Ctime = NowWall();
                PutRec(e.Key, m, rel);
                return Errno.NOERRNO;
            }
            if (rel == "." && _single.Length != 0)
            {
                err = Host.ChtimesAt(Host.RootFD, _single, atime, mtime);
            }
            else if (rel == ".")
            {
                err = Host.ChtimesAt(Host.RootFD, ".", atime, mtime);
            }
            else
            {
                (string parent, string name) = SplitParent(rel);
                err = HostLeaf(parent, name, out string leaf);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = ParentPinLocked(rel, out DirPin? pin);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = Host.ChtimesAt(pin!.H, leaf, atime, mtime);
                }
                finally
                {
                    ReleasePin(pin!);
                }
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (mtime is not null)
            {
                DirTimes.Remove(e.Key);
                Rec? r = Meta.Get(e.Key);
                if (r is not null && r.Attr.Mtime != 0)
                {
                    POSIXAttr a = r.Attr;
                    a.Mtime = 0;
                    PutRec(e.Key, a, rel);
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno UnlinkHostLocked(string rel, string leaf, bool dir)
    {
        Errno err = ParentPinLocked(rel, out DirPin? pin);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return dir ? Host.RmdirAt(pin!.H, leaf) : Host.UnlinkAt(pin!.H, leaf);
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    /// <summary>mknod: an empty placeholder file with a record of the special type.</summary>
    internal Errno Mknod(string rel, uint mode, uint uid, uint gid, ulong rdev)
    {
        WatchNoteRel(rel);
        Mu.Lock();
        try
        {
            return MknodLocked(rel, mode, uid, gid, rdev);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    /// <summary>mknodLocked: Mknod for a caller that holds Mu for writing.</summary>
    internal Errno MknodLocked(string rel, uint mode, uint uid, uint gid, ulong rdev)
    {
        Errno err = CheckWritableLocked(rel);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (PermModeValue == PermHost)
        {
            return ErrHostUnsupported;
        }
        if (SpecialFileType(mode) == 0)
        {
            return ErrInvalid;
        }
        if (rel == ".")
        {
            return ErrExist;
        }
        err = CheckMetaRoom(default);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CreateTargetLocked(rel, out string hostRel, out string leaf);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = Host.Open(hostRel, HostRoot.O_WRONLY | HostRoot.O_CREAT | HostRoot.O_EXCL, 0x180, out int fd, out HostInfo info);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Errno cerr = HostRoot.CloseFd(fd);
        if (cerr != Errno.NOERRNO)
        {
            Host.Unlink(hostRel);
            return cerr;
        }
        PutRec(KeyOf(rel, info), new POSIXAttr { Mode = (mode & Linux.S_IFMT) | (mode & 0xFFF), UID = uid, GID = gid, Rdev = rdev }, rel);
        (string parent, string name) = SplitParent(rel);
        SetAlt(parent, name, leaf);
        AddDirNameLocked(parent, name, leaf);
        return Errno.NOERRNO;
    }

    // --- Xattrs (xattr.go and xattr_linux.go) ---

    private bool NativeXattrFor(Inode ino, string name) => NativeXattrKind(ino) && name.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal);

    private bool NativeXattrKind(Inode ino) => Caps.NativeXattr && !ino.IsVirtual() && (ino.Kind == HostKind.Regular || ino.Kind == HostKind.Dir);

    internal bool NativeXattrForPublic(Inode ino, string name) => NativeXattrFor(ino, name);

    private Dictionary<string, byte[]>? MetaXattrsLocked(in XattrTarget t)
    {
        if (t.Rel.Length == 0)
        {
            return t.Ino.Snapshot().Attr.Xattrs;
        }
        return Meta.Get(TargetKeyLocked(t))?.Attr.Xattrs;
    }

    private RecKey TargetKeyLocked(in XattrTarget t)
    {
        if (t.Ino.IsVirtual())
        {
            NameKeyLocked(t.Rel, out RecKey k);
            return k;
        }
        if (PathKeys)
        {
            return RecKey.OfPath(t.Rel);
        }
        RecKey key = t.Ino.Snapshot().Key;
        switch (key.Kind)
        {
            case RecKind.Inode:
                return key;
            case RecKind.Path:
                return RecKey.OfPath(t.Rel);
        }
        return LookupLocked(t.Rel, out Entry e) == Errno.NOERRNO ? e.Key : default;
    }

    private Errno StoreXattrsLocked(in XattrTarget t, Dictionary<string, byte[]>? next)
    {
        if (t.Rel.Length == 0)
        {
            t.Ino.SetXattrs(next, NowWall());
            return Errno.NOERRNO;
        }
        Errno err = LookupLocked(t.Rel, out Entry e);
        if (err != Errno.NOERRNO)
        {
            return TranslateLookupError(err);
        }
        err = CheckMetaRoom(e.Key);
        if (err != Errno.NOERRNO)
        {
            return TranslateHostError(err);
        }
        long now = NowWall();
        POSIXAttr attr = e.Attr;
        attr.Xattrs = next;
        attr.Ctime = now;
        if (e.IsSymlink() && !e.Virtual)
        {
            attr.Symlink = "";
        }
        PutRec(e.Key, attr, t.Rel);
        t.Ino.SetXattrs(next, now);
        if (e.Key.IsPath && e.Info.Nlink > 1 && !e.IsDir() && !e.Virtual)
        {
            err = PropagateLinkAttrLocked(t.Rel, e.Info.Id, attr);
            if (err != Errno.NOERRNO)
            {
                return TranslateHostError(err);
            }
        }
        return Errno.NOERRNO;
    }

    private Errno CheckXattrWritableLocked() => _readOnly ? Errno.EROFS : Closed ? Errno.EIO : Errno.NOERRNO;

    internal Errno XattrGet(in XattrTarget t, string name, out byte[] value)
    {
        value = [];
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return Errno.EIO;
            }
            if (MetaXattrsLocked(t) is { } m && m.TryGetValue(name, out byte[]? v))
            {
                value = (byte[])v.Clone();
                return Errno.NOERRNO;
            }
            if (NativeXattrFor(t.Ino, name))
            {
                byte[]? got = null;
                Errno err = WithXattrFD(t, fd =>
                {
                    Errno e = HostRoot.GetXattr(fd, name, out byte[] v);
                    got = v;
                    return e;
                });
                if (err == Errno.NOERRNO)
                {
                    value = got!;
                    return Errno.NOERRNO;
                }
                if (err != Errno.ENODATA && !XattrRefused(err))
                {
                    return HostRoot.NativeXattrError(err);
                }
            }
            return Errno.ENODATA;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    private static bool XattrRefused(Errno err) => err == ErrHostUnsupported || HostRoot.NativeXattrRefused(err);

    internal Errno XattrList(in XattrTarget t, out List<string> names)
    {
        names = [];
        Mu.RLock();
        try
        {
            if (Closed)
            {
                return Errno.EIO;
            }
            var set = new SortedSet<string>(StringComparer.Ordinal);
            if (MetaXattrsLocked(t) is { } m)
            {
                foreach (string k in m.Keys)
                {
                    set.Add(k);
                }
            }
            if (NativeXattrKind(t.Ino))
            {
                var native = new List<string>();
                Errno err = WithXattrFD(t, fd => HostRoot.ListXattr(fd, native));
                if (err == Errno.NOERRNO)
                {
                    foreach (string n in native)
                    {
                        if (n.StartsWith(Linux.XATTR_USER_PREFIX, StringComparison.Ordinal))
                        {
                            set.Add(n);
                        }
                    }
                }
                else if (!XattrRefused(err))
                {
                    return HostRoot.NativeXattrError(err);
                }
            }
            names = [.. set];
            return Errno.NOERRNO;
        }
        finally
        {
            Mu.RUnlock();
        }
    }

    internal Errno XattrSet(in XattrTarget t, string name, byte[] value, uint flags)
    {
        if (value.Length > Linux.XATTR_SIZE_MAX)
        {
            return Errno.E2BIG;
        }
        Mu.Lock();
        try
        {
            Errno err = CheckXattrWritableLocked();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (PermModeValue == PermHost)
            {
                if (!NativeXattrFor(t.Ino, name))
                {
                    return Errno.EOPNOTSUPP;
                }
                err = WithXattrFD(t, fd => HostRoot.SetXattr(fd, name, value, flags));
                return err == Errno.NOERRNO ? err : XattrRefused(err) ? Errno.EOPNOTSUPP : HostRoot.NativeXattrError(err);
            }
            Dictionary<string, byte[]>? cur = MetaXattrsLocked(t);
            bool inMeta = cur is not null && cur.ContainsKey(name);
            if (!inMeta && NativeXattrFor(t.Ino, name))
            {
                err = WithXattrFD(t, fd => HostRoot.SetXattr(fd, name, value, flags));
                if (err == Errno.NOERRNO)
                {
                    return Errno.NOERRNO;
                }
                if (!XattrRefused(err))
                {
                    return HostRoot.NativeXattrError(err);
                }
            }
            err = FsutilxPkg.SetXattrMap(cur, name, value, flags, MaxXattrBytes, out Dictionary<string, byte[]>? next);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return StoreXattrsLocked(t, next);
        }
        finally
        {
            Mu.Unlock();
        }
    }

    internal Errno XattrRemove(in XattrTarget t, string name)
    {
        Mu.Lock();
        try
        {
            Errno err = CheckXattrWritableLocked();
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (PermModeValue == PermHost)
            {
                if (!NativeXattrFor(t.Ino, name))
                {
                    return Errno.EOPNOTSUPP;
                }
                err = WithXattrFD(t, fd => HostRoot.RemoveXattr(fd, name));
                return err == Errno.NOERRNO ? err : err == Errno.ENODATA ? Errno.ENODATA : XattrRefused(err) ? Errno.EOPNOTSUPP : HostRoot.NativeXattrError(err);
            }
            bool removed = false;
            if (FsutilxPkg.RemoveXattrMap(MetaXattrsLocked(t), name, out Dictionary<string, byte[]>? next) == Errno.NOERRNO)
            {
                err = StoreXattrsLocked(t, next);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                removed = true;
            }
            if (NativeXattrFor(t.Ino, name))
            {
                err = WithXattrFD(t, fd => HostRoot.RemoveXattr(fd, name));
                if (err == Errno.NOERRNO)
                {
                    removed = true;
                }
                else if (err != Errno.ENODATA && !XattrRefused(err))
                {
                    return HostRoot.NativeXattrError(err);
                }
            }
            return removed ? Errno.NOERRNO : Errno.ENODATA;
        }
        finally
        {
            Mu.Unlock();
        }
    }

    private Errno WithXattrFD(in XattrTarget t, Func<int, Errno> fn)
    {
        if (t.H is not null)
        {
            return t.H.With(fn);
        }
        if (t.Rel.Length == 0)
        {
            return ErrHostUnsupported;
        }
        switch (t.Ino.Kind)
        {
            case HostKind.Dir:
            {
                Errno err = AcquirePin(t.Rel, out DirPin? pin);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    return fn(pin!.H);
                }
                finally
                {
                    ReleasePin(pin!);
                }
            }
            case HostKind.Regular:
            {
                (string parent, string name) = SplitParent(t.Rel);
                Errno err = HostLeaf(parent, name, out string leaf);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = AcquirePin(parent, out DirPin? pin);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    err = Host.OpenChildAt(pin!.H, leaf, HostRoot.O_RDONLY, 0, out int fd, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    try
                    {
                        return fn(fd);
                    }
                    finally
                    {
                        HostRoot.Ignore(HostRoot.CloseFd(fd));
                    }
                }
                finally
                {
                    ReleasePin(pin!);
                }
            }
        }
        return ErrHostUnsupported;
    }
}
