// Port of pkg/sentry/vfs/resolving_path.go.
//
// Go's ResolvingPath keeps fspath.Iterators that point into the pathname
// string and into symlink target strings. The port copies the pathname and
// each symlink target into a byte arena owned by the pooled ResolvingPath,
// so resolution allocates nothing once the arena has grown.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sync;

namespace Gvx.Sentry.Vfs;

/// <summary>
/// The state of a path resolution in progress (Go vfs.ResolvingPath).
/// FilesystemImpl methods consume path components with Component, Advance,
/// HandleSymlink, CheckRoot, and CheckMount.
/// </summary>
public sealed class ResolvingPath
{
    private const ushort FlagHaveMountRef = 1 << 0;
    private const ushort FlagHaveStartRef = 1 << 1;
    private const ushort FlagFollowFinalSymlink = 1 << 2;
    private const ushort FlagBeneath = 1 << 3;
    private const ushort FlagInRoot = 1 << 4;
    private const ushort FlagNoMagicLinks = 1 << 5;
    private const ushort FlagNoSymlinks = 1 << 6;
    private const ushort FlagNoXDev = 1 << 7;

    private const int PoolSize = 4;

    [ThreadStatic]
    private static ResolvingPath?[]? t_pool;

    private VirtualFilesystem _vfs = null!;
    private VirtualDentry _root;
    private Mount _mount = null!;
    private Dentry _start = null!;
    private PathIt _pit;

    private ushort _flags;
    private bool _mustBeDir;
    private byte _symlinks;
    private byte _curPart;
    private byte _maxPart;

    private Credentials _creds = null!;

    private Mount? _nextMount;
    private Dentry? _nextStart;
    private ParsedPath _absSymlinkTarget;

    private readonly DeferredDecRefs _deferred = new();

    private readonly PathIt[] _parts = new PathIt[1 + Linux.MaxSymlinkTraversals];

    private SeqCountEpoch _mountSeq;
    private ulong _renameState;

    // The arena that holds the pathname and symlink targets. Iterators keep
    // references to the arrays they point into, so growing replaces _arena
    // without invalidating them.
    private byte[] _arena = new byte[256];
    private int _arenaUsed;

    private static ResolvingPath Get()
    {
        ResolvingPath?[] pool = t_pool ??= new ResolvingPath?[PoolSize];
        for (int i = 0; i < pool.Length; i++)
        {
            if (pool[i] is { } rp)
            {
                pool[i] = null;
                return rp;
            }
        }
        return new ResolvingPath();
    }

    private static void Put(ResolvingPath rp)
    {
        ResolvingPath?[] pool = t_pool ??= new ResolvingPath?[PoolSize];
        for (int i = 0; i < pool.Length; i++)
        {
            if (pool[i] is null)
            {
                pool[i] = rp;
                return;
            }
        }
    }

    private int ArenaAppend(ReadOnlySpan<byte> s, out byte[] buf)
    {
        if (_arena.Length - _arenaUsed < s.Length)
        {
            _arena = new byte[Math.Max(_arena.Length * 2, (int)System.Numerics.BitOperations.RoundUpToPowerOf2((uint)s.Length))];
            _arenaUsed = 0;
        }
        int off = _arenaUsed;
        s.CopyTo(_arena.AsSpan(off));
        _arenaUsed += s.Length;
        buf = _arena;
        return off;
    }

    internal bool Scoped() => (_flags & (FlagBeneath | FlagInRoot)) != 0;

    internal static ResolvingPath Create(VirtualFilesystem vfs, Credentials creds, ref PathOperation pop)
    {
        bool resolveBeneath = (pop.ResolveFlags & Linux.RESOLVE_BENEATH) != 0;
        bool resolveInRoot = (pop.ResolveFlags & Linux.RESOLVE_IN_ROOT) != 0;
        bool scoped = resolveBeneath || resolveInRoot;

        ResolvingPath rp = Get();
        rp._vfs = vfs;
        rp._root = pop.Root;
        rp._mount = pop.Start.Mount;
        rp._start = pop.Start.Dentry;
        rp._arenaUsed = 0;
        ReadOnlySpan<byte> rest = pop.Path.Begin.Remaining;
        if (rest.IsEmpty)
        {
            rp._pit = default;
        }
        else
        {
            int off = rp.ArenaAppend(rest, out byte[] buf);
            rp._pit = PathIt.First(buf, off, off + rest.Length);
        }
        rp._flags = 0;
        if (pop.FollowFinalSymlink || pop.Path.Dir)
        {
            rp._flags |= FlagFollowFinalSymlink;
        }
        if (resolveBeneath)
        {
            rp._flags |= FlagBeneath;
        }
        if (resolveInRoot)
        {
            rp._flags |= FlagInRoot;
        }
        if (scoped)
        {
            rp._root = pop.Start;
            rp._mountSeq = vfs.Mounts.Seq.BeginRead();
            rp._renameState = Volatile.Read(ref vfs.RenameStateField);
        }
        if ((pop.ResolveFlags & Linux.RESOLVE_NO_MAGICLINKS) != 0)
        {
            rp._flags |= FlagNoMagicLinks;
        }
        if ((pop.ResolveFlags & Linux.RESOLVE_NO_SYMLINKS) != 0)
        {
            rp._flags |= FlagNoSymlinks;
        }
        if ((pop.ResolveFlags & Linux.RESOLVE_NO_XDEV) != 0)
        {
            rp._flags |= FlagNoXDev;
        }
        rp._mustBeDir = pop.Path.Dir;
        rp._symlinks = 0;
        rp._curPart = 0;
        rp._creds = creds;
        rp._parts[0] = rp._pit;
        return rp;
    }

    /// <summary>Returns a copy of rp with its own references (Go Copy).</summary>
    public ResolvingPath Copy()
    {
        ResolvingPath c = Get();
        c._vfs = _vfs;
        c._root = _root;
        c._mount = _mount;
        c._start = _start;
        c._pit = _pit;
        c._flags = _flags;
        c._mustBeDir = _mustBeDir;
        c._symlinks = _symlinks;
        c._curPart = _curPart;
        c._maxPart = _maxPart;
        c._creds = _creds;
        c._absSymlinkTarget = _absSymlinkTarget;
        Array.Copy(_parts, c._parts, _parts.Length);
        c._mountSeq = _mountSeq;
        c._renameState = _renameState;
        // Both copies keep iterators into the current arena, so neither may
        // write to it again: the original marks it full, so its next append
        // moves to a fresh arena. The copy writes to its own arena.
        c._arenaUsed = 0;
        _arenaUsed = _arena.Length;
        if ((c._flags & FlagHaveStartRef) != 0)
        {
            c._start.IncRef();
        }
        if ((c._flags & FlagHaveMountRef) != 0)
        {
            c._mount.IncRef();
        }
        c._nextStart = null;
        c._nextMount = null;
        return c;
    }

    /// <summary>Drops the references held by rp and returns it to the pool.</summary>
    public void Release(IContext ctx)
    {
        _deferred.Release(ctx);
        _root = default;
        DecRefStartAndMount(ctx);
        _mount = null!;
        _start = null!;
        ReleaseErrorState(ctx);
        _creds = null!;
        _vfs = null!;
        // Only parts[0.._maxPart] can hold iterators.
        Array.Clear(_parts, 0, _maxPart + 1);
        _maxPart = 0;
        _pit = default;
        _absSymlinkTarget = default;
        Put(this);
    }

    private void DecRefStartAndMount(IContext ctx)
    {
        if ((_flags & FlagHaveStartRef) != 0)
        {
            _start.DecRef(ctx);
        }
        if ((_flags & FlagHaveMountRef) != 0)
        {
            _mount.DecRef(ctx);
        }
    }

    private void ReleaseErrorState(IContext ctx)
    {
        if (_nextStart is not null)
        {
            _nextStart.DecRef(ctx);
            _nextStart = null;
        }
        if (_nextMount is not null)
        {
            _nextMount.DecRef(ctx);
            _nextMount = null;
        }
    }

    // CheckDotDotRace reports whether no mount or rename could have raced
    // with scoped resolution since it began.
    private bool CheckDotDotRace()
    {
        if (!_vfs.Mounts.Seq.ReadOk(_mountSeq))
        {
            return false;
        }
        if ((_renameState & ((1UL << 32) - 1)) != 0)
        {
            return false;
        }
        return Volatile.Read(ref _vfs.RenameStateField) == _renameState;
    }

    /// <summary>References that the filesystem drops after releasing its locks.</summary>
    public DeferredDecRefs DeferredDecRefs() => _deferred;

    /// <summary>The VirtualFilesystem.</summary>
    public VirtualFilesystem VirtualFilesystem() => _vfs;

    /// <summary>The credentials of the traversal.</summary>
    public Credentials Credentials() => _creds;

    /// <summary>The Mount on which resolution currently occurs.</summary>
    public Mount Mount() => _mount;

    /// <summary>The starting Dentry of the current filesystem traversal.</summary>
    public Dentry Start() => _start;

    /// <summary>Sets STATX_ATTR_MOUNT_ROOT in stat if d is the mount root.</summary>
    public void AddMountRootAttr(Dentry d, ref Statx stat)
    {
        if (ReferenceEquals(d, _mount.RootDentry))
        {
            stat.Attributes |= Linux.STATX_ATTR_MOUNT_ROOT;
        }
        stat.AttributesMask |= Linux.STATX_ATTR_MOUNT_ROOT;
    }

    /// <summary>Reports whether all path components have been consumed.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Done() => !_pit.Ok();

    /// <summary>Reports whether exactly one component remains.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool Final() => _curPart == 0 && !_pit.NextOk();

    /// <summary>The current path component. Valid until the next call that consumes components.</summary>
    public ReadOnlySpan<byte> Component
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _pit.Component;
    }

    /// <summary>Advances to the next path component.</summary>
    public void Advance()
    {
        PathIt next = _pit.Next();
        if (next.Ok() || _curPart == 0)
        {
            _pit = next;
        }
        else
        {
            _curPart--;
            _pit = _parts[_curPart];
        }
    }

    /// <summary>Calls emit with each remaining component, optionally skipping the last, until emit returns false.</summary>
    public void GetComponents(bool excludeLast, Func<ByteString, bool> emit)
    {
        PathIt cur = _pit;
        byte curPart = _curPart;
        while (cur.Ok())
        {
            if (excludeLast && curPart == 0 && !cur.NextOk())
            {
                break;
            }
            if (!emit(new ByteString(cur.Component)))
            {
                break;
            }
            cur = cur.Next();
            if (!cur.Ok() && curPart > 0)
            {
                curPart--;
                cur = _parts[curPart];
            }
        }
    }

    private Errno CheckRootInternal(IContext ctx, Dentry d, out bool isRoot)
    {
        isRoot = false;
        bool beneath = (_flags & FlagBeneath) != 0;
        if (ReferenceEquals(d, _root.DentryOrNull) && ReferenceEquals(_mount, _root.MountOrNull))
        {
            if (beneath)
            {
                return Errno.EXDEV;
            }
            isRoot = true;
            return Errno.NOERRNO;
        }
        if (ReferenceEquals(d, _mount.RootDentry))
        {
            VirtualDentry vd = _vfs.GetMountpointAt(ctx, _mount, _root, null);
            if (vd.Ok())
            {
                if ((_flags & FlagNoXDev) != 0)
                {
                    vd.DecRef(ctx);
                    return Errno.EXDEV;
                }
                _nextMount = vd.Mount;
                _nextStart = vd.Dentry;
                return Vfs.ErrResolveMountRootOrJump;
            }
            if (beneath)
            {
                return Errno.EXDEV;
            }
            isRoot = true;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Handles ".." at d. Returns isRoot true if d is the VFS root (so ".."
    /// stays put), or an error that the VFS handles by restarting resolution
    /// at the mount point when d is a mount root.
    /// </summary>
    public Errno CheckRoot(IContext ctx, Dentry d, out bool isRoot)
    {
        Errno err = CheckRootInternal(ctx, d, out isRoot);
        if (Scoped() && (err == Errno.NOERRNO || CanHandleError(err)) && !CheckDotDotRace())
        {
            err = Errno.EAGAIN;
        }
        return err;
    }

    private Errno CheckMountInternal(IContext ctx, Dentry d)
    {
        if (!d.IsMounted())
        {
            return Errno.NOERRNO;
        }
        Mount? mnt = _vfs.GetMountAt(ctx, _mount, d);
        if (mnt is not null)
        {
            if ((_flags & FlagNoXDev) != 0)
            {
                mnt.DecRef(ctx);
                return Errno.EXDEV;
            }
            _nextMount = mnt;
            return Vfs.ErrResolveMountPoint;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Returns an error that the VFS handles by switching to the mount at d,
    /// if d is a mount point. Call it before advancing onto d.
    /// </summary>
    public Errno CheckMount(IContext ctx, Dentry d)
    {
        Errno err = CheckMountInternal(ctx, d);
        if (Scoped() && Component.SequenceEqual(".."u8) && (err == Errno.NOERRNO || CanHandleError(err)) && !CheckDotDotRace())
        {
            return Errno.EAGAIN;
        }
        return err;
    }

    /// <summary>Reports whether a symlink at the current component should be followed.</summary>
    public bool ShouldFollowSymlink() => (_flags & FlagFollowFinalSymlink) != 0 || !Final();

    /// <summary>
    /// Follows a symlink with the given target. Returns followed true if the
    /// symlink was followed; the error may ask the VFS to restart resolution
    /// at the root for an absolute target.
    /// </summary>
    public Errno HandleSymlink(ReadOnlySpan<byte> target, out bool followed)
    {
        followed = false;
        if (_symlinks >= Linux.MaxSymlinkTraversals || (_flags & FlagNoSymlinks) != 0)
        {
            return Errno.ELOOP;
        }
        if (target.IsEmpty)
        {
            return Errno.ENOENT;
        }
        _symlinks++;
        int off = ArenaAppend(target, out byte[] buf);
        ParsedPath targetPath = ParsedPath.Parse(buf, off, off + target.Length);
        followed = true;
        if (targetPath.Absolute)
        {
            if ((_flags & FlagBeneath) != 0)
            {
                return Errno.EXDEV;
            }
            if ((_flags & FlagNoXDev) != 0 && !ReferenceEquals(_mount, _root.MountOrNull))
            {
                return Errno.EXDEV;
            }
            _absSymlinkTarget = targetPath;
            return Vfs.ErrResolveAbsSymlink;
        }
        Advance();
        RelpathPrepend(targetPath);
        return Errno.NOERRNO;
    }

    private void RelpathPrepend(ParsedPath path)
    {
        if (_pit.Ok())
        {
            _parts[_curPart] = _pit;
            _pit = path.Begin;
            _curPart++;
            if (_curPart > _maxPart)
            {
                _maxPart = _curPart;
            }
        }
        else
        {
            _pit = path.Begin;
            if (path.Dir)
            {
                _mustBeDir = true;
            }
        }
    }

    /// <summary>Continues resolution at target, as for a magic link. Takes a reference on target.</summary>
    public Errno HandleJump(VirtualDentry target, out bool followed)
    {
        followed = false;
        if (_symlinks >= Linux.MaxSymlinkTraversals)
        {
            return Errno.ELOOP;
        }
        if ((_flags & FlagNoMagicLinks) != 0 || (_flags & FlagNoSymlinks) != 0)
        {
            return Errno.ELOOP;
        }
        if ((_flags & FlagNoXDev) != 0 && !ReferenceEquals(target.Mount, _mount))
        {
            return Errno.EXDEV;
        }
        if (Scoped())
        {
            return Errno.EXDEV;
        }
        _symlinks++;
        Advance();
        target.IncRef();
        _nextMount = target.Mount;
        _nextStart = target.Dentry;
        followed = true;
        return Vfs.ErrResolveMountRootOrJump;
    }

    internal bool HandleError(IContext ctx, Errno err)
    {
        switch (err)
        {
            case Vfs.ErrResolveMountRootOrJump:
                DecRefStartAndMount(ctx);
                _mount = _nextMount!;
                _start = _nextStart!;
                _flags |= FlagHaveMountRef | FlagHaveStartRef;
                _nextMount = null;
                _nextStart = null;
                return true;
            case Vfs.ErrResolveMountPoint:
                DecRefStartAndMount(ctx);
                _mount = _nextMount!;
                _start = _nextMount!.RootDentry!;
                _flags = (ushort)((_flags & ~FlagHaveStartRef) | FlagHaveMountRef);
                _nextMount = null;
                Advance();
                ReleaseErrorState(ctx);
                return true;
            case Vfs.ErrResolveAbsSymlink:
                DecRefStartAndMount(ctx);
                _mount = _root.Mount;
                _start = _root.Dentry;
                _flags &= unchecked((ushort)~(FlagHaveMountRef | FlagHaveStartRef));
                Advance();
                if (_absSymlinkTarget.HasComponents())
                {
                    RelpathPrepend(_absSymlinkTarget);
                }
                ReleaseErrorState(ctx);
                return true;
            default:
                return false;
        }
    }

    internal static bool CanHandleError(Errno err) =>
        err is Vfs.ErrResolveMountRootOrJump or Vfs.ErrResolveMountPoint or Vfs.ErrResolveAbsSymlink;

    /// <summary>Reports whether the final file must be a directory.</summary>
    public bool MustBeDir() => _mustBeDir;

    internal void SetMustBeDir() => _mustBeDir = true;

    internal Errno FinalizeScoped(IContext ctx, VirtualDentry resolvedVD)
    {
        if (Scoped())
        {
            _vfs.LockMounts();
            bool ok = _vfs.IsPathReachable(ctx, _root, resolvedVD);
            _vfs.UnlockMounts(ctx);
            if (!ok)
            {
                return Errno.EXDEV;
            }
        }
        return Errno.NOERRNO;
    }

    // Mount promise support (mount_promise.go).
    internal VirtualDentry StartVD => new(_mount, _start);

    internal void SetMountForPromise(Mount newMnt)
    {
        _mount = newMnt;
        _start = newMnt.RootDentry!;
        _flags = (ushort)((_flags & ~FlagHaveStartRef) | FlagHaveMountRef);
    }

    // Landlock gate (landlock_gate.go). Landlock domains are not ported:
    // credentials carry a domain only if it implements ILandlockFsDomain.
    internal Errno CheckLandlockGate(LandlockOps op, ulong accessFS)
    {
        if (_creds.LandlockDomain is not ILandlockFsDomain dom || (dom.HandledAccessFS() & accessFS) == 0 || _mount.IsInternal())
        {
            return Errno.NOERRNO;
        }
        if (_mount.Fs.Impl() is ILandlockCheckingFilesystemImpl c && (c.LandlockCheckedOps() & op) != 0)
        {
            return Errno.NOERRNO;
        }
        return Errno.EACCES;
    }
}
