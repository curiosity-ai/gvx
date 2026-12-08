// Port of pkg/sentry/syscalls/linux/sys_mmap.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Mm;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>brk(2).</summary>
    public static Errno Brk(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        t.MemoryManager()!.Brk(t, args[0].Pointer(), out var addr);
        return Ok(out rval, out ctrl, addr.Value);
    }

    private static AccessType ProtToAccessType(int prot) =>
        new((PROT_READ & prot) != 0, (PROT_WRITE & prot) != 0, (PROT_EXEC & prot) != 0);

    /// <summary>mmap(2).</summary>
    public static Errno Mmap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int prot = args[2].Int();
        int flags = args[3].Int();
        int fd = args[4].Int();
        bool fixedMap = (flags & MAP_FIXED) != 0;
        bool noReplace = (flags & MAP_FIXED_NOREPLACE) != 0;
        bool priv = (flags & MAP_PRIVATE) != 0;
        bool shared = (flags & MAP_SHARED) != 0;
        bool anon = (flags & MAP_ANONYMOUS) != 0;
        bool map32bit = (flags & MAP_32BIT) != 0;
        if (priv == shared)
        {
            return Errno.EINVAL;
        }
        var opts = new MMapOpts
        {
            Length = args[1].Uint64(),
            Offset = args[5].Uint64(),
            Addr = args[0].Pointer(),
            Fixed = fixedMap || noReplace,
            Unmap = fixedMap && !noReplace,
            NoReplace = noReplace,
            Map32Bit = map32bit,
            Private = priv,
            Perms = ProtToAccessType(prot),
            MaxPerms = AccessType.AnyAccess,
            GrowsDown = (MAP_GROWSDOWN & flags) != 0,
            Stack = (MAP_STACK & flags) != 0,
        };
        if ((MAP_POPULATE & flags) != 0)
        {
            opts.PlatformEffect = MMapPlatformEffect.PlatformEffectCommit;
        }
        if ((MAP_LOCKED & flags) != 0)
        {
            opts.MLockMode = MLockMode.MLockEager;
        }
        FileDescription? file = null;
        try
        {
            if (!anon)
            {
                file = t.GetFile(fd);
                if (file is null)
                {
                    return Errno.EBADF;
                }
                if (!file.IsReadable())
                {
                    return Errno.EACCES;
                }
                if (shared && !file.IsWritable())
                {
                    opts.MaxPerms = opts.MaxPerms with { Write = false };
                }
                if (shared && TmpfsPkg.GetSeals(file, out uint seals) == Errno.NOERRNO && (seals & F_SEAL_WRITE) != 0)
                {
                    if (opts.Perms.Write)
                    {
                        return Errno.EPERM;
                    }
                    opts.MaxPerms = opts.MaxPerms with { Write = false };
                }
                if ((file.Mount().MountFlags() & ST_NOEXEC) != 0)
                {
                    if (opts.Perms.Execute)
                    {
                        return Errno.EPERM;
                    }
                    opts.MaxPerms = opts.MaxPerms with { Execute = false };
                }
                var err = file.ConfigureMMap(t, opts);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else if (shared)
            {
                opts.Offset = 0;
                var err = TmpfsPkg.NewZeroFile(t, t.Credentials(), t.Kernel().ShmMount()!, opts.Length, out file);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = file!.ConfigureMMap(t, opts);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            else
            {
                opts.NameMut = NameMut.NameMutAnon;
            }
            if (opts.Perms.Execute && Seccheck.Seccheck.Global.Enabled(Seccheck.Point.Mmap))
            {
                var terr = TraceMmap(t, file);
                if (terr != Errno.NOERRNO)
                {
                    return terr;
                }
            }
            var e2 = t.MemoryManager()!.MMap(t, opts, out var rv);
            rval = rv.Value;
            return e2;
        }
        finally
        {
            opts.MappingIdentity?.DecRef(t);
            file?.DecRef(t);
        }
    }

    /// <summary>munmap(2).</summary>
    public static Errno Munmap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.MemoryManager()!.MUnmap(t, args[0].Pointer(), args[1].Uint64()));

    /// <summary>mremap(2).</summary>
    public static Errno Mremap(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong flags = args[3].Uint64();
        if ((flags & ~(ulong)(MREMAP_MAYMOVE | MREMAP_FIXED)) != 0)
        {
            return Errno.EINVAL;
        }
        bool mayMove = (flags & MREMAP_MAYMOVE) != 0;
        bool fixedMove = (flags & MREMAP_FIXED) != 0;
        MRemapMoveMode moveMode;
        if (!mayMove && !fixedMove)
        {
            moveMode = MRemapMoveMode.MRemapNoMove;
        }
        else if (mayMove && !fixedMove)
        {
            moveMode = MRemapMoveMode.MRemapMayMove;
        }
        else if (mayMove)
        {
            moveMode = MRemapMoveMode.MRemapMustMove;
        }
        else
        {
            return Errno.EINVAL;
        }
        var err = t.MemoryManager()!.MRemap(t, args[0].Pointer(), args[1].Uint64(), args[2].Uint64(), new MRemapOpts(moveMode, args[4].Pointer()), out var rv);
        rval = rv.Value;
        return err;
    }

    /// <summary>mprotect(2).</summary>
    public static Errno Mprotect(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int prot = args[2].Int();
        return Result(out rval, out ctrl, t.MemoryManager()!.MProtect(args[0].Pointer(), args[1].Uint64(), ProtToAccessType(prot), (PROT_GROWSDOWN & prot) != 0));
    }

    /// <summary>madvise(2).</summary>
    public static Errno Madvise(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = args[0].Pointer();
        ulong length = args[1].SizeT();
        var mm = t.MemoryManager()!;
        switch (args[2].Int())
        {
            case MADV_DONTNEED:
                return mm.Decommit(addr, length);
            case MADV_DOFORK:
                return mm.SetDontFork(addr, length, false);
            case MADV_DONTFORK:
                return mm.SetDontFork(addr, length, true);
            case MADV_DONTDUMP:
                return mm.SetDontDump(addr, length, true);
            case MADV_DODUMP:
                return mm.SetDontDump(addr, length, false);
            case MADV_HUGEPAGE:
            case MADV_NOHUGEPAGE:
            case MADV_MERGEABLE:
            case MADV_UNMERGEABLE:
            case MADV_NORMAL:
            case MADV_RANDOM:
            case MADV_SEQUENTIAL:
            case MADV_WILLNEED:
                return Errno.NOERRNO;
            case MADV_REMOVE:
                return Errno.ENOSYS;
            case MADV_HWPOISON:
                return Errno.EPERM;
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>mincore(2).</summary>
    public static Errno Mincore(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var addr = HostArch.UntaggedUserAddr(args[0].Pointer());
        ulong length = args[1].SizeT();
        if (addr != addr.RoundDown())
        {
            return Errno.EINVAL;
        }
        var la = new Addr(length).RoundUp(out bool ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        var ar = addr.ToRange(la.Value, out ok);
        if (!ok)
        {
            return Errno.ENOMEM;
        }
        ulong mapped = t.MemoryManager()!.VirtualMemorySizeRange(ar);
        if (mapped != la.Value)
        {
            return Errno.ENOMEM;
        }
        var resident = new byte[mapped >> HostArch.PageShift];
        resident.AsSpan().Fill(1);
        return t.CopyOutBytes(args[2].Pointer(), resident, out _);
    }

    /// <summary>msync(2).</summary>
    public static Errno Msync(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[2].Int();
        if ((flags & ~(MS_ASYNC | MS_SYNC | MS_INVALIDATE)) != 0)
        {
            return Errno.EINVAL;
        }
        bool sync = (flags & MS_SYNC) != 0;
        if (sync && (flags & MS_ASYNC) != 0)
        {
            return Errno.EINVAL;
        }
        return t.MemoryManager()!.MSync(t, args[0].Pointer(), args[1].SizeT(), new MSyncOpts(sync, (flags & MS_INVALIDATE) != 0));
    }

    /// <summary>mlock(2).</summary>
    public static Errno Mlock(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.MemoryManager()!.MLock(t, args[0].Pointer(), args[1].SizeT(), MLockMode.MLockEager));

    /// <summary>mlock2(2).</summary>
    public static Errno Mlock2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int flags = args[2].Int();
        if ((flags & ~MLOCK_ONFAULT) != 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        var mode = (flags & MLOCK_ONFAULT) != 0 ? MLockMode.MLockLazy : MLockMode.MLockEager;
        return Result(out rval, out ctrl, t.MemoryManager()!.MLock(t, args[0].Pointer(), args[1].SizeT(), mode));
    }

    /// <summary>munlock(2).</summary>
    public static Errno Munlock(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.MemoryManager()!.MLock(t, args[0].Pointer(), args[1].SizeT(), MLockMode.MLockNone));

    /// <summary>mlockall(2).</summary>
    public static Errno Mlockall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int flags = args[0].Int();
        if ((flags & ~(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)) != 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        var mode = (flags & MCL_ONFAULT) != 0 ? MLockMode.MLockLazy : MLockMode.MLockEager;
        return Result(out rval, out ctrl, t.MemoryManager()!.MLockAll(t, new MLockAllOpts((flags & MCL_CURRENT) != 0, (flags & MCL_FUTURE) != 0, mode)));
    }

    /// <summary>munlockall(2).</summary>
    public static Errno Munlockall(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.MemoryManager()!.MLockAll(t, new MLockAllOpts(true, true, MLockMode.MLockNone)));

    private readonly struct MmapVisitor(KTask t, Seccheck.FieldSet fields, Seccheck.Points.Proto.MmapInfo info) : Seccheck.ISinkVisitor
    {
        public GoError? Visit(Seccheck.ISink sink) => sink.Mmap(t, fields, info);
    }

    // Go: traceMmap. Returns the errno of the first sink that fails.
    private static Errno TraceMmap(KTask t, FileDescription? file)
    {
        var fields = Seccheck.Seccheck.Global.GetFieldSet(Seccheck.Point.Mmap);
        var info = new Seccheck.Points.Proto.MmapInfo();
        if (file is not null)
        {
            info.MappedPath = file.MappedName(t);
            // IsCopiedUp is true for any file on the upper layer, including
            // files created there.
            info.OverlayfsUpper = Fsimpl.Overlay.Overlay.IsCopiedUp(file.Dentry());
            info.OverlayfsLower = Fsimpl.Overlay.Overlay.IsOnLower(file.Dentry());
            var statOpts = new StatOptions { Mask = STATX_TYPE | STATX_MODE | STATX_UID | STATX_GID | STATX_INO | STATX_CTIME };
            if (file.Stat(t, statOpts, out var stat) == Errno.NOERRNO)
            {
                if ((stat.Mask & (STATX_TYPE | STATX_MODE)) == (STATX_TYPE | STATX_MODE))
                {
                    info.MappedMode = stat.Mode;
                }
                if ((stat.Mask & STATX_UID) != 0)
                {
                    info.MappedUid = stat.UID;
                }
                if ((stat.Mask & STATX_GID) != 0)
                {
                    info.MappedGid = stat.GID;
                }
                if ((stat.Mask & STATX_INO) != 0)
                {
                    info.MappedIno = stat.Ino;
                }
                if ((stat.Mask & STATX_CTIME) != 0)
                {
                    info.MappedCtime = new Seccheck.Points.Proto.Timespec { Sec = stat.Ctime.Sec, Nsec = stat.Ctime.Nsec };
                }
            }
        }
        if (t.MemoryManager()!.Executable() is { } exe)
        {
            if (exe == file)
            {
                info.IsInitialMmap = true;
            }
            else if (exe.Stat(t, new StatOptions { Mask = STATX_INO }, out var exeStat) == Errno.NOERRNO && info.MappedIno != 0 && exeStat.Ino == info.MappedIno)
            {
                info.IsInitialMmap = true;
            }
            exe.DecRef(t);
        }
        if (!fields.Context.Empty())
        {
            info.ContextData = new Seccheck.Points.Proto.ContextData();
            KTask.LoadSeccheckData(t, fields.Context, info.ContextData);
        }
        var v = new MmapVisitor(t, fields, info);
        var err = Seccheck.Seccheck.Global.SentToSinks(ref v);
        return err is null ? Errno.NOERRNO : KTask.SinkErrno(err);
    }
}
