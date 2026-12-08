// Port of pkg/sentry/syscalls/linux/sys_file.go and sys_file_xplat.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Tmpfs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Kernel.Fasync;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using FspathPath = Gvx.Fspath.Path;
using KTask = Gvx.Sentry.Kernel.Task;
using LimitsPkg = Gvx.Sentry.Limits.Limits;
using LockType = Gvx.Sentry.Fsimpl.LockType;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>mknod(2).</summary>
    public static Errno Mknod(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, MknodAt(t, AT_FDCWD, args[0].Pointer(), new FileMode((ushort)args[1].ModeT()), args[2].Uint()));

    /// <summary>mknodat(2).</summary>
    public static Errno Mknodat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, MknodAt(t, args[0].Int(), args[1].Pointer(), new FileMode((ushort)args[2].ModeT()), args[3].Uint()));

    private static Errno MknodAt(KTask t, int dirfd, Addr addr, FileMode mode, uint dev)
    {
        var err = CopyInPath(t, addr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            ushort m = mode.Value;
            ushort ft = (ushort)(m & S_IFMT);
            if (ft == 0)
            {
                m |= (ushort)ModeRegular;
            }
            else if (ft == ModeCharacterDevice || ft == ModeBlockDevice)
            {
                bool isWhiteout = ft == ModeCharacterDevice && dev == WHITEOUT_DEV;
                if (!isWhiteout && !t.HasRootCapability(new Capability(CAP_MKNOD)))
                {
                    return Errno.EPERM;
                }
            }
            var (major, minor) = DecodeDeviceID(dev);
            var opts = new MknodOptions
            {
                Mode = new FileMode((ushort)(m & ~t.FSContext().Umask())),
                DevMajor = major,
                DevMinor = minor,
            };
            return t.Kernel().VFS().MknodAt(t, t.Credentials(), ref tpop.Pop, opts);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>open(2).</summary>
    public static Errno Open(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        OpenAtImpl(t, AT_FDCWD, args[0].Pointer(), args[1].Uint(), args[2].ModeT(), 0, out rval, out ctrl);

    /// <summary>openat(2).</summary>
    public static Errno Openat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        OpenAtImpl(t, args[0].Int(), args[1].Pointer(), args[2].Uint(), args[3].ModeT(), 0, out rval, out ctrl);

    /// <summary>openat2(2).</summary>
    public static Errno Openat2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int dirfd = args[0].Int();
        var err = CopyInOpenHow(t, args[2].Pointer(), args[3].SizeT(), out var how);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong flags = how.Flags;
        ulong mode = how.Mode;
        ulong resolveFlags = how.Resolve;
        if ((resolveFlags & ~(ulong)(RESOLVE_BENEATH | RESOLVE_IN_ROOT | RESOLVE_CACHED | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((resolveFlags & RESOLVE_BENEATH) != 0 && (resolveFlags & RESOLVE_IN_ROOT) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(ulong)ValidOpenFlags) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & (ulong)(O_DIRECTORY | O_CREAT)) == (ulong)(O_DIRECTORY | O_CREAT))
        {
            return Errno.EINVAL;
        }
        if ((flags & (ulong)O_PATH) == (ulong)O_PATH && (flags & ~(ulong)ValidOPathFlags) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & (ulong)(O_CREAT | O_TMPFILE)) == 0 && mode != 0)
        {
            return Errno.EINVAL;
        }
        if ((mode & ~0xfffUL) != 0)
        {
            return Errno.EINVAL;
        }
        if ((resolveFlags & RESOLVE_CACHED) != 0 && (flags & (ulong)(O_TRUNC | O_CREAT | O_TMPFILE)) != 0)
        {
            return Errno.EAGAIN;
        }
        return OpenAtImpl(t, dirfd, args[1].Pointer(), (uint)flags, mode, resolveFlags, out rval, out ctrl);
    }

    private static Errno CopyInOpenHow(KTask t, Addr addr, ulong size, out OpenHow how)
    {
        how = default;
        if (size < OPEN_HOW_SIZE_VER0)
        {
            return Errno.EINVAL;
        }
        if (size > HostArch.PageSize)
        {
            return Errno.E2BIG;
        }
        var err = t.CopyInN(addr, (int)Math.Min(size, (ulong)OPEN_HOW_SIZE_LATEST), ref how, out _);
        if (err != Errno.NOERRNO)
        {
            how = default;
            return err;
        }
        if (size > OPEN_HOW_SIZE_LATEST)
        {
            var buf = new byte[size - OPEN_HOW_SIZE_LATEST];
            err = t.CopyInBytes(addr + OPEN_HOW_SIZE_LATEST, buf, out _);
            if (err != Errno.NOERRNO)
            {
                how = default;
                return err;
            }
            foreach (byte b in buf)
            {
                if (b != 0)
                {
                    how = default;
                    return Errno.E2BIG;
                }
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>creat(2).</summary>
    public static Errno Creat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        OpenAtImpl(t, AT_FDCWD, args[0].Pointer(), (uint)(O_WRONLY | O_CREAT | O_TRUNC), args[1].ModeT(), 0, out rval, out ctrl);

    // Go: openat.
    private static Errno OpenAtImpl(KTask t, int dirfd, Addr pathAddr, uint flags, ulong mode, ulong resolveFlags, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, (flags & O_NOFOLLOW) == 0, resolveFlags, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        FileDescription? file;
        try
        {
            var opts = new OpenOptions
            {
                Flags = flags | (uint)O_LARGEFILE,
                Mode = new FileMode((ushort)(mode & (0x1ff | S_ISUID | S_ISGID | S_ISVTX) & ~(ulong)t.FSContext().Umask())),
            };
            err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref tpop.Pop, ref opts, out file);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        finally
        {
            tpop.Release(t);
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags((flags & O_CLOEXEC) != 0), out int fd);
            rval = (ulong)(long)fd;
            return err;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    /// <summary>access(2).</summary>
    public static Errno Access(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, AccessAt(t, AT_FDCWD, args[0].Pointer(), args[1].Uint(), 0));

    /// <summary>faccessat(2).</summary>
    public static Errno Faccessat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, AccessAt(t, args[0].Int(), args[1].Pointer(), args[2].Uint(), 0));

    /// <summary>faccessat2(2).</summary>
    public static Errno Faccessat2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, AccessAt(t, args[0].Int(), args[1].Pointer(), args[2].Uint(), args[3].Int()));

    private static Errno AccessAt(KTask t, int dirfd, Addr pathAddr, uint mode, int flags)
    {
        const uint rOK = 4, wOK = 2, xOK = 1;
        if ((mode & ~(rOK | wOK | xOK)) != 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(AT_EACCESS | AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), ShouldAllowEmptyPath((flags & AT_EMPTY_PATH) != 0), (flags & AT_SYMLINK_NOFOLLOW) == 0, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var creds = t.Credentials();
            if ((flags & AT_EACCESS) == 0)
            {
                creds = creds.Fork();
                creds.FilesystemKUID = creds.RealKUID;
                creds.FilesystemKGID = creds.RealKGID;
                if (!creds.NoSetUIDFixup)
                {
                    creds.EffectiveCaps = creds.RealKUID.In(creds.UserNamespace) == AuthPkg.RootUID ? creds.PermittedCaps : default;
                }
            }
            return t.Kernel().VFS().AccessAt(t, creds, (AccessTypes)mode, ref tpop.Pop);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>ioctl(2).</summary>
    public static Errno Ioctl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int fd = args[0].Int();
        var file = t.GetFile(fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if ((file.StatusFlags() & O_PATH) != 0)
            {
                return Errno.EBADF;
            }
            switch ((uint)args[1].Int())
            {
                case FIONCLEX:
                    t.FDTable()!.SetFlags(t, fd, new FDFlags(false));
                    return Errno.NOERRNO;
                case FIOCLEX:
                    t.FDTable()!.SetFlags(t, fd, new FDFlags(true));
                    return Errno.NOERRNO;
                case FIONBIO:
                case FIOASYNC:
                    {
                        var err = t.CopyIn(args[2].Pointer(), out int set);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        uint bit = (uint)args[1].Int() == FIONBIO ? (uint)O_NONBLOCK : (uint)O_ASYNC;
                        uint flags = file.StatusFlags();
                        flags = set != 0 ? flags | bit : flags & ~bit;
                        return file.SetStatusFlags(t, t.Credentials(), flags);
                    }
                case FIOGETOWN:
                case SIOCGPGRP:
                    {
                        int who = 0;
                        if (GetAsyncOwner(t, file, out var owner))
                        {
                            who = owner.Type == F_OWNER_PGRP ? -owner.PID : owner.PID;
                        }
                        return t.CopyOut(args[2].Pointer(), who);
                    }
                case FIOSETOWN:
                case SIOCSPGRP:
                    {
                        var err = t.CopyIn(args[2].Pointer(), out int who);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        int ownerType = F_OWNER_PID;
                        if (who < 0)
                        {
                            if (who - 1 > who)
                            {
                                return Errno.EINVAL;
                            }
                            ownerType = F_OWNER_PGRP;
                            who = -who;
                        }
                        return SetAsyncOwner(t, fd, file, ownerType, who);
                    }
            }
            return file.Ioctl(t, t.MemoryManager()!, sysno, args, out rval);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>getcwd(2).</summary>
    public static Errno Getcwd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong size = args[1].SizeT();
        var root = t.FSContext().RootDirectory();
        var wd = t.FSContext().WorkingDirectory();
        var err = t.Kernel().VFS().PathnameForGetcwd(t, root, wd, out var s);
        root.DecRef(t);
        wd.DecRef(t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((ulong)s.Length >= size)
        {
            return Errno.ERANGE;
        }
        var buf = t.CopyScratchBuffer(s.Length + 1);
        s.Span.CopyTo(buf);
        buf[^1] = 0;
        err = t.CopyOutBytes(args[0].Pointer(), buf, out int n);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        rval = (ulong)n;
        return Errno.NOERRNO;
    }

    /// <summary>chdir(2).</summary>
    public static Errno Chdir(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, true, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetDirFromPop(t, ref tpop, root: false);
    }

    /// <summary>fchdir(2).</summary>
    public static Errno Fchdir(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = GetTaskPathOperation(t, args[0].Int(), default, EmptyPath.Allow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetDirFromPop(t, ref tpop, root: false);
    }

    // The common tail of chdir, fchdir, and chroot. Releases tpop.
    private static Errno SetDirFromPop(KTask t, ref TaskPathOperation tpop, bool root)
    {
        try
        {
            var err = t.Kernel().VFS().GetDentryAt(t, t.Credentials(), ref tpop.Pop, new GetDentryOptions { CheckSearchable = true }, out var vd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (root)
            {
                t.FSContext().SetRootDirectory(t, vd);
            }
            else
            {
                t.FSContext().SetWorkingDirectory(t, vd);
            }
            vd.DecRef(t);
            return Errno.NOERRNO;
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>chroot(2).</summary>
    public static Errno Chroot(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.HasSelfCapability(new Capability(CAP_SYS_CHROOT)))
        {
            return Errno.EPERM;
        }
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, true, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetDirFromPop(t, ref tpop, root: true);
    }

    // Go: Task.LandlockDomain().CheckMountChange(). Landlock domains are not
    // ported, so only a domain set on the credentials refuses.
    private static Errno CheckMountChange(KTask t) => t.Credentials().LandlockDomain is not null ? Errno.EPERM : Errno.NOERRNO;

    /// <summary>pivot_root(2).</summary>
    public static Errno PivotRoot(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var err = CheckMountChange(t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CopyInPath(t, args[0].Pointer(), out var newRootBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(newRootBytes), EmptyPath.Disallow, true, 0, out var newRootTpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInPath(t, args[1].Pointer(), out var putOldBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(putOldBytes), EmptyPath.Disallow, true, 0, out var putOldTpop);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = t.Kernel().VFS().PivotRoot(t, t.Credentials(), ref newRootTpop.Pop, ref putOldTpop.Pop, out var newRoot, out var oldRoot);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                t.Kernel().ReplaceFSContextRoots(t, oldRoot, newRoot);
                oldRoot.DecRef(t);
                newRoot.DecRef(t);
                return Errno.NOERRNO;
            }
            finally
            {
                putOldTpop.Release(t);
            }
        }
        finally
        {
            newRootTpop.Release(t);
        }
    }

    /// <summary>close(2).</summary>
    public static Errno Close(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.FDTable()!.Remove(t, args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = file.OnClose(t);
            return HandleIOError(t, false, err, Errno.EINTR, "close", file);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>close_range(2).</summary>
    public static Errno CloseRange(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        uint first = args[0].Uint();
        uint last = args[1].Uint();
        uint flags = args[2].Uint();
        if (first > last)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(uint)(CLOSE_RANGE_CLOEXEC | CLOSE_RANGE_UNSHARE)) != 0)
        {
            return Errno.EINVAL;
        }
        if (last > (uint)KernelConsts.MaxFdLimit)
        {
            last = (uint)KernelConsts.MaxFdLimit;
        }
        uint cloexec = flags & (uint)CLOSE_RANGE_CLOEXEC;
        uint unshare = flags & (uint)CLOSE_RANGE_UNSHARE;
        if (unshare != 0)
        {
            if (cloexec == 0 && (int)last >= t.FDTable()!.GetLastFd())
            {
                t.UnshareFdTable((int)first);
            }
            else
            {
                t.UnshareFdTable(KernelConsts.MaxFdLimit);
            }
        }
        if (cloexec != 0)
        {
            t.FDTable()!.SetFlagsForRange(t.AsyncContext(), (int)first, (int)last, new FDFlags(true));
            return Errno.NOERRNO;
        }
        var fdTable = t.FDTable()!;
        int next = (int)first;
        while (true)
        {
            int fd = fdTable.RemoveNextInRange(t, next, (int)last, out var file);
            if (file is null)
            {
                break;
            }
            next = fd + 1;
            _ = file.OnClose(t);
            file.DecRef(t);
        }
        return Errno.NOERRNO;
    }

    /// <summary>dup(2).</summary>
    public static Errno Dup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = t.NewFDFrom(0, file, default, out int newFD);
            if (err != Errno.NOERRNO)
            {
                return Errno.EMFILE;
            }
            rval = (ulong)(long)newFD;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>dup2(2).</summary>
    public static Errno Dup2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int oldfd = args[0].Int();
        int newfd = args[1].Int();
        if (oldfd == newfd)
        {
            ctrl = null;
            rval = 0;
            var file = t.GetFile(oldfd);
            if (file is null)
            {
                return Errno.EBADF;
            }
            file.DecRef(t);
            rval = (ulong)(long)newfd;
            return Errno.NOERRNO;
        }
        return Dup3Impl(t, oldfd, newfd, 0, out rval, out ctrl);
    }

    /// <summary>dup3(2).</summary>
    public static Errno Dup3(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int oldfd = args[0].Int();
        int newfd = args[1].Int();
        if (oldfd == newfd)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        return Dup3Impl(t, oldfd, newfd, args[2].Uint(), out rval, out ctrl);
    }

    private static Errno Dup3Impl(KTask t, int oldfd, int newfd, uint flags, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if ((flags & ~(uint)O_CLOEXEC) != 0)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(oldfd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = t.NewFDAt(newfd, file, new FDFlags((flags & O_CLOEXEC) != 0), out var df);
            if (err == Errno.EMFILE)
            {
                err = Errno.EBADF;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (df is not null)
            {
                _ = df.OnClose(t);
                df.DecRef(t);
            }
            rval = (ulong)(long)newfd;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>fcntl(2).</summary>
    public static Errno Fcntl(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int fd = args[0].Int();
        int cmd = args[1].Int();
        var file = t.FDTable()!.Get(fd, out var fdFlags);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if ((file.StatusFlags() & O_PATH) != 0)
            {
                switch (cmd)
                {
                    case F_DUPFD:
                    case F_DUPFD_CLOEXEC:
                    case F_GETFD:
                    case F_SETFD:
                    case F_GETFL:
                        break;
                    default:
                        return Errno.EBADF;
                }
            }
            switch (cmd)
            {
                case F_DUPFD:
                case F_DUPFD_CLOEXEC:
                    {
                        var err = t.NewFDFrom(args[2].Int(), file, new FDFlags(cmd == F_DUPFD_CLOEXEC), out int nfd);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        rval = (ulong)(long)nfd;
                        return Errno.NOERRNO;
                    }
                case F_GETFD:
                    rval = fdFlags.ToLinuxFDFlags();
                    return Errno.NOERRNO;
                case F_SETFD:
                    return t.FDTable()!.SetFlags(t, fd, new FDFlags((args[2].Uint() & FD_CLOEXEC) != 0));
                case F_GETFL:
                    rval = file.StatusFlags();
                    return Errno.NOERRNO;
                case F_SETFL:
                    return file.SetStatusFlags(t, t.Credentials(), args[2].Uint());
                case F_GETOWN:
                    {
                        if (!GetAsyncOwner(t, file, out var owner))
                        {
                            return Errno.NOERRNO;
                        }
                        rval = owner.Type == F_OWNER_PGRP ? (ulong)(long)-owner.PID : (ulong)(long)owner.PID;
                        return Errno.NOERRNO;
                    }
                case F_SETOWN:
                    {
                        int who = args[2].Int();
                        int ownerType = F_OWNER_PID;
                        if (who < 0)
                        {
                            if (who - 1 > who)
                            {
                                return Errno.EINVAL;
                            }
                            ownerType = F_OWNER_PGRP;
                            who = -who;
                        }
                        return SetAsyncOwner(t, fd, file, ownerType, who);
                    }
                case F_GETOWN_EX:
                    {
                        if (!GetAsyncOwner(t, file, out var owner))
                        {
                            return Errno.NOERRNO;
                        }
                        return t.CopyOut(args[2].Pointer(), owner);
                    }
                case F_SETOWN_EX:
                    {
                        var err = t.CopyIn(args[2].Pointer(), out FOwnerEx owner);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        return SetAsyncOwner(t, fd, file, owner.Type, owner.PID);
                    }
                case F_SETPIPE_SZ:
                    {
                        if (file.Impl() is not VFSPipeFD pipefile)
                        {
                            return Errno.EBADF;
                        }
                        var err = pipefile.SetPipeSize(args[2].Int(), out long n);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        rval = (ulong)n;
                        return Errno.NOERRNO;
                    }
                case F_GETPIPE_SZ:
                    {
                        if (file.Impl() is not VFSPipeFD pipefile)
                        {
                            return Errno.EBADF;
                        }
                        rval = (ulong)pipefile.PipeSize();
                        return Errno.NOERRNO;
                    }
                case F_GET_SEALS:
                    {
                        var err = TmpfsPkg.GetSeals(file, out uint val);
                        rval = val;
                        return err;
                    }
                case F_ADD_SEALS:
                    if (!file.IsWritable())
                    {
                        return Errno.EPERM;
                    }
                    return TmpfsPkg.AddSeals(file, args[2].Uint());
                case F_SETLK:
                    return PosixLock(t, args, file, false, false);
                case F_SETLKW:
                    return PosixLock(t, args, file, false, true);
                case F_GETLK:
                    return PosixTestLock(t, args, file, false);
                case F_OFD_SETLK:
                    return PosixLock(t, args, file, true, false);
                case F_OFD_SETLKW:
                    return PosixLock(t, args, file, true, true);
                case F_OFD_GETLK:
                    return PosixTestLock(t, args, file, true);
                case F_GETSIG:
                    {
                        if (file.AsyncHandler() is not FileAsync a)
                        {
                            return Errno.NOERRNO;
                        }
                        rval = (ulong)a.Signal().Value;
                        return Errno.NOERRNO;
                    }
                case F_SETSIG:
                    {
                        var err = file.SetAsyncHandler(Gvx.Sentry.Kernel.Fasync.Fasync.New(fd), out var a);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        return ((FileAsync)a!).SetSignal(new Signal(args[2].Int()));
                    }
                default:
                    return Errno.EINVAL;
            }
        }
        finally
        {
            file.DecRef(t);
        }
    }

    // Go: getAsyncOwner.
    private static bool GetAsyncOwner(KTask t, FileDescription fd, out FOwnerEx ownerEx)
    {
        ownerEx = default;
        if (fd.AsyncHandler() is not FileAsync a)
        {
            return false;
        }
        var (ot, otg, opg) = a.Owner();
        if (ot is not null)
        {
            ownerEx = new FOwnerEx { Type = F_OWNER_TID, PID = t.PIDNamespace().IDOfTask(ot).Value };
        }
        else if (otg is not null)
        {
            ownerEx = new FOwnerEx { Type = F_OWNER_PID, PID = t.PIDNamespace().IDOfThreadGroup(otg).Value };
        }
        else if (opg is not null)
        {
            ownerEx = new FOwnerEx { Type = F_OWNER_PGRP, PID = t.PIDNamespace().IDOfProcessGroup(opg).Value };
        }
        return true;
    }

    // Go: setAsyncOwner.
    private static Errno SetAsyncOwner(KTask t, int fd, FileDescription file, int ownerType, int pid)
    {
        switch (ownerType)
        {
            case F_OWNER_TID:
            case F_OWNER_PID:
            case F_OWNER_PGRP:
                break;
            default:
                return Errno.EINVAL;
        }
        var err = file.SetAsyncHandler(Gvx.Sentry.Kernel.Fasync.Fasync.New(fd), out var h);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var async = (FileAsync)h!;
        if (pid == 0)
        {
            async.ClearOwner();
            return Errno.NOERRNO;
        }
        switch (ownerType)
        {
            case F_OWNER_TID:
                {
                    var task = t.PIDNamespace().TaskWithID(pid);
                    if (task is null)
                    {
                        return Errno.ESRCH;
                    }
                    async.SetOwnerTask(t, task);
                    return Errno.NOERRNO;
                }
            case F_OWNER_PID:
                {
                    var tg = t.PIDNamespace().ThreadGroupWithID(pid);
                    if (tg is null)
                    {
                        return Errno.ESRCH;
                    }
                    async.SetOwnerThreadGroup(t, tg);
                    return Errno.NOERRNO;
                }
            default:
                {
                    var pg = t.PIDNamespace().ProcessGroupWithID(new ProcessGroupID(pid));
                    if (pg is null)
                    {
                        return Errno.ESRCH;
                    }
                    async.SetOwnerProcessGroup(t, pg);
                    return Errno.NOERRNO;
                }
        }
    }

    private static Errno PosixTestLock(KTask t, in SyscallArguments args, FileDescription file, bool ofd)
    {
        var flockAddr = args[2].Pointer();
        var err = t.CopyIn(flockAddr, out Flock flock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        LockType typ;
        switch (flock.Type)
        {
            case F_RDLCK:
                typ = LockType.ReadLock;
                break;
            case F_WRLCK:
                typ = LockType.WriteLock;
                break;
            default:
                return Errno.EINVAL;
        }
        err = file.ComputeLockRange(t, (ulong)flock.Start, (ulong)flock.Len, flock.Whence, out var r);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        object uid = t.FDTable()!;
        if (ofd)
        {
            if (flock.PID != 0)
            {
                return Errno.EINVAL;
            }
            uid = file;
        }
        err = file.TestPOSIX(t, uid, typ, r, out var newFlock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (newFlock.PID > 0)
        {
            newFlock.PID = TranslatePID(t.PIDNamespace().Root(), t.PIDNamespace(), newFlock.PID);
        }
        return t.CopyOut(flockAddr, newFlock);
    }

    private static int TranslatePID(PIDNamespace old, PIDNamespace @new, int pid)
    {
        var task = old.TaskWithID(pid);
        return task is null ? 0 : @new.IDOfTask(task).Value;
    }

    private static Errno PosixLock(KTask t, in SyscallArguments args, FileDescription file, bool ofd, bool block)
    {
        var err = t.CopyIn(args[2].Pointer(), out Flock flock);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (ofd && flock.PID != 0)
        {
            return Errno.EINVAL;
        }
        object uid = t.FDTable()!;
        int pid = t.TGIDInRoot().Value;
        if (ofd)
        {
            uid = file;
            pid = -1;
        }
        err = file.ComputeLockRange(t, (ulong)flock.Start, (ulong)flock.Len, flock.Whence, out var r);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        switch (flock.Type)
        {
            case F_RDLCK:
                if (!file.IsReadable())
                {
                    return Errno.EBADF;
                }
                return file.LockPOSIX(t, uid, pid, LockType.ReadLock, r, block);
            case F_WRLCK:
                if (!file.IsWritable())
                {
                    return Errno.EBADF;
                }
                return file.LockPOSIX(t, uid, pid, LockType.WriteLock, r, block);
            case F_UNLCK:
                return file.UnlockPOSIX(t, uid, r);
            default:
                return Errno.EINVAL;
        }
    }

    /// <summary>fadvise64(2).</summary>
    public static Errno Fadvise64(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long length = args[2].Int64();
        int advice = args[3].Int();
        if (length < 0)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if ((file.StatusFlags() & O_PATH) != 0)
            {
                return Errno.EBADF;
            }
            if (file.Impl() is VFSPipeFD)
            {
                return Errno.ESPIPE;
            }
            return advice switch
            {
                POSIX_FADV_NORMAL or POSIX_FADV_RANDOM or POSIX_FADV_SEQUENTIAL or POSIX_FADV_WILLNEED or POSIX_FADV_DONTNEED or POSIX_FADV_NOREUSE => Errno.NOERRNO,
                _ => Errno.EINVAL,
            };
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>mkdir(2).</summary>
    public static Errno Mkdir(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, MkdirAt(t, AT_FDCWD, args[0].Pointer(), args[1].ModeT()));

    /// <summary>mkdirat(2).</summary>
    public static Errno Mkdirat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, MkdirAt(t, args[0].Int(), args[1].Pointer(), args[2].ModeT()));

    private static Errno MkdirAt(KTask t, int dirfd, Addr addr, ulong mode)
    {
        var err = CopyInPath(t, addr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var opts = new MkdirOptions { Mode = new FileMode((ushort)(mode & (0x1ff | S_ISVTX) & ~(ulong)t.FSContext().Umask())) };
            return t.Kernel().VFS().MkdirAt(t, t.Credentials(), ref tpop.Pop, ref opts);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>rmdir(2).</summary>
    public static Errno Rmdir(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RmdirAt(t, AT_FDCWD, args[0].Pointer()));

    private static Errno RmdirAt(KTask t, int dirfd, Addr pathAddr)
    {
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return t.Kernel().VFS().RmdirAt(t, t.Credentials(), ref tpop.Pop);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>symlink(2).</summary>
    public static Errno Symlink(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SymlinkAt(t, args[0].Pointer(), AT_FDCWD, args[1].Pointer()));

    /// <summary>symlinkat(2).</summary>
    public static Errno Symlinkat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SymlinkAt(t, args[0].Pointer(), args[1].Int(), args[2].Pointer()));

    private static Errno SymlinkAt(KTask t, Addr targetAddr, int newdirfd, Addr linkpathAddr)
    {
        var err = t.CopyInString(targetAddr, PATH_MAX, out var target);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (target.Length == 0)
        {
            return Errno.ENOENT;
        }
        err = CopyInPath(t, linkpathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, newdirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return t.Kernel().VFS().SymlinkAt(t, t.Credentials(), ref tpop.Pop, target);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>link(2).</summary>
    public static Errno Link(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, LinkAt(t, AT_FDCWD, args[0].Pointer(), AT_FDCWD, args[1].Pointer(), 0));

    /// <summary>linkat(2).</summary>
    public static Errno Linkat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, LinkAt(t, args[0].Int(), args[1].Pointer(), args[2].Int(), args[3].Pointer(), args[4].Int()));

    private static Errno LinkAt(KTask t, int olddirfd, Addr oldpathAddr, int newdirfd, Addr newpathAddr, int flags)
    {
        if ((flags & ~(AT_EMPTY_PATH | AT_SYMLINK_FOLLOW)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, oldpathAddr, out var oldBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var emptyPathCheck = (flags & AT_EMPTY_PATH) != 0 ? EmptyPath.AllowWithCredsCheck : EmptyPath.Disallow;
        err = GetTaskPathOperation(t, olddirfd, FspathPath.Parse(oldBytes), emptyPathCheck, (flags & AT_SYMLINK_FOLLOW) != 0, 0, out var oldtpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInPath(t, newpathAddr, out var newBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetTaskPathOperation(t, newdirfd, FspathPath.Parse(newBytes), EmptyPath.Disallow, false, 0, out var newtpop);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return t.Kernel().VFS().LinkAt(t, t.Credentials(), ref oldtpop.Pop, ref newtpop.Pop);
            }
            finally
            {
                newtpop.Release(t);
            }
        }
        finally
        {
            oldtpop.Release(t);
        }
    }

    /// <summary>readlinkat(2).</summary>
    public static Errno Readlinkat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ReadlinkAt(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].SizeT(), out rval, out ctrl);

    /// <summary>readlink(2).</summary>
    public static Errno Readlink(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ReadlinkAt(t, AT_FDCWD, args[0].Pointer(), args[1].Pointer(), args[2].SizeT(), out rval, out ctrl);

    private static Errno ReadlinkAt(KTask t, int dirfd, Addr pathAddr, Addr bufAddr, ulong size, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if ((long)size <= 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Allow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.Kernel().VFS().ReadlinkAt(t, t.Credentials(), ref tpop.Pop, out var target);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var span = target.Span;
            if ((ulong)span.Length > size)
            {
                span = span[..(int)size];
            }
            err = t.CopyOutBytes(bufAddr, span, out int n);
            if (n == 0)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>unlink(2).</summary>
    public static Errno Unlink(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, UnlinkAt(t, AT_FDCWD, args[0].Pointer()));

    private static Errno UnlinkAt(KTask t, int dirfd, Addr pathAddr)
    {
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return t.Kernel().VFS().UnlinkAt(t, t.Credentials(), ref tpop.Pop);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>unlinkat(2).</summary>
    public static Errno Unlinkat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        int flags = args[2].Int();
        if ((flags & ~AT_REMOVEDIR) != 0)
        {
            return Fail(out rval, out ctrl, Errno.EINVAL);
        }
        if ((flags & AT_REMOVEDIR) != 0)
        {
            return Result(out rval, out ctrl, RmdirAt(t, args[0].Int(), args[1].Pointer()));
        }
        return Result(out rval, out ctrl, UnlinkAt(t, args[0].Int(), args[1].Pointer()));
    }

    // Go: setstatat.
    private static Errno SetStatAt(KTask t, int dirfd, FspathPath path, EmptyPath emptyPathCheck, bool followFinalSymlink, in SetStatOptions opts)
    {
        var root = t.FSContext().RootDirectory();
        var start = root;
        bool haveStart = false;
        try
        {
            if (!path.Absolute)
            {
                if (!path.HasComponents() && emptyPathCheck == EmptyPath.Disallow)
                {
                    return Errno.ENOENT;
                }
                if (dirfd == AT_FDCWD)
                {
                    start = t.FSContext().WorkingDirectory();
                    haveStart = true;
                }
                else
                {
                    var dirfile = t.GetFile(dirfd);
                    if (dirfile is null)
                    {
                        return Errno.EBADF;
                    }
                    if (!path.HasComponents() && (dirfile.StatusFlags() & O_PATH) == 0)
                    {
                        var e = dirfile.SetStat(t, opts);
                        dirfile.DecRef(t);
                        return e;
                    }
                    start = dirfile.VirtualDentry();
                    start.IncRef();
                    haveStart = true;
                    dirfile.DecRef(t);
                }
            }
            var pop = new PathOperation { Root = root, Start = start, Path = path, FollowFinalSymlink = followFinalSymlink };
            return t.Kernel().VFS().SetStatAt(t, t.Credentials(), ref pop, opts);
        }
        finally
        {
            if (haveStart)
            {
                start.DecRef(t);
            }
            root.DecRef(t);
        }
    }

    private static Errno HandleSetSizeError(KTask t, Errno err)
    {
        if (err == Errno.E2BIG)
        {
            t.SendSignal(Signals.SignalInfoNoInfo(new Signal(SIGXFSZ), t, t));
            return Errno.EFBIG;
        }
        return err;
    }

    /// <summary>truncate(2).</summary>
    public static Errno Truncate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long length = args[1].Int64();
        if (length < 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var opts = new SetStatOptions
        {
            Stat = new Statx { Mask = STATX_SIZE, Size = (ulong)length },
            NeedWritePerm = true,
            ClearPrivs = true,
        };
        err = SetStatAt(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, true, opts);
        return HandleSetSizeError(t, err);
    }

    /// <summary>ftruncate(2).</summary>
    public static Errno Ftruncate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long length = args[1].Int64();
        if (length < 0)
        {
            return Errno.EINVAL;
        }
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (!file.IsWritable())
            {
                return Errno.EINVAL;
            }
            var err = file.SetStat(t, new SetStatOptions
            {
                Stat = new Statx { Mask = STATX_SIZE, Size = (ulong)length },
                ClearPrivs = true,
            });
            return HandleSetSizeError(t, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>umask(2).</summary>
    public static Errno Umask(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Ok(out rval, out ctrl, t.FSContext().SwapUmask((uint)(args[0].ModeT() & 0x1ff)));

    /// <summary>chown(2).</summary>
    public static Errno Chown(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FchownAt(t, AT_FDCWD, args[0].Pointer(), args[1].Int(), args[2].Int(), 0));

    /// <summary>lchown(2).</summary>
    public static Errno Lchown(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FchownAt(t, AT_FDCWD, args[0].Pointer(), args[1].Int(), args[2].Int(), AT_SYMLINK_NOFOLLOW));

    /// <summary>fchownat(2).</summary>
    public static Errno Fchownat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FchownAt(t, args[0].Int(), args[1].Pointer(), args[2].Int(), args[3].Int(), args[4].Int()));

    private static Errno FchownAt(KTask t, int dirfd, Addr pathAddr, int owner, int group, int flags)
    {
        if ((flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var opts = default(SetStatOptions);
        err = PopulateSetStatOptionsForChown(t, owner, group, ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetStatAt(t, dirfd, FspathPath.Parse(pathBytes), ShouldAllowEmptyPath((flags & AT_EMPTY_PATH) != 0), (flags & AT_SYMLINK_NOFOLLOW) == 0, opts);
    }

    private static Errno PopulateSetStatOptionsForChown(KTask t, int owner, int group, ref SetStatOptions opts)
    {
        var userns = t.UserNamespace();
        if (owner != -1)
        {
            var kuid = userns.MapToKUID(new UID((uint)owner));
            if (!kuid.Ok())
            {
                return Errno.EINVAL;
            }
            opts.Stat.Mask |= STATX_UID;
            opts.Stat.UID = kuid.Value;
        }
        if (group != -1)
        {
            var kgid = userns.MapToKGID(new GID((uint)group));
            if (!kgid.Ok())
            {
                return Errno.EINVAL;
            }
            opts.Stat.Mask |= STATX_GID;
            opts.Stat.GID = kgid.Value;
        }
        opts.ClearPrivs = true;
        return Errno.NOERRNO;
    }

    /// <summary>fchown(2).</summary>
    public static Errno Fchown(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var opts = default(SetStatOptions);
            var err = PopulateSetStatOptionsForChown(t, args[1].Int(), args[2].Int(), ref opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return file.SetStat(t, opts);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private const ulong ChmodMask = 0x1ff | S_ISUID | S_ISGID | S_ISVTX;

    /// <summary>chmod(2).</summary>
    public static Errno Chmod(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FchmodAt(t, AT_FDCWD, args[0].Pointer(), args[1].ModeT()));

    /// <summary>fchmodat(2).</summary>
    public static Errno Fchmodat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FchmodAt(t, args[0].Int(), args[1].Pointer(), args[2].ModeT()));

    private static Errno FchmodAt(KTask t, int dirfd, Addr pathAddr, ulong mode)
    {
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetStatAt(t, dirfd, FspathPath.Parse(pathBytes), EmptyPath.Disallow, true, new SetStatOptions
        {
            Stat = new Statx { Mask = STATX_MODE, Mode = (ushort)(mode & ChmodMask) },
        });
    }

    /// <summary>fchmod(2).</summary>
    public static Errno Fchmod(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            return file.SetStat(t, new SetStatOptions
            {
                Stat = new Statx { Mask = STATX_MODE, Mode = (ushort)(args[1].ModeT() & ChmodMask) },
            });
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>utime(2).</summary>
    public static Errno Utime(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var timesAddr = args[1].Pointer();
        var opts = new SetStatOptions { Stat = new Statx { Mask = STATX_ATIME | STATX_MTIME } };
        if (timesAddr.Value == 0)
        {
            opts.Stat.Atime.Nsec = (uint)UTIME_NOW;
            opts.Stat.Mtime.Nsec = (uint)UTIME_NOW;
        }
        else
        {
            var err = t.CopyIn(timesAddr, out Abi.Utime times);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            opts.Stat.Atime.Sec = times.Actime;
            opts.Stat.Mtime.Sec = times.Modtime;
        }
        return Utimes(t, AT_FDCWD, args[0].Pointer(), EmptyPath.Disallow, true, opts);
    }

    /// <summary>utimes(2).</summary>
    public static Errno Utimes(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var opts = default(SetStatOptions);
        var err = PopulateSetStatOptionsForUtimes(t, args[1].Pointer(), ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Utimes(t, AT_FDCWD, args[0].Pointer(), EmptyPath.Disallow, true, opts);
    }

    /// <summary>futimesat(2).</summary>
    public static Errno Futimesat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var opts = default(SetStatOptions);
        var err = PopulateSetStatOptionsForUtimes(t, args[2].Pointer(), ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Utimes(t, args[0].Int(), args[1].Pointer(), EmptyPath.Disallow, true, opts);
    }

    private static Errno PopulateSetStatOptionsForUtimes(KTask t, Addr timesAddr, ref SetStatOptions opts)
    {
        if (timesAddr.Value == 0)
        {
            opts.Stat.Mask = STATX_ATIME | STATX_MTIME;
            opts.Stat.Atime.Nsec = (uint)UTIME_NOW;
            opts.Stat.Mtime.Nsec = (uint)UTIME_NOW;
            return Errno.NOERRNO;
        }
        Span<Timeval> times = stackalloc Timeval[2];
        var err = t.CopyInSpan(timesAddr, times, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (times[0].Usec < 0 || times[0].Usec > 999999 || times[1].Usec < 0 || times[1].Usec > 999999)
        {
            return Errno.EINVAL;
        }
        opts.Stat.Mask = STATX_ATIME | STATX_MTIME;
        opts.Stat.Atime = new StatxTimestamp { Sec = times[0].Sec, Nsec = (uint)(times[0].Usec * 1000) };
        opts.Stat.Mtime = new StatxTimestamp { Sec = times[1].Sec, Nsec = (uint)(times[1].Usec * 1000) };
        return Errno.NOERRNO;
    }

    /// <summary>utimensat(2).</summary>
    public static Errno Utimensat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[3].Int();
        var opts = default(SetStatOptions);
        var err = PopulateSetStatOptionsForUtimens(t, args[2].Pointer(), ref opts);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (opts.Stat.Mask == 0)
        {
            return Errno.NOERRNO;
        }
        if ((flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0)
        {
            return Errno.EINVAL;
        }
        return Utimes(t, args[0].Int(), args[1].Pointer(), ShouldAllowEmptyPath((flags & AT_EMPTY_PATH) != 0), (flags & AT_SYMLINK_NOFOLLOW) == 0, opts);
    }

    private static Errno PopulateSetStatOptionsForUtimens(KTask t, Addr timesAddr, ref SetStatOptions opts)
    {
        if (timesAddr.Value == 0)
        {
            opts.Stat.Mask = STATX_ATIME | STATX_MTIME;
            opts.Stat.Atime.Nsec = (uint)UTIME_NOW;
            opts.Stat.Mtime.Nsec = (uint)UTIME_NOW;
            return Errno.NOERRNO;
        }
        Span<Timespec> times = stackalloc Timespec[2];
        var err = t.CopyInSpan(timesAddr, times, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (times[0].Nsec != UTIME_OMIT)
        {
            if (times[0].Nsec != UTIME_NOW && (times[0].Nsec < 0 || times[0].Nsec > 999999999))
            {
                return Errno.EINVAL;
            }
            opts.Stat.Mask |= STATX_ATIME;
            opts.Stat.Atime = new StatxTimestamp { Sec = times[0].Sec, Nsec = (uint)times[0].Nsec };
        }
        if (times[1].Nsec != UTIME_OMIT)
        {
            if (times[1].Nsec != UTIME_NOW && (times[1].Nsec < 0 || times[1].Nsec > 999999999))
            {
                return Errno.EINVAL;
            }
            opts.Stat.Mask |= STATX_MTIME;
            opts.Stat.Mtime = new StatxTimestamp { Sec = times[1].Sec, Nsec = (uint)times[1].Nsec };
        }
        return Errno.NOERRNO;
    }

    // Go: utimes.
    private static Errno Utimes(KTask t, int dirfd, Addr pathAddr, EmptyPath emptyPathCheck, bool followFinalSymlink, in SetStatOptions opts)
    {
        if (dirfd != AT_FDCWD && pathAddr.Value == 0)
        {
            var file = t.GetFile(dirfd);
            if (file is null)
            {
                return Errno.EBADF;
            }
            try
            {
                return file.SetStat(t, opts);
            }
            finally
            {
                file.DecRef(t);
            }
        }
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return SetStatAt(t, dirfd, FspathPath.Parse(pathBytes), emptyPathCheck, followFinalSymlink, opts);
    }

    /// <summary>rename(2).</summary>
    public static Errno Rename(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RenameAt(t, AT_FDCWD, args[0].Pointer(), AT_FDCWD, args[1].Pointer(), 0));

    /// <summary>renameat(2).</summary>
    public static Errno Renameat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RenameAt(t, args[0].Int(), args[1].Pointer(), args[2].Int(), args[3].Pointer(), 0));

    /// <summary>renameat2(2).</summary>
    public static Errno Renameat2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RenameAt(t, args[0].Int(), args[1].Pointer(), args[2].Int(), args[3].Pointer(), args[4].Uint()));

    private static Errno RenameAt(KTask t, int olddirfd, Addr oldpathAddr, int newdirfd, Addr newpathAddr, uint flags)
    {
        var err = CopyInPath(t, oldpathAddr, out var oldBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, olddirfd, FspathPath.Parse(oldBytes), EmptyPath.Disallow, false, 0, out var oldtpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInPath(t, newpathAddr, out var newBytes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetTaskPathOperation(t, newdirfd, FspathPath.Parse(newBytes), EmptyPath.Disallow, false, 0, out var newtpop);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return t.Kernel().VFS().RenameAt(t, t.Credentials(), ref oldtpop.Pop, ref newtpop.Pop, new RenameOptions { Flags = flags });
            }
            finally
            {
                newtpop.Release(t);
            }
        }
        finally
        {
            oldtpop.Release(t);
        }
    }

    /// <summary>fallocate(2), the upstream form that table_xplat.go replaces.</summary>
    public static Errno Fallocate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong mode = args[1].Uint64();
        long offset = args[2].Int64();
        long length = args[3].Int64();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (!file.IsWritable())
            {
                return Errno.EBADF;
            }
            if (mode != 0)
            {
                return Errno.EOPNOTSUPP;
            }
            if (offset < 0 || length <= 0)
            {
                return Errno.EINVAL;
            }
            long size = offset + length;
            if (size < 0)
            {
                return Errno.EFBIG;
            }
            ulong limit = LimitsPkg.FromContext(t)!.Get(LimitType.FileSize).Cur;
            if ((ulong)size >= limit)
            {
                t.SendSignal(new SignalInfo { Signo = (int)SIGXFSZ, Code = (int)SI_USER });
                return Errno.EFBIG;
            }
            return file.Allocate(t, mode, (ulong)offset, (ulong)length);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>flock(2).</summary>
    public static Errno Flock(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int operation = args[1].Int();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            bool nonblocking = (operation & LOCK_NB) != 0;
            operation &= ~LOCK_NB;
            switch (operation)
            {
                case LOCK_EX:
                    return file.LockBSD(t, t.TGIDInRoot().Value, LockType.WriteLock, !nonblocking);
                case LOCK_SH:
                    return file.LockBSD(t, t.TGIDInRoot().Value, LockType.ReadLock, !nonblocking);
                case LOCK_UN:
                    return file.UnlockBSD(t);
                default:
                    return Errno.EINVAL;
            }
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private const string MemfdPrefix = "memfd:";
    private static readonly int s_memfdMaxNameLen = NAME_MAX - MemfdPrefix.Length;
    private const uint MemfdAllFlags = MFD_CLOEXEC | MFD_ALLOW_SEALING;

    /// <summary>memfd_create(2).</summary>
    public static Errno MemfdCreate(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        uint flags = args[1].Uint();
        if ((flags & ~MemfdAllFlags) != 0)
        {
            return Errno.EINVAL;
        }
        bool allowSeals = (flags & MFD_ALLOW_SEALING) != 0;
        bool cloExec = (flags & MFD_CLOEXEC) != 0;
        var err = t.CopyInString(args[0].Pointer(), s_memfdMaxNameLen, out var name);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = TmpfsPkg.NewMemfd(t, t.Credentials(), t.Kernel().ShmMount()!, allowSeals, MemfdPrefix + name.ToString(), out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags(cloExec), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)(long)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }
}
