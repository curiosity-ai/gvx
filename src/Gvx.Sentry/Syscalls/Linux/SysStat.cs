// Port of pkg/sentry/syscalls/linux/sys_stat.go, sys_stat_amd64.go, and
// sys_stat_arm64.go. Go converts to the struct stat of its build
// architecture; the port converts to the layout of the task's architecture,
// which is the same for every supported task.

using System.Numerics;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using ArchKind = Gvx.Sentry.Arch.Arch;
using FspathPath = Gvx.Fspath.Path;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>stat(2).</summary>
    public static Errno Stat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FstatAt(t, AT_FDCWD, args[0].Pointer(), args[1].Pointer(), 0));

    /// <summary>lstat(2).</summary>
    public static Errno Lstat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FstatAt(t, AT_FDCWD, args[0].Pointer(), args[1].Pointer(), AT_SYMLINK_NOFOLLOW));

    /// <summary>newfstatat(2).</summary>
    public static Errno Newfstatat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, FstatAt(t, args[0].Int(), args[1].Pointer(), args[2].Pointer(), args[3].Int()));

    // Resolves the start of a stat-like operation (the common part of fstatat
    // and statx). fileStat is set when the path is empty and dirfd names a file.
    private static Errno StatAtCommon(KTask t, int dirfd, Addr pathAddr, int flags, StatOptions opts, out Statx statx)
    {
        statx = default;
        var err = CopyInPath(t, pathAddr, out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var path = FspathPath.Parse(pathBytes);
        var root = t.FSContext().RootDirectory();
        var start = root;
        bool haveStart = false;
        try
        {
            if (!path.Absolute)
            {
                if (!path.HasComponents() && (flags & AT_EMPTY_PATH) == 0)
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
                    if (!path.HasComponents())
                    {
                        err = dirfile.Stat(t, opts, out statx);
                        dirfile.DecRef(t);
                        return err;
                    }
                    start = dirfile.VirtualDentry();
                    start.IncRef();
                    haveStart = true;
                    dirfile.DecRef(t);
                }
            }
            var pop = new PathOperation { Root = root, Start = start, Path = path, FollowFinalSymlink = (flags & AT_SYMLINK_NOFOLLOW) == 0 };
            return t.Kernel().VFS().StatAt(t, t.Credentials(), ref pop, opts, out statx);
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

    private static Errno FstatAt(KTask t, int dirfd, Addr pathAddr, Addr statAddr, int flags)
    {
        flags &= ~AT_NO_AUTOMOUNT;
        if ((flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = StatAtCommon(t, dirfd, pathAddr, flags, new StatOptions { Mask = STATX_BASIC_STATS }, out var statx);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return CopyOutUserStat(t, statAddr, statx);
    }

    private static Timespec TimespecFromStatxTimestamp(StatxTimestamp sxts) => new() { Sec = sxts.Sec, Nsec = sxts.Nsec };

    // Go: convertStatxToUserStat followed by Stat.CopyOut.
    private static Errno CopyOutUserStat(KTask t, Addr addr, in Statx statx)
    {
        var userns = t.UserNamespace();
        uint uid = new KUID(statx.UID).In(userns).OrOverflow().Value;
        uint gid = new KGID(statx.GID).In(userns).OrOverflow().Value;
        ulong dev = MakeDeviceID((ushort)statx.DevMajor, statx.DevMinor);
        ulong rdev = MakeDeviceID((ushort)statx.RdevMajor, statx.RdevMinor);
        if (t.Arch().Arch() == ArchKind.ARM64)
        {
            var s = new Abi.Arm64.Stat
            {
                Dev = dev,
                Ino = statx.Ino,
                Nlink = statx.Nlink,
                Mode = statx.Mode,
                UID = uid,
                GID = gid,
                Rdev = rdev,
                Size = (long)statx.Size,
                Blksize = (int)statx.Blksize,
                Blocks = (long)statx.Blocks,
                ATime = TimespecFromStatxTimestamp(statx.Atime),
                MTime = TimespecFromStatxTimestamp(statx.Mtime),
                CTime = TimespecFromStatxTimestamp(statx.Ctime),
            };
            return t.CopyOut(addr, s);
        }
        var st = new Abi.Amd64.Stat
        {
            Dev = dev,
            Ino = statx.Ino,
            Nlink = statx.Nlink,
            Mode = statx.Mode,
            UID = uid,
            GID = gid,
            Rdev = rdev,
            Size = (long)statx.Size,
            Blksize = statx.Blksize,
            Blocks = (long)statx.Blocks,
            ATime = TimespecFromStatxTimestamp(statx.Atime),
            MTime = TimespecFromStatxTimestamp(statx.Mtime),
            CTime = TimespecFromStatxTimestamp(statx.Ctime),
        };
        return t.CopyOut(addr, st);
    }

    /// <summary>fstat(2).</summary>
    public static Errno Fstat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            var err = file.Stat(t, new StatOptions { Mask = STATX_BASIC_STATS }, out var statx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return CopyOutUserStat(t, args[1].Pointer(), statx);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>statx(2).</summary>
    public static Errno Statx(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int dirfd = args[0].Int();
        int flags = args[2].Int();
        uint mask = args[3].Uint();
        flags &= ~AT_NO_AUTOMOUNT;
        if ((flags & ~(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | AT_STATX_SYNC_TYPE)) != 0)
        {
            return Errno.EINVAL;
        }
        uint syncType = (uint)(flags & AT_STATX_SYNC_TYPE);
        if (syncType != 0 && !BitOperations.IsPow2(syncType))
        {
            return Errno.EINVAL;
        }
        if ((mask & STATX__RESERVED) != 0)
        {
            return Errno.EINVAL;
        }
        var opts = new StatOptions { Mask = mask, Sync = syncType };
        var err = StatAtCommon(t, dirfd, args[1].Pointer(), flags, opts, out var statx);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        UserifyStatx(t, ref statx);
        return t.CopyOut(args[4].Pointer(), statx);
    }

    private static void UserifyStatx(KTask t, ref Statx statx)
    {
        var userns = t.UserNamespace();
        statx.UID = new KUID(statx.UID).In(userns).OrOverflow().Value;
        statx.GID = new KGID(statx.GID).In(userns).OrOverflow().Value;
    }

    /// <summary>statfs(2).</summary>
    public static Errno Statfs(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
        return StatFSCommon(t, ref tpop, args[1].Pointer());
    }

    /// <summary>fstatfs(2).</summary>
    public static Errno Fstatfs(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var err = GetTaskPathOperation(t, args[0].Int(), default, EmptyPath.Allow, false, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return StatFSCommon(t, ref tpop, args[1].Pointer());
    }

    private static Errno StatFSCommon(KTask t, ref TaskPathOperation tpop, Addr bufAddr)
    {
        try
        {
            var err = t.Kernel().VFS().StatFSAt(t, t.Credentials(), ref tpop.Pop, out var statfs);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return t.CopyOut(bufAddr, statfs);
        }
        finally
        {
            tpop.Release(t);
        }
    }
}
