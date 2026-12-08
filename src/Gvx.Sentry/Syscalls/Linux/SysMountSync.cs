// Port of pkg/sentry/syscalls/linux/sys_mount.go and sys_sync.go. The VFS
// takes mount sources, types, and data as strings; they are decoded as UTF-8.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using FspathPath = Gvx.Fspath.Path;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>mount(2).</summary>
    public static Errno Mount(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var sourceAddr = args[0].Pointer();
        var typeAddr = args[2].Pointer();
        ulong flags = args[3].Uint64();
        var dataAddr = args[4].Pointer();
        var creds = t.Credentials();
        if (!creds.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var err = CheckMountChange(t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((flags & MS_MGC_MSK) == MS_MGC_VAL)
        {
            flags &= ~(ulong)MS_MGC_MSK;
        }
        const ulong unsupported = MS_UNBINDABLE | MS_NODIRATIME;
        if ((flags & unsupported) != 0)
        {
            return Errno.EINVAL;
        }
        err = CopyInPath(t, args[1].Pointer(), out var targetBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(targetBytes), EmptyPath.Disallow, true, 0, out var target);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var opts = default(MountOptions);
            if ((flags & (MS_NOATIME | MS_STRICTATIME)) == MS_NOATIME)
            {
                opts.Flags.NoATime = true;
            }
            if ((flags & MS_NOEXEC) == MS_NOEXEC)
            {
                opts.Flags.NoExec = true;
            }
            if ((flags & MS_NODEV) == MS_NODEV)
            {
                opts.Flags.NoDev = true;
            }
            if ((flags & MS_NOSUID) == MS_NOSUID)
            {
                opts.Flags.NoSUID = true;
            }
            if ((flags & MS_RDONLY) == MS_RDONLY)
            {
                opts.ReadOnly = true;
            }
            string data = "";
            if (dataAddr.Value != 0)
            {
                err = t.CopyInString(dataAddr, (int)HostArch.PageSize, out var d);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                data = d.ToString();
            }
            opts.GetFilesystemOptions.Data = data;
            if ((flags & MS_REMOUNT) != 0)
            {
                return t.Kernel().VFS().RemountAt(t, creds, ref target.Pop, opts);
            }
            if ((flags & MS_BIND) != 0)
            {
                err = CopyInPath(t, sourceAddr, out var sourceBytes);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(sourceBytes), EmptyPath.Disallow, true, 0, out var sourceTpop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    return t.Kernel().VFS().BindAt(t, creds, ref sourceTpop.Pop, ref target.Pop, (flags & MS_REC) != 0);
                }
                finally
                {
                    sourceTpop.Release(t);
                }
            }
            if ((flags & (MS_SHARED | MS_PRIVATE | MS_SLAVE | MS_UNBINDABLE)) != 0)
            {
                return t.Kernel().VFS().SetMountPropagationAt(t, creds, ref target.Pop, (uint)flags);
            }
            if ((flags & MS_MOVE) != 0)
            {
                err = CopyInPath(t, sourceAddr, out var sourceBytes);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(sourceBytes), EmptyPath.Disallow, true, 0, out var sourceTpop);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    return t.Kernel().VFS().MoveMountAt(t, creds, t.MountNamespace()!, ref sourceTpop.Pop, ref target.Pop);
                }
                finally
                {
                    sourceTpop.Release(t);
                }
            }
            string source = "";
            if (sourceAddr.Value != 0)
            {
                err = t.CopyInString(sourceAddr, (int)HostArch.PageSize, out var s);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                source = s.ToString();
            }
            err = t.CopyInString(typeAddr, (int)HostArch.PageSize, out var fsType);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return t.Kernel().VFS().MountAt(t, creds, source, ref target.Pop, fsType.ToString(), opts, out _);
        }
        finally
        {
            target.Release(t);
        }
    }

    /// <summary>umount2(2).</summary>
    public static Errno Umount2(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[1].Int();
        var creds = t.Credentials();
        if (!creds.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var err = CheckMountChange(t);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        const int unsupported = MNT_FORCE | MNT_EXPIRE;
        if ((flags & unsupported) != 0)
        {
            return Errno.EINVAL;
        }
        err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, (flags & UMOUNT_NOFOLLOW) == 0, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return t.Kernel().VFS().UmountAt(t, creds, ref tpop.Pop, new UmountOptions { Flags = (uint)(flags & ~UMOUNT_NOFOLLOW) });
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>sync(2).</summary>
    public static Errno Sync(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, t.Kernel().VFS().SyncAllFilesystems(t));

    /// <summary>syncfs(2).</summary>
    public static Errno Syncfs(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            if ((file.StatusFlags() & O_PATH) != 0)
            {
                return Errno.EBADF;
            }
            return file.SyncFS(t);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>fsync(2).</summary>
    public static Errno Fsync(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            return file.Sync(t);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>fdatasync(2).</summary>
    public static Errno Fdatasync(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            return file.SyncData(t);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>sync_file_range(2).</summary>
    public static Errno SyncFileRange(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        long offset = args[1].Int64();
        long nbytes = args[2].Int64();
        uint flags = args[3].Uint();
        if (offset < 0 || offset + nbytes < 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~(uint)(SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER)) != 0)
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
            if ((flags & SYNC_FILE_RANGE_WAIT_BEFORE) != 0 && (flags & SYNC_FILE_RANGE_WAIT_AFTER) == 0)
            {
                UnimplementedCounter.EmitEvent(t, sysno);
                return Errno.ENOSYS;
            }
            if ((flags & SYNC_FILE_RANGE_WAIT_AFTER) != 0)
            {
                var err = file.Sync(t);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }
}
