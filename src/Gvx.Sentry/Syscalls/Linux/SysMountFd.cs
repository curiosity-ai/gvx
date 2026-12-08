// Port of pkg/sentry/syscalls/linux/sys_mount_fd.go: fsopen, fsconfig,
// fsmount, move_mount, and open_tree. Filesystem names, keys, and string
// values are decoded as UTF-8, as for mount(2).

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Fsconfigfd;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using FsconfigFd = Gvx.Sentry.Fsimpl.Fsconfigfd.Fd;
using FspathPath = Gvx.Fspath.Path;
using KTask = Gvx.Sentry.Kernel.Task;
using MountfdFd = Gvx.Sentry.Fsimpl.Mountfd.Fd;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>fsopen(2).</summary>
    public static Errno FSOpen(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var fsnameAddr = args[0].Pointer();
        uint flags = args[1].Uint();
        if ((flags & ~(uint)FSOPEN_CLOEXEC) != 0)
        {
            return Errno.EINVAL;
        }
        // CAP_SYS_ADMIN in the user namespace of the mount namespace.
        if (!t.Credentials().HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var err = t.CopyInString(fsnameAddr, (int)HostArch.PageSize, out var fsname);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = FsconfigFd.New(t, t.Kernel().VFS(), fsname.ToString(), (uint)O_RDWR, out var file);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, file!, new FDFlags { CloseOnExec = (flags & FSOPEN_CLOEXEC) == FSOPEN_CLOEXEC }, out int fsfd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)fsfd;
            return Errno.NOERRNO;
        }
        finally
        {
            file!.DecRef(t);
        }
    }

    // Go: paramFromFSConfigArgs. A null param with NOERRNO means a command.
    private static Errno ParamFromFSConfigArgs(KTask t, uint cmd, Addr valueAddr, int aux, out FSParameter? param)
    {
        param = null;
        IFSValue value;
        switch (cmd)
        {
            case FSCONFIG_SET_FLAG:
                if (valueAddr.Value != 0 || aux != 0)
                {
                    return Errno.EINVAL;
                }
                value = new FSValueFlag();
                break;
            case FSCONFIG_SET_STRING:
                {
                    if (aux != 0)
                    {
                        return Errno.EINVAL;
                    }
                    var err = t.CopyInString(valueAddr, (int)HostArch.PageSize, out var str);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    value = new FSValueString(str.ToString());
                    break;
                }
            case FSCONFIG_SET_BINARY:
            case FSCONFIG_SET_FD:
            case FSCONFIG_SET_PATH:
            case FSCONFIG_SET_PATH_EMPTY:
                return Errno.EINVAL;
            case FSCONFIG_CMD_CREATE:
            case FSCONFIG_CMD_CREATE_EXCL:
            case FSCONFIG_CMD_RECONFIGURE:
                return Errno.NOERRNO;
            default:
                return Errno.EINVAL;
        }
        // Go leaves non-flag, non-string parameters (which use DirFd) unsupported.
        param = new FSParameter(value, -1);
        return Errno.NOERRNO;
    }

    /// <summary>fsconfig(2).</summary>
    public static Errno FSConfig(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int fd = args[0].Int();
        uint cmd = args[1].Uint();
        var keyAddr = args[2].Pointer();
        var valueAddr = args[3].Pointer();
        int aux = args[4].Int();

        var file = t.GetFile(fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not FsconfigFd fsfd)
            {
                return Errno.EINVAL;
            }
            var err = ParamFromFSConfigArgs(t, cmd, valueAddr, aux, out var param);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (param is { } p)
            {
                // FSCONFIG_SET_*: copy in the key and set the parameter.
                err = t.CopyInString(keyAddr, (int)HostArch.PageSize, out var key);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return fsfd.SetParam(key.ToString(), p);
            }
            // DoCmdCreate and DoCmdReconfigure check CAP_SYS_ADMIN.
            return cmd switch
            {
                FSCONFIG_CMD_CREATE => fsfd.DoCmdCreate(t, t.Kernel().VFS()),
                FSCONFIG_CMD_RECONFIGURE => fsfd.DoCmdReconfigure(t, t.Kernel().VFS()),
                // Go does not support FSCONFIG_CMD_CREATE_EXCL yet.
                _ => Errno.EINVAL,
            };
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private const uint FsmountValidAttrFlags = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC | MOUNT_ATTR__ATIME;

    // Go: parseAttrFlagsIntoMountOpts.
    private static void ParseAttrFlagsIntoMountOpts(uint attrFlags, ref MountOptions opts)
    {
        if ((attrFlags & MOUNT_ATTR_RDONLY) == MOUNT_ATTR_RDONLY)
        {
            opts.ReadOnly = true;
        }
        if ((attrFlags & MOUNT_ATTR_NOSUID) == MOUNT_ATTR_NOSUID)
        {
            opts.Flags.NoSUID = true;
        }
        if ((attrFlags & MOUNT_ATTR_NODEV) == MOUNT_ATTR_NODEV)
        {
            opts.Flags.NoDev = true;
        }
        if ((attrFlags & MOUNT_ATTR_NOEXEC) == MOUNT_ATTR_NOEXEC)
        {
            opts.Flags.NoExec = true;
        }
        if ((attrFlags & MOUNT_ATTR__ATIME) == MOUNT_ATTR_NOATIME)
        {
            opts.Flags.NoATime = true;
        }
    }

    /// <summary>fsmount(2).</summary>
    public static Errno FSMount(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int fd = args[0].Int();
        uint flags = args[1].Uint();
        uint attrFlags = args[2].Uint();
        if ((flags & ~(uint)FSMOUNT_CLOEXEC) != 0)
        {
            return Errno.EINVAL;
        }
        if ((attrFlags & ~FsmountValidAttrFlags) != 0)
        {
            return Errno.EINVAL;
        }
        var creds = t.Credentials();
        if (!creds.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var file = t.GetFile(fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not FsconfigFd fsfd)
            {
                return Errno.EINVAL;
            }
            var err = fsfd.PeekFilesystem(out string fsTypeName, out var opts);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ParseAttrFlagsIntoMountOpts(attrFlags, ref opts);
            var vfsObj = t.Kernel().VFS();
            if (vfsObj.MountTooRevealing(t, fsTypeName, ref opts))
            {
                return Errno.EPERM;
            }
            err = fsfd.GetFilesystem(out var fs, out var root);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            // The mount is the root of a new anonymous mount namespace.
            var mountNs = vfsObj.NewMountNamespaceFrom(t, creds, fs!, root, opts, t.Kernel(), true);
            err = MountfdFd.New(t, mountNs, (uint)O_RDONLY, out var mountFile);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                err = t.NewFDFrom(0, mountFile!, new FDFlags { CloseOnExec = (flags & FSMOUNT_CLOEXEC) == FSMOUNT_CLOEXEC }, out int mountFd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                rval = (ulong)mountFd;
                return Errno.NOERRNO;
            }
            finally
            {
                mountFile!.DecRef(t);
            }
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private const uint SupportedMoveMountFlags = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH | MOVE_MOUNT_F_SYMLINKS | MOVE_MOUNT_T_SYMLINKS;

    /// <summary>move_mount(2).</summary>
    public static Errno MoveMount(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int fromDirfd = args[0].Int();
        var fromAddr = args[1].Pointer();
        int toDirfd = args[2].Int();
        var toAddr = args[3].Pointer();
        uint flags = args[4].Uint();

        // There is no automount, so MOVE_MOUNT_*_AUTOMOUNTS are no-ops.
        flags &= ~(uint)(MOVE_MOUNT_F_AUTOMOUNTS | MOVE_MOUNT_T_AUTOMOUNTS);
        if ((flags & ~SupportedMoveMountFlags) != 0)
        {
            return Errno.EINVAL;
        }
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
        err = CopyInPath(t, fromAddr, out var fromPath);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, fromDirfd, FspathPath.Parse(fromPath), ShouldAllowEmptyPath((flags & MOVE_MOUNT_F_EMPTY_PATH) != 0), (flags & MOVE_MOUNT_F_SYMLINKS) != 0, 0, out var from);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInPath(t, toAddr, out var toPath);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = GetTaskPathOperation(t, toDirfd, FspathPath.Parse(toPath), ShouldAllowEmptyPath((flags & MOVE_MOUNT_T_EMPTY_PATH) != 0), (flags & MOVE_MOUNT_T_SYMLINKS) != 0, 0, out var to);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return t.Kernel().VFS().MoveMountAt(t, creds, t.MountNamespace()!, ref from.Pop, ref to.Pop);
            }
            finally
            {
                to.Release(t);
            }
        }
        finally
        {
            from.Release(t);
        }
    }

    /// <summary>open_tree(2).</summary>
    public static Errno OpenTree(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int dirfd = args[0].Int();
        var fromAddr = args[1].Pointer();
        uint flags = args[2].Uint();

        // There is no automount, so AT_NO_AUTOMOUNT is a no-op.
        flags &= ~(uint)AT_NO_AUTOMOUNT;
        if ((flags & ~(uint)(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | OPEN_TREE_CLOEXEC | OPEN_TREE_CLONE | AT_RECURSIVE)) != 0)
        {
            return Errno.EINVAL;
        }
        bool recursive = (flags & AT_RECURSIVE) == AT_RECURSIVE;
        bool clone = (flags & OPEN_TREE_CLONE) == OPEN_TREE_CLONE;
        bool noFollow = (flags & AT_SYMLINK_NOFOLLOW) == AT_SYMLINK_NOFOLLOW;
        bool emptyPath = (flags & AT_EMPTY_PATH) == AT_EMPTY_PATH;
        bool closeOnExec = (flags & OPEN_TREE_CLOEXEC) == OPEN_TREE_CLOEXEC;

        // AT_RECURSIVE requires OPEN_TREE_CLONE.
        if (recursive && !clone)
        {
            return Errno.EINVAL;
        }
        var creds = t.Credentials();
        if (clone && !creds.HasCapabilityIn(new Capability(CAP_SYS_ADMIN), t.MountNamespace()!.Owner))
        {
            return Errno.EPERM;
        }
        var err = CopyInPath(t, fromAddr, out var fromPath);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, dirfd, FspathPath.Parse(fromPath), ShouldAllowEmptyPath(emptyPath), !noFollow, 0, out var from);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            var vfsObj = t.Kernel().VFS();
            FileDescription? file;
            if (clone)
            {
                err = vfsObj.GetDentryAt(t, t.Credentials(), ref from.Pop, default, out var fromVd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                try
                {
                    // Clone the mount, or the mount tree with AT_RECURSIVE, into a new anonymous namespace.
                    err = vfsObj.CloneTreeToAnonNS(t, t.MountNamespace()!, fromVd, t.Kernel(), recursive, out var anonNS);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    err = MountfdFd.New(t, anonNS!, (uint)O_RDONLY, out file);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                }
                finally
                {
                    fromVd.DecRef(t);
                }
            }
            else
            {
                // Without OPEN_TREE_CLONE, an O_PATH descriptor.
                uint openatFlags = (uint)O_PATH;
                if (noFollow)
                {
                    openatFlags |= (uint)O_NOFOLLOW;
                }
                var oopts = new OpenOptions { Flags = openatFlags };
                err = vfsObj.OpenAt(t, t.Credentials(), ref from.Pop, ref oopts, out file);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            try
            {
                err = t.NewFDFrom(0, file!, new FDFlags { CloseOnExec = closeOnExec }, out int fd);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                rval = (ulong)fd;
                return Errno.NOERRNO;
            }
            finally
            {
                file!.DecRef(t);
            }
        }
        finally
        {
            from.Release(t);
        }
    }
}
