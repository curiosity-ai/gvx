// Port of pkg/sentry/syscalls/linux/sys_xattr.go. The VFS takes xattr names
// as strings; names are decoded and encoded as UTF-8.

using System.Text;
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
    /// <summary>listxattr(2).</summary>
    public static Errno ListXattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ListXattrImpl(t, args, true, out rval, out ctrl);

    /// <summary>llistxattr(2).</summary>
    public static Errno Llistxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        ListXattrImpl(t, args, false, out rval, out ctrl);

    private static Errno ListXattrImpl(KTask t, in SyscallArguments args, bool follow, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong size = args[2].SizeT();
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, follow, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.Kernel().VFS().ListXattrAt(t, t.Credentials(), ref tpop.Pop, size, out var names);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutXattrNameList(t, args[1].Pointer(), size, names, out int n);
            if (err != Errno.NOERRNO)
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

    /// <summary>flistxattr(2).</summary>
    public static Errno Flistxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong size = args[2].SizeT();
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = file.ListXattr(t, size, out var names);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutXattrNameList(t, args[1].Pointer(), size, names, out int n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>getxattr(2).</summary>
    public static Errno GetXattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        GetXattrImpl(t, args, true, out rval, out ctrl);

    /// <summary>lgetxattr(2).</summary>
    public static Errno Lgetxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        GetXattrImpl(t, args, false, out rval, out ctrl);

    private static Errno GetXattrImpl(KTask t, in SyscallArguments args, bool follow, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        var valueAddr = args[2].Pointer();
        ulong size = Math.Min(args[3].SizeT(), (ulong)XATTR_SIZE_MAX);
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, follow, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.Kernel().VFS().GetXattrAt(t, t.Credentials(), ref tpop.Pop, new GetXattrOptions { Name = name, Size = size }, out var value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutXattrValue(t, valueAddr, size, value, out int n);
            if (err != Errno.NOERRNO)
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

    /// <summary>fgetxattr(2).</summary>
    public static Errno Fgetxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        ulong size = Math.Min(args[3].SizeT(), (ulong)XATTR_SIZE_MAX);
        var file = t.GetFile(args[0].Int());
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = file.GetXattr(t, new GetXattrOptions { Name = name, Size = size }, out var value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyOutXattrValue(t, args[2].Pointer(), size, value, out int n);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>setxattr(2).</summary>
    public static Errno SetXattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SetXattrImpl(t, args, true));

    /// <summary>lsetxattr(2).</summary>
    public static Errno Lsetxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, SetXattrImpl(t, args, false));

    private static Errno SetXattrImpl(KTask t, in SyscallArguments args, bool follow)
    {
        int flags = args[4].Int();
        if ((flags & ~(XATTR_CREATE | XATTR_REPLACE)) != 0)
        {
            return Errno.EINVAL;
        }
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, follow, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyInXattrValue(t, args[2].Pointer(), args[3].SizeT(), out var value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return t.Kernel().VFS().SetXattrAt(t, t.Credentials(), ref tpop.Pop, new SetXattrOptions { Name = name, Value = value, Flags = (uint)flags });
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>fsetxattr(2).</summary>
    public static Errno Fsetxattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int flags = args[4].Int();
        if ((flags & ~(XATTR_CREATE | XATTR_REPLACE)) != 0)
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
            var err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = CopyInXattrValue(t, args[2].Pointer(), args[3].SizeT(), out var value);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return file.SetXattr(t, new SetXattrOptions { Name = name, Value = value, Flags = (uint)flags });
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>removexattr(2).</summary>
    public static Errno RemoveXattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RemoveXattrImpl(t, args, true));

    /// <summary>lremovexattr(2).</summary>
    public static Errno Lremovexattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        Result(out rval, out ctrl, RemoveXattrImpl(t, args, false));

    private static Errno RemoveXattrImpl(KTask t, in SyscallArguments args, bool follow)
    {
        var err = CopyInPath(t, args[0].Pointer(), out var pathBytes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = GetTaskPathOperation(t, AT_FDCWD, FspathPath.Parse(pathBytes), EmptyPath.Disallow, follow, 0, out var tpop);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return t.Kernel().VFS().RemoveXattrAt(t, t.Credentials(), ref tpop.Pop, name);
        }
        finally
        {
            tpop.Release(t);
        }
    }

    /// <summary>fremovexattr(2).</summary>
    public static Errno Fremovexattr(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            var err = CopyInXattrName(t, args[1].Pointer(), out string name);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return file.RemoveXattr(t, name);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static Errno CopyInXattrName(KTask t, Addr nameAddr, out string name)
    {
        name = "";
        var err = t.CopyInString(nameAddr, XATTR_NAME_MAX + 1, out var s);
        if (err != Errno.NOERRNO)
        {
            return err == Errno.ENAMETOOLONG ? Errno.ERANGE : err;
        }
        if (s.Length == 0)
        {
            return Errno.ERANGE;
        }
        name = s.ToString();
        return Errno.NOERRNO;
    }

    private static Errno CopyOutXattrNameList(KTask t, Addr listAddr, ulong size, List<string>? names, out int n)
    {
        n = 0;
        if (size > XATTR_LIST_MAX)
        {
            size = XATTR_LIST_MAX;
        }
        var buf = new List<byte>();
        foreach (string name in names ?? [])
        {
            buf.AddRange(Encoding.UTF8.GetBytes(name));
            buf.Add(0);
        }
        if (size == 0)
        {
            n = buf.Count;
            return Errno.NOERRNO;
        }
        if ((ulong)buf.Count > size)
        {
            return size >= XATTR_LIST_MAX ? Errno.E2BIG : Errno.ERANGE;
        }
        return t.CopyOutBytes(listAddr, buf.ToArray(), out n);
    }

    private static Errno CopyInXattrValue(KTask t, Addr valueAddr, ulong size, out byte[] value)
    {
        value = [];
        if (size > XATTR_SIZE_MAX)
        {
            return Errno.E2BIG;
        }
        var buf = new byte[size];
        var err = t.CopyInBytes(valueAddr, buf, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        value = buf;
        return Errno.NOERRNO;
    }

    private static Errno CopyOutXattrValue(KTask t, Addr valueAddr, ulong size, ByteString value, out int n)
    {
        n = 0;
        if (size == 0)
        {
            n = value.Length;
            return Errno.NOERRNO;
        }
        if ((ulong)value.Length > size)
        {
            return size >= XATTR_SIZE_MAX ? Errno.E2BIG : Errno.ERANGE;
        }
        return t.CopyOutBytes(valueAddr, value.Span, out n);
    }
}
