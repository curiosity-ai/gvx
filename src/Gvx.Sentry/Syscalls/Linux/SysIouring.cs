// Port of pkg/sentry/syscalls/linux/sys_iouring.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using static Gvx.Abi.Linux;
using IouringFD = Gvx.Sentry.Fsimpl.Iouringfs.FileDescription;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    /// <summary>io_uring_setup(2).</summary>
    public static Errno IOUringSetup(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        if (!t.Kernel().IOUringEnabled)
        {
            return Errno.ENOSYS;
        }
        uint entries = args[0].Uint();
        Addr paramsAddr = args[1].Pointer();
        if (entries == 0)
        {
            return Errno.EINVAL;
        }
        var err = t.CopyIn(paramsAddr, out IOUringParams p);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        for (int i = 0; i < 3; i++)
        {
            if (p.Resv[i] != 0)
            {
                return Errno.EINVAL;
            }
        }
        // No setup flags are supported.
        const uint supportedFlags = 0;
        if ((p.Flags | supportedFlags) != supportedFlags)
        {
            return Errno.EINVAL;
        }
        if (IouringFD.New(t, t.Kernel().VFS(), entries, ref p, out var iouringfd) != Errno.NOERRNO)
        {
            return Errno.EPERM;
        }
        try
        {
            err = t.NewFDFrom(0, iouringfd!, new FDFlags(true), out int fd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = t.CopyOut(paramsAddr, in p);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)fd;
            return Errno.NOERRNO;
        }
        finally
        {
            iouringfd!.DecRef(t);
        }
    }

    /// <summary>io_uring_enter(2).</summary>
    public static Errno IOUringEnter(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        rval = 0;
        if (!t.Kernel().IOUringEnabled)
        {
            return Errno.ENOSYS;
        }
        int fd = args[0].Int();
        uint toSubmit = args[1].Uint();
        uint flags = args[3].Uint();
        Addr sigSet = args[4].Pointer();

        rval = unchecked((ulong)-1L);
        const uint supportedFlags = IORING_ENTER_GETEVENTS;
        if ((flags | supportedFlags) != supportedFlags)
        {
            return Errno.EINVAL;
        }
        // Signal masks are not supported.
        if (sigSet.Value != 0)
        {
            return Errno.EFAULT;
        }
        if (toSubmit == 0)
        {
            return Errno.NOERRNO;
        }
        var file = t.GetFile(fd);
        if (file is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (file.Impl() is not IouringFD iouringfd)
            {
                return Errno.EBADF;
            }
            var err = iouringfd.ProcessSubmissions(t, toSubmit, args[2].Uint(), flags, out long ret);
            rval = (ulong)ret;
            return err;
        }
        finally
        {
            file.DecRef(t);
        }
    }
}
