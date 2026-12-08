// Port of signalfd(2) and signalfd4(2) from
// pkg/sentry/syscalls/linux/sys_signal.go (sharedSignalfd).

using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Signalfd;
using Gvx.Sentry.Kernel;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using SignalfdPkg = Gvx.Sentry.Fsimpl.Signalfd.Signalfd;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // Go: sharedSignalfd.
    private static Errno SharedSignalfd(KTask t, int fd, Addr sigset, ulong sigsetsize, int flags, out ulong rval)
    {
        rval = 0;
        var err = CopyInSigSet(t, sigset, sigsetsize, out var mask);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // Always check for valid flags, even if not creating.
        if ((flags & ~(SFD_NONBLOCK | SFD_CLOEXEC)) != 0)
        {
            return Errno.EINVAL;
        }
        // A descriptor other than -1 changes the mask of an existing signalfd.
        if (fd != -1)
        {
            var file = t.GetFile(fd);
            if (file is null)
            {
                return Errno.EBADF;
            }
            try
            {
                if (file.Impl() is SignalFileDescription sfd)
                {
                    sfd.SetMask(mask);
                    return Errno.NOERRNO;
                }
                return Errno.EINVAL;
            }
            finally
            {
                file.DecRef(t);
            }
        }
        uint fileFlags = (uint)O_RDWR;
        if ((flags & SFD_NONBLOCK) != 0)
        {
            fileFlags |= (uint)O_NONBLOCK;
        }
        err = SignalfdPkg.New(t.Kernel().VFS(), t, mask, fileFlags, out var nfile);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            err = t.NewFDFrom(0, nfile!, new FDFlags { CloseOnExec = (flags & SFD_CLOEXEC) != 0 }, out int nfd);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            rval = (ulong)nfd;
            return Errno.NOERRNO;
        }
        finally
        {
            nfile!.DecRef(t);
        }
    }

    /// <summary>signalfd(2).</summary>
    public static Errno Signalfd(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return SharedSignalfd(t, args[0].Int(), args[1].Pointer(), args[2].SizeT(), 0, out rval);
    }

    /// <summary>signalfd4(2).</summary>
    public static Errno Signalfd4(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return SharedSignalfd(t, args[0].Int(), args[1].Pointer(), args[2].SizeT(), args[3].Int(), out rval);
    }
}
