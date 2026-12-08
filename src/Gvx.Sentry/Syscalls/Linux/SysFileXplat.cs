// Port of pkg/sentry/syscalls/linux/sys_file_xplat.go: fallocate(2) with
// modes for file descriptions that serve them.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using LimitsPkg = Gvx.Sentry.Limits.Limits;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private static Errno CheckFallocateMode(FileDescription file, ulong mode, long offset, long length)
    {
        if (mode == 0)
        {
            return Errno.NOERRNO;
        }
        if (file.Impl() is not IFallocateModeServer)
        {
            return Errno.EOPNOTSUPP;
        }
        if (offset < 0 || length <= 0)
        {
            return Errno.EINVAL;
        }
        return Errno.NOERRNO;
    }

    /// <summary>fallocate(2) as the gvx table binds it (Go: fallocateXplat).</summary>
    internal static Errno FallocateXplat(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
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
            var err = CheckFallocateMode(file, mode, offset, length);
            if (err != Errno.NOERRNO)
            {
                return err;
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
            if (mode == 0 && (ulong)size >= limit)
            {
                t.SendSignal(new SignalInfo { Signo = (int)SIGXFSZ, Code = (int)SI_USER });
                return Errno.EFBIG;
            }
            return HandleSetSizeError(t, file.Allocate(t, mode, (ulong)offset, (ulong)length));
        }
        finally
        {
            file.DecRef(t);
        }
    }
}
