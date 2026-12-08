// Port of pkg/sentry/syscalls/linux/sys_process_vm.go.

using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Mm;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    // Go: maxScratchBufferSize.
    private const int ProcessVMMaxScratchBufferSize = 1 << 20;

    /// <summary>process_vm_readv(2).</summary>
    public static Errno ProcessVMReadv(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return ProcessVMOp(t, args, false, out rval);
    }

    /// <summary>process_vm_writev(2).</summary>
    public static Errno ProcessVMWritev(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        ctrl = null;
        return ProcessVMOp(t, args, true, out rval);
    }

    // Go: processVMOp.
    private static Errno ProcessVMOp(KTask t, in SyscallArguments args, bool write, out ulong rval)
    {
        rval = 0;
        int pid = args[0].Int();
        var lvec = args[1].Pointer();
        long liovcnt = args[2].Int64();
        var rvec = args[3].Pointer();
        long riovcnt = args[4].Int64();
        int flags = args[5].Int();

        if (flags != 0)
        {
            return Errno.EINVAL;
        }
        // As in Linux's mm/process_vm_access.c, an empty local transfer
        // returns 0 before the remote iovecs are read, and an empty remote
        // transfer returns 0 before the target is looked up.
        if (liovcnt < 0 || liovcnt > UIO_MAXIOV)
        {
            return Errno.EINVAL;
        }
        AddrRange[]? localIovecs = null;
        Errno err;
        if (liovcnt > 0)
        {
            err = t.CopyInIovecsAsSlice(lvec, (int)liovcnt, out localIovecs);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (TotalIovecLength(localIovecs) == 0)
        {
            return Errno.NOERRNO;
        }
        if (riovcnt < 0 || riovcnt > UIO_MAXIOV)
        {
            return Errno.EINVAL;
        }
        AddrRange[]? remoteIovecs = null;
        if (riovcnt > 0)
        {
            err = t.CopyInIovecsAsSlice(rvec, (int)riovcnt, out remoteIovecs);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (TotalIovecLength(remoteIovecs) == 0)
        {
            return Errno.NOERRNO;
        }

        var remoteTask = t.PIDNamespace().TaskWithID(pid);
        if (remoteTask is null)
        {
            return Errno.ESRCH;
        }
        // The PTRACE_MODE_ATTACH_REALCREDS check applies to the
        // MemoryManager that is accessed.
        err = t.CanTraceAndGetMM(remoteTask, true, out var remoteMM);
        if (err != Errno.NOERRNO)
        {
            // mm_access()'s EACCES becomes EPERM.
            return err == Errno.EACCES ? Errno.EPERM : err;
        }
        try
        {
            var localMM = t.MemoryManager()!;
            long n;
            err = write
                ? ProcessVMCopyIovecs(t, localMM, localIovecs!, remoteMM!, remoteIovecs!, out n)
                : ProcessVMCopyIovecs(t, remoteMM!, remoteIovecs!, localMM, localIovecs!, out n);
            // A partial transfer returns the bytes copied; an error is
            // returned only if nothing was copied.
            if (err != Errno.NOERRNO && n == 0)
            {
                return err;
            }
            rval = (ulong)n;
            return Errno.NOERRNO;
        }
        finally
        {
            remoteMM!.DecUsers(t);
        }
    }

    private static ulong TotalIovecLength(AddrRange[]? iovecs)
    {
        ulong total = 0;
        if (iovecs is not null)
        {
            foreach (var iov in iovecs)
            {
                total += iov.Length();
            }
        }
        return total;
    }

    // Go: processVMCopyIovecs. readIovecs and writeIovecs are consumed.
    private static Errno ProcessVMCopyIovecs(KTask t, MemoryManager readMM, AddrRange[] readIovecs, MemoryManager writeMM, AddrRange[] writeIovecs, out long n)
    {
        int bufSize = 0;
        foreach (var r in readIovecs)
        {
            if ((int)r.Length() > bufSize)
            {
                bufSize = (int)r.Length();
            }
        }
        if (bufSize > ProcessVMMaxScratchBufferSize)
        {
            bufSize = ProcessVMMaxScratchBufferSize;
        }
        Span<byte> buf = t.CopyScratchBuffer(bufSize);

        n = 0;
        int ri = 0, wi = 0;
        while (ri < readIovecs.Length && wi < writeIovecs.Length)
        {
            var readIovec = readIovecs[ri];
            ulong length = readIovec.Length();
            if (length == 0)
            {
                ri++;
                continue;
            }
            if (length > ProcessVMMaxScratchBufferSize)
            {
                length = ProcessVMMaxScratchBufferSize;
            }
            var chunk = buf[..(int)length];
            var err = readMM.CopyIn(t, readIovec.Start, chunk, default, out int bytes);
            if (bytes == 0)
            {
                return err;
            }
            readIovecs[ri] = new AddrRange(readIovec.Start + (ulong)bytes, readIovec.End);

            int start = 0;
            while (bytes > start && wi < writeIovecs.Length)
            {
                int writeLength = (int)writeIovecs[wi].Length();
                if (writeLength == 0)
                {
                    wi++;
                    continue;
                }
                if (writeLength > bytes - start)
                {
                    writeLength = bytes - start;
                }
                err = writeMM.CopyOut(t, writeIovecs[wi].Start, chunk[start..(writeLength + start)], default, out int outN);
                n += outN;
                start += outN;
                if (outN != writeLength)
                {
                    return err;
                }
                writeIovecs[wi] = new AddrRange(writeIovecs[wi].Start + (ulong)outN, writeIovecs[wi].End);
            }
        }
        return Errno.NOERRNO;
    }
}
