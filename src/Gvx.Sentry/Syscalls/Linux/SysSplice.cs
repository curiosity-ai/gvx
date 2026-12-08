// Port of pkg/sentry/syscalls/linux/sys_splice.go. vmsplice is an
// ErrorWithEvent entry in Go's table, so it has no handler here.

using System.Buffers;
using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Pipe;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using Notification = Gvx.Sync.Notification;
using static Gvx.Abi.Linux;
using KTask = Gvx.Sentry.Kernel.Task;
using PipePkg = Gvx.Sentry.Kernel.Pipe.Pipe;

namespace Gvx.Sentry.Syscalls.Linux;

public static partial class Linux
{
    private const int SpliceFlagsMask = SPLICE_F_MOVE | SPLICE_F_NONBLOCK | SPLICE_F_MORE | SPLICE_F_GIFT;

    private static Errno CopyInInt64(KTask t, Addr addr, out long v)
    {
        Span<byte> b = stackalloc byte[8];
        var err = t.CopyInBytes(addr, b, out _);
        v = err == Errno.NOERRNO ? BinaryPrimitives.ReadInt64LittleEndian(b) : 0;
        return err;
    }

    private static Errno CopyOutInt64(KTask t, Addr addr, long v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(b, v);
        return t.CopyOutBytes(addr, b, out _);
    }

    /// <summary>splice(2).</summary>
    public static Errno Splice(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int inFD = args[0].Int();
        var inOffsetPtr = args[1].Pointer();
        int outFD = args[2].Int();
        var outOffsetPtr = args[3].Pointer();
        long count = (long)args[4].SizeT();
        int flags = args[5].Int();

        if (count == 0)
        {
            return Errno.NOERRNO;
        }
        if (count > MAX_RW_COUNT)
        {
            count = MAX_RW_COUNT;
        }
        if (count < 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~SpliceFlagsMask) != 0)
        {
            return Errno.EINVAL;
        }
        var inFile = t.GetFile(inFD);
        if (inFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var outFile = t.GetFile(outFD);
            if (outFile is null)
            {
                return Errno.EBADF;
            }
            try
            {
                return SpliceFiles(t, inFile, inOffsetPtr, outFile, outOffsetPtr, count, flags, out rval);
            }
            finally
            {
                outFile.DecRef(t);
            }
        }
        finally
        {
            inFile.DecRef(t);
        }
    }

    private static Errno SpliceFiles(KTask t, FileDescription inFile, Addr inOffsetPtr, FileDescription outFile, Addr outOffsetPtr, long count, int flags, out ulong rval)
    {
        rval = 0;
        if (!inFile.IsReadable() || !outFile.IsWritable())
        {
            return Errno.EBADF;
        }
        if (outFile.Options().DenySpliceIn)
        {
            return Errno.EINVAL;
        }
        // The operation is non-blocking if anything is non-blocking.
        bool nonBlock = ((inFile.StatusFlags() | outFile.StatusFlags()) & O_NONBLOCK) != 0 || (flags & SPLICE_F_NONBLOCK) != 0;

        // At least one file description must represent a pipe.
        var inPipeFD = inFile.Impl() as VFSPipeFD;
        var outPipeFD = outFile.Impl() as VFSPipeFD;
        bool inIsPipe = inPipeFD is not null;
        bool outIsPipe = outPipeFD is not null;
        if (!inIsPipe && !outIsPipe)
        {
            return Errno.EINVAL;
        }

        long inOffset = -1;
        Errno err;
        if (inOffsetPtr.Value != 0)
        {
            if (inIsPipe)
            {
                return Errno.ESPIPE;
            }
            if (inFile.Options().DenyPRead)
            {
                return Errno.EINVAL;
            }
            err = CopyInInt64(t, inOffsetPtr, out inOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (inOffset < 0)
            {
                return Errno.EINVAL;
            }
        }
        long outOffset = -1;
        if (outOffsetPtr.Value != 0)
        {
            if (outIsPipe)
            {
                return Errno.ESPIPE;
            }
            if (outFile.Options().DenyPWrite)
            {
                return Errno.EINVAL;
            }
            err = CopyInInt64(t, outOffsetPtr, out outOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (outOffset < 0)
            {
                return Errno.EINVAL;
            }
        }

        long n;
        var dw = new DualWaiter(inFile, outFile);
        try
        {
            while (true)
            {
                if (inIsPipe && outIsPipe)
                {
                    err = PipePkg.Splice(t, outPipeFD!, inPipeFD!, count, out n);
                }
                else if (inIsPipe)
                {
                    err = inPipeFD!.SpliceToNonPipe(t, outFile, outOffset, count, out n);
                    if (outOffset != -1)
                    {
                        outOffset += n;
                    }
                }
                else
                {
                    err = outPipeFD!.SpliceFromNonPipe(t, inFile, inOffset, count, out n);
                    if (inOffset != -1)
                    {
                        inOffset += n;
                    }
                }
                if (n != 0 || err != Errno.EAGAIN || nonBlock)
                {
                    break;
                }
                err = dw.WaitForBoth(t);
                if (err != Errno.NOERRNO)
                {
                    break;
                }
            }
        }
        finally
        {
            dw.Destroy();
        }

        if (inOffsetPtr.Value != 0)
        {
            var cerr = CopyOutInt64(t, inOffsetPtr, inOffset);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        if (outOffsetPtr.Value != 0)
        {
            var cerr = CopyOutInt64(t, outOffsetPtr, outOffset);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        rval = (ulong)n;
        return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "splice", outFile);
    }

    /// <summary>tee(2).</summary>
    public static Errno Tee(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int inFD = args[0].Int();
        int outFD = args[1].Int();
        long count = (long)args[2].SizeT();
        int flags = args[3].Int();

        if (count == 0)
        {
            return Errno.NOERRNO;
        }
        if (count > MAX_RW_COUNT)
        {
            count = MAX_RW_COUNT;
        }
        if (count < 0)
        {
            return Errno.EINVAL;
        }
        if ((flags & ~SpliceFlagsMask) != 0)
        {
            return Errno.EINVAL;
        }
        var inFile = t.GetFile(inFD);
        if (inFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var outFile = t.GetFile(outFD);
            if (outFile is null)
            {
                return Errno.EBADF;
            }
            try
            {
                if (!inFile.IsReadable() || !outFile.IsWritable())
                {
                    return Errno.EBADF;
                }
                if (outFile.Options().DenySpliceIn)
                {
                    return Errno.EINVAL;
                }
                bool nonBlock = ((inFile.StatusFlags() | outFile.StatusFlags()) & O_NONBLOCK) != 0 || (flags & SPLICE_F_NONBLOCK) != 0;
                if (inFile.Impl() is not VFSPipeFD inPipeFD || outFile.Impl() is not VFSPipeFD outPipeFD)
                {
                    return Errno.EINVAL;
                }
                long n;
                Errno err;
                var dw = new DualWaiter(inFile, outFile);
                try
                {
                    while (true)
                    {
                        err = PipePkg.Tee(t, outPipeFD, inPipeFD, count, out n);
                        if (n != 0 || err != Errno.EAGAIN || nonBlock)
                        {
                            break;
                        }
                        err = dw.WaitForBoth(t);
                        if (err != Errno.NOERRNO)
                        {
                            break;
                        }
                    }
                }
                finally
                {
                    dw.Destroy();
                }
                if (n != 0 && err != Errno.NOERRNO && err != GoErr.EOF && err != Errno.EAGAIN)
                {
                    // A partial write drops the error.
                    err = Errno.NOERRNO;
                }
                rval = (ulong)n;
                return HandleIOError(t, n != 0, err, Errno.ERESTARTSYS, "tee", inFile);
            }
            finally
            {
                outFile.DecRef(t);
            }
        }
        finally
        {
            inFile.DecRef(t);
        }
    }

    /// <summary>sendfile(2).</summary>
    public static Errno Sendfile(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int outFD = args[0].Int();
        int inFD = args[1].Int();
        var offsetAddr = args[2].Pointer();
        long count = (long)args[3].SizeT();

        var inFile = t.GetFile(inFD);
        if (inFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            if (!inFile.IsReadable())
            {
                return Errno.EBADF;
            }
            var outFile = t.GetFile(outFD);
            if (outFile is null)
            {
                return Errno.EBADF;
            }
            try
            {
                return SendfileFiles(t, inFile, outFile, offsetAddr, count, out rval);
            }
            finally
            {
                outFile.DecRef(t);
            }
        }
        finally
        {
            inFile.DecRef(t);
        }
    }

    private static Errno SendfileFiles(KTask t, FileDescription inFile, FileDescription outFile, Addr offsetAddr, long count, out ulong rval)
    {
        rval = 0;
        if (!outFile.IsWritable())
        {
            return Errno.EBADF;
        }
        if (outFile.Options().DenySpliceIn)
        {
            return Errno.EINVAL;
        }
        if ((outFile.StatusFlags() & O_APPEND) != 0)
        {
            return Errno.EINVAL;
        }
        // inFile must be a regular file or block device
        // (fs/splice.c:splice_direct_to_actor).
        var err = inFile.Stat(t, new StatOptions { Mask = STATX_TYPE }, out Statx stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((stat.Mask & STATX_TYPE) == 0 || ((stat.Mode & S_IFMT) != S_IFREG && (stat.Mode & S_IFMT) != S_IFBLK))
        {
            return Errno.EINVAL;
        }

        long offset = -1;
        if (offsetAddr.Value != 0)
        {
            if (inFile.Options().DenyPRead)
            {
                return Errno.ESPIPE;
            }
            err = CopyInInt64(t, offsetAddr, out offset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            if (offset + count < 0)
            {
                return Errno.EINVAL;
            }
        }
        // Validate count after the offset checks.
        if (count < 0)
        {
            return Errno.EINVAL;
        }
        if (count == 0)
        {
            return Errno.NOERRNO;
        }
        if (count > MAX_RW_COUNT)
        {
            count = MAX_RW_COUNT;
        }

        long total = 0;
        var dw = new DualWaiter(inFile, outFile);
        // Reads of a regular file or block device never block; only writes can.
        bool nonBlock = (outFile.StatusFlags() & O_NONBLOCK) != 0;
        try
        {
            if (outFile.Impl() is VFSPipeFD outPipeFD)
            {
                while (true)
                {
                    err = outPipeFD.SpliceFromNonPipe(t, inFile, offset, count - total, out long n);
                    if (offset != -1)
                    {
                        offset += n;
                    }
                    total += n;
                    if (total == count)
                    {
                        break;
                    }
                    if (err == Errno.NOERRNO && t.Interrupted())
                    {
                        err = Errno.EINTR;
                        break;
                    }
                    if (err == Errno.EAGAIN && !nonBlock)
                    {
                        err = dw.WaitForBoth(t);
                    }
                    if (err != Errno.NOERRNO)
                    {
                        break;
                    }
                }
            }
            else
            {
                err = SendfileCopy(t, inFile, outFile, ref offset, count, nonBlock, ref dw, out total);
            }
        }
        finally
        {
            dw.Destroy();
        }

        if (offsetAddr.Value != 0)
        {
            var cerr = CopyOutInt64(t, offsetAddr, offset);
            if (cerr != Errno.NOERRNO)
            {
                return cerr;
            }
        }
        if (total != 0 && err != Errno.NOERRNO && err != GoErr.EOF && err != Errno.EAGAIN)
        {
            // A partial write drops the error.
            err = Errno.NOERRNO;
        }
        rval = (ulong)total;
        return HandleIOError(t, total != 0, err, Errno.ERESTARTSYS, "sendfile", inFile);
    }

    // The buffered branch of Go's Sendfile: read inFile into a buffer of at
    // most MaximumPipeSize bytes (Go pools it), then write it all to outFile.
    private static Errno SendfileCopy(KTask t, FileDescription inFile, FileDescription outFile, ref long offset, long count, bool nonBlock, ref DualWaiter dw, out long total)
    {
        total = 0;
        Errno err;
        byte[] buf = ArrayPool<byte>.Shared.Rent((int)Math.Min(count, PipePkg.MaximumPipeSize));
        try
        {
            var io = new BytesIO(buf);
            while (true)
            {
                long bufLen = Math.Min(Math.Min(count - total, PipePkg.MaximumPipeSize), buf.Length);
                long readN;
                var dst = new IOSequence(io, AddrRangeSeq.Of(new AddrRange(0, (ulong)bufLen)), default);
                if (offset != -1)
                {
                    err = inFile.PRead(t, dst, offset, default, out readN);
                    offset += readN;
                }
                else
                {
                    err = inFile.Read(t, dst, default, out readN);
                }
                // Write all of the bytes that were read.
                long written = 0;
                while (written < readN)
                {
                    var src = new IOSequence(io, AddrRangeSeq.Of(new AddrRange((ulong)written, (ulong)readN)), default);
                    err = outFile.Write(t, src, default, out long writeN);
                    written += writeN;
                    if (err == Errno.EAGAIN && !nonBlock)
                    {
                        err = dw.WaitForOut(t);
                    }
                    if (err != Errno.NOERRNO)
                    {
                        // Report only the bytes written, and rewind offsets.
                        long notWritten = readN - written;
                        readN -= notWritten;
                        if (offset == -1)
                        {
                            if (inFile.Seek(t, -notWritten, SEEK_CUR, out _) is var seekErr && seekErr != Errno.NOERRNO)
                            {
                                Log.Warningf($"failed to roll back input file offset: {seekErr.Message()}");
                            }
                        }
                        else
                        {
                            offset -= notWritten;
                        }
                        break;
                    }
                }
                total += readN;
                if (total == count)
                {
                    break;
                }
                if (err == Errno.NOERRNO && t.Interrupted())
                {
                    err = Errno.EINTR;
                    break;
                }
                if (err == Errno.EAGAIN && !nonBlock)
                {
                    err = dw.WaitForBoth(t);
                }
                if (err != Errno.NOERRNO)
                {
                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
        return err;
    }

    private const long CopyFileRangeBufSize = 64 << 10;

    // Go: copyFileRangeStat.
    private static Errno CopyFileRangeStat(KTask t, FileDescription fd, out Statx stat)
    {
        var err = fd.Stat(t, new StatOptions { Mask = STATX_TYPE | STATX_INO | STATX_SIZE }, out stat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if ((stat.Mask & STATX_TYPE) == 0)
        {
            return Errno.EINVAL;
        }
        return (stat.Mode & S_IFMT) switch
        {
            S_IFREG => Errno.NOERRNO,
            S_IFDIR => Errno.EISDIR,
            _ => Errno.EINVAL,
        };
    }

    /// <summary>copy_file_range(2).</summary>
    public static Errno CopyFileRange(KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl)
    {
        rval = 0;
        ctrl = null;
        int inFD = args[0].Int();
        var inOffsetAddr = args[1].Pointer();
        int outFD = args[2].Int();
        var outOffsetAddr = args[3].Pointer();
        ulong count = args[4].SizeT();
        uint flags = args[5].Uint();

        // Bad descriptors take precedence over invalid flags.
        var inFile = t.GetFile(inFD);
        if (inFile is null)
        {
            return Errno.EBADF;
        }
        try
        {
            var outFile = t.GetFile(outFD);
            if (outFile is null)
            {
                return Errno.EBADF;
            }
            try
            {
                if (flags != 0)
                {
                    return Errno.EINVAL;
                }
                return CopyFileRangeFiles(t, inFile, inOffsetAddr, outFile, outOffsetAddr, count, out rval);
            }
            finally
            {
                outFile.DecRef(t);
            }
        }
        finally
        {
            inFile.DecRef(t);
        }
    }

    private static Errno CopyFileRangeFiles(KTask t, FileDescription inFile, Addr inOffsetAddr, FileDescription outFile, Addr outOffsetAddr, ulong count, out ulong rval)
    {
        rval = 0;
        var err = CopyFileRangeStat(t, inFile, out Statx inStat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = CopyFileRangeStat(t, outFile, out Statx outStat);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!inFile.IsReadable() || !outFile.IsWritable())
        {
            return Errno.EBADF;
        }
        if ((outFile.StatusFlags() & O_APPEND) != 0)
        {
            return Errno.EBADF;
        }

        long inOffset = -1;
        bool haveInOffset = inOffsetAddr.Value != 0;
        if (haveInOffset)
        {
            if (inFile.Options().DenyPRead)
            {
                return Errno.ESPIPE;
            }
            err = CopyInInt64(t, inOffsetAddr, out inOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        long outOffset = -1;
        bool haveOutOffset = outOffsetAddr.Value != 0;
        if (haveOutOffset)
        {
            if (outFile.Options().DenyPWrite)
            {
                return Errno.ESPIPE;
            }
            err = CopyInInt64(t, outOffsetAddr, out outOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }

        long startIn = inOffset, startOut = outOffset;
        if (!haveInOffset)
        {
            err = inFile.Seek(t, 0, SEEK_CUR, out startIn);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (!haveOutOffset)
        {
            err = outFile.Seek(t, 0, SEEK_CUR, out startOut);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        // Ranges must not wrap.
        if ((ulong)startIn + count < (ulong)startIn || (ulong)startOut + count < (ulong)startOut)
        {
            return Errno.EOVERFLOW;
        }
        if (startIn < 0 || startOut < 0)
        {
            return Errno.EINVAL;
        }
        // Clamp count to the remaining bytes before checking overlap.
        if ((inStat.Mask & STATX_SIZE) != 0)
        {
            long size = (long)inStat.Size;
            if (startIn >= size)
            {
                count = 0;
            }
            else if ((ulong)(size - startIn) is var remaining && count > remaining)
            {
                count = remaining;
            }
        }
        if (count > (ulong)MAX_RW_COUNT)
        {
            count = (ulong)MAX_RW_COUNT;
        }
        // Overlapping ranges within one file are not permitted.
        if ((inStat.Mask & outStat.Mask & STATX_INO) != 0 &&
            inStat.Ino == outStat.Ino &&
            inStat.DevMajor == outStat.DevMajor &&
            inStat.DevMinor == outStat.DevMinor &&
            (ulong)startOut + count > (ulong)startIn && startOut < startIn + (long)count)
        {
            return Errno.EINVAL;
        }
        if (count == 0)
        {
            return Errno.NOERRNO;
        }
        long limit = (long)count;

        long total = 0;
        Errno cprErr = Errno.NOERRNO;
        int bufLen = (int)Math.Min(limit, CopyFileRangeBufSize);
        byte[] buf = ArrayPool<byte>.Shared.Rent(bufLen);
        try
        {
            var io = new BytesIO(buf);
            while (total < limit)
            {
                long chunk = Math.Min(limit - total, bufLen);
                var dst = new IOSequence(io, AddrRangeSeq.Of(new AddrRange(0, (ulong)chunk)), default);
                long readN;
                cprErr = haveInOffset
                    ? inFile.PRead(t, dst, inOffset, default, out readN)
                    : inFile.Read(t, dst, default, out readN);
                if (readN == 0)
                {
                    break;
                }
                long written = 0;
                while (written < readN)
                {
                    var src = new IOSequence(io, AddrRangeSeq.Of(new AddrRange((ulong)written, (ulong)readN)), default);
                    long writeN;
                    cprErr = haveOutOffset
                        ? outFile.PWrite(t, src, outOffset + written, default, out writeN)
                        : outFile.Write(t, src, default, out writeN);
                    written += writeN;
                    if (cprErr != Errno.NOERRNO)
                    {
                        break;
                    }
                }
                long notWritten = readN - written;
                if (notWritten > 0 && !haveInOffset)
                {
                    if (inFile.Seek(t, -notWritten, SEEK_CUR, out _) is var seekErr && seekErr != Errno.NOERRNO)
                    {
                        Log.Warningf($"copy_file_range failed to roll back input file offset: {seekErr.Message()}");
                    }
                }
                if (haveInOffset)
                {
                    inOffset += written;
                }
                if (haveOutOffset)
                {
                    outOffset += written;
                }
                total += written;
                if (written < readN)
                {
                    break;
                }
                if (cprErr == Errno.NOERRNO && t.Interrupted())
                {
                    cprErr = Errno.EINTR;
                    break;
                }
                if (cprErr != Errno.NOERRNO)
                {
                    break;
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }

        if (haveInOffset)
        {
            err = CopyOutInt64(t, inOffsetAddr, inOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (haveOutOffset)
        {
            err = CopyOutInt64(t, outOffsetAddr, outOffset);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        if (total != 0 && cprErr != Errno.NOERRNO && cprErr != GoErr.EOF && cprErr != Errno.EAGAIN)
        {
            // A partial copy succeeded; report it rather than the error.
            cprErr = Errno.NOERRNO;
        }
        rval = (ulong)total;
        return HandleIOError(t, total != 0, cprErr, Errno.ERESTARTSYS, "copy_file_range", inFile);
    }

    // Go: dualWaiter. Waits on one or both files; Destroy unregisters.
    private struct DualWaiter(FileDescription inFile, FileDescription outFile)
    {
        private Entry? _inW;
        private Notification? _inCh;
        private Entry? _outW;
        private Notification? _outCh;

        public Errno WaitForBoth(KTask t)
        {
            if ((inFile.Readiness(EventMaskRead) & EventMaskRead) == 0)
            {
                if (_inCh is null)
                {
                    _inW = Entry.NewChannelEntry(EventMaskRead, out _inCh);
                    var err = inFile.EventRegister(_inW);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    // Readiness may have changed; retry before blocking.
                    return Errno.NOERRNO;
                }
                var berr = t.Block(_inCh);
                if (berr != Errno.NOERRNO)
                {
                    return berr;
                }
            }
            return WaitForOut(t);
        }

        public Errno WaitForOut(KTask t)
        {
            // Readiness of outFile does not guarantee a write will not
            // return EWOULDBLOCK, so it is not checked.
            if (_outCh is null)
            {
                _outW = Entry.NewChannelEntry(EventMaskWrite, out _outCh);
                var err = outFile.EventRegister(_outW);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                return Errno.NOERRNO;
            }
            return t.Block(_outCh);
        }

        public void Destroy()
        {
            if (_inCh is not null)
            {
                inFile.EventUnregister(_inW!);
                _inCh = null;
            }
            if (_outCh is not null)
            {
                outFile.EventUnregister(_outW!);
                _outCh = null;
            }
        }
    }
}
