// Port of the rest of pkg/sentry/kernel/task_usermem.go (strings, vectors,
// iovecs, and I/O sequences over task memory) and Task.IOUsage from
// task_acct.go.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Mm;
using Gvx.Usermem;
using IoUsage = Gvx.Sentry.Usage.IO;

namespace Gvx.Sentry.Kernel;

public sealed partial class Task
{
    private const int IovecLength = 16;

    /// <summary>Notifies the address space that the application changed GS (Go: UserModifiedGS).</summary>
    public Exception? UserModifiedGS() => MemoryManager()!.UserModifiedGS(this);

    /// <summary>The I/O usage of this task (Go: Task.IOUsage).</summary>
    public IoUsage IOUsage() => IoUsage;

    /// <summary>
    /// Copies a NUL-terminated string of at most maxlen bytes from task memory
    /// (Go: CopyInString).
    /// </summary>
    public Errno CopyInString(Addr addr, int maxlen, out ByteString s) =>
        UsermemFuncs.CopyStringIn(this, MemoryManager()!, addr, maxlen, default, out s);

    /// <summary>
    /// Copies a NULL-terminated vector of strings from task memory (Go:
    /// CopyInVector). v holds the strings copied before an error.
    /// </summary>
    public Errno CopyInVector(Addr addr, int maxElemSize, int maxTotalSize, out List<ByteString> v)
    {
        v = [];
        ulong width = Arch().Width();
        Span<byte> b = stackalloc byte[8];
        while (true)
        {
            var err = CopyInBytes(addr, b[..(int)width], out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong argAddr = width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);
            if (argAddr == 0)
            {
                break;
            }
            if (maxTotalSize <= 0)
            {
                v = [];
                return Errno.ENOMEM;
            }
            int thisMax = Math.Min(maxElemSize, maxTotalSize);
            err = CopyInString(new Addr(argAddr), thisMax, out var arg);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            v.Add(arg);
            addr += width;
            maxTotalSize -= arg.Length + 1;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Copies src out as an array of struct iovec (Go: CopyOutIovecs).</summary>
    public Errno CopyOutIovecs(Addr addr, AddrRangeSeq src)
    {
        if (Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        addr.AddLength((ulong)src.NumRanges * IovecLength, out bool ok);
        if (!ok)
        {
            return Errno.EFAULT;
        }
        Span<byte> b = stackalloc byte[IovecLength];
        for (; !src.IsEmpty; src = src.Tail())
        {
            var ar = src.Head();
            BinaryPrimitives.WriteUInt64LittleEndian(b, ar.Start.Value);
            BinaryPrimitives.WriteUInt64LittleEndian(b[8..], ar.Length());
            var err = CopyOutBytes(addr, b, out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            addr += IovecLength;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Copies in numIovecs struct iovecs (Go: CopyInIovecs).</summary>
    public Errno CopyInIovecs(Addr addr, int numIovecs, out AddrRangeSeq ars)
    {
        ars = default;
        if (numIovecs == 1)
        {
            if (Arch().Width() != 8)
            {
                return Errno.ENOSYS;
            }
            var err = MakeIovec(this, addr, out var ar);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ars = AddrRangeSeq.Of(ar).TakeFirst(Linux.MAX_RW_COUNT);
            return Errno.NOERRNO;
        }
        var e2 = CopyInIovecsAsSlice(addr, numIovecs, out var iovecs);
        if (e2 != Errno.NOERRNO)
        {
            return e2;
        }
        ars = iovecs is null ? default : AddrRangeSeq.FromSlice(iovecs);
        return Errno.NOERRNO;
    }

    /// <summary>Copies in numIovecs struct iovecs as an array (Go: CopyInIovecsAsSlice).</summary>
    public Errno CopyInIovecsAsSlice(Addr addr, int numIovecs, out AddrRange[]? dst)
    {
        dst = null;
        if (Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        if (numIovecs == 0)
        {
            return Errno.NOERRNO;
        }
        addr.AddLength((ulong)numIovecs * IovecLength, out bool ok);
        if (!ok)
        {
            return Errno.EFAULT;
        }
        var res = new AddrRange[numIovecs];
        for (int i = 0; i < numIovecs; i++)
        {
            var err = MakeIovec(this, addr, out res[i]);
            if (err != Errno.NOERRNO)
            {
                dst = [];
                return err;
            }
            addr += IovecLength;
        }
        // Truncate to MAX_RW_COUNT.
        ulong total = 0;
        for (int i = 0; i < res.Length; i++)
        {
            ulong dstlen = res[i].Length();
            ulong rem = (ulong)Linux.MAX_RW_COUNT - total;
            if (rem < dstlen)
            {
                res[i] = new AddrRange(res[i].Start, res[i].End - (dstlen - rem));
                dstlen = rem;
            }
            total += dstlen;
        }
        dst = res;
        return Errno.NOERRNO;
    }

    private Errno MakeIovec(ICopyContext ctx, Addr addr, out AddrRange ar)
    {
        ar = default;
        Span<byte> b = stackalloc byte[IovecLength];
        var err = ctx.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong baseAddr = BinaryPrimitives.ReadUInt64LittleEndian(b);
        ulong length = BinaryPrimitives.ReadUInt64LittleEndian(b[8..]);
        if (length > long.MaxValue)
        {
            return Errno.EINVAL;
        }
        if (!MemoryManager()!.CheckIORange(new Addr(baseAddr), (long)length, out ar))
        {
            return Errno.EFAULT;
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// An I/O sequence over [addr, addr+length) of task memory, truncated to
    /// MAX_RW_COUNT (Go: SingleIOSequence).
    /// </summary>
    public Errno SingleIOSequence(Addr addr, long length, IOOpts opts, out IOSequence ioseq)
    {
        if (length > Linux.MAX_RW_COUNT)
        {
            length = Linux.MAX_RW_COUNT;
        }
        var mm = MemoryManager()!;
        if (!mm.CheckIORange(addr, length, out var ar))
        {
            ioseq = default;
            return Errno.EFAULT;
        }
        ioseq = new IOSequence(mm, AddrRangeSeq.Of(ar), opts);
        return Errno.NOERRNO;
    }

    /// <summary>An I/O sequence over iovcnt struct iovecs at addr (Go: IovecsIOSequence).</summary>
    public Errno IovecsIOSequence(Addr addr, int iovcnt, IOOpts opts, out IOSequence ioseq)
    {
        ioseq = default;
        if (iovcnt < 0 || iovcnt > Linux.UIO_MAXIOV)
        {
            return Errno.EINVAL;
        }
        var err = CopyInIovecs(addr, iovcnt, out var ars);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ioseq = new IOSequence(MemoryManager()!, ars, opts);
        return Errno.NOERRNO;
    }

    /// <summary>A copy context over this task's memory with opts, for its own goroutine (Go: OwnCopyContext).</summary>
    public ICopyContext OwnCopyContext(IOOpts opts) => new OwnTaskCopyContext(this, opts);

    /// <summary>A copy context over this task's memory from ctx (Go: CopyContext).</summary>
    public ICopyContext CopyContext(IContext ctx, IOOpts opts) => new TaskCopyContext(ctx, this, opts);

    private sealed class OwnTaskCopyContext(Task t, IOOpts opts) : ICopyContext
    {
        public Span<byte> CopyScratchBuffer(int size) => t.CopyScratchBuffer(size);

        public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n) => t.MemoryManager()!.CopyIn(t, addr, dst, opts, out n);

        public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n) => t.MemoryManager()!.CopyOut(t, addr, src, opts, out n);
    }

    private sealed class TaskCopyContext(IContext ctx, Task t, IOOpts opts) : ICopyContext
    {
        public Span<byte> CopyScratchBuffer(int size) => ctx is Task ct ? ct.CopyScratchBuffer(size) : new byte[size];

        private Errno GetMemoryManager(out MemoryManager? mm)
        {
            lock (t.Mu)
            {
                mm = t.MemoryManager();
                if (mm is null)
                {
                    return Errno.ESRCH;
                }
                if (!mm.IncUsers())
                {
                    mm = null;
                    return Errno.EFAULT;
                }
                return Errno.NOERRNO;
            }
        }

        public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n)
        {
            n = 0;
            var err = GetMemoryManager(out var mm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return mm!.CopyIn(ctx, addr, dst, opts, out n);
            }
            finally
            {
                mm!.DecUsers(ctx);
            }
        }

        public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n)
        {
            n = 0;
            var err = GetMemoryManager(out var mm);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                return mm!.CopyOut(ctx, addr, src, opts, out n);
            }
            finally
            {
                mm!.DecUsers(ctx);
            }
        }
    }
}
