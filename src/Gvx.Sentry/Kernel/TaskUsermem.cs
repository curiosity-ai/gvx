// Port of pkg/sentry/kernel/task_usermem.go: copy contexts, strings,
// iovecs, and I/O sequences in a task's address space.

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Sentry.Mm;
using Gvx.Usermem;

namespace Gvx.Sentry.Kernel;

/// <summary>
/// Copies to and from another task's address space with fixed options (Go:
/// taskCopyContext).
/// </summary>
public sealed class TaskCopyContext : ICopyContext
{
    private readonly IContext _ctx;
    private readonly Task _t;
    private readonly IOOpts _opts;

    internal TaskCopyContext(IContext ctx, Task t, IOOpts opts)
    {
        _ctx = ctx;
        _t = t;
        _opts = opts;
    }

    /// <inheritdoc/>
    public Span<byte> CopyScratchBuffer(int size) =>
        _ctx is Task ctxTask ? ctxTask.CopyScratchBuffer(size) : new byte[size];

    private Errno GetMemoryManager(out MemoryManager? tmm)
    {
        lock (_t.Mu)
        {
            tmm = _t.MemoryManager();
            if (tmm is null)
            {
                return Errno.ESRCH;
            }
            if (!tmm.IncUsers())
            {
                tmm = null;
                return Errno.EFAULT;
            }
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n)
    {
        n = 0;
        var err = GetMemoryManager(out var tmm);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return tmm!.CopyIn(_ctx, addr, dst, _opts, out n);
        }
        finally
        {
            tmm!.DecUsers(_ctx);
        }
    }

    /// <inheritdoc/>
    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n)
    {
        n = 0;
        var err = GetMemoryManager(out var tmm);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        try
        {
            return tmm!.CopyOut(_ctx, addr, src, _opts, out n);
        }
        finally
        {
            tmm!.DecUsers(_ctx);
        }
    }
}

/// <summary>
/// Copies to and from a task's own address space with fixed options, on its
/// task goroutine (Go: ownTaskCopyContext).
/// </summary>
public sealed class OwnTaskCopyContext : ICopyContext
{
    private readonly Task _t;
    private readonly IOOpts _opts;

    internal OwnTaskCopyContext(Task t, IOOpts opts)
    {
        _t = t;
        _opts = opts;
    }

    /// <inheritdoc/>
    public Span<byte> CopyScratchBuffer(int size) => _t.CopyScratchBuffer(size);

    /// <inheritdoc/>
    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n) =>
        _t.MemoryManager()!.CopyIn(_t, addr, dst, _opts, out n);

    /// <inheritdoc/>
    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n) =>
        _t.MemoryManager()!.CopyOut(_t, addr, src, _opts, out n);
}

public sealed partial class Task : ICopyContext
{
    // The size of a struct iovec on 64-bit architectures.
    private const int IovecLength = 16;

    /// <summary>A copy context over this task's address space with opts (Go: CopyContext).</summary>
    public TaskCopyContext CopyContext(IContext ctx, IOOpts opts) => new(ctx, this, opts);

    /// <summary>
    /// A copy context over this task's address space with opts, for use on
    /// the task goroutine only (Go: OwnCopyContext).
    /// </summary>
    public OwnTaskCopyContext OwnCopyContext(IOOpts opts) => new(this, opts);

    /// <summary>Notifies the address space that the application changed GS (Go: UserModifiedGS).</summary>
    public Exception? UserModifiedGS() => MemoryManager()!.UserModifiedGS(this);

    /// <summary>
    /// Copies in a NUL-terminated string of at most maxlen bytes (Go:
    /// CopyInString). On the task goroutine.
    /// </summary>
    public Errno CopyInString(Addr addr, int maxlen, out ByteString s) =>
        UsermemFuncs.CopyStringIn(this, MemoryManager()!, addr, maxlen, default, out s);

    /// <summary>
    /// Copies in a NULL-terminated vector of strings (Go: CopyInVector).
    /// maxTotalSize bounds the lengths of all elements plus their count. On
    /// error, v holds the elements read so far, except that ENOMEM clears it,
    /// as in Go.
    /// </summary>
    public Errno CopyInVector(Addr addr, int maxElemSize, int maxTotalSize, out List<ByteString>? v)
    {
        v = null;
        int width = (int)Arch().Width();
        Span<byte> argAddr = stackalloc byte[8];
        while (true)
        {
            var err = CopyInBytes(addr, argAddr[..width], out _);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong value = width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(argAddr) : BinaryPrimitives.ReadUInt32LittleEndian(argAddr);
            if (value == 0)
            {
                return Errno.NOERRNO;
            }
            // Each string counts its terminating NUL, so each needs at least
            // one byte of space.
            if (maxTotalSize <= 0)
            {
                v = null;
                return Errno.ENOMEM;
            }
            int thisMax = Math.Min(maxElemSize, maxTotalSize);
            err = CopyInString(new Addr(value), thisMax, out var arg);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            (v ??= []).Add(arg);
            addr = new Addr(addr.Value + (ulong)width);
            maxTotalSize -= arg.Length + 1;
        }
    }

    /// <summary>
    /// Writes src as an array of struct iovecs at addr (Go: CopyOutIovecs).
    /// On the task goroutine.
    /// </summary>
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
        var b = CopyScratchBuffer(IovecLength);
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
            addr = new Addr(addr.Value + IovecLength);
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Reads numIovecs struct iovecs at addr (Go: CopyInIovecs). On the task
    /// goroutine.
    /// </summary>
    public Errno CopyInIovecs(Addr addr, int numIovecs, out AddrRangeSeq ars)
    {
        ars = default;
        // A single iovec needs no array.
        if (numIovecs == 1)
        {
            return CopyInIovec(this, addr, out ars);
        }
        var err = CopyInIovecs(this, addr, numIovecs, out var iovecs);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (iovecs is not null)
        {
            ars = AddrRangeSeq.FromSlice(iovecs);
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Reads numIovecs struct iovecs at addr into an array (Go:
    /// CopyInIovecsAsSlice). The array is null when numIovecs is 0.
    /// </summary>
    public Errno CopyInIovecsAsSlice(Addr addr, int numIovecs, out AddrRange[]? iovecs) =>
        CopyInIovecs(this, addr, numIovecs, out iovecs);

    private Errno CopyInIovec(ICopyContext ctx, Addr addr, out AddrRangeSeq ars)
    {
        ars = default;
        if (Arch().Width() != 8)
        {
            return Errno.ENOSYS;
        }
        var b = ctx.CopyScratchBuffer(IovecLength);
        var err = MakeIovec(ctx, addr, b, out var ar);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ars = AddrRangeSeq.Of(ar).TakeFirst(Linux.MAX_RW_COUNT);
        return Errno.NOERRNO;
    }

    // Reads numIovecs struct iovecs at addr, as Linux's
    // rw_copy_check_uvector(): a length beyond an ssize_t is EINVAL; a range
    // that wraps or leaves the application range is EFAULT; the total is
    // silently truncated to MAX_RW_COUNT (Go: copyInIovecs).
    private Errno CopyInIovecs(ICopyContext ctx, Addr addr, int numIovecs, out AddrRange[]? dst)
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
        var result = new AddrRange[numIovecs];
        var b = ctx.CopyScratchBuffer(IovecLength);
        for (int i = 0; i < numIovecs; i++)
        {
            var err = MakeIovec(ctx, addr, b, out result[i]);
            if (err != Errno.NOERRNO)
            {
                dst = [];
                return err;
            }
            addr = new Addr(addr.Value + IovecLength);
        }
        ulong total = 0;
        for (int i = 0; i < result.Length; i++)
        {
            ulong dstlen = result[i].Length();
            ulong rem = (ulong)Linux.MAX_RW_COUNT - total;
            if (rem < dstlen)
            {
                result[i] = new AddrRange(result[i].Start, new Addr(result[i].End.Value - (dstlen - rem)));
                dstlen = rem;
            }
            total += dstlen;
        }
        dst = result;
        return Errno.NOERRNO;
    }

    private Errno MakeIovec(ICopyContext ctx, Addr addr, Span<byte> b, out AddrRange ar)
    {
        ar = default;
        var err = ctx.CopyInBytes(addr, b, out _);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var bas = new Addr(BinaryPrimitives.ReadUInt64LittleEndian(b));
        ulong length = BinaryPrimitives.ReadUInt64LittleEndian(b[8..]);
        if (length > long.MaxValue)
        {
            return Errno.EINVAL;
        }
        return MemoryManager()!.CheckIORange(bas, (long)length, out ar) ? Errno.NOERRNO : Errno.EFAULT;
    }

    /// <summary>
    /// An I/O sequence over [addr, addr+length) in this task's address space,
    /// truncated to MAX_RW_COUNT; EFAULT if it leaves the application range
    /// (Go: SingleIOSequence).
    /// </summary>
    public Errno SingleIOSequence(Addr addr, long length, IOOpts opts, out IOSequence seq)
    {
        seq = default;
        if (length > Linux.MAX_RW_COUNT)
        {
            length = Linux.MAX_RW_COUNT;
        }
        var mm = MemoryManager()!;
        if (!mm.CheckIORange(addr, length, out var ar))
        {
            return Errno.EFAULT;
        }
        seq = new IOSequence(mm, AddrRangeSeq.Of(ar), opts);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// An I/O sequence over the iovcnt struct iovecs at addr; opts applies to
    /// the sequence, not to reading the iovecs (Go: IovecsIOSequence).
    /// </summary>
    public Errno IovecsIOSequence(Addr addr, int iovcnt, IOOpts opts, out IOSequence seq)
    {
        seq = default;
        if (iovcnt < 0 || iovcnt > Linux.UIO_MAXIOV)
        {
            return Errno.EINVAL;
        }
        var err = CopyInIovecs(addr, iovcnt, out var ars);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        seq = new IOSequence(MemoryManager()!, ars, opts);
        return Errno.NOERRNO;
    }
}
