// Port of pkg/sentry/kernel/pipe: pipe.go, pipe_util.go, pipe_unsafe.go,
// and save_restore.go.
//
// Go passes closures over safemem.BlockSeq to the locked helpers. The port
// passes struct visitors (IBlocksFunc), so the JIT specializes each caller
// and no delegate is allocated.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Usermem;
using Gvx.Waiter;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using Lock = System.Threading.Lock;
using WaiterQueue = Gvx.Waiter.Queue;

namespace Gvx.Sentry.Kernel.Pipe;

/// <summary>A function over a block sequence (Go: func(safemem.BlockSeq) (uint64, error)).</summary>
internal interface IBlocksFunc
{
    Errno Call(BlockSeq bs, out ulong n);
}

/// <summary>A pipe buffer shared by readers and writers (Go pipe.Pipe).</summary>
public sealed partial class Pipe
{
    /// <summary>The smallest pipe size (Go MinimumPipeSize).</summary>
    public static readonly long MinimumPipeSize = (long)HostArch.PageSize;

    /// <summary>The default pipe size (Go DefaultPipeSize).</summary>
    public static readonly long DefaultPipeSize = 16 * (long)HostArch.PageSize;

    /// <summary>The largest pipe size, as /proc/sys/fs/pipe-max-size reports.</summary>
    public const long MaximumPipeSize = 1048576;

    // Writes of at most this size are atomic.
    private const long AtomicIOBytes = 4096;

    private static long s_nextOrder;

    internal readonly WaiterQueue Queue = new();
    internal readonly bool IsNamed;
    private AtomicInt32 _readers;
    private AtomicInt32 _totalReaders;
    private AtomicInt32 _writers;
    internal AtomicInt32 WriterGeneration;

    // Protects the buffer fields. Go orders two pipe locks by address; the
    // port orders them by a creation sequence number.
    internal readonly Lock Mu = new();
    private readonly long _order = Interlocked.Increment(ref s_nextOrder);

    private byte[] _buf = [];
    private readonly Block[] _bufBlocks = new Block[2];
    private BlockSeq _bufBlockSeq;
    private long _off;
    internal long Size;
    internal long Max;

    /// <summary>Returns a pipe of at least sizeBytes, clamped to [MinimumPipeSize, MaximumPipeSize].</summary>
    public Pipe(bool isNamed, long sizeBytes)
    {
        IsNamed = isNamed;
        WriterGeneration = new AtomicInt32(InitialWriterGeneration(isNamed));
        Max = Math.Min(Math.Max(sizeBytes, MinimumPipeSize), MaximumPipeSize);
    }

    internal static int InitialWriterGeneration(bool isNamed) => isNamed ? 1 : 0;

    internal long PeekLocked<T>(long off, long count, ref T f, out Errno err)
        where T : IBlocksFunc, allows ref struct
    {
        BlockSeq srcs = ReadableBlocksLocked(off, count, out err);
        if (srcs.IsEmpty)
        {
            return 0;
        }
        err = f.Call(srcs, out ulong n);
        return (long)n;
    }

    internal BlockSeq ReadableBlocksLocked(long off, long count, out Errno err)
    {
        err = Errno.NOERRNO;
        if (count == 0)
        {
            return default;
        }
        long rem = Size - off;
        if (count > rem)
        {
            if (rem == 0)
            {
                err = HasWriters() ? Errno.EAGAIN : GoErr.EOF;
                return default;
            }
            count = rem;
        }
        long pipeOff = _off + off;
        long max = _buf.Length;
        if (pipeOff >= max)
        {
            pipeOff -= max;
        }
        return _bufBlockSeq.DropFirst64((ulong)pipeOff).TakeFirst64((ulong)count);
    }

    internal void ConsumeLocked(long n)
    {
        _off += n;
        long max = _buf.Length;
        if (_off >= max)
        {
            _off -= max;
        }
        Size -= n;
    }

    internal long WriteLocked<T>(long count, ref T f, out Errno err)
        where T : IBlocksFunc, allows ref struct
    {
        if (!HasReaders())
        {
            err = Errno.EPIPE;
            return 0;
        }
        long avail = Max - Size;
        if (avail == 0)
        {
            err = Errno.EAGAIN;
            return 0;
        }
        bool @short = false;
        if (count > avail)
        {
            if (count <= AtomicIOBytes)
            {
                err = Errno.EAGAIN;
                return 0;
            }
            count = avail;
            @short = true;
        }

        long newLen = Size + count, oldCap = _buf.Length;
        if (newLen > oldCap)
        {
            Grow(newLen, oldCap);
        }

        long woff = _off + Size;
        if (woff >= _buf.Length)
        {
            woff -= _buf.Length;
        }
        BlockSeq bs = _bufBlockSeq.DropFirst64((ulong)woff).TakeFirst64((ulong)count);
        err = f.Call(bs, out ulong doneU64);
        long done = (long)doneU64;
        Size += done;
        if (done < count || err != Errno.NOERRNO)
        {
            return done;
        }
        if (@short)
        {
            err = Errno.EAGAIN;
        }
        return done;
    }

    private void Grow(long newLen, long oldCap)
    {
        long newCap = oldCap * 2;
        if (oldCap == 0)
        {
            newCap = 8;
        }
        while (newLen > newCap)
        {
            newCap *= 2;
        }
        if (newCap > Max)
        {
            newCap = Max;
        }
        byte[] newBuf = new byte[newCap];
        BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(newBuf)), _bufBlockSeq.DropFirst64((ulong)_off).TakeFirst64((ulong)Size), out _);
        _buf = newBuf;
        RebuildBufferViews();
        _off = 0;
    }

    private void RebuildBufferViews()
    {
        _bufBlocks[0] = Block.FromSafeSlice(_buf);
        _bufBlocks[1] = _bufBlocks[0];
        _bufBlockSeq = BlockSeq.FromSlice(_bufBlocks);
    }

    /// <summary>Restores the buffer views after a restore (Go afterLoad).</summary>
    internal void AfterLoad()
    {
        lock (Mu)
        {
            RebuildBufferViews();
        }
    }

    internal (int Generation, bool HasWriter) ROpen()
    {
        (int, bool) r;
        if (IsNamed)
        {
            lock (Mu)
            {
                r = ROpenLocked();
            }
        }
        else
        {
            r = ROpenLocked();
        }
        Queue.Notify(EventMask.EventInternal);
        return r;
    }

    private (int, bool) ROpenLocked()
    {
        _readers.Add(1);
        _totalReaders.Add(1);
        return (WriterGeneration.Load(), HasWriters());
    }

    internal void WOpen()
    {
        lock (Mu)
        {
            _writers.Add(1);
            WriterGeneration.Add(1);
        }
        Queue.Notify(EventMask.EventInternal);
    }

    internal void RClose()
    {
        int n = _readers.Add(-1);
        if (n < 0)
        {
            throw new InvalidOperationException($"Refcounting bug, pipe has negative readers: {n}");
        }
    }

    internal void WClose()
    {
        int n = _writers.Add(-1);
        if (n < 0)
        {
            throw new InvalidOperationException($"Refcounting bug, pipe has negative writers: {n}.");
        }
    }

    internal int TotalReaders() => _totalReaders.Load();

    /// <summary>Whether the pipe has readers.</summary>
    public bool HasReaders() => _readers.Load() > 0;

    /// <summary>Whether the pipe has writers.</summary>
    public bool HasWriters() => _writers.Load() > 0;

    internal EventMask RReadinessLocked(int initialWriters)
    {
        EventMask ready = 0;
        if (HasReaders() && Size != 0)
        {
            ready |= EventMask.ReadableEvents;
        }
        if (!HasWriters() && WriterGeneration.Load() != initialWriters)
        {
            ready |= EventMask.EventHUp;
        }
        return ready;
    }

    internal EventMask RReadiness(int initialWriters)
    {
        lock (Mu)
        {
            return RReadinessLocked(initialWriters);
        }
    }

    internal EventMask WReadinessLocked()
    {
        EventMask ready = 0;
        if (HasWriters() && Size < Max)
        {
            ready |= EventMask.WritableEvents;
        }
        if (!HasReaders())
        {
            ready |= EventMask.EventErr;
        }
        return ready;
    }

    internal EventMask WReadiness()
    {
        lock (Mu)
        {
            return WReadinessLocked();
        }
    }

    internal EventMask RWReadiness()
    {
        lock (Mu)
        {
            return RReadinessLocked(InitialWriterGeneration(IsNamed)) | WReadinessLocked();
        }
    }

    /// <summary>Registers e on the pipe's queue.</summary>
    public Errno EventRegister(Entry e)
    {
        Queue.EventRegister(e);
        return Errno.NOERRNO;
    }

    /// <summary>Unregisters e.</summary>
    public void EventUnregister(Entry e) => Queue.EventUnregister(e);

    internal long Queued()
    {
        lock (Mu)
        {
            return Size;
        }
    }

    /// <summary>Sets the pipe capacity (F_SETPIPE_SZ).</summary>
    public Errno SetFifoSize(long size, out long result)
    {
        result = 0;
        if (size < 0)
        {
            return Errno.EINVAL;
        }
        if (size < MinimumPipeSize)
        {
            size = MinimumPipeSize;
        }
        if (size > MaximumPipeSize)
        {
            return Errno.EPERM;
        }
        lock (Mu)
        {
            if (size < Size)
            {
                return Errno.EBUSY;
            }
            Max = size;
        }
        result = size;
        return Errno.NOERRNO;
    }

    /// <summary>Drops one reader and one writer (Go Pipe.Release).</summary>
    public void Release(IContext ctx)
    {
        RClose();
        WClose();
        Queue.Notify(EventMask.ReadableEvents | EventMask.WritableEvents);
    }

    private struct CopyOutToSeq(IContext ctx, IOSequence dst) : IBlocksFunc
    {
        public Errno Call(BlockSeq srcs, out ulong done)
        {
            done = 0;
            while (!srcs.IsEmpty)
            {
                Block src = srcs.Head();
                Errno err = dst.CopyOut(ctx, src.ToSpan(), out int n);
                done += (ulong)n;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                dst = dst.DropFirst(n);
                srcs = srcs.Tail();
            }
            return Errno.NOERRNO;
        }
    }

    private struct CopyInFromSeq(IContext ctx, IOSequence src) : IBlocksFunc
    {
        public Errno Call(BlockSeq dsts, out ulong done)
        {
            done = 0;
            while (!dsts.IsEmpty)
            {
                Block dst = dsts.Head();
                Errno err = src.CopyIn(ctx, dst.ToSpan(), out int n);
                done += (ulong)n;
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                src = src.DropFirst(n);
                dsts = dsts.Tail();
            }
            return Errno.NOERRNO;
        }
    }

    private readonly struct ToStream(Stream w) : IBlocksFunc
    {
        public Errno Call(BlockSeq srcs, out ulong n) => new FromIOWriter(w).WriteFromBlocks(srcs, out n);
    }

    private readonly struct FromStream(Stream r) : IBlocksFunc
    {
        public Errno Call(BlockSeq dsts, out ulong n) => new FromIOReader(r).ReadToBlocks(dsts, out n);
    }

    /// <summary>Reads into dst (Go Pipe.Read).</summary>
    public Errno Read(IContext ctx, IOSequence dst, out long n)
    {
        var f = new CopyOutToSeq(ctx, dst);
        Errno err = ReadImpl(dst.NumBytes, ref f, true, out n);
        if (n > 0)
        {
            Queue.Notify(EventMask.WritableEvents);
        }
        return err;
    }

    private Errno ReadImpl<T>(long count, ref T f, bool removeFromSrc, out long n)
        where T : IBlocksFunc, allows ref struct
    {
        lock (Mu)
        {
            n = PeekLocked(0, count, ref f, out Errno err);
            if (n > 0 && removeFromSrc)
            {
                ConsumeLocked(n);
            }
            return err;
        }
    }

    /// <summary>Copies up to count bytes into w; without dup they leave the pipe (Go WriteTo).</summary>
    public Errno WriteTo(IContext ctx, Stream w, long count, bool dup, out long n)
    {
        var f = new ToStream(w);
        Errno err = ReadImpl(count, ref f, !dup, out n);
        if (n > 0 && !dup)
        {
            Queue.Notify(EventMask.WritableEvents);
        }
        return err;
    }

    /// <summary>Writes from src (Go Pipe.Write). Sends SIGPIPE on EPIPE.</summary>
    public Errno Write(IContext ctx, IOSequence src, out long n)
    {
        var f = new CopyInFromSeq(ctx, src);
        Errno err = WriteImpl(src.NumBytes, ref f, out n);
        if (n > 0)
        {
            Queue.Notify(EventMask.ReadableEvents);
        }
        if (err == Errno.EPIPE)
        {
            SendSigPipe(ctx);
        }
        return err;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void SendSigPipe(IContext ctx) => Linux.SignalNoInfoFuncFromContext(ctx)?.Invoke(new Signal(Linux.SIGPIPE));

    private long WriteImpl<T>(long count, ref T f, out Errno err)
        where T : IBlocksFunc, allows ref struct
    {
        lock (Mu)
        {
            return WriteLocked(count, ref f, out err);
        }
    }

    private Errno WriteImpl<T>(long count, ref T f, out long n)
        where T : IBlocksFunc, allows ref struct
    {
        n = WriteImpl(count, ref f, out Errno err);
        return err;
    }

    /// <summary>Copies up to count bytes from r into the pipe (Go ReadFrom).</summary>
    public Errno ReadFrom(IContext ctx, Stream r, long count, out long n)
    {
        var f = new FromStream(r);
        Errno err = WriteImpl(count, ref f, out n);
        if (n > 0)
        {
            Queue.Notify(EventMask.ReadableEvents);
        }
        return err;
    }

    /// <summary>Returns the ready events within mask.</summary>
    public EventMask Readiness(EventMask mask) => RWReadiness() & mask;

    /// <summary>Handles FIONREAD; other commands fail with ENOTTY.</summary>
    public Errno Ioctl(IContext ctx, IIO io, ulong sysno, in SyscallArguments args, out ulong result)
    {
        result = 0;
        if (args[1].Int() != Linux.FIONREAD)
        {
            return Errno.ENOTTY;
        }
        long v = Queued();
        if (v > int.MaxValue)
        {
            v = int.MaxValue;
        }
        Span<byte> buf = stackalloc byte[4];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(buf, (int)v);
        return io.CopyOut(ctx, args[2].Pointer(), buf, default, out _);
    }

    /// <summary>Locks x and y in a fixed order and returns them in locking order.</summary>
    internal static (Pipe First, Pipe Second) LockTwoPipes(Pipe x, Pipe y)
    {
        if (x._order < y._order)
        {
            x.Mu.Enter();
            y.Mu.Enter();
            return (x, y);
        }
        y.Mu.Enter();
        x.Mu.Enter();
        return (y, x);
    }

    private readonly struct CopyFromSeq(BlockSeq srcs, Errno srcErr) : IBlocksFunc
    {
        public Errno Call(BlockSeq dsts, out ulong n)
        {
            if (srcErr != Errno.NOERRNO)
            {
                n = 0;
                return srcErr;
            }
            return BlockSeq.CopySeq(dsts, srcs, out n);
        }
    }

    /// <summary>Moves up to count bytes from src to dst (splice between pipes).</summary>
    public static Errno Splice(IContext ctx, VFSPipeFD dst, VFSPipeFD src, long count, out long n) =>
        SpliceOrTee(dst, src, count, true, out n);

    /// <summary>Copies up to count bytes from src to dst (tee).</summary>
    public static Errno Tee(IContext ctx, VFSPipeFD dst, VFSPipeFD src, long count, out long n) =>
        SpliceOrTee(dst, src, count, false, out n);

    private static Errno SpliceOrTee(VFSPipeFD dst, VFSPipeFD src, long count, bool removeFromSrc, out long n)
    {
        if (dst.Pipe() == src.Pipe())
        {
            n = 0;
            return Errno.EINVAL;
        }
        Pipe dp = dst.Pipe(), sp = src.Pipe();
        (Pipe first, Pipe second) = LockTwoPipes(dp, sp);
        Errno err;
        try
        {
            BlockSeq srcs = sp.ReadableBlocksLocked(0, count, out Errno srcErr);
            var f = new CopyFromSeq(srcs, srcErr);
            n = dp.WriteLocked(count, ref f, out err);
            if (n > 0 && removeFromSrc)
            {
                sp.ConsumeLocked(n);
            }
        }
        finally
        {
            second.Mu.Exit();
            first.Mu.Exit();
        }
        if (n > 0)
        {
            dp.Queue.Notify(EventMask.ReadableEvents);
            if (removeFromSrc)
            {
                sp.Queue.Notify(EventMask.WritableEvents);
            }
        }
        return err;
    }
}
