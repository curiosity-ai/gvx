// Port of pkg/sentry/kernel/pipe/vfs.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;

namespace Gvx.Sentry.Kernel.Pipe;

/// <summary>A pipe with its VFS file descriptions (Go pipe.VFSPipe).</summary>
public sealed partial class VFSPipe : Gvx.Sentry.Fsimpl.Chunkcache.IFifoOpener
{
    private readonly Pipe _pipe;

    /// <summary>Returns a pipe with a buffer of at least sizeBytes (Go NewVFSPipe).</summary>
    public VFSPipe(bool isNamed, long sizeBytes) => _pipe = new Pipe(isNamed, sizeBytes) { Owner = this };

    /// <summary>The pipe.</summary>
    public Pipe Pipe() => _pipe;

    /// <summary>Returns a read end and a write end, as pipe(2) does.</summary>
    public Errno ReaderWriterPair(IContext ctx, Mount mnt, Dentry vfsd, uint statusFlags, out FileDescription? r, out FileDescription? w)
    {
        r = null;
        w = null;
        Credentials creds = AuthPkg.CredentialsFromContext(ctx);
        var locks = new FileLocks();
        Errno err = NewFD(mnt, vfsd, Linux.O_RDONLY | statusFlags, locks, creds, out VFSPipeFD? rfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        _pipe.ROpen();
        err = NewFD(mnt, vfsd, Linux.O_WRONLY | statusFlags, locks, creds, out VFSPipeFD? wfd);
        if (err != Errno.NOERRNO)
        {
            rfd!.Vfsfd.DecRef(ctx);
            return err;
        }
        _pipe.WOpen();
        r = rfd!.Vfsfd;
        w = wfd!.Vfsfd;
        return Errno.NOERRNO;
    }

    /// <summary>fallocate on a pipe fails with ESPIPE.</summary>
    public Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.ESPIPE;

    /// <summary>Opens the pipe as a FIFO, with the blocking rules of fifo(7).</summary>
    public Errno Open(IContext ctx, Mount mnt, Dentry vfsd, uint statusFlags, FileLocks locks, out FileDescription? result)
    {
        result = null;
        bool readable = Vfs.Vfs.MayReadFileWithOpenFlags(statusFlags);
        bool writable = Vfs.Vfs.MayWriteFileWithOpenFlags(statusFlags);
        if (!readable && !writable)
        {
            return Errno.EINVAL;
        }
        bool nonblocking = (statusFlags & Linux.O_NONBLOCK) != 0;
        if (_pipe.IsNamed && writable && !readable && nonblocking && !_pipe.HasReaders())
        {
            return Errno.ENXIO;
        }
        Errno err = NewFD(mnt, vfsd, statusFlags, locks, AuthPkg.CredentialsFromContext(ctx), out VFSPipeFD? fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        if (readable && writable)
        {
            _pipe.ROpen();
            _pipe.WOpen();
        }
        else if (readable)
        {
            (int generation, bool hasWriter) = _pipe.ROpen();
            if (_pipe.IsNamed && nonblocking && !hasWriter)
            {
                fd!.InitialWriters = generation;
            }
            while (_pipe.IsNamed && !nonblocking && !hasWriter && !_pipe.HasWriters() && generation == _pipe.WriterGeneration.Load())
            {
                if (!ctx.BlockOn(new WaitWriters(_pipe), EventMask.EventInternal))
                {
                    fd!.Vfsfd.DecRef(ctx);
                    return Errno.EINTR;
                }
            }
        }
        else
        {
            int tReaders = _pipe.TotalReaders();
            _pipe.WOpen();
            while (_pipe.IsNamed && !nonblocking && !_pipe.HasReaders() && tReaders == _pipe.TotalReaders())
            {
                if (!ctx.BlockOn(new WaitReaders(_pipe), EventMask.EventInternal))
                {
                    fd!.Vfsfd.DecRef(ctx);
                    return Errno.EINTR;
                }
            }
        }
        result = fd!.Vfsfd;
        return Errno.NOERRNO;
    }

    private Errno NewFD(Mount mnt, Dentry vfsd, uint statusFlags, FileLocks locks, Credentials creds, out VFSPipeFD? fd)
    {
        var f = new VFSPipeFD(_pipe, locks);
        Errno err = f.Vfsfd.Init(f, statusFlags, creds, mnt, vfsd, new FileDescriptionOptions
        {
            DenyPRead = true,
            DenyPWrite = true,
            UseDentryMetadata = true,
            SpecialFile = true,
        });
        fd = err == Errno.NOERRNO ? f : null;
        return err;
    }

    /// <summary>Waits for readers to appear (Go waitReaders).</summary>
    private sealed class WaitReaders(Pipe p) : IWaitable
    {
        public EventMask Readiness(EventMask mask) => p.RWReadiness() & mask;

        public Errno EventRegister(Entry e)
        {
            p.Queue.EventRegister(e);
            if (p.HasReaders())
            {
                e.NotifyEvent(EventMask.EventInternal);
            }
            return Errno.NOERRNO;
        }

        public void EventUnregister(Entry e) => p.Queue.EventUnregister(e);
    }

    /// <summary>Waits for writers to appear (Go waitWriters).</summary>
    private sealed class WaitWriters(Pipe p) : IWaitable
    {
        public EventMask Readiness(EventMask mask) => p.RWReadiness() & mask;

        public Errno EventRegister(Entry e)
        {
            p.Queue.EventRegister(e);
            if (p.HasWriters())
            {
                e.NotifyEvent(EventMask.EventInternal);
            }
            return Errno.NOERRNO;
        }

        public void EventUnregister(Entry e) => p.Queue.EventUnregister(e);
    }
}

/// <summary>A file description of a pipe end (Go pipe.VFSPipeFD). It is also the IO splices use.</summary>
public sealed partial class VFSPipeFD : FileDescriptionImpl, IIO
{
    /// <summary>The VFS file description.</summary>
    public readonly FileDescription Vfsfd = new();

    private readonly Pipe _pipe;

    /// <summary>The writer generation at open; nonzero for nonblocking FIFO readers opened without a writer.</summary>
    internal int InitialWriters;

    // The next address splices expect. Guarded by the pipe's mutex.
    private ulong _lastAddr;

    internal VFSPipeFD(Pipe pipe, FileLocks locks)
    {
        _pipe = pipe;
        InitLocks(locks);
    }

    /// <summary>The pipe.</summary>
    public Pipe Pipe() => _pipe;

    /// <inheritdoc/>
    public override void Release(IContext ctx)
    {
        EventMask ev = 0;
        if (Vfsfd.IsReadable())
        {
            _pipe.RClose();
            ev |= EventMask.WritableEvents;
            if (!_pipe.HasReaders())
            {
                ev |= EventMask.EventErr;
            }
        }
        if (Vfsfd.IsWritable())
        {
            _pipe.WClose();
            ev |= EventMask.ReadableEvents | EventMask.EventHUp;
        }
        if (ev == 0)
        {
            throw new InvalidOperationException("invalid pipe flags: must be readable, writable, or both");
        }
        _pipe.Queue.Notify(ev);
    }

    /// <inheritdoc/>
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    /// <inheritdoc/>
    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    /// <inheritdoc/>
    public override EventMask Readiness(EventMask mask)
    {
        bool r = Vfsfd.IsReadable(), w = Vfsfd.IsWritable();
        if (r && w)
        {
            return _pipe.RWReadiness();
        }
        if (r)
        {
            return _pipe.RReadiness(InitialWriters);
        }
        if (w)
        {
            return _pipe.WReadiness();
        }
        throw new InvalidOperationException("pipe FD is neither readable nor writable");
    }

    /// <inheritdoc/>
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.ESPIPE;

    /// <inheritdoc/>
    public override Errno EventRegister(Entry e)
    {
        _pipe.EventRegister(e);
        e.NotifyEvent(Readiness(~(EventMask)0));
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public override void EventUnregister(Entry e) => _pipe.EventUnregister(e);

    /// <inheritdoc/>
    public override bool Epollable() => true;

    /// <inheritdoc/>
    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n) => _pipe.Read(ctx, dst, out n);

    /// <inheritdoc/>
    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n) => _pipe.Write(ctx, src, out n);

    /// <inheritdoc/>
    public override Errno Ioctl(IContext ctx, IIO uio, ulong sysno, in SyscallArguments args, out ulong result) =>
        _pipe.Ioctl(ctx, uio, sysno, args, out result);

    /// <summary>The pipe capacity (F_GETPIPE_SZ).</summary>
    public long PipeSize()
    {
        lock (_pipe.Mu)
        {
            return _pipe.Max;
        }
    }

    /// <summary>Sets the pipe capacity (F_SETPIPE_SZ).</summary>
    public Errno SetPipeSize(long size, out long result) => _pipe.SetFifoSize(size, out result);

    /// <summary>Writes up to count bytes from the pipe to a non-pipe file.</summary>
    public Errno SpliceToNonPipe(IContext ctx, FileDescription @out, long off, long count, out long n)
    {
        Errno err;
        _pipe.Mu.Enter();
        try
        {
            if (count > _pipe.Size)
            {
                count = _pipe.Size;
            }
            var src = new IOSequence(this, AddrRangeSeq.Of(new AddrRange(new Addr(0), new Addr((ulong)count))), default);
            _lastAddr = 0;
            err = off == -1 ? @out.Write(ctx, src, default, out n) : @out.PWrite(ctx, src, off, default, out n);
            _pipe.ConsumeLocked(n);
            if (n == 0 && err == Errno.NOERRNO && _pipe.Size == 0 && _pipe.HasWriters())
            {
                err = Errno.EAGAIN;
            }
        }
        finally
        {
            _pipe.Mu.Exit();
        }
        if (n > 0)
        {
            _pipe.Queue.Notify(EventMask.WritableEvents);
        }
        return err;
    }

    /// <summary>Reads up to count bytes from a non-pipe file into the pipe.</summary>
    public Errno SpliceFromNonPipe(IContext ctx, FileDescription @in, long off, long count, out long n)
    {
        var dst = new IOSequence(this, AddrRangeSeq.Of(new AddrRange(new Addr(0), new Addr((ulong)count))), default);
        Errno err;
        _pipe.Mu.Enter();
        try
        {
            _lastAddr = 0;
            err = off == -1 ? @in.Read(ctx, dst, default, out n) : @in.PRead(ctx, dst, off, default, out n);
        }
        finally
        {
            _pipe.Mu.Exit();
        }
        if (n > 0)
        {
            _pipe.Queue.Notify(EventMask.ReadableEvents);
        }
        return err;
    }

    // The pipe buffer is managed memory, so plain span copies replace
    // safemem.CopySeq against a slice block.
    private readonly ref struct CopyToSpan(Span<byte> dst) : IBlocksFunc
    {
        private readonly Span<byte> _dst = dst;

        public Errno Call(BlockSeq srcs, out ulong n)
        {
            int done = 0;
            for (; !srcs.IsEmpty && done < _dst.Length; srcs = srcs.Tail())
            {
                Block b = srcs.Head();
                int c = Math.Min(b.Len, _dst.Length - done);
                Errno err = Block.CopyToSpan(_dst.Slice(done, c), b, out int r);
                done += r;
                if (err != Errno.NOERRNO)
                {
                    n = (ulong)done;
                    return err;
                }
            }
            n = (ulong)done;
            return Errno.NOERRNO;
        }
    }

    private readonly ref struct CopyFromSpan(ReadOnlySpan<byte> src) : IBlocksFunc
    {
        private readonly ReadOnlySpan<byte> _src = src;

        public Errno Call(BlockSeq dsts, out ulong n)
        {
            int done = 0;
            for (; !dsts.IsEmpty && done < _src.Length; dsts = dsts.Tail())
            {
                Block b = dsts.Head();
                int c = Math.Min(b.Len, _src.Length - done);
                Errno err = Block.CopyFromSpan(b, _src.Slice(done, c), out int w);
                done += w;
                if (err != Errno.NOERRNO)
                {
                    n = (ulong)done;
                    return err;
                }
            }
            n = (ulong)done;
            return Errno.NOERRNO;
        }
    }

    private readonly struct Zero : IBlocksFunc
    {
        public Errno Call(BlockSeq dsts, out ulong n) => BlockSeq.ZeroSeq(dsts, out n);
    }

    private readonly struct ToWriter(IWriter w) : IBlocksFunc
    {
        public Errno Call(BlockSeq srcs, out ulong n) => w.WriteFromBlocks(srcs, out n);
    }

    private readonly struct FromReader(IReader r) : IBlocksFunc
    {
        public Errno Call(BlockSeq dsts, out ulong n) => r.ReadToBlocks(dsts, out n);
    }

    private Errno NonSequential(string op, Addr addr)
    {
        Log.Warningf($"Non-sequential VFSPipeFD.{op}: lastAddr={_lastAddr:x} addr={addr.Value:x}");
        return Errno.EINVAL;
    }

    /// <inheritdoc/>
    public Errno CopyIn(IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
    {
        n = 0;
        if (addr.Value != _lastAddr)
        {
            return NonSequential("CopyIn", addr);
        }
        var f = new CopyToSpan(dst);
        long c = _pipe.PeekLocked((long)addr.Value, dst.Length, ref f, out Errno err);
        _lastAddr = addr.Value + (ulong)c;
        n = (int)c;
        return err;
    }

    /// <inheritdoc/>
    public Errno CopyOut(IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n)
    {
        n = 0;
        if (addr.Value != _lastAddr)
        {
            return NonSequential("CopyOut", addr);
        }
        var f = new CopyFromSpan(src);
        long c = _pipe.WriteLocked(src.Length, ref f, out Errno err);
        _lastAddr = addr.Value + (ulong)c;
        n = (int)c;
        return err;
    }

    /// <inheritdoc/>
    public Errno ZeroOut(IContext ctx, Addr addr, long toZero, IOOpts opts, out long n)
    {
        n = 0;
        if (addr.Value != _lastAddr)
        {
            return NonSequential("ZeroOut", addr);
        }
        var f = default(Zero);
        n = _pipe.WriteLocked(toZero, ref f, out Errno err);
        _lastAddr = addr.Value + (ulong)n;
        return err;
    }

    /// <inheritdoc/>
    public Errno CopyInTo(IContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n)
    {
        n = 0;
        while (!ars.IsEmpty)
        {
            AddrRange ar = ars.Head();
            if (ar.Start.Value != _lastAddr)
            {
                return NonSequential("CopyInTo", ar.Start);
            }
            var f = new ToWriter(dst);
            long c = _pipe.PeekLocked((long)ar.Start.Value, (long)ar.Length(), ref f, out Errno err);
            _lastAddr = ar.Start.Value + (ulong)c;
            n += c;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ars = ars.Tail();
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno CopyOutFrom(IContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n)
    {
        n = 0;
        while (!ars.IsEmpty)
        {
            AddrRange ar = ars.Head();
            if (ar.Start.Value != _lastAddr)
            {
                return NonSequential("CopyOutFrom", ar.Start);
            }
            var f = new FromReader(src);
            long c = _pipe.WriteLocked((long)ar.Length(), ref f, out Errno err);
            _lastAddr = ar.Start.Value + (ulong)c;
            n += c;
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ars = ars.Tail();
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno SwapUint32(IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) =>
        throw new InvalidOperationException("VFSPipeFD.SwapUint32 called unexpectedly");

    /// <inheritdoc/>
    public Errno CompareAndSwapUint32(IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) =>
        throw new InvalidOperationException("VFSPipeFD.CompareAndSwapUint32 called unexpectedly");

    /// <inheritdoc/>
    public Errno LoadUint32(IContext ctx, Addr addr, IOOpts opts, out uint value) =>
        throw new InvalidOperationException("VFSPipeFD.LoadUint32 called unexpectedly");
}
