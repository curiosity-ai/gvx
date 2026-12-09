// Port of pkg/sentry/mm/io.go, pinned_xplat.go, and the host write
// notifications of hostwrite_observe_xplat.go.
//
// Go passes closures to withInternalMappings; the port passes struct
// visitors, so copies do not allocate.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Usermem;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaGapIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.GapIterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

/// <summary>Uses internal mappings for I/O (Go: the closure passed to withInternalMappings).</summary>
internal interface IMappingsVisitor
{
    /// <summary>Performs I/O on ims. n is the byte count done.</summary>
    Errno Visit(BlockSeq ims, out ulong n);
}

/// <summary>A buffer for I/O to a file without internal mappings (Go: ioBuf).</summary>
internal struct IoBuf
{
    public ulong UnbufBytesBefore;
    public IFile? File;
    public ulong Off;
    public byte[] Buf;
    public int Len;
}

/// <summary>Buffers used in place of internal mappings (Go: ioBufTracker).</summary>
internal sealed class IoBufTracker
{
    [ThreadStatic]
    private static IoBufTracker? t_pool;

    [ThreadStatic]
    private static byte[]? t_byteSlice;

    public bool Write;
    public readonly List<IoBuf> Bufs = [];

    public static IoBufTracker Get(bool write)
    {
        IoBufTracker t = t_pool ?? new IoBufTracker();
        t_pool = null;
        t.Write = write;
        return t;
    }

    private static void Put(IoBufTracker t)
    {
        foreach (IoBuf b in t.Bufs)
        {
            PutByteSlice(b.Buf);
        }
        t.Bufs.Clear();
        t_pool = t;
    }

    /// <summary>Returns a zeroed buffer of at least l bytes (Go: getByteSlicePtr).</summary>
    public static byte[] GetByteSlice(int l)
    {
        byte[]? a = t_byteSlice;
        t_byteSlice = null;
        if (a is null || a.Length < l)
        {
            return new byte[l];
        }
        a.AsSpan(0, l).Clear();
        return a;
    }

    private static void PutByteSlice(byte[] s) => t_byteSlice = s;

    /// <summary>Writes buffered data back to files. A null tracker returns its inputs.</summary>
    public static Errno Flush(IoBufTracker? t, ulong prevN, Errno prevErr, out ulong n)
    {
        if (t is null)
        {
            n = prevN;
            return prevErr;
        }
        return t.FlushSlow(prevN, prevErr, out n);
    }

    private Errno FlushSlow(ulong prevN, Errno prevErr, out ulong n)
    {
        try
        {
            n = prevN;
            if (!Write)
            {
                return prevErr;
            }
            ulong rem = prevN;
            ulong done = 0;
            foreach (IoBuf buf in Bufs)
            {
                if (rem <= buf.UnbufBytesBefore)
                {
                    break;
                }
                rem -= buf.UnbufBytesBefore;
                done += buf.UnbufBytesBefore;
                Errno err = buf.File!.BufferWriteAt(buf.Off, buf.Buf.AsSpan(0, (int)Math.Min((ulong)buf.Len, rem)), out ulong wn);
                rem -= wn;
                done += wn;
                if (err != Errno.NOERRNO)
                {
                    n = done;
                    return err;
                }
            }
            return prevErr;
        }
        finally
        {
            Put(this);
        }
    }
}

public sealed partial class MemoryManager
{
    // Copies at least this long use internal mappings even with
    // AddressSpace I/O, since mapping pages in costs more than copying.
    private const int CopyMapMinBytes = 32 << 10;

    // Vectored copies at least this long use internal mappings.
    private const int RwMapMinBytes = 512;

    /// <summary>
    /// Returns the range [addr, addr+length) after removing the address tag,
    /// and false if it wraps or ends past the maximum address.
    /// </summary>
    public bool CheckIORange(Addr addr, long length, out AddrRange ar)
    {
        addr = HostArch.UntaggedUserAddr(addr);
        ar = addr.ToRange((ulong)length, out bool ok);
        return ok && ar.End <= _layout.MaxAddr;
    }

    /// <summary>Applies CheckIORange to each range of ars.</summary>
    private bool CheckIOVec(AddrRangeSeq ars, out AddrRangeSeq res)
    {
        if (ars.NumRanges == 1)
        {
            AddrRange ar = ars.Head();
            if (!CheckIORange(ar.Start, (long)ar.Length(), out AddrRange nar))
            {
                res = default;
                return false;
            }
            res = AddrRangeSeq.Of(nar);
            return true;
        }
        var list = new List<AddrRange>();
        while (!ars.IsEmpty)
        {
            AddrRange ar = ars.Head();
            if (!CheckIORange(ar.Start, (long)ar.Length(), out AddrRange nar))
            {
                res = default;
                return false;
            }
            list.Add(nar);
            ars = ars.Tail();
        }
        res = AddrRangeSeq.FromSlice([.. list]);
        return true;
    }

    private bool AsioEnabled(IOOpts opts) => _haveASIO && !opts.IgnorePermissions;

    /// <summary>Converts an I/O error to EFAULT (Go: translateIOError).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Errno TranslateIOError(Errno err) => err == Errno.NOERRNO ? Errno.NOERRNO : Errno.EFAULT;

    private ref struct CopyOutVisitor(ReadOnlySpan<byte> src) : IMappingsVisitor
    {
        private readonly ReadOnlySpan<byte> _src = src;

        public readonly Errno Visit(BlockSeq ims, out ulong n)
        {
            ReadOnlySpan<byte> s = _src;
            int done = 0;
            foreach (Block b in ims)
            {
                if (done == s.Length)
                {
                    break;
                }
                int c = Math.Min(b.Len, s.Length - done);
                Errno err = Block.CopyFromSpan(b, s.Slice(done, c), out int w);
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

    private ref struct CopyInVisitor(Span<byte> dst) : IMappingsVisitor
    {
        private readonly Span<byte> _dst = dst;

        public readonly Errno Visit(BlockSeq ims, out ulong n)
        {
            Span<byte> d = _dst;
            int done = 0;
            foreach (Block b in ims)
            {
                if (done == d.Length)
                {
                    break;
                }
                int c = Math.Min(b.Len, d.Length - done);
                Errno err = Block.CopyToSpan(d.Slice(done, c), b, out int r);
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

    private struct ZeroVisitor : IMappingsVisitor
    {
        public readonly Errno Visit(BlockSeq dsts, out ulong n) => TranslateIOError(BlockSeq.ZeroSeq(dsts, out n));
    }

    private struct ReaderVisitor(Safemem.IReader r) : IMappingsVisitor
    {
        public readonly Errno Visit(BlockSeq ims, out ulong n) => r.ReadToBlocks(ims, out n);
    }

    private struct WriterVisitor(Safemem.IWriter w) : IMappingsVisitor
    {
        public readonly Errno Visit(BlockSeq ims, out ulong n) => w.WriteFromBlocks(ims, out n);
    }

    private struct CountVisitor : IMappingsVisitor
    {
        public long NumBytes;

        public Errno Visit(BlockSeq ims, out ulong n)
        {
            NumBytes = (long)ims.NumBytes;
            n = 0;
            return Errno.NOERRNO;
        }
    }

    private enum AtomicOp
    {
        Swap,
        CompareAndSwap,
        Load,
    }

    private struct AtomicVisitor(AtomicOp op, uint old, uint value) : IMappingsVisitor
    {
        public uint Result;

        public Errno Visit(BlockSeq ims, out ulong n)
        {
            n = 0;
            if (ims.NumBlocks() != 1 || ims.NumBytes != 4)
            {
                return Errno.EFAULT;
            }
            Block im = ims.Head();
            Errno err = op switch
            {
                AtomicOp.Swap => Block.SwapUint32(im, value, out Result),
                AtomicOp.CompareAndSwap => Block.CompareAndSwapUint32(im, old, value, out Result),
                _ => Block.LoadUint32(im, out Result),
            };
            if (err != Errno.NOERRNO)
            {
                return TranslateIOError(err);
            }
            n = 4;
            return Errno.NOERRNO;
        }
    }

    private struct PinnedVisitor(Func<BlockSeq, Errno> f, int length) : IMappingsVisitor
    {
        public readonly Errno Visit(BlockSeq ims, out ulong n)
        {
            n = 0;
            if (ims.NumBytes < (ulong)length)
            {
                return Errno.EFAULT;
            }
            Errno err = f(ims);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            n = (ulong)length;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Implements usermem.IO.CopyOut.</summary>
    public Errno CopyOut(IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n)
    {
        n = 0;
        if (!CheckIORange(addr, src.Length, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (src.Length == 0)
        {
            return Errno.NOERRNO;
        }
        // AddressSpace I/O avoids mapping pages into the sentry.
        if (AsioEnabled(opts) && src.Length < CopyMapMinBytes)
        {
            return AsCopyOut(ctx, ar, src, opts, out n);
        }
        return ImCopyOut(ctx, ar, src, opts, out n);
    }

    private Errno AsCopyOut(IContext ctx, AddrRange ar, ReadOnlySpan<byte> src, IOOpts opts, out int done)
    {
        done = 0;
        while (true)
        {
            Exception? err = _as!.CopyOut(ar.Start + (ulong)done, src[done..], out int n);
            done += n;
            if (err is null)
            {
                return Errno.NOERRNO;
            }
            if (err is SegmentationFault f)
            {
                Errno ferr = HandleASIOFault(ctx, f.Addr, ar, AccessType.WriteOnly);
                if (ferr != Errno.NOERRNO)
                {
                    return ferr;
                }
                continue;
            }
            if (err is AddressSpaceIOUnavailable)
            {
                Errno e = ImCopyOut(ctx, new AddrRange(ar.Start + (ulong)done, ar.End), src[done..], opts, out int m);
                done = m;
                return e;
            }
            return Errno.EFAULT;
        }
    }

    private Errno ImCopyOut(IContext ctx, AddrRange ar, ReadOnlySpan<byte> src, IOOpts opts, out int n)
    {
        var v = new CopyOutVisitor(src);
        Errno err = WithInternalMappings(ctx, ar, AccessType.WriteOnly, opts.IgnorePermissions, ref v, out long n64);
        n = (int)n64;
        return err;
    }

    /// <summary>Implements usermem.IO.CopyIn.</summary>
    public Errno CopyIn(IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
    {
        n = 0;
        if (!CheckIORange(addr, dst.Length, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (dst.Length == 0)
        {
            return Errno.NOERRNO;
        }
        if (AsioEnabled(opts) && dst.Length < CopyMapMinBytes)
        {
            return AsCopyIn(ctx, ar, dst, opts, out n);
        }
        return ImCopyIn(ctx, ar, dst, opts, out n);
    }

    private Errno AsCopyIn(IContext ctx, AddrRange ar, Span<byte> dst, IOOpts opts, out int done)
    {
        done = 0;
        while (true)
        {
            Exception? err = _as!.CopyIn(ar.Start + (ulong)done, dst[done..], out int n);
            done += n;
            if (err is null)
            {
                return Errno.NOERRNO;
            }
            if (err is SegmentationFault f)
            {
                Errno ferr = HandleASIOFault(ctx, f.Addr, ar, AccessType.ReadOnly);
                if (ferr != Errno.NOERRNO)
                {
                    return ferr;
                }
                continue;
            }
            if (err is AddressSpaceIOUnavailable)
            {
                Errno e = ImCopyIn(ctx, new AddrRange(ar.Start + (ulong)done, ar.End), dst[done..], opts, out int m);
                done = m;
                return e;
            }
            return Errno.EFAULT;
        }
    }

    private Errno ImCopyIn(IContext ctx, AddrRange ar, Span<byte> dst, IOOpts opts, out int n)
    {
        var v = new CopyInVisitor(dst);
        Errno err = WithInternalMappings(ctx, ar, AccessType.ReadOnly, opts.IgnorePermissions, ref v, out long n64);
        n = (int)n64;
        return err;
    }

    /// <summary>Implements usermem.IO.ZeroOut.</summary>
    public Errno ZeroOut(IContext ctx, Addr addr, long toZero, IOOpts opts, out long n)
    {
        n = 0;
        if (!CheckIORange(addr, toZero, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (toZero == 0)
        {
            return Errno.NOERRNO;
        }
        if (AsioEnabled(opts) && toZero < CopyMapMinBytes)
        {
            return AsZeroOut(ctx, ar, opts, out n);
        }
        return ImZeroOut(ctx, ar, opts, out n);
    }

    private Errno AsZeroOut(IContext ctx, AddrRange ar, IOOpts opts, out long done)
    {
        done = 0;
        while (true)
        {
            Exception? err = _as!.ZeroOut(ar.Start + (ulong)done, (ulong)((long)ar.Length() - done), out ulong n);
            done += (long)n;
            if (err is null)
            {
                return Errno.NOERRNO;
            }
            if (err is SegmentationFault f)
            {
                Errno ferr = HandleASIOFault(ctx, f.Addr, ar, AccessType.WriteOnly);
                if (ferr != Errno.NOERRNO)
                {
                    return ferr;
                }
                continue;
            }
            if (err is AddressSpaceIOUnavailable)
            {
                return ImZeroOut(ctx, new AddrRange(ar.Start + (ulong)done, ar.End), opts, out done);
            }
            return Errno.EFAULT;
        }
    }

    private Errno ImZeroOut(IContext ctx, AddrRange ar, IOOpts opts, out long n)
    {
        var v = new ZeroVisitor();
        return WithInternalMappings(ctx, ar, AccessType.WriteOnly, opts.IgnorePermissions, ref v, out n);
    }

    /// <summary>Implements usermem.IO.CopyOutFrom.</summary>
    public Errno CopyOutFrom(IContext ctx, AddrRangeSeq ars, Safemem.IReader src, IOOpts opts, out long n)
    {
        n = 0;
        if (!CheckIOVec(ars, out ars))
        {
            return Errno.EFAULT;
        }
        if (ars.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }

        // With AddressSpace I/O, read small copies into a buffer first so
        // that src never sees AddressSpace faults.
        if (AsioEnabled(opts) && ars.NumBytes < RwMapMinBytes)
        {
            byte[] buf = new byte[(int)ars.NumBytes];
            Errno bufErr = src.ReadToBlocks(BlockSeq.Of(Block.FromSafeSlice(buf)), out ulong bufN);
            long done = 0;
            while (done < (long)bufN)
            {
                AddrRange ar = ars.Head();
                long rem = (long)bufN - done;
                if ((long)ar.Length() > rem)
                {
                    ar = new AddrRange(ar.Start, ar.Start + (ulong)rem);
                }
                Errno err = AsCopyOut(ctx, ar, buf.AsSpan((int)done, (int)ar.Length()), opts, out int cn);
                done += cn;
                if (err != Errno.NOERRNO)
                {
                    n = done;
                    return err;
                }
                ars = ars.Tail();
            }
            n = done;
            return bufErr;
        }

        var v = new ReaderVisitor(src);
        return WithVecInternalMappings(ctx, ars, AccessType.WriteOnly, opts.IgnorePermissions, ref v, out n);
    }

    /// <summary>Implements usermem.IO.CopyInTo.</summary>
    public Errno CopyInTo(IContext ctx, AddrRangeSeq ars, Safemem.IWriter dst, IOOpts opts, out long n)
    {
        n = 0;
        if (!CheckIOVec(ars, out ars))
        {
            return Errno.EFAULT;
        }
        if (ars.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }

        if (AsioEnabled(opts) && ars.NumBytes < RwMapMinBytes)
        {
            byte[] buf = new byte[(int)ars.NumBytes];
            int done = 0;
            Errno bufErr = Errno.NOERRNO;
            while (!ars.IsEmpty)
            {
                AddrRange ar = ars.Head();
                bufErr = AsCopyIn(ctx, ar, buf.AsSpan(done, (int)ar.Length()), opts, out int cn);
                done += cn;
                if (bufErr != Errno.NOERRNO)
                {
                    break;
                }
                ars = ars.Tail();
            }
            if (done == 0)
            {
                return bufErr;
            }
            Errno err = dst.WriteFromBlocks(BlockSeq.Of(Block.FromSafeSlice(buf, 0, done)), out ulong wn);
            n = (long)wn;
            return err != Errno.NOERRNO ? err : bufErr;
        }

        var v = new WriterVisitor(dst);
        return WithVecInternalMappings(ctx, ars, AccessType.ReadOnly, opts.IgnorePermissions, ref v, out n);
    }

    /// <summary>
    /// Ensures that pmas exist for [addr, addr+length) and returns the
    /// number of bytes with pmas, as if for a write.
    /// </summary>
    public Errno EnsurePMAsExist(IContext ctx, Addr addr, long length, IOOpts opts, out long n)
    {
        n = 0;
        if (!CheckIORange(addr, length, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        if (ar.Length() == 0)
        {
            return Errno.NOERRNO;
        }
        var v = new CountVisitor();
        Errno err = WithInternalMappings(ctx, ar, AccessType.WriteOnly, opts.IgnorePermissions, ref v, out _);
        n = v.NumBytes;
        return err;
    }

    /// <summary>Implements usermem.IO.SwapUint32.</summary>
    public Errno SwapUint32(IContext ctx, Addr addr, uint value, IOOpts opts, out uint old) =>
        AtomicIO(ctx, addr, AtomicOp.Swap, 0, value, opts, out old);

    /// <summary>Implements usermem.IO.CompareAndSwapUint32.</summary>
    public Errno CompareAndSwapUint32(IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev) =>
        AtomicIO(ctx, addr, AtomicOp.CompareAndSwap, old, value, opts, out prev);

    /// <summary>Implements usermem.IO.LoadUint32.</summary>
    public Errno LoadUint32(IContext ctx, Addr addr, IOOpts opts, out uint value) =>
        AtomicIO(ctx, addr, AtomicOp.Load, 0, 0, opts, out value);

    private Errno AtomicIO(IContext ctx, Addr addr, AtomicOp op, uint old, uint value, IOOpts opts, out uint result)
    {
        result = 0;
        if (!CheckIORange(addr, 4, out AddrRange ar))
        {
            return Errno.EFAULT;
        }
        AccessType at = op == AtomicOp.Load ? AccessType.ReadOnly : AccessType.ReadWrite;

        if (AsioEnabled(opts))
        {
            while (true)
            {
                Exception? err = op switch
                {
                    AtomicOp.Swap => _as!.SwapUint32(ar.Start, value, out result),
                    AtomicOp.CompareAndSwap => _as!.CompareAndSwapUint32(ar.Start, old, value, out result),
                    _ => _as!.LoadUint32(ar.Start, out result),
                };
                if (err is null)
                {
                    return Errno.NOERRNO;
                }
                if (err is SegmentationFault f)
                {
                    Errno ferr = HandleASIOFault(ctx, f.Addr, ar, at);
                    if (ferr != Errno.NOERRNO)
                    {
                        result = 0;
                        return ferr;
                    }
                    continue;
                }
                if (err is AddressSpaceIOUnavailable)
                {
                    break;
                }
                result = 0;
                return Errno.EFAULT;
            }
        }

        // Go's closure leaves the result unset on failure.
        var v = new AtomicVisitor(op, old, value);
        Errno werr = WithInternalMappings(ctx, ar, at, opts.IgnorePermissions, ref v, out _);
        result = v.Result;
        return werr;
    }

    /// <summary>
    /// Handles a fault at addr during AddressSpace I/O to ioar by mapping
    /// pages. Returns EFAULT if they cannot be mapped.
    /// </summary>
    private Errno HandleASIOFault(IContext ctx, Addr addr, AddrRange ioar, AccessType at)
    {
        // Fault in from addr to the end of the I/O, so a fault in the first
        // page does not leave the rest to fault one page at a time.
        Addr end = ioar.End.RoundUp(out _);
        var ar = new AddrRange(addr.RoundDown(), end);

        // No permission checks with ignorePermissions: AddressSpace I/O is
        // disabled then.
        _mappingMu.RLock();
        Errno err = GetVMAsLocked(ar, at, false, out VmaIterator vseg, out VmaGapIterator vend);
        Addr vendaddr = vend.Start;
        if (vendaddr < ar.End)
        {
            if (vendaddr <= ar.Start)
            {
                _mappingMu.RUnlock();
                return TranslateIOError(err);
            }
            ar = ar with { End = vendaddr };
        }

        _activeMu.Lock();
        err = GetPMAsLocked(ctx, vseg, ar, at, true, false, out PmaIterator pseg, out var pend);
        _mappingMu.RUnlock();
        Addr pendaddr = pend.Start;
        if (pendaddr < ar.End)
        {
            if (pendaddr <= ar.Start)
            {
                _activeMu.Unlock();
                return TranslateIOError(err);
            }
            ar = ar with { End = pendaddr };
        }

        // Map the pmas; errors after ar are not reported, since the access
        // will fault again there.
        _activeMu.DowngradeLock();
        try
        {
            return TranslateIOError(MapASLocked(ctx, pseg, ar, MMapPlatformEffect.PlatformEffectDefault));
        }
        finally
        {
            _activeMu.RUnlock();
        }
    }

    /// <summary>
    /// Ensures that pmas exist for all of ar, then calls f on their internal
    /// mappings. Returns f's count and the first error by progress.
    /// </summary>
    private Errno WithInternalMappings<TVisitor>(IContext ctx, AddrRange ar, AccessType at, bool ignorePermissions, ref TVisitor f, out long n)
        where TVisitor : IMappingsVisitor, allows ref struct
    {
        // Fast path: pmas and cached internal mappings already exist.
        _activeMu.RLock();
        PmaIterator pfast = ExistingPMAsLocked(ar, at, ignorePermissions, true);
        if (pfast.Ok && InternalMappingsLocked(pfast, ar, out BlockSeq fims) == Errno.NOERRNO)
        {
            try
            {
                Errno ferr = f.Visit(fims, out ulong fn);
                if (at.Write)
                {
                    NoteHostWrite(ar);
                }
                n = (long)fn;
                return ferr;
            }
            finally
            {
                _activeMu.RUnlock();
            }
        }
        _activeMu.RUnlock();

        // Ensure that we have usable vmas.
        _mappingMu.RLock();
        Errno verr = GetVMAsLocked(ar, at, ignorePermissions, out VmaIterator vseg, out VmaGapIterator vend);
        Addr vendaddr = vend.Start;
        if (vendaddr < ar.End)
        {
            if (vendaddr <= ar.Start)
            {
                _mappingMu.RUnlock();
                n = 0;
                return TranslateIOError(verr);
            }
            ar = ar with { End = vendaddr };
        }

        // Ensure that we have usable pmas.
        _activeMu.Lock();
        Errno perr = GetPMAsLocked(ctx, vseg, ar, at, true, false, out PmaIterator pseg, out var pend);
        _mappingMu.RUnlock();
        Addr pendaddr = pend.Start;
        if (pendaddr < ar.End)
        {
            if (pendaddr <= ar.Start)
            {
                _activeMu.Unlock();
                n = 0;
                return TranslateIOError(perr);
            }
            ar = ar with { End = pendaddr };
        }
        Errno imerr = GetIOMappingsLocked(pseg, ar, at, out BlockSeq imbs, out IoBufTracker? t);
        _activeMu.DowngradeLock();
        try
        {
            ulong imlen = imbs.NumBytes;
            if (imlen < ar.Length())
            {
                if (imlen == 0)
                {
                    IoBufTracker.Flush(t, 0, Errno.NOERRNO, out _);
                    n = 0;
                    return TranslateIOError(imerr);
                }
                ar = ar with { End = ar.Start + imlen };
            }

            Errno err = f.Visit(imbs, out ulong fn);
            err = IoBufTracker.Flush(t, fn, err, out ulong un);
            if (at.Write)
            {
                NoteHostWrite(ar);
            }
            n = (long)un;

            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (imerr != Errno.NOERRNO)
            {
                return TranslateIOError(imerr);
            }
            if (perr != Errno.NOERRNO)
            {
                return TranslateIOError(perr);
            }
            return TranslateIOError(verr);
        }
        finally
        {
            _activeMu.RUnlock();
        }
    }

    /// <summary>The vectored form of WithInternalMappings.</summary>
    private Errno WithVecInternalMappings<TVisitor>(IContext ctx, AddrRangeSeq ars, AccessType at, bool ignorePermissions, ref TVisitor f, out long n)
        where TVisitor : IMappingsVisitor, allows ref struct
    {
        if (ars.NumRanges == 1)
        {
            return WithInternalMappings(ctx, ars.Head(), at, ignorePermissions, ref f, out n);
        }

        // Fast path: pmas and cached internal mappings already exist.
        _activeMu.RLock();
        if (ExistingVecPMAsLocked(ars, at, ignorePermissions, true) && VecInternalMappingsLocked(ars, out BlockSeq fims) == Errno.NOERRNO)
        {
            try
            {
                Errno ferr = f.Visit(fims, out ulong fn);
                if (at.Write)
                {
                    NoteHostWriteVec(ars);
                }
                n = (long)fn;
                return ferr;
            }
            finally
            {
                _activeMu.RUnlock();
            }
        }
        _activeMu.RUnlock();

        // Ensure that we have usable vmas.
        _mappingMu.RLock();
        Errno verr = GetVecVMAsLocked(ars, at, ignorePermissions, out AddrRangeSeq vars);
        if (vars.NumBytes == 0)
        {
            _mappingMu.RUnlock();
            n = 0;
            return TranslateIOError(verr);
        }

        // Ensure that we have usable pmas.
        _activeMu.Lock();
        Errno perr = GetVecPMAsLocked(ctx, vars, at, true, out AddrRangeSeq pars);
        _mappingMu.RUnlock();
        if (pars.NumBytes == 0)
        {
            _activeMu.Unlock();
            n = 0;
            return TranslateIOError(perr);
        }
        Errno imerr = GetVecIOMappingsLocked(pars, at, out BlockSeq imbs, out IoBufTracker? t);
        _activeMu.DowngradeLock();
        try
        {
            ulong imlen = imbs.NumBytes;
            if (imlen == 0)
            {
                IoBufTracker.Flush(t, 0, Errno.NOERRNO, out _);
                n = 0;
                return TranslateIOError(imerr);
            }

            Errno err = f.Visit(imbs, out ulong fn);
            err = IoBufTracker.Flush(t, fn, err, out ulong un);
            if (at.Write)
            {
                NoteHostWriteVec(pars.TakeFirst((long)imlen));
            }
            n = (long)un;

            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (imerr != Errno.NOERRNO)
            {
                return TranslateIOError(imerr);
            }
            if (perr != Errno.NOERRNO)
            {
                return TranslateIOError(perr);
            }
            return TranslateIOError(verr);
        }
        finally
        {
            _activeMu.RUnlock();
        }
    }

    /// <summary>
    /// Returns mappings for I/O to ar: internal mappings, or buffers that a
    /// tracker writes back for files that only support buffered I/O.
    /// Preconditions: activeMu is write-locked; pmas cover ar.
    /// </summary>
    private Errno GetIOMappingsLocked(PmaIterator pseg, AddrRange ar, AccessType at, out BlockSeq bs, out IoBufTracker? t)
    {
        if (ar.End.Value <= pseg.End)
        {
            Errno err = pseg.GetInternalMappingsLocked(ar, out BlockSeq ims);
            if (err == Errno.NOERRNO)
            {
                bs = ims;
                t = null;
                return Errno.NOERRNO;
            }
            if (err != MemmapPkg.BufferedIOFallback)
            {
                bs = default;
                t = null;
                return err;
            }
        }

        var list = new List<Block>();
        t = null;
        ulong unbufBytes = 0;
        Errno terr = GetIOMappingsTrackedLocked(pseg, ar, at, list, ref t, ref unbufBytes);
        bs = BlockSeq.FromSlice([.. list]);
        return terr;
    }

    private Errno GetVecIOMappingsLocked(AddrRangeSeq ars, AccessType at, out BlockSeq bs, out IoBufTracker? t)
    {
        if (ars.NumRanges == 1)
        {
            AddrRange ar = ars.Head();
            return GetIOMappingsLocked(_pmas.FindSegment(ar.Start.Value), ar, at, out bs, out t);
        }

        var ims = new List<Block>();
        t = null;
        ulong unbufBytes = 0;
        for (AddrRangeSeq arsit = ars; !arsit.IsEmpty; arsit = arsit.Tail())
        {
            AddrRange ar = arsit.Head();
            if (ar.Length() == 0)
            {
                continue;
            }
            Errno err = GetIOMappingsTrackedLocked(_pmas.FindSegment(ar.Start.Value), ar, at, ims, ref t, ref unbufBytes);
            if (err != Errno.NOERRNO)
            {
                bs = BlockSeq.FromSlice([.. ims]);
                return err;
            }
        }
        bs = BlockSeq.FromSlice([.. ims]);
        return Errno.NOERRNO;
    }

    private static Errno GetIOMappingsTrackedLocked(PmaIterator pseg, AddrRange ar, AccessType at, List<Block> ims, ref IoBufTracker? t, ref ulong unbufBytes)
    {
        while (true)
        {
            AddrRange pmaAR = ar.Intersect(pseg.AddrRange());
            Errno err = pseg.GetInternalMappingsLocked(pmaAR, out BlockSeq pims);
            if (err == Errno.NOERRNO)
            {
                for (; !pims.IsEmpty; pims = pims.Tail())
                {
                    ims.Add(pims.Head());
                }
                unbufBytes += pmaAR.Length();
            }
            else if (err != MemmapPkg.BufferedIOFallback)
            {
                return err;
            }
            else
            {
                t ??= IoBufTracker.Get(at.Write);
                int len = (int)pmaAR.Length();
                byte[] buf = IoBufTracker.GetByteSlice(len);
                ref Pma pma = ref pseg.ValueRef;
                ulong off = pseg.FileRangeOf(pmaAR).Start;
                err = Errno.NOERRNO;
                if (at.Read || at.Execute)
                {
                    err = pma.File!.BufferReadAt(off, buf.AsSpan(0, len), out ulong rn);
                    len = (int)rn;
                }
                if (len != 0)
                {
                    ims.Add(Block.FromSafeSlice(buf, 0, len));
                    t.Bufs.Add(new IoBuf { UnbufBytesBefore = unbufBytes, File = pma.File, Off = off, Buf = buf, Len = len });
                    unbufBytes = 0;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
            }
            if (ar.End.Value <= pseg.End)
            {
                return Errno.NOERRNO;
            }
            pseg = pseg.NextNonEmpty().Seg;
        }
    }

    /// <summary>Returns the prefix of ars up to end, given the position arsit in ars.</summary>
    internal static AddrRangeSeq TruncatedAddrRangeSeq(AddrRangeSeq ars, AddrRangeSeq arsit, Addr end)
    {
        AddrRange ar = arsit.Head();
        if (end <= ar.Start)
        {
            return ars.TakeFirst(ars.NumBytes - arsit.NumBytes);
        }
        return ars.TakeFirst(ars.NumBytes - arsit.NumBytes + (long)(end - ar.Start));
    }

    /// <summary>
    /// Calls f with internal mappings of [addr, addr+length), ignoring
    /// permissions. Unmapping the range waits until f returns.
    /// </summary>
    public Errno WithPinnedMappings(IContext ctx, Addr addr, long length, Func<BlockSeq, Errno> f)
    {
        if (!CheckIORange(addr, length, out AddrRange ar) || length == 0)
        {
            return Errno.EFAULT;
        }
        var v = new PinnedVisitor(f, (int)length);
        return WithInternalMappings(ctx, ar, AccessType.WriteOnly, true, ref v, out _);
    }

    // hostwrite_observe_xplat.go

    private void NoteHostWrite(AddrRange ar)
    {
        if (!MemoryFile.HostWritesObserved())
        {
            return;
        }
        NoteHostWriteLocked(ar);
    }

    private void NoteHostWriteVec(AddrRangeSeq ars)
    {
        if (!MemoryFile.HostWritesObserved())
        {
            return;
        }
        for (AddrRangeSeq rest = ars; !rest.IsEmpty; rest = rest.Tail())
        {
            AddrRange ar = rest.Head();
            if (ar.Length() != 0)
            {
                NoteHostWriteLocked(ar);
            }
        }
    }

    private void NoteHostWriteLocked(AddrRange ar)
    {
        for (PmaIterator pseg = _pmas.LowerBoundSegment(ar.Start.Value); pseg.Ok && pseg.Start < ar.End.Value; pseg = pseg.NextSegment())
        {
            if (pseg.ValueRef.File is MemoryFile mf)
            {
                mf.NoteHostWrite(pseg.FileRangeOf(pseg.AddrRange().Intersect(ar)));
            }
        }
    }
}
