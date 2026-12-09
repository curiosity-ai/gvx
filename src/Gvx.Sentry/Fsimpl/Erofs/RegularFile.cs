// Port of pkg/sentry/fsimpl/erofs/regular_file.go: file reads, memory
// mappings, and the memmap.File over the image.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using ErofsImage = Gvx.Erofs.Image;
using Extent = Gvx.Erofs.Extent;
using HostfdPkg = Gvx.Sentry.Hostfd.Hostfd;
using HostLock = System.Threading.Lock;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Erofs;

/// <summary>Reads file data into blocks (Go regularFileReader).</summary>
internal sealed class RegularFileReader : IReader
{
    // Each read copies at most this many bytes per extent piece, since a
    // block over the image mapping has an int length.
    private const ulong MaxCopy = 1UL << 30;

    public IContext? Ctx;
    public Inode? Inode;
    public ulong Off;

    // A reader per thread for PRead, which Go allocates per call.
    [ThreadStatic]
    private static RegularFileReader? t_reader;

    public static RegularFileReader Get(IContext ctx, Inode inode, ulong off)
    {
        RegularFileReader r = t_reader ?? new RegularFileReader();
        t_reader = null;
        r.Ctx = ctx;
        r.Inode = inode;
        r.Off = off;
        return r;
    }

    public static void Put(RegularFileReader r)
    {
        r.Ctx = null;
        r.Inode = null;
        t_reader = r;
    }

    /// <inheritdoc/>
    public Errno ReadToBlocks(BlockSeq dsts, out ulong done)
    {
        Inode inode = Inode!;
        Filesystem fs = inode.Fs;
        ulong size = inode.Ino.Size();
        done = 0;
        while (!dsts.IsEmpty)
        {
            if (Off >= size)
            {
                return GoErr.EOF;
            }
            Errno err = inode.Ino.MapBlocks(Off, out Extent e);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong within = Off - e.Off;
            BlockSeq dst = dsts.TakeFirst64(Math.Min(Math.Min(e.Length - within, size - Off), MaxCopy));
            ulong n;
            Request req = default;
            ulong fresh = 0;
            if (e.Mapped)
            {
                fresh = fs.BeginRead(e.ImageOff + within, dst.NumBytes, out req);
            }
            if (!e.Mapped)
            {
                err = BlockSeq.ZeroSeq(dst, out n);
            }
            else if (fs.UseReadForIO)
            {
                err = HostfdPkg.Preadv2((int)fs.Image.FD(), dst, (long)(e.ImageOff + within), 0, out n);
            }
            else
            {
                n = 0;
                err = fs.Image.AddressAt(e.ImageOff + within, dst.NumBytes, out nint addr);
                if (err == Errno.NOERRNO)
                {
                    err = BlockSeq.CopySeq(dst, BlockSeq.Of(Block.FromSafePointer(addr, (int)dst.NumBytes)), out n);
                }
            }
            if (fresh > 0)
            {
                fs.EndRead(Ctx!, req, fresh);
            }
            Off += n;
            done += n;
            if (err != Errno.NOERRNO || n < dst.NumBytes)
            {
                return err;
            }
            dsts = dsts.DropFirst64(n);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>A regular file description (Go regularFileFD).</summary>
internal sealed partial class RegularFileFD(Dentry? d) : ErofsFD(d)
{
    // _offMu protects _off and _reader.
    private readonly HostLock _offMu = new();
    private long _off;

    // _reader is reused by Read to avoid per-read heap allocations.
    private readonly RegularFileReader _reader = new();

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        if (offset < 0)
        {
            return Errno.EINVAL;
        }

        // Check that flags are supported.
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }

        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }

        Inode inode = Inode;
        if ((ulong)offset >= inode.Ino.Size())
        {
            return GoErr.EOF;
        }

        RegularFileReader r = RegularFileReader.Get(ctx, inode, (ulong)offset);
        Errno err = dst.CopyOutFrom(ctx, r, out n);
        RegularFileReader.Put(r);
        return err;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        if ((opts.Flags & ~(uint)Linux.RWF_HIPRI) != 0)
        {
            return Errno.EOPNOTSUPP;
        }
        if (dst.NumBytes == 0)
        {
            return Errno.NOERRNO;
        }
        lock (_offMu)
        {
            if (_off < 0)
            {
                return Errno.EINVAL;
            }
            Inode inode = Inode;
            if ((ulong)_off >= inode.Ino.Size())
            {
                return GoErr.EOF;
            }
            _reader.Ctx = ctx;
            _reader.Inode = inode;
            _reader.Off = (ulong)_off;
            Errno err = dst.CopyOutFrom(ctx, _reader, out n);
            _reader.Ctx = null;
            _off += n;
            return err;
        }
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EROFS;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EROFS;
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_offMu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    // Use offset as specified.
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                case Linux.SEEK_END:
                    offset += (long)Inode.Ino.Size();
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _off = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    public override Errno ConfigureMMap(IContext ctx, MMapOpts opts)
    {
        if (opts.MaxPerms.Write && !opts.Private)
        {
            return Errno.EINVAL;
        }
        return VfsFns.GenericConfigureMMap(Vfsfd, Inode, opts);
    }
}

internal sealed partial class Inode
{
    private static int s_translateWriteWarned;

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Mappings.AddMapping(ms, ar, offset, writable);
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        lock (MapsMu)
        {
            Mappings.RemoveMapping(ms, ar, offset, writable);
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable)
    {
        AddMapping(ctx, ms, dstAR, offset, writable);
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        busError = false;
        ts = [];
        ulong pgend = HostArch.PageRoundUp(Ino.Size(), out _);
        bool beyondEOF = false;
        if (required.End > pgend)
        {
            if (required.Start >= pgend)
            {
                busError = true;
                return GoErr.EOF;
            }
            beyondEOF = true;
            required.End = pgend;
        }
        if (optional.End > pgend)
        {
            optional.End = pgend;
        }
        if (at.Write)
        {
            // ConfigureMMap should make this impossible.
            if (Interlocked.Exchange(ref s_translateWriteWarned, 1) == 0)
            {
                Log.Traceback($"erofs.inode.Translate: unexpected access type {at}");
            }
            busError = true;
            return Errno.EROFS;
        }
        Filesystem fs = Fs;
        var list = new List<Translation>();
        Errno err;
        for (ulong off = required.Start; off < required.End;)
        {
            err = Ino.MapBlocks(off, out Extent e);
            if (err != Errno.NOERRNO)
            {
                ts = [.. list];
                busError = true;
                return err;
            }
            if (!e.Mapped)
            {
                // Every page of a hole is backed by the same zero page.
                for (ulong end = Math.Min(e.Off + e.Length, required.End); off < end; off += (ulong)HostArch.PageSize)
                {
                    list.Add(new Translation(new MappableRange(off, off + (ulong)HostArch.PageSize), fs.MemoryFile, fs.ZeroPage.Start, AccessType.ReadExecute));
                }
                continue;
            }
            var source = new MappableRange(Math.Max(e.Off, optional.Start), Math.Min(e.Off + e.Length, optional.End));
            IFile file = fs.Mf;
            ulong start = e.ImageOff;
            if (e.Inline)
            {
                err = InlineTailPages(ctx, e, out FileRange fr);
                if (err != Errno.NOERRNO)
                {
                    ts = [.. list];
                    busError = true;
                    return err;
                }
                source.End = Math.Min(e.Off + fr.Length(), optional.End);
                file = fs.MemoryFile;
                start = fr.Start;
            }
            ulong offset = start + source.Start - e.Off;
            if (!e.Inline)
            {
                ulong reqStart = Math.Max(source.Start, required.Start);
                ulong reqEnd = Math.Min(source.End, required.End);
                fs.CountMappedRead(ctx, e.ImageOff + reqStart - e.Off, reqEnd - reqStart);
            }
            else
            {
                fs.CountMappedRead(ctx, e.ImageOff, e.Length);
            }
            list.Add(new Translation(source, file, offset, AccessType.ReadExecute));
            off = source.End;
        }
        ts = [.. list];
        if (beyondEOF)
        {
            busError = true;
            return GoErr.EOF;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Returns the memory file copy of the inline tail, making it on first use.</summary>
    private Errno InlineTailPages(IContext ctx, Extent e, out FileRange result)
    {
        result = default;
        lock (InlineTailMu)
        {
            if (InlineTail.Length() != 0)
            {
                result = InlineTail;
                return Errno.NOERRNO;
            }
            Errno err = Fs.Image.AddressAt(e.ImageOff, e.Length, out nint data);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ulong length = HostArch.PageRoundUp(e.Length, out _);
            MemoryFile mf = Fs.MemoryFile;
            err = mf.Allocate(length, new AllocOpts { Kind = MemoryKind.PageCache, MemCgID = MemoryFile.MemoryCgroupIDFromContext(ctx) }, out FileRange fr);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = mf.MapInternal(fr, AccessType.WriteOnly, out BlockSeq dsts);
            if (err == Errno.NOERRNO)
            {
                err = BlockSeq.CopySeq(dsts, BlockSeq.Of(Block.FromSafePointer(data, (int)e.Length)), out _);
            }
            if (err != Errno.NOERRNO)
            {
                mf.DecRef(fr);
                return err;
            }
            InlineTail = fr;
            result = fr;
            return Errno.NOERRNO;
        }
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx)
    {
        lock (MapsMu)
        {
            Mappings.InvalidateAll(new InvalidateOpts());
        }
        return Errno.NOERRNO;
    }
}

/// <summary>The memmap.File over the image mapping (Go imageMemmapFile).</summary>
internal sealed class ImageMemmapFile(ErofsImage image) : IImmutableReadOnlyFile
{
    public void IncRef(FileRange fr, uint memCgID)
    {
    }

    public void DecRef(FileRange fr)
    {
    }

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        bs = default;
        if (at.Write)
        {
            return MemmapPkg.WrapBusError(Errno.EROFS);
        }
        Errno err = image.AddressAt(fr.Start, fr.Length(), out nint addr);
        if (err != Errno.NOERRNO)
        {
            return MemmapPkg.WrapBusError(err);
        }
        bs = BlockSeq.Of(Block.FromSafePointer(addr, (int)fr.Length()));
        return Errno.NOERRNO;
    }

    public MemoryType MemoryType() => MemmapPkg.DefaultMemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = FD();
        return Errno.NOERRNO;
    }

    public long FD() => image.FD();

    /// <summary>An EROFS image mapping is read-only and immutable for the life of the filesystem.</summary>
    public bool ImmutableReadOnly() => true;
}
