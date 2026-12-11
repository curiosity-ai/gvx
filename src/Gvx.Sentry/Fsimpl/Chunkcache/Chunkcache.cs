// Port of pkg/sentry/fsimpl/chunkcache/chunkcache.go, errors_unix.go, and
// errors_windows.go.
//
// chunkcache_state_autogen.go is not ported; see docs/port/divergences.md.

using System.Buffers;
using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using FsutilxPkg = Gvx.Sentry.Fsimpl.Fsutilx.Fsutilx;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Chunkcache;

/// <summary>
/// Supplies the memory for the chunks of mapped files (Go:
/// chunkcache.ChunkMemory). A platform that runs guest code in another
/// process maps guest pages by descriptor, so it cannot use heap memory.
/// </summary>
public interface IChunkMemory : IFile
{
    /// <summary>Returns a zeroed range of length bytes. The caller holds one reference.</summary>
    Errno AllocateChunk(ulong length, out FileRange fr);
}

/// <summary>A memory file whose platform watches writes of the Sentry (Go: hostWriteNoter).</summary>
public interface IHostWriteNoter
{
    void NoteHostWrite(FileRange fr);
}

/// <summary>Stores an IChunkMemory reference atomically (Go: chunkcache.ChunkMemoryHolder).</summary>
public sealed class ChunkMemoryHolder
{
    private IChunkMemory? _mem;

    /// <summary>Stores mem as the active chunk memory.</summary>
    public void Set(IChunkMemory? mem) => Volatile.Write(ref _mem, mem);

    /// <summary>Returns the active chunk memory, or null.</summary>
    public IChunkMemory? Get() => Volatile.Read(ref _mem);
}

/// <summary>One 64 KiB cached slice of a regular file (Go: chunkcache.Chunk).</summary>
public sealed class Chunk
{
    /// <summary>The chunk's bytes: a heap array, or one block of a memory file mapping.</summary>
    public Block Buf;

    /// <summary>Set when Buf holds bytes that the file does not have yet.</summary>
    public bool Dirty;

    /// <summary>The memory file that holds Buf, or null for heap memory.</summary>
    public IChunkMemory? Mem;

    /// <summary>The range of Buf in Mem. Zero for heap memory.</summary>
    public FileRange FR;

    // Receives reports of writes into Buf, or null (Go: hostWritten).
    private IHostWriteNoter? _hostWritten;

    internal Chunk(Block buf) => Buf = buf;

    internal Chunk(Block buf, IChunkMemory mem, FileRange fr)
    {
        Buf = buf;
        Mem = mem;
        FR = fr;
        _hostWritten = mem as IHostWriteNoter;
    }

    /// <summary>The bytes of the chunk.</summary>
    public Span<byte> Span => Buf.ToSpan();

    /// <summary>Reports that the Sentry changed Buf[lo:hi]. A caller that writes Buf calls it after the write.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void NoteWrite(int lo, int hi)
    {
        if (_hostWritten is not null && hi > lo)
        {
            _hostWritten.NoteHostWrite(new FileRange(FR.Start + (ulong)lo, FR.Start + (ulong)hi));
        }
    }

    /// <summary>Returns shared memory to its owner. Mappings that hold a reference keep it valid.</summary>
    public void Release()
    {
        if (Mem is not null)
        {
            Mem.DecRef(FR);
            Mem = null;
            _hostWritten = null;
        }
    }
}

/// <summary>Reads a backing file at an offset (Go: func(p []byte, off int64) (int, error)), as a struct visitor.</summary>
public interface IReadAt
{
    Errno ReadAt(Span<byte> p, long off, out int n);
}

/// <summary>Reads a backing file at an offset.</summary>
public delegate Errno ReadAtSpanFunc(Span<byte> p, long off, out int n);

/// <summary>Loads the entries of a directory for DirCursor.</summary>
public delegate Errno DirentsLoader(out Dirent[]? snapshot);

/// <summary>
/// Opens the FIFO of a special node (Go: the Open method of
/// *pipe.VFSPipe). kernel/pipe implements it.
/// </summary>
public interface IFifoOpener
{
    Errno Open(IContext ctx, Mount mnt, Dentry d, uint flags, FileLocks locks, out FileDescription? fd);
}

/// <summary>Package-level declarations of pkg/sentry/fsimpl/chunkcache.</summary>
public static class Chunkcache
{
    /// <summary>The log2 of the cache granule.</summary>
    public const int ChunkShift = 16;

    /// <summary>The byte size of one cached chunk.</summary>
    public const int ChunkSize = 1 << ChunkShift;

    /// <summary>The alignment of a chunk in host memory.</summary>
    public const int ChunkAlign = 16 << 10;

    /// <summary>Bounds how much of a mapping one Translate call loads.</summary>
    public const ulong MaxReadahead = 64 << 10;

    /// <summary>
    /// Allocates the memory of one chunk: in mem when it is not null, else on
    /// the heap. A range that maps to more than one block stays allocated
    /// while NewChunk allocates again, and is freed before it returns.
    /// </summary>
    public static Errno NewChunk(IChunkMemory? mem, out Chunk? ch)
    {
        ch = null;
        if (mem is null)
        {
            ch = new Chunk(Block.FromSafeSlice(new byte[ChunkSize]));
            return Errno.NOERRNO;
        }
        List<FileRange>? skipped = null;
        try
        {
            while (true)
            {
                Errno err = mem.AllocateChunk(ChunkSize, out FileRange fr);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                err = mem.MapInternal(fr, AccessType.ReadWrite, out BlockSeq bs);
                if (err != Errno.NOERRNO)
                {
                    mem.DecRef(fr);
                    return err;
                }
                if (bs.NumBytes != ChunkSize)
                {
                    mem.DecRef(fr);
                    ThrowBadMapping(bs.NumBytes);
                }
                if (bs.NumBlocks() != 1)
                {
                    (skipped ??= []).Add(fr);
                    continue;
                }
                ch = new Chunk(bs.Head(), mem, fr);
                return Errno.NOERRNO;
            }
        }
        finally
        {
            if (skipped is not null)
            {
                foreach (FileRange fr in skipped)
                {
                    mem.DecRef(fr);
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowBadMapping(ulong n) =>
        throw new InvalidOperationException($"chunkcache: the chunk memory maps {n} bytes, want {ChunkSize}");

    /// <summary>Bounds optional readahead to MaxReadahead while covering required.</summary>
    public static MappableRange MaxFillRange(MappableRange required, MappableRange optional)
    {
        if (required.Length() >= MaxReadahead)
        {
            return required;
        }
        if (optional.Length() <= MaxReadahead)
        {
            return optional;
        }
        optional.Start = required.Start;
        if (optional.Length() <= MaxReadahead)
        {
            return optional;
        }
        optional.End = optional.Start + MaxReadahead;
        return optional;
    }

    /// <summary>
    /// Describes where the pages of mr live. Heap chunks form one translation
    /// through heapFile; chunks in shared memory need one each. Every chunk in
    /// mr must exist.
    /// </summary>
    public static Translation[] Translations(Dictionary<ulong, Chunk> chunks, MappableRange mr, AccessType perms, IFile heapFile)
    {
        if (chunks[mr.Start >> ChunkShift].Mem is null)
        {
            return [new Translation(mr, heapFile, mr.Start, perms)];
        }
        ulong first = mr.Start >> ChunkShift, last = (mr.End - 1) >> ChunkShift;
        var ts = new Translation[(int)(last - first + 1)];
        int i = 0;
        for (ulong off = mr.Start; off < mr.End;)
        {
            ulong idx = off >> ChunkShift;
            Chunk ch = chunks[idx];
            ulong chBase = idx << ChunkShift;
            ulong end = Math.Min(mr.End, chBase + ChunkSize);
            ts[i++] = new Translation(new MappableRange(off, end), ch.Mem, ch.FR.Start + (off - chBase), perms);
            off = end;
        }
        return ts;
    }

    /// <summary>
    /// Reads from readAt at off into dsts. done is the byte count and newOff
    /// the updated offset. A short read without an error ends with EOF.
    /// </summary>
    public static Errno ReadAtToBlocks<TReadAt>(BlockSeq dsts, long off, ref TReadAt readAt, out ulong done, out long newOff)
        where TReadAt : IReadAt, allows ref struct
    {
        done = 0;
        byte[]? scratch = null;
        try
        {
            for (; !dsts.IsEmpty; dsts = dsts.Tail())
            {
                Block dst = dsts.Head();
                int n;
                Errno err;
                if (!dst.NeedSafecopy)
                {
                    err = readAt.ReadAt(dst.ToSpan(), off, out n);
                }
                else
                {
                    if (scratch is null || scratch.Length < dst.Len)
                    {
                        if (scratch is not null)
                        {
                            ArrayPool<byte>.Shared.Return(scratch);
                        }
                        scratch = ArrayPool<byte>.Shared.Rent(dst.Len);
                    }
                    err = readAt.ReadAt(scratch.AsSpan(0, dst.Len), off, out int rn);
                    n = Math.Min(rn, dst.Len);
                    scratch.AsSpan(0, n).CopyTo(dst.ToSpan());
                }
                off += n;
                done += (ulong)n;
                if (n != dst.Len)
                {
                    if (err == Errno.NOERRNO && done > 0)
                    {
                        err = GoErr.EOF;
                    }
                    newOff = off;
                    return err;
                }
            }
            newOff = off;
            return Errno.NOERRNO;
        }
        finally
        {
            if (scratch is not null)
            {
                ArrayPool<byte>.Shared.Return(scratch);
            }
        }
    }

    /// <summary>ReadAtToBlocks over a delegate.</summary>
    public static Errno ReadAtToBlocks(BlockSeq dsts, long off, ReadAtSpanFunc readAt, out ulong done, out long newOff)
    {
        var r = new ReadAtAdapter(readAt);
        return ReadAtToBlocks(dsts, off, ref r, out done, out newOff);
    }

    private readonly struct ReadAtAdapter(ReadAtSpanFunc f) : IReadAt
    {
        public Errno ReadAt(Span<byte> p, long off, out int n) => f(p, off, out n);
    }

    /// <summary>Computes the new offset of a regular file description.</summary>
    public static Errno SeekRegular(long curOff, long offset, int whence, Fsutilx.SeekSizeFunc fileSize, out long newOff) =>
        FsutilxPkg.SeekRegular(curOff, offset, whence, fileSize, out newOff);

    /// <summary>Increments refs when it is positive. Reports whether it did.</summary>
    public static bool TryIncRef(ref AtomicBitops.Int64 refs)
    {
        while (true)
        {
            long r = refs.Load();
            if (r <= 0)
            {
                return false;
            }
            if (refs.CompareAndSwap(r, r + 1))
            {
                return true;
            }
        }
    }

    /// <summary>Accepts the user, trusted, and security namespaces; rejects others with EOPNOTSUPP.</summary>
    public static Errno CheckXattrPrefix(string name) => FsutilxPkg.CheckXattrPrefix(name);

    /// <summary>Filters names for creds and checks that the list fits in size when size is not zero.</summary>
    public static Errno FilterXattrList(IReadOnlyList<string> all, Credentials creds, ulong size, out List<string>? names) =>
        FsutilxPkg.FilterXattrList(all, creds, size, out names);

    /// <summary>Opens a FIFO, character device, or block device node; ENXIO for sockets and others.</summary>
    public static Errno OpenSpecial(IContext ctx, ResolvingPath rp, Dentry d, in OpenOptions opts, uint mode, IFifoOpener? p, FileLocks locks, uint major, uint minor, out FileDescription? fd)
    {
        switch (mode & Linux.S_IFMT)
        {
            case Linux.S_IFIFO:
                return p!.Open(ctx, rp.Mount(), d, opts.Flags, locks, out fd);
            case Linux.S_IFCHR:
            case Linux.S_IFBLK:
                DeviceKind kind = (mode & Linux.S_IFMT) == Linux.S_IFBLK ? DeviceKind.BlockDevice : DeviceKind.CharDevice;
                return rp.VirtualFilesystem().OpenDeviceSpecialFile(ctx, rp.Mount(), d, kind, major, minor, opts, out fd);
            default:
                fd = null;
                return Errno.ENXIO;
        }
    }

    /// <summary>
    /// Reports whether err means that the host volume has no free space or
    /// quota left. Host errors use Linux numbers on every host.
    /// </summary>
    public static bool IsHostDiskFull(Errno err) => err == Errno.ENOSPC || err == Errno.EDQUOT;

    // Go errors.Join keeps every error; the port keeps the first (see
    // docs/port/divergences.md).
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Errno Join(Errno a, Errno b) => a != Errno.NOERRNO ? a : b;
}

/// <summary>Tracks the snapshot and offset of an open directory description (Go: chunkcache.DirCursor).</summary>
public sealed class DirCursor
{
    private readonly HostLock _mu = new();
    private Dirent[]? _snapshot;
    private bool _loaded;
    private long _off;

    /// <summary>Iterates over the snapshot, calling load on the first read or after a rewind to zero.</summary>
    public Errno IterDirents(IIterDirentsCallback cb, DirentsLoader load)
    {
        lock (_mu)
        {
            if (!_loaded)
            {
                Errno err = load(out Dirent[]? snap);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _snapshot = snap;
                _loaded = true;
            }
            long n = _snapshot?.Length ?? 0;
            while (_off < n)
            {
                Errno err = cb.Handle(_snapshot![_off]);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }
            return Errno.NOERRNO;
        }
    }

    /// <summary>Updates the offset; a rewind to zero clears the snapshot.</summary>
    public Errno SeekDir(long offset, int whence, out long newOff)
    {
        newOff = 0;
        lock (_mu)
        {
            long off;
            switch (whence)
            {
                case Linux.SEEK_SET:
                    off = offset;
                    break;
                case Linux.SEEK_CUR:
                    off = _off + offset;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (off < 0)
            {
                return Errno.EINVAL;
            }
            if (off == 0)
            {
                _loaded = false;
                _snapshot = null;
            }
            _off = off;
            newOff = off;
            return Errno.NOERRNO;
        }
    }
}
