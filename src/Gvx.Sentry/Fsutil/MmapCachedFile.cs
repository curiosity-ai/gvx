// Port of pkg/sentry/fsutil/mmap_cached_file.go.

using System.Runtime.CompilerServices;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;

namespace Gvx.Sentry.Fsutil;

/// <summary>
/// An MmapFile that accounts referenced pages as host page cache usage, and
/// maps referenced pages into the sentry in aligned chunks to speed up
/// reference counting and lookup (Go: fsutil.MmapCachedFile). AddMapping and
/// RemoveMapping count references without accounting. Call SetFD before
/// first use.
/// </summary>
public sealed partial class MmapCachedFile : IMmapFile
{
    private Gvx.AtomicBitops.Int32 _fd;

    private readonly Lock _refsMu = new();

    // Guarded by _refsMu.
    private bool _mappableReleased;

    // Chunk start offsets to the sum of page reference counts in the chunk.
    // Guarded by _refsMu.
    private Dictionary<ulong, long>? _refs;

    // Guarded by _refsMu.
    private readonly FrameRefSet _memAcct = new();

    private readonly Lock _mapsMu = new();

    // Chunk start offsets to mappings of those chunks. Guarded by _mapsMu.
    private Dictionary<ulong, Mapping>? _mappings;

    // Superseded chunk mappings, kept until the chunk's reference count
    // reaches zero so that addresses returned earlier stay valid. References
    // include application mappings (AddMapping), so an old mapping can live as
    // long as the application maps the chunk. Each costs one chunk of sentry
    // address space, one host VMA, and a reference on the mapped file
    // description. Their number per chunk is bounded: making a chunk mapping
    // writable adds at most one, and RegenerateMappings adds one per call,
    // which happens only when the file description changes. Guarded by _mapsMu.
    private Dictionary<ulong, OldMapping>? _oldMappings;

    /// <summary>A mapping of a chunk (Go: mapping).</summary>
    internal record struct Mapping(nint Addr, bool Writable);

    /// <summary>Superseded mappings of a chunk: the first inline, the rest in More (Go: oldMapping).</summary>
    internal record struct OldMapping(nint Addr, List<nint>? More);

    // The binary log of the chunk size, the huge page size. It is not a
    // constant since the huge page size is only known at run time on some
    // architectures.
    private static int ChunkShift => HostArch.HugePageShift;

    private static ulong ChunkSize => 1UL << ChunkShift;

    private static ulong ChunkMask => ChunkSize - 1;

    private static long PagesInChunk(FileRange fr, ulong chunkStart) =>
        (long)(fr.Intersect(new FileRange(chunkStart, chunkStart + ChunkSize)).Length() >> HostArch.PageShift);

    /// <summary>
    /// Implements MmapFile.SetFD. It may be called more than once, but after
    /// the first call with a non-negative fd every call must pass the same fd.
    /// </summary>
    public void SetFD(long fd) => _fd.Store((int)fd);

    private void CloseFD()
    {
        int fd = _fd.RacyLoad();
        if (fd >= 0)
        {
            Posix.Close(fd);
            _fd.RacyStore(-1);
        }
    }

    /// <summary>Implements MmapFile.MappableRelease.</summary>
    public void MappableRelease()
    {
        lock (_refsMu)
        {
            if (_mappableReleased)
            {
                return;
            }
            _mappableReleased = true;
            if (_refs is null || _refs.Count == 0)
            {
                CloseFD();
            }
        }
    }

    /// <summary>Implements memmap.File.IncRef.</summary>
    public void IncRef(FileRange fr, uint memCgID)
    {
        lock (_refsMu)
        {
            IncRefUnaccounted(fr);
            _memAcct.IncRefAndAccount(fr, memCgID);
        }
    }

    /// <summary>
    /// Adds references on the pages mapped by ar at offset without memory
    /// accounting, for Mappable.AddMapping. It keeps the pages' mappings
    /// while every IncRef reference is dropped. Release with RemoveMapping.
    /// It may be called on pages without a reference before MappableRelease.
    /// </summary>
    public void AddMapping(AddrRange ar, ulong offset)
    {
        lock (_refsMu)
        {
            IncRefUnaccounted(new FileRange(offset, offset + ar.Length()));
        }
    }

    // Preconditions: fr is not empty and page-aligned; _refsMu is held.
    private void IncRefUnaccounted(FileRange fr)
    {
        _refs ??= [];
        ulong chunkStart = fr.Start & ~ChunkMask;
        while (true)
        {
            _refs.TryGetValue(chunkStart, out long refs);
            long pgs = PagesInChunk(fr, chunkStart);
            if (refs + pgs < refs)
            {
                // Would overflow.
                ThrowIncRef(fr, pgs, chunkStart, refs);
            }
            _refs[chunkStart] = refs + pgs;
            chunkStart += ChunkSize;
            if (chunkStart >= fr.End || chunkStart == 0)
            {
                break;
            }
        }
    }

    /// <summary>Implements memmap.File.DecRef.</summary>
    public void DecRef(FileRange fr)
    {
        lock (_refsMu)
        {
            DecRefUnaccounted(fr);
            _memAcct.DecRefAndAccount(fr);
        }
    }

    /// <summary>Releases references taken by AddMapping, for Mappable.RemoveMapping.</summary>
    public void RemoveMapping(AddrRange ar, ulong offset)
    {
        lock (_refsMu)
        {
            DecRefUnaccounted(new FileRange(offset, offset + ar.Length()));
        }
    }

    // Preconditions: fr is not empty and page-aligned; _refsMu is held.
    private void DecRefUnaccounted(FileRange fr)
    {
        ulong chunkStart = fr.Start & ~ChunkMask;
        while (true)
        {
            long refs = 0;
            _refs?.TryGetValue(chunkStart, out refs);
            long pgs = PagesInChunk(fr, chunkStart);
            if (refs > pgs)
            {
                _refs![chunkStart] = refs - pgs;
            }
            else if (refs == pgs)
            {
                _refs?.Remove(chunkStart);
                // Unmapping here means host FD mappings go away whenever no
                // application VMA maps the file, such as between process
                // executions. Go notes this may be expensive for some workloads.
                lock (_mapsMu)
                {
                    if (_mappings is not null && _mappings.TryGetValue(chunkStart, out Mapping m))
                    {
                        UnmapAndRemove(chunkStart, m);
                    }
                }
            }
            else
            {
                ThrowDecRef(fr, pgs, chunkStart, refs);
            }
            chunkStart += ChunkSize;
            if (chunkStart >= fr.End || chunkStart == 0)
            {
                break;
            }
        }
        if (_mappableReleased && (_refs is null || _refs.Count == 0))
        {
            CloseFD();
        }
    }

    // Unmaps m and every old mapping of the chunk, and removes them.
    // Preconditions: _mappings[chunkStart] == m; _mapsMu is held.
    private void UnmapAndRemove(ulong chunkStart, Mapping m)
    {
        UnmapCachedMapping(chunkStart, m.Addr);
        if (_oldMappings is { Count: > 0 } && _oldMappings.Remove(chunkStart, out OldMapping om))
        {
            UnmapCachedMapping(chunkStart, om.Addr);
            if (om.More is not null)
            {
                foreach (nint addr in om.More)
                {
                    UnmapCachedMapping(chunkStart, addr);
                }
            }
            if (_oldMappings.Count == 0)
            {
                _oldMappings = null;
            }
        }
        _mappings!.Remove(chunkStart);
    }

    // Unmaps the mapping of the chunk at chunkStart that starts at addr.
    private static void UnmapCachedMapping(ulong chunkStart, nint addr)
    {
        int r = Posix.Munmap(addr, ChunkSize);
        if (r < 0)
        {
            // This leaks address space but is otherwise harmless.
            Log.Warningf($"fsutil.MmapCachedFile: failed to unmap mapping 0x{addr:x} for chunk 0x{chunkStart:x}: {HostErrno.FromResult(r).Message()}");
        }
    }

    // Keeps addr, a superseded mapping of the chunk, until the chunk's
    // reference count reaches zero. Preconditions: _mapsMu is held.
    private void RetainOldMappingLocked(ulong chunkStart, nint addr)
    {
        _oldMappings ??= [];
        if (_oldMappings.TryGetValue(chunkStart, out OldMapping om))
        {
            (om.More ??= []).Add(addr);
            _oldMappings[chunkStart] = om;
            return;
        }
        _oldMappings[chunkStart] = new OldMapping(addr, null);
    }

    /// <summary>Implements memmap.File.MapInternal.</summary>
    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        ulong chunks = ((fr.End + ChunkMask) >> ChunkShift) - (fr.Start >> ChunkShift);
        lock (_mapsMu)
        {
            if (chunks == 1)
            {
                // Avoid a block array allocation.
                Block b = default;
                Errno err = ForEachMappingBlockLocked(fr, at.Write, new Span<Block>(ref b));
                bs = err == Errno.NOERRNO || b.Len != 0 ? BlockSeq.Of(b) : default;
                return err;
            }
            var blocks = new Block[chunks];
            Errno e = ForEachMappingBlockLocked(fr, at.Write, blocks, out int count);
            bs = BlockSeq.FromSlice(blocks, 0, count);
            return e;
        }
    }

    private Errno ForEachMappingBlockLocked(FileRange fr, bool write, Span<Block> blocks) => ForEachMappingBlockLocked(fr, write, blocks, out _);

    // Fills blocks with the mapping of each chunk of fr in order; count is
    // the number filled. Preconditions: _mapsMu is held.
    private Errno ForEachMappingBlockLocked(FileRange fr, bool write, Span<Block> blocks, out int count)
    {
        count = 0;
        int fd = _fd.Load();
        if (fd < 0)
        {
            return Errno.EBADF;
        }
        int prot = Linux.PROT_READ;
        if (write)
        {
            prot |= Linux.PROT_WRITE;
        }
        ulong chunkStart = fr.Start & ~ChunkMask;
        _mappings ??= [];
        while (true)
        {
            if (!_mappings.TryGetValue(chunkStart, out Mapping m))
            {
                long addr = Posix.Mmap(0, ChunkSize, prot, Linux.MAP_SHARED, fd, (long)chunkStart);
                if (addr < 0)
                {
                    return HostErrno.FromResult(addr);
                }
                m = new Mapping((nint)addr, write);
                _mappings[chunkStart] = m;
            }
            else if (write && !m.Writable)
            {
                // Upgrade permissions in place when the VMA has VM_MAYWRITE.
                // Unlike mmap with MAP_FIXED, mprotect keeps m.Addr mapped if it fails.
                Errno errno = HostErrno.FromResult(Posix.Mprotect(m.Addr, ChunkSize, prot));
                if (errno == Errno.EACCES)
                {
                    // m.Addr may come from a read-only file description that
                    // dup3 replaced, so the VMA lacks VM_MAYWRITE. Map anew
                    // without MAP_FIXED and keep m.Addr valid until every
                    // reference drops.
                    long addr = Posix.Mmap(0, ChunkSize, prot, Linux.MAP_SHARED, fd, (long)chunkStart);
                    errno = HostErrno.FromResult(addr);
                    if (errno == Errno.NOERRNO)
                    {
                        RetainOldMappingLocked(chunkStart, m.Addr);
                        m.Addr = (nint)addr;
                    }
                }
                if (errno != Errno.NOERRNO)
                {
                    return errno;
                }
                m.Writable = true;
                _mappings[chunkStart] = m;
            }
            ulong startOff = 0;
            if (chunkStart < fr.Start)
            {
                startOff = fr.Start - chunkStart;
            }
            ulong endOff = ChunkSize;
            if (chunkStart + ChunkSize > fr.End)
            {
                endOff = fr.End - chunkStart;
            }
            blocks[count++] = Fsutil.UnsafeBlockFromMapping(m.Addr, (int)ChunkSize).TakeFirst64(endOff).DropFirst64(startOff);
            chunkStart += ChunkSize;
            if (chunkStart >= fr.End || chunkStart == 0)
            {
                break;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Stages replacement mappings from newFD, calls replaceFD to replace
    /// the file descriptor, and publishes the staged mappings if both
    /// succeed. Internal mappings returned earlier stay valid until their
    /// references drop, but keep mapping the old file description; callers
    /// must invalidate them if the descriptions are not coherent. It uses
    /// twice the address space and VMAs while staging. On failure the staged
    /// mappings are unmapped and the file is unchanged.
    /// Preconditions: MappableRelease is not called before or concurrently;
    /// newFD refers to the replacement file description.
    /// </summary>
    public Errno RegenerateMappings(long newFD, Func<Errno> replaceFD)
    {
        if (newFD < 0)
        {
            return Errno.EBADF;
        }
        lock (_mapsMu)
        {
            if (_fd.Load() < 0 || _mappings is null || _mappings.Count == 0)
            {
                return replaceFD();
            }
            var newMappings = new Dictionary<ulong, Mapping>(_mappings.Count);
            foreach ((ulong chunkStart, Mapping m) in _mappings)
            {
                int prot = Linux.PROT_READ;
                if (m.Writable)
                {
                    prot |= Linux.PROT_WRITE;
                }
                long addr = Posix.Mmap(0, ChunkSize, prot, Linux.MAP_SHARED, (int)newFD, (long)chunkStart);
                if (addr < 0)
                {
                    UnmapStaged(newMappings);
                    return HostErrno.FromResult(addr);
                }
                newMappings[chunkStart] = new Mapping((nint)addr, m.Writable);
            }
            Errno err = replaceFD();
            if (err != Errno.NOERRNO)
            {
                UnmapStaged(newMappings);
                return err;
            }
            _oldMappings ??= new Dictionary<ulong, OldMapping>(_mappings.Count);
            foreach ((ulong chunkStart, Mapping m) in _mappings)
            {
                RetainOldMappingLocked(chunkStart, m.Addr);
            }
            _mappings = newMappings;
            return Errno.NOERRNO;
        }
    }

    private static void UnmapStaged(Dictionary<ulong, Mapping> staged)
    {
        foreach ((ulong start, Mapping nm) in staged)
        {
            UnmapCachedMapping(start, nm.Addr);
        }
    }

    public MemoryType MemoryType() => MemmapPkg.DefaultMemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    /// <summary>Implements memmap.File.DataFD.</summary>
    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = FD();
        if (fd < 0)
        {
            fd = -1;
            return Errno.EBADF;
        }
        return Errno.NOERRNO;
    }

    /// <summary>Implements memmap.File.FD.</summary>
    public long FD() => _fd.Load();

    // Test views of the unexported state.
    internal Dictionary<ulong, long>? RefsForTest() => _refs;

    internal FrameRefSet MemAcctForTest() => _memAcct;

    internal bool MappableReleasedForTest() => _mappableReleased;

    internal int MappingCountForTest() => _mappings?.Count ?? 0;

    internal int OldMappingCountForTest() => _oldMappings?.Count ?? 0;

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowIncRef(FileRange fr, long pgs, ulong chunkStart, long refs) =>
        throw new InvalidOperationException($"fsutil.MmapCachedFile.IncRef({fr}): adding {pgs} page references to chunk 0x{chunkStart:x}, which has {refs} page references");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowDecRef(FileRange fr, long pgs, ulong chunkStart, long refs) =>
        throw new InvalidOperationException($"fsutil.MmapCachedFile.DecRef({fr}): removing {pgs} page references from chunk 0x{chunkStart:x}, which has {refs} page references");
}
