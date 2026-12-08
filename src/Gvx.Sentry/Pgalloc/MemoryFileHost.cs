// Port of the host backings of pkg/sentry/pgalloc: memory_file_windows.go,
// residency_windows.go, memory_file_darwin.go, hostwrite_darwin.go, and the
// host dispatch of memory_file_xplat.go, memory_file_non_darwin_xplat.go,
// residency_xplat.go, and usage_scan_xplat.go.
//
// Go picks one backing per build with file tags. The port keeps all three in
// one assembly and branches on OperatingSystem, which the JIT folds:
//   - Linux: a memfd mapped MAP_SHARED, fallocate to commit and punch holes.
//   - macOS: anonymous MAP_PRIVATE chunks (unless DiskBackedFile), MADV_ZERO
//     and MADV_FREE_REUSABLE to decommit, mincore status bits for usage.
//   - Windows: VirtualAlloc reservations committed on allocation, or
//     pagefile-backed sections per chunk when SharedSection is set.

using System.Buffers;
using System.Runtime.Versioning;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Segment;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.Pgalloc;

/// <summary>Fills resident bits for the pages of fr (Go: the residency observer callback).</summary>
public delegate void ResidencyObserver(FileRange fr, Span<byte> resident);

/// <summary>The residency methods of a memory file (Go: systrap residencySource, which pgalloc.MemoryFile implements on Windows).</summary>
public interface IResidencySource
{
    /// <summary>Registers fn to fill residency bits of scanned ranges; returns the stop function.</summary>
    Action ObserveResidency(ResidencyObserver fn);

    /// <summary>The uncommitted subranges of fr and the commit sequence number.</summary>
    List<FileRange> UncommittedRanges(FileRange fr, out ulong lastCommitSeq);

    /// <summary>Marks the resident pages of fr committed.</summary>
    void MarkCommittedPages(FileRange fr, ReadOnlySpan<byte> resident, ulong lastCommitSeq);
}

/// <summary>A memory file that reports the writes of Sentry code (Go: systrap hostWriteSource).</summary>
public interface IHostWriteSource
{
    /// <summary>Registers fn for writes; returns the stop function.</summary>
    Action ObserveHostWrites(Action<FileRange> fn);
}

/// <summary>A memory file backed by per-chunk pagefile sections (Go: systrap chunkSectionFile).</summary>
public interface IChunkSectionFile
{
    /// <summary>The section handle and chunk bounds covering file offset off.</summary>
    bool ChunkSection(ulong off, out nint section, out ulong chunkStart, out ulong chunkLen, out ulong fileID);
}

public sealed partial class MemoryFile : IResidencySource, IHostWriteSource, IChunkSectionFile
{
    // Darwin madvise and mincore values (internal/xsys/unix gvx_darwin.go).
    internal const int DarwinMadvFree = 5;
    internal const int DarwinMadvFreeReusable = 7;
    internal const int DarwinMadvZero = 11;
    internal const byte DarwinMincoreIncore = 0x1;
    internal const byte DarwinMincoreModified = 0x4;
    internal const byte DarwinMincoreModifiedOther = 0x10;
    internal const byte DarwinMincorePagedOut = 0x20;

    // Go: darwinAnonCommitMask.
    internal const byte DarwinAnonCommitMask = DarwinMincoreModified | DarwinMincoreModifiedOther | DarwinMincorePagedOut;

    // Linux madvise values that internal/xsys/unix keeps on every host.
    internal const int MadvPopulateRead = 22;

    // Darwin mmap flags.
    internal const int DarwinMapAnon = 0x1000;
    internal const int DarwinMapPrivate = 0x2;

    // Go: mincoreBatch of gvx_memory_windows.go.
    private const int WinMincoreBatch = 4096;

    // Go: madvZeroDisabled.
    private static int s_madvZeroDisabled;

    // Go: nextWinMemFileID.
    private static ulong s_nextWinMemFileID;

    // Go: windowsBacking.
    private readonly Lock _winMu = new();
    private ulong _winFileID;
    private nint[] _winSections = [];
    private readonly Lock _residencyMu = new();
    private ResidencyObserver[]? _residencyFns;

    /// <summary>
    /// Creates a MemoryFile backed by anonymous virtual memory on Windows and
    /// macOS, with a zero-byte placeholder handle (Go: NewDefaultMemoryFile,
    /// which exists only on those hosts). Elsewhere it returns EOPNOTSUPP.
    /// </summary>
    public static Errno NewDefaultMemoryFile(MemoryFileOpts opts, out MemoryFile? mf)
    {
        mf = null;
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return Errno.EOPNOTSUPP;
        }
        Errno err = Memutil.Memutil.CreateMemFD("memfile", 0, out long fd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        opts = opts.Clone();
        opts.DisableIMAWorkAround = true;
        opts.UseHostMemcgPressure = false;
        err = NewMemoryFile(fd, opts, out mf);
        if (err != Errno.NOERRNO)
        {
            CloseHostFile(fd);
        }
        return err;
    }

    // os.File.Truncate and os.File.Close on the backing file.
    private static Errno TruncateHostFile(long file, long size) => Host.HostFile.Truncate(file, size);

    private static void CloseHostFile(long file) => Host.HostFile.Close(file);

    // Go: usesAnonBacking. macOS backs chunks with anonymous private mappings
    // unless the file is explicitly disk-backed.
    private bool UsesAnonBacking() => OperatingSystem.IsMacOS() && !_opts.DiskBackedFile;

    // Go: extendBackingChunksLocked.
    private Errno ExtendBackingChunksLocked(ulong oldFileSize, ulong newFileSize, Span<ChunkInfo> newChunks)
    {
        if (OperatingSystem.IsWindows())
        {
            return ExtendWindowsChunksLocked(oldFileSize, newChunks);
        }
        if (UsesAnonBacking())
        {
            return newChunks.Length == 0 ? Errno.NOERRNO : ExtendAnonChunksLocked(newChunks);
        }
        if (TruncateHostFile(_file, (long)newFileSize) is var terr && terr != Errno.NOERRNO)
        {
            return terr;
        }
        if (newChunks.Length == 0)
        {
            return Errno.NOERRNO;
        }
        ulong size = (ulong)newChunks.Length * ChunkSize;
        long m = Posix.Mmap(0, size, ProtRead | ProtWrite, MapShared, (int)_file, (long)oldFileSize);
        if (m < 0 && m > -4096)
        {
            return Host.HostErrno.FromResult(m);
        }
        for (int i = 0; i < newChunks.Length; i++)
        {
            newChunks[i].Mapping = (nint)m;
            m += (long)ChunkSize;
        }
        return Errno.NOERRNO;
    }

    // Go: extendAnonChunksLocked (macOS).
    private static Errno ExtendAnonChunksLocked(Span<ChunkInfo> newChunks)
    {
        ulong size = (ulong)newChunks.Length * ChunkSize;
        long m = Posix.Mmap(0, size, ProtRead | ProtWrite, DarwinMapAnon | DarwinMapPrivate, -1, 0);
        if (m < 0 && m > -4096)
        {
            return Host.HostErrno.FromResult(m);
        }
        for (int i = 0; i < newChunks.Length; i++)
        {
            newChunks[i].Mapping = (nint)m;
            m += (long)ChunkSize;
        }
        return Errno.NOERRNO;
    }

    // Go: extendBackingChunksLocked (Windows).
    [SupportedOSPlatform("windows")]
    private Errno ExtendWindowsChunksLocked(ulong oldFileSize, Span<ChunkInfo> newChunks)
    {
        if (newChunks.Length == 0)
        {
            return Errno.NOERRNO;
        }
        if (!_opts.SharedSection)
        {
            for (int i = 0; i < newChunks.Length; i++)
            {
                int e = Win32Mem.VirtualAlloc(0, (nuint)ChunkSize, Win32Mem.MemReserve, Win32Mem.PageReadwrite, out nint addr);
                if (e != 0)
                {
                    for (int j = 0; j < i; j++)
                    {
                        Win32Mem.VirtualFree(newChunks[j].Mapping, 0, Win32Mem.MemRelease);
                        newChunks[j].Mapping = 0;
                    }
                    return WinMemErrno(e);
                }
                newChunks[i].Mapping = addr;
            }
            return Errno.NOERRNO;
        }
        int baseIdx = (int)(oldFileSize / ChunkSize);
        var newSecs = new nint[newChunks.Length];
        for (int i = 0; i < newChunks.Length; i++)
        {
            int e = Win32.CreateFileMapping(Win32.InvalidHandle, Win32Mem.PageReadwrite | Win32Mem.SecReserve, ChunkSize, out nint sec);
            nint addr = 0;
            if (e == 0)
            {
                e = Win32.MapViewOfFile(sec, Win32Mem.FileMapWrite | Win32Mem.FileMapRead, 0, (nuint)ChunkSize, out addr);
                if (e != 0)
                {
                    Win32.Close(sec);
                }
            }
            if (e != 0)
            {
                for (int j = 0; j < i; j++)
                {
                    Win32.UnmapViewOfFile(newChunks[j].Mapping);
                    Win32.Close(newSecs[j]);
                    newChunks[j].Mapping = 0;
                }
                return WinMemErrno(e);
            }
            newSecs[i] = sec;
            newChunks[i].Mapping = addr;
        }
        lock (_winMu)
        {
            if (_winFileID == 0)
            {
                _winFileID = Interlocked.Increment(ref s_nextWinMemFileID);
            }
            if (baseIdx == 0)
            {
                foreach (nint old in _winSections)
                {
                    if (old != 0)
                    {
                        Win32.Close(old);
                    }
                }
                _winSections = newSecs;
            }
            else
            {
                _winSections = [.. _winSections, .. newSecs];
            }
        }
        return Errno.NOERRNO;
    }

    // Go: unmapBackingChunks.
    private void UnmapBackingChunks(ChunkInfo[] chunks)
    {
        if (OperatingSystem.IsWindows())
        {
            UnmapWindowsChunks(chunks);
            return;
        }
        for (int i = 0; i < chunks.Length; i++)
        {
            ref ChunkInfo chunk = ref chunks[i];
            if (chunk.Mapping == 0)
            {
                continue;
            }
            if (Posix.Munmap(chunk.Mapping, ChunkSize) is var r && r < 0)
            {
                Log.Warningf($"Failed to unmap mapping {Memmap.Memmap.Hex((ulong)chunk.Mapping)} for MemoryFile chunk {i}: {Host.HostErrno.FromResult(r).Message()}");
            }
            chunk.Mapping = 0;
        }
    }

    [SupportedOSPlatform("windows")]
    private void UnmapWindowsChunks(ChunkInfo[] chunks)
    {
        for (int i = 0; i < chunks.Length; i++)
        {
            ref ChunkInfo chunk = ref chunks[i];
            if (chunk.Mapping == 0)
            {
                continue;
            }
            int e = _opts.SharedSection ? Win32.UnmapViewOfFile(chunk.Mapping) : Win32Mem.VirtualFree(chunk.Mapping, 0, Win32Mem.MemRelease);
            if (e != 0)
            {
                string what = _opts.SharedSection ? "Failed to unmap mapping" : "Failed to release VirtualAlloc mapping";
                Log.Warningf($"{what} {Memmap.Memmap.Hex((ulong)chunk.Mapping)} for MemoryFile chunk {i}: {Win32.ErrorText((uint)e)}");
            }
            chunk.Mapping = 0;
        }
        if (!_opts.SharedSection)
        {
            return;
        }
        nint[] secs;
        lock (_winMu)
        {
            secs = _winSections;
            _winSections = [];
        }
        foreach (nint sec in secs)
        {
            if (sec != 0)
            {
                Win32.Close(sec);
            }
        }
    }

    /// <summary>
    /// Returns the pagefile-backed section handle and chunk bounds covering
    /// file offset off when the file was created with SharedSection on
    /// Windows (Go: ChunkSection).
    /// </summary>
    public bool ChunkSection(ulong off, out nint section, out ulong chunkStart, out ulong chunkLen, out ulong fileID)
    {
        section = 0;
        chunkStart = chunkLen = fileID = 0;
        if (!_opts.SharedSection)
        {
            return false;
        }
        ulong idx = off / ChunkSize;
        lock (_winMu)
        {
            if (idx >= (ulong)_winSections.Length || _winSections[idx] == 0)
            {
                return false;
            }
            section = _winSections[idx];
            chunkStart = idx * ChunkSize;
            chunkLen = ChunkSize;
            fileID = _winFileID;
            return true;
        }
    }

    // Go: commitFile. Windows commits in CommitRange; macOS anonymous chunks
    // fault their pages in.
    private Errno CommitFile(FileRange fr)
    {
        if (OperatingSystem.IsWindows())
        {
            return Errno.NOERRNO;
        }
        if (UsesAnonBacking())
        {
            CommitAnonFile(fr);
            return Errno.NOERRNO;
        }
        return Host.HostErrno.FromResult(HostFallocate(0, fr));
    }

    // Go: decommitFile, the punch-hole call.
    private int DecommitFile(FileRange fr) => HostFallocate(FallocFlPunchHole | FallocFlKeepSize, fr);

    private int HostFallocate(int mode, FileRange fr)
    {
        if (OperatingSystem.IsMacOS())
        {
            return Posix.DarwinFallocate((int)_file, mode, (long)fr.Start, (long)fr.Length());
        }
        return Posix.Fallocate((int)_file, mode, (long)fr.Start, (long)fr.Length());
    }

    // Go: commitFile (macOS anonymous backing). Faults one byte per host page.
    private void CommitAnonFile(FileRange fr)
    {
        int hostPage = Math.Max(s_hostPageSize, (int)HostArch.PageSize);
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            Span<byte> bs = SliceAt(c, cfr);
            if (bs.Length == 0)
            {
                return true;
            }
            for (int off = 0; off < bs.Length; off += hostPage)
            {
                bs[off] = 0;
            }
            // A range that ends inside a host page commits that page too.
            bs[^1] = 0;
            return true;
        });
    }

    // Go: commitRange. Windows commits the private reservation; other hosts
    // commit nothing here. Called with _mu held.
    private Errno CommitRange(FileRange fr)
    {
        if (!OperatingSystem.IsWindows() || _file < 0 || fr.Length() == 0)
        {
            return Errno.NOERRNO;
        }
        return CommitWindowsRange(fr);
    }

    [SupportedOSPlatform("windows")]
    private Errno CommitWindowsRange(FileRange fr)
    {
        List<(nint Addr, nuint Len)>? committed = null;
        Errno commitErr = Errno.NOERRNO;
        ForEachChunk(fr, (in ChunkInfo chunk, FileRange chunkFR) =>
        {
            if (chunk.Mapping == 0)
            {
                return true;
            }
            nint start = chunk.Mapping + (nint)(chunkFR.Start & ChunkMask);
            (nint addr, nuint length) = OutwardHostPageSpan(start, chunkFR.Length(), s_hostPageSize);
            if (length == 0)
            {
                return true;
            }
            if (Win32Mem.VirtualAlloc(addr, length, Win32Mem.MemCommit, Win32Mem.PageReadwrite, out _) != 0)
            {
                commitErr = Errno.ENOMEM;
                return false;
            }
            (committed ??= []).Add((addr, length));
            return true;
        });
        if (commitErr != Errno.NOERRNO && !_opts.SharedSection && committed is not null)
        {
            foreach ((nint addr, nuint length) in committed)
            {
                Win32Mem.VirtualFree(addr, length, Win32Mem.MemDecommit);
            }
        }
        return commitErr;
    }

    /// <summary>Go: alignedHostPageSpan. The whole host pages inside [start, start+len).</summary>
    internal static (nint Addr, nuint Len) AlignedHostPageSpan(nint start, ulong len, int hostPage)
    {
        if (len == 0)
        {
            return (0, 0);
        }
        nuint page = (nuint)hostPage;
        nuint s = (nuint)start;
        nuint end = s + (nuint)len;
        nuint alignedStart = (s + page - 1) & ~(page - 1);
        nuint alignedEnd = end & ~(page - 1);
        return alignedStart >= alignedEnd ? (0, 0) : ((nint)alignedStart, alignedEnd - alignedStart);
    }

    /// <summary>Go: outwardHostPageSpan. The host pages that [start, start+len) touches.</summary>
    internal static (nint Addr, nuint Len) OutwardHostPageSpan(nint start, ulong len, int hostPage)
    {
        if (len == 0)
        {
            return (0, 0);
        }
        nuint page = (nuint)hostPage;
        nuint s = (nuint)start;
        nuint end = s + (nuint)len;
        nuint alignedStart = s & ~(page - 1);
        nuint alignedEnd = (end + page - 1) & ~(page - 1);
        return ((nint)alignedStart, alignedEnd - alignedStart);
    }

    /// <summary>
    /// Allocates a 4 KB-aligned shared anonymous region (Go:
    /// AllocateSharedPages, Windows and macOS only). Throws a
    /// MemutilException where memutil fails.
    /// </summary>
    public static Errno AllocateSharedPages(ulong size, out Memutil.HostSlice region)
    {
        region = default;
        ulong aligned = HostArch.PageRoundUp(size, out bool ok);
        if (!ok || aligned == 0)
        {
            return Errno.EINVAL;
        }
        region = Memutil.Memutil.AllocateAnonymousArena((long)aligned);
        return Errno.NOERRNO;
    }

    /// <summary>Creates a second view of src (Go: RemapSharedPages).</summary>
    public static Memutil.HostSlice RemapSharedPages(Memutil.HostSlice src) => Memutil.Memutil.RemapAnonymousView(src, 0, (long)src.Length);

    /// <summary>Unmaps a region from AllocateSharedPages (Go: ReleaseSharedPages).</summary>
    public static void ReleaseSharedPages(Memutil.HostSlice region) => Memutil.Memutil.UnmapView(region);

    /// <summary>
    /// Zeroes [addr, addr+len) and asks the host to release the physical
    /// pages it covers wholly (Go: DecommitSharedPages, Windows and macOS
    /// only; other hosts return EOPNOTSUPP). Go wraps the failure of the
    /// release call in a message; the port returns its errno.
    /// </summary>
    public static Errno DecommitSharedPages(nint addr, ulong len)
    {
        if (!OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS())
        {
            return Errno.EOPNOTSUPP;
        }
        if (len == 0)
        {
            return Errno.EINVAL;
        }
        Posix.SpanAt(addr, checked((int)len)).Clear();
        (nint start, nuint length) = AlignedHostPageSpan(addr, len, s_hostPageSize);
        if (length == 0)
        {
            return Errno.NOERRNO;
        }
        if (OperatingSystem.IsWindows())
        {
            int code = Win32Mem.DiscardVirtualMemory(start, length);
            if (code == 0)
            {
                return Errno.NOERRNO;
            }
            if (code == Win32Mem.ErrorInvalidParameter &&
                Win32Mem.VirtualAlloc(start, length, Win32Mem.MemReset, Win32Mem.PageReadwrite, out _) == 0)
            {
                Win32Mem.VirtualUnlock(start, length);
                return Errno.NOERRNO;
            }
            return Host.HostErrno.FromWindows(code);
        }
        return Host.HostErrno.FromResult(Posix.Madvise(start, length, DarwinMadvFree));
    }

    // Go: resetSectionPages (Windows). Zeroes the view and resets its pages,
    // skipping DiscardVirtualMemory, which section views always refuse.
    [SupportedOSPlatform("windows")]
    private static void ResetSectionPages(Span<byte> region, nint addr)
    {
        if (region.Length == 0)
        {
            return;
        }
        region.Clear();
        (nint start, nuint length) = AlignedHostPageSpan(addr, (ulong)region.Length, s_hostPageSize);
        if (length == 0)
        {
            return;
        }
        if (Win32Mem.VirtualAlloc(start, length, Win32Mem.MemReset, Win32Mem.PageReadwrite, out _) == 0)
        {
            Win32Mem.VirtualUnlock(start, length);
        }
    }

    // Go: decommitRange.
    private void DecommitRange(FileRange fr)
    {
        if (OperatingSystem.IsWindows())
        {
            DecommitWindowsRange(fr);
            return;
        }
        ulong hostPage = (ulong)s_hostPageSize;
        if (hostPage <= HostArch.PageSize)
        {
            DecommitWholeHostPages(fr);
            return;
        }
        // Zero partial host pages by hand; release whole host pages.
        ulong mask = hostPage - 1;
        ulong alignedStart = Math.Min(fr.End, (fr.Start + mask) & ~mask);
        ulong alignedEnd = Math.Max(alignedStart, fr.End & ~mask);
        if (new FileRange(fr.Start, alignedStart) is var head && head.Length() > 0)
        {
            ManuallyZero(head);
        }
        if (new FileRange(alignedStart, alignedEnd) is var middle && middle.Length() > 0)
        {
            DecommitWholeHostPages(middle);
        }
        if (new FileRange(alignedEnd, fr.End) is var tail && tail.Length() > 0)
        {
            ManuallyZero(tail);
        }
    }

    [SupportedOSPlatform("windows")]
    private void DecommitWindowsRange(FileRange fr)
    {
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            nint addr = c.Mapping + (nint)(cfr.Start & ChunkMask);
            if (_opts.SharedSection)
            {
                ResetSectionPages(SliceAt(c, cfr), addr);
            }
            else
            {
                DecommitSharedPages(addr, cfr.Length());
            }
            return true;
        });
    }

    private void DecommitWholeHostPages(FileRange fr)
    {
        if (UsesAnonBacking())
        {
            DecommitAnonWholeHostPages(fr);
            return;
        }
        if (DecommitFile(fr) is var r && r < 0)
        {
            Log.Warningf($"Failed to decommit {fr}: {Host.HostErrno.FromResult(r).Message()}");
            ManuallyZero(fr);
        }
    }

    // Go: decommitReleasedRange.
    private void DecommitReleasedRange(FileRange fr)
    {
        if (!OperatingSystem.IsWindows() || _opts.SharedSection)
        {
            DecommitRange(fr);
            return;
        }
        DecommitWindowsReleased(fr);
    }

    [SupportedOSPlatform("windows")]
    private void DecommitWindowsReleased(FileRange fr)
    {
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            nint start = c.Mapping + (nint)(cfr.Start & ChunkMask);
            (nint addr, nuint length) = AlignedHostPageSpan(start, cfr.Length(), s_hostPageSize);
            if (length == 0)
            {
                SliceAt(c, cfr).Clear();
                return true;
            }
            if (Win32Mem.VirtualFree(addr, length, Win32Mem.MemDecommit) is var e && e != 0)
            {
                Log.Warningf($"Failed to decommit MemoryFile range {Memmap.Memmap.Hex((ulong)addr)}+{Memmap.Memmap.Hex((ulong)length)}: {Win32.ErrorText((uint)e)}");
                DecommitCommittedSubregions(addr, length);
            }
            return true;
        });
    }

    // Go: decommitCommittedSubregions (Windows).
    [SupportedOSPlatform("windows")]
    private static void DecommitCommittedSubregions(nint addr, nuint length)
    {
        const uint memCommitState = 0x1000;
        ulong end = (ulong)addr + length;
        nint proc = Nt.CurrentProcess();
        for (ulong cur = (ulong)addr; cur < end;)
        {
            if (Nt.VirtualQueryEx(proc, cur, out Nt.MemoryBasicInformation info) != 0 || info.RegionSize == 0)
            {
                return;
            }
            ulong segEnd = Math.Min(info.BaseAddress + info.RegionSize, end);
            if (info.State == memCommitState && segEnd > cur)
            {
                DecommitSharedPages((nint)cur, segEnd - cur);
            }
            if (segEnd <= cur)
            {
                return;
            }
            cur = segEnd;
        }
    }

    // Go: decommitOnDestroyLocked.
    private void DecommitOnDestroyLocked(FileRange fr)
    {
        if (OperatingSystem.IsWindows() || UsesAnonBacking())
        {
            return;
        }
        DecommitRange(fr);
    }

    // Go: decommitAnonWholeHostPages (macOS).
    private void DecommitAnonWholeHostPages(FileRange fr)
    {
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            nint addr = c.Mapping + (nint)(cfr.Start & ChunkMask);
            Span<byte> bs = SliceAt(c, cfr);
            if (bs.Length == 0)
            {
                return true;
            }
            if (Volatile.Read(ref s_madvZeroDisabled) != 0)
            {
                ZeroResidentHostPages(bs, addr, s_hostPageSize, MincoreGuestPages);
            }
            else if (Posix.Madvise(addr, (ulong)bs.Length, DarwinMadvZero) is var r && r < 0)
            {
                Errno e = Host.HostErrno.FromResult(r);
                if (e is Errno.EINVAL or Errno.EOPNOTSUPP)
                {
                    Volatile.Write(ref s_madvZeroDisabled, 1);
                }
                else
                {
                    Log.Warningf($"Failed to madvise(MADV_ZERO) {fr}: {e.Message()}");
                }
                ZeroResidentHostPages(bs, addr, s_hostPageSize, MincoreGuestPages);
            }
            if (Posix.Madvise(addr, (ulong)bs.Length, DarwinMadvFreeReusable) is var fr2 && fr2 < 0)
            {
                Log.Warningf($"Failed to madvise(MADV_FREE_REUSABLE) {fr}: {Host.HostErrno.FromResult(fr2).Message()}");
            }
            return true;
        });
    }

    /// <summary>Queries residency: one byte per 4 KB page of [addr, addr+len) into vec. Returns 0 or a negated errno.</summary>
    internal delegate int MincoreQuery(nint addr, ulong len, Span<byte> vec);

    /// <summary>
    /// Go: zeroResidentHostPages. Zeroes only host pages that the residency
    /// query reports resident or paged out, so untouched holes never fault in.
    /// </summary>
    internal static void ZeroResidentHostPages(Span<byte> bs, nint addr, int hostPage, MincoreQuery query)
    {
        if (hostPage <= 0)
        {
            bs.Clear();
            return;
        }
        const int stepHostPages = 1024;
        int stepBytes = Math.Min(bs.Length, stepHostPages * hostPage);
        byte[] vec = ArrayPool<byte>.Shared.Rent(Math.Max(1, stepBytes >> HostArch.PageShift));
        try
        {
            for (int off = 0; off < bs.Length; off += stepBytes)
            {
                int end = Math.Min(off + stepBytes, bs.Length);
                Span<byte> sub = bs[off..end];
                int n = sub.Length >> HostArch.PageShift;
                if (n == 0)
                {
                    sub.Clear();
                    continue;
                }
                if (query(addr + off, (ulong)sub.Length, vec.AsSpan(0, n)) < 0)
                {
                    sub.Clear();
                    continue;
                }
                for (int pgOff = 0; pgOff < sub.Length; pgOff += hostPage)
                {
                    byte status = vec[pgOff >> HostArch.PageShift];
                    if ((status & (DarwinMincoreIncore | DarwinMincorePagedOut)) != 0)
                    {
                        sub[pgOff..Math.Min(pgOff + hostPage, sub.Length)].Clear();
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(vec);
        }
    }

    /// <summary>Go: normalizeResidentBuf. Turns raw macOS mincore status bytes into 0 or 1.</summary>
    internal static void NormalizeDarwinResidentBuf(Span<byte> buf)
    {
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = (buf[i] & DarwinAnonCommitMask) != 0 ? (byte)1 : (byte)0;
        }
    }

    // Go: queryResidentPages. Called without _mu.
    private int QueryResidentPages(FileRange fr, nint addr, Span<byte> buf)
    {
        int r = MincoreGuestPages(addr, fr.Length(), buf);
        if (r < 0)
        {
            return r;
        }
        if (UsesAnonBacking())
        {
            NormalizeDarwinResidentBuf(buf);
        }
        ScanExternalResidency(fr, buf);
        return 0;
    }

    /// <summary>
    /// Go: mincoreGuestPages with the host mincore of internal/xsys/unix:
    /// one byte per 4 KB guest page. Hosts with larger pages query the
    /// enclosing host pages and copy each result to its guest sub-pages;
    /// Windows asks the working set.
    /// </summary>
    internal static int MincoreGuestPages(nint addr, ulong len, Span<byte> buf)
    {
        if (OperatingSystem.IsWindows())
        {
            return WinMincore(addr, len, buf);
        }
        if (s_hostPageSize > (int)HostArch.PageSize)
        {
            return MincoreExpandHostPages(addr, len, buf, s_hostPageSize, static (a, l, v) => Posix.Mincore(a, l, v));
        }
        return Posix.Mincore(addr, len, buf);
    }

    /// <summary>Go: mincoreExpandHostPages (and darwinMincore).</summary>
    internal static int MincoreExpandHostPages(nint addr, ulong len, Span<byte> buf, int hostPage, MincoreQuery query)
    {
        if (len == 0)
        {
            return 0;
        }
        if (((ulong)addr & (HostArch.PageSize - 1)) != 0)
        {
            // EINVAL is 22 on Linux and Darwin.
            return -22;
        }
        ulong page = (ulong)hostPage;
        ulong a = (ulong)addr;
        ulong b = a & ~(page - 1);
        ulong span = (a + len - b + page - 1) & ~(page - 1);
        int hostPages = (int)(span / page);
        byte[] resident = ArrayPool<byte>.Shared.Rent(hostPages);
        try
        {
            if (query((nint)b, span, resident.AsSpan(0, hostPages)) is var r && r < 0)
            {
                return r;
            }
            int pages = (int)((len + HostArch.PageSize - 1) / HostArch.PageSize);
            for (int i = 0; i < pages; i++)
            {
                buf[i] = resident[(int)((a - b + (ulong)i * HostArch.PageSize) / page)];
            }
            return 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(resident);
        }
    }

    // Go: winMincore through QueryProcessWorkingSetRange. Bit 0 of each entry
    // is the Valid bit of the working set.
    private static int WinMincore(nint addr, ulong len, Span<byte> vec)
    {
        if (!OperatingSystem.IsWindows())
        {
            return -(int)Errno.ENOSYS;
        }
        if (((ulong)addr & (HostArch.PageSize - 1)) != 0)
        {
            return -(int)Errno.EINVAL;
        }
        if (len == 0)
        {
            return 0;
        }
        int pages = (int)((len + HostArch.PageSize - 1) / HostArch.PageSize);
        Nt.WorkingSetExInfo[] infos = ArrayPool<Nt.WorkingSetExInfo>.Shared.Rent(Math.Min(pages, WinMincoreBatch));
        try
        {
            nint proc = Nt.CurrentProcess();
            for (int done = 0; done < pages;)
            {
                int n = Math.Min(pages - done, Math.Min(infos.Length, WinMincoreBatch));
                for (int i = 0; i < n; i++)
                {
                    infos[i] = new Nt.WorkingSetExInfo { VirtualAddress = (ulong)addr + ((ulong)(done + i) * HostArch.PageSize) };
                }
                if (Nt.QueryWorkingSetEx(proc, infos.AsSpan(0, n)) is var e && e != 0)
                {
                    return -(int)WinMemErrno(e);
                }
                for (int i = 0; i < n; i++)
                {
                    vec[done + i] = (byte)(infos[i].VirtualAttributes & 1);
                }
                done += n;
            }
            return 0;
        }
        finally
        {
            ArrayPool<Nt.WorkingSetExInfo>.Shared.Return(infos);
        }
    }

    // Go: totalUsage.
    private Errno TotalUsageHost(out ulong usage)
    {
        if (OperatingSystem.IsWindows() || UsesAnonBacking())
        {
            using (Locked())
            {
                usage = _knownCommittedBytes;
            }
            return Errno.NOERRNO;
        }
        long blocks = Posix.FstatBlocks((int)_file);
        if (blocks < 0)
        {
            usage = 0;
            return Host.HostErrno.FromResult(blocks);
        }
        usage = (ulong)blocks * 512;
        return Errno.NOERRNO;
    }

    // madvise through the per-host emulation of internal/xsys/unix: Windows
    // and macOS refuse the Linux-only advice values.
    private static Errno HostMadvise(nint addr, ulong len, int advice)
    {
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            switch (advice)
            {
                case MadvPopulateRead or MadvPopulateWrite:
                    return Errno.EINVAL;
                case MadvHugepage or MadvNohugepage:
                    return Errno.EOPNOTSUPP;
            }
            if (OperatingSystem.IsWindows())
            {
                return Errno.EOPNOTSUPP;
            }
        }
        return Host.HostErrno.FromResult(Posix.Madvise(addr, len, advice));
    }

    // mlock and munlock through internal/xsys/unix: VirtualLock on Windows.
    private static Errno HostMlock(nint addr, ulong len, bool lockPages)
    {
        if (OperatingSystem.IsWindows())
        {
            if (len == 0)
            {
                return Errno.NOERRNO;
            }
            nuint start = (nuint)addr & ~(nuint)(HostArch.PageSize - 1);
            nuint span = ((nuint)addr + (nuint)len - start + (nuint)HostArch.PageSize - 1) & ~(nuint)(HostArch.PageSize - 1);
            int e = lockPages ? Win32Mem.VirtualLock((nint)start, span) : Win32Mem.VirtualUnlock((nint)start, span);
            return WinMemErrno(e);
        }
        return Host.HostErrno.FromResult(lockPages ? Posix.Mlock(addr, len) : Posix.Munlock(addr, len));
    }

    /// <summary>Go: winErrno of internal/xsys/unix gvx_memory_windows.go.</summary>
    internal static Errno WinMemErrno(int e) => e switch
    {
        0 => Errno.NOERRNO,
        8 or 14 or 1455 or 1453 => Errno.ENOMEM, // NOT_ENOUGH_MEMORY, OUTOFMEMORY, COMMITMENT_LIMIT, WORKING_SET_QUOTA
        87 or 487 or 131 => Errno.EINVAL, // INVALID_PARAMETER, INVALID_ADDRESS, NEGATIVE_SEEK
        5 => Errno.EACCES,
        6 => Errno.EBADF,
        2 => Errno.ENOENT,
        112 => Errno.ENOSPC,
        1224 => Errno.EBUSY, // USER_MAPPED_FILE
        50 or 120 => Errno.EOPNOTSUPP, // NOT_SUPPORTED, CALL_NOT_IMPLEMENTED
        _ => (Errno)e,
    };

    // ---- residency_windows.go ----

    /// <summary>
    /// Registers fn to inspect pages that appear non-resident in the Sentry
    /// mapping. fn runs without the file lock and sets bit 0 for pages
    /// resident in another address space. The returned function unregisters
    /// fn once (Go: ObserveResidency, Windows only).
    /// </summary>
    public Action ObserveResidency(ResidencyObserver fn)
    {
        lock (_residencyMu)
        {
            _residencyFns = [.. _residencyFns ?? [], fn];
        }
        int once = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref once, 1) != 0)
            {
                return;
            }
            lock (_residencyMu)
            {
                ResidencyObserver[] rest = [.. (_residencyFns ?? []).Where(o => !ReferenceEquals(o, fn))];
                _residencyFns = rest.Length == 0 ? null : rest;
            }
        };
    }

    private static bool HasZeroResidencyBit(ReadOnlySpan<byte> b)
    {
        foreach (byte v in b)
        {
            if ((v & 1) == 0)
            {
                return true;
            }
        }
        return false;
    }

    // Go: scanExternalResidency. Without observers (every host but Windows) it does nothing.
    private void ScanExternalResidency(FileRange fr, Span<byte> resident)
    {
        ResidencyObserver[]? cur = Volatile.Read(ref _residencyFns);
        if (cur is null || resident.Length == 0 || !HasZeroResidencyBit(resident))
        {
            return;
        }
        foreach (ResidencyObserver o in cur)
        {
            o(fr, resident);
            if (!HasZeroResidencyBit(resident))
            {
                return;
            }
        }
    }

    /// <summary>
    /// Returns the coalesced uncommitted subranges of fr and the commit
    /// sequence number that MarkCommittedPages needs (Go: UncommittedRanges).
    /// </summary>
    public List<FileRange> UncommittedRanges(FileRange fr, out ulong lastCommitSeq)
    {
        lastCommitSeq = 0;
        List<FileRange> ranges = [];
        if (!fr.WellFormed() || fr.Length() == 0 || (!_opts.DisableMemoryAccounting && Accounting() is null))
        {
            return ranges;
        }
        using (Locked())
        {
            if (IsSaving())
            {
                return ranges;
            }
            for (var maseg = _memAcct.LowerBoundSegment(fr.Start); maseg.Ok && maseg.Start < fr.End; maseg = maseg.NextSegment())
            {
                MemAcctInfo ma = maseg.Value;
                if (ma.WasteOrReleasing || ma.KnownCommitted)
                {
                    continue;
                }
                FileRange r = ((FileRange)maseg.Range).Intersect(fr);
                if (ranges.Count > 0 && ranges[^1].End == r.Start)
                {
                    ranges[^1] = new FileRange(ranges[^1].Start, r.End);
                }
                else
                {
                    ranges.Add(r);
                }
            }
            if (ranges.Count == 0)
            {
                return ranges;
            }
            lastCommitSeq = _commitSeq;
            _commitSeq++;
        }
        return ranges;
    }

    /// <summary>
    /// Marks the pages of fr whose bit 0 in resident is set as committed,
    /// unless a later decommit invalidated lastCommitSeq (Go: MarkCommittedPages).
    /// </summary>
    public void MarkCommittedPages(FileRange fr, ReadOnlySpan<byte> resident, ulong lastCommitSeq)
    {
        if (!fr.WellFormed() || fr.Length() == 0 || resident.Length == 0)
        {
            return;
        }
        Usage.MemoryLocked? acct = null;
        if (!_opts.DisableMemoryAccounting)
        {
            acct = Accounting();
            if (acct is null)
            {
                return;
            }
        }
        int bufLen = (int)Math.Min((ulong)resident.Length, fr.Length() >> HostArch.PageShift);
        if (bufLen == 0)
        {
            return;
        }
        using (Locked())
        {
            if (IsSaving())
            {
                return;
            }
            ulong mergeStart = 0, mergeEnd = 0;
            bool changedAny = false;
            var maseg = _memAcct.LowerBoundSegment(fr.Start);
            for (int i = 0; i < bufLen;)
            {
                if ((resident[i] & 0x1) == 0)
                {
                    i++;
                    continue;
                }
                int j = i + 1;
                for (; j < bufLen; j++)
                {
                    if ((resident[j] & 0x1) == 0)
                    {
                        break;
                    }
                }
                var commitFR = new FileRange(fr.Start + ((ulong)i << HostArch.PageShift), fr.Start + ((ulong)j << HostArch.PageShift));
                while (maseg.Ok && maseg.End <= commitFR.Start)
                {
                    maseg = maseg.NextSegment();
                }
                while (maseg.Ok && maseg.Start < commitFR.End)
                {
                    MemAcctInfo ma0 = maseg.Value;
                    if (!ma0.WasteOrReleasing && !ma0.KnownCommitted && ma0.CommitSeq <= lastCommitSeq)
                    {
                        maseg = _memAcct.Isolate(maseg, commitFR);
                        ref MemAcctInfo ma = ref maseg.ValueRef;
                        FileRange segFR = maseg.Range;
                        ulong amount = segFR.Length();
                        ma.KnownCommitted = true;
                        ma.CommitSeq = 0;
                        _knownCommittedBytes += amount;
                        acct?.Inc(amount, ma.Kind, ma.MemCgID);
                        if (!changedAny)
                        {
                            mergeStart = segFR.Start;
                            mergeEnd = segFR.End;
                            changedAny = true;
                        }
                        else
                        {
                            mergeEnd = segFR.End;
                        }
                    }
                    maseg = maseg.NextSegment();
                }
                i = j + 1;
            }
            if (changedAny && !IsSaving())
            {
                var merged = new Range<ulong>(mergeStart, mergeEnd);
                _memAcct.MergeInsideRange(merged);
                _memAcct.MergeOutsideRange(merged);
            }
        }
    }
}
