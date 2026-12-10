// Port of pkg/sentry/pgalloc: pgalloc.go, pgalloc_unsafe.go,
// memory_file_xplat.go, alloc_aligned_xplat.go, destroy_status_xplat.go,
// usage_stats_xplat.go, usage_scan_xplat.go, hostwrite_observe_xplat.go, and
// context.go. MemoryFileHost.cs holds the Linux, macOS, and Windows backings.
//
// Not ported: save_restore.go and save_restore_xplat.go (checkpointing and
// asynchronous page loading). See docs/port/divergences.md.

using System.Diagnostics;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Segment;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Usage;
using HostmmPkg = Gvx.Sentry.Hostmm.Hostmm;
using UsagePkg = Gvx.Sentry.Usage.Usage;

namespace Gvx.Sentry.Pgalloc;

/// <summary>An owner of evictable allocations (Go: pgalloc.EvictableMemoryUser).</summary>
public interface IEvictableMemoryUser
{
    /// <summary>Evicts er. Called without MemoryFile locks held.</summary>
    void Evict(IContext ctx, EvictableRange er);
}

/// <summary>When evictions happen (Go: pgalloc.DelayedEvictionType).</summary>
public enum DelayedEvictionType : byte
{
    DelayedEvictionDefault,
    DelayedEvictionDisabled,
    DelayedEvictionEnabled,
    DelayedEvictionManual,
}

/// <summary>The direction to search for free space (Go: pgalloc.Direction).</summary>
public enum Direction : byte
{
    BottomUp,
    TopDown,
}

/// <summary>How Allocate commits memory (Go: pgalloc.AllocationMode).</summary>
public enum AllocationMode : long
{
    AllocateUncommitted,
    AllocateCallerIndirectCommit,
    AllocateAndCommit,
    AllocateAndWritePopulate,
}

/// <summary>Options for NewMemoryFile (Go: pgalloc.MemoryFileOpts).</summary>
public sealed class MemoryFileOpts
{
    public DelayedEvictionType DelayedEviction;
    public bool UseHostMemcgPressure;
    public bool DecommitOnDestroy;
    public bool DisableIMAWorkAround;
    public bool DiskBackedFile;
    public Checkpoint.ResourceID ResourceID;
    public bool ExpectHugepages;
    public bool AdviseHugepage;
    public bool AdviseNoHugepage;
    public bool DisableMemoryAccounting;
    public bool DisableSeekData;
    public MemoryLocked? Accounting;
    public ulong MaxLoadBytes;
    public bool SharedSection;

    internal MemoryFileOpts Clone() => (MemoryFileOpts)MemberwiseClone();
}

/// <summary>Options for Allocate (Go: pgalloc.AllocOpts).</summary>
public struct AllocOpts
{
    public MemoryKind Kind;
    public uint MemCgID;
    public AllocationMode Mode;
    public bool Huge;
    public Direction Dir;

    /// <summary>If set, fills the allocation with data from this reader.</summary>
    public ReaderFunc? ReaderFunc;
}

/// <summary>Allocated and pending-release bytes (Go: pgalloc.AllocationStats).</summary>
public record struct AllocationStats(ulong AllocatedBytes, ulong PendingReleaseBytes);

/// <summary>Context keys of pgalloc (Go: pgalloc.contextID).</summary>
public enum ContextID : long
{
    CtxMemoryFile,
    CtxMemoryCgroupID,
    CtxMemoryFileMap,
}

/// <summary>Allocates pages of a host memory file (Go: pgalloc.MemoryFile).</summary>
public sealed partial class MemoryFile : IFile, Gvx.Sentry.Platform.Hvcommon.IChunkedFile
{
    private const int ChunkShift = 30;
    private const ulong ChunkSize = 1UL << ChunkShift;
    private const ulong ChunkMask = ChunkSize - 1;
    private const ulong MaxChunks = long.MaxValue / ChunkSize;
    private const int CommitScanIntervalRatio = 8;
    private const ulong MaxCoalescedScanWindow = 16 << 20;
    private const ulong MaxCoalescedScanBridge = 64 << 10;

    internal const int ProtRead = 1;
    internal const int ProtWrite = 2;
    internal const int MapShared = 1;
    private const int FallocFlKeepSize = 1;
    private const int FallocFlPunchHole = 2;
    internal const int MadvHugepage = 14;
    internal const int MadvNohugepage = 15;
    internal const int MadvPopulateWrite = 23;

    private static int s_mlockDisabled;
    private static int s_madvPopulateWriteDisabled;
    private static long s_hostWriteObservers;

    // Go: mu. A CAS lock with Go's uncontended cost; System.Threading.Lock
    // costs about twice as much here. Never readonly: it is a mutable struct.
    private Gvx.Sync.CrossGoroutineMutex _mu;

    private ref struct MuGuard(ref Gvx.Sync.CrossGoroutineMutex mu)
    {
        private ref Gvx.Sync.CrossGoroutineMutex _m = ref mu;

        public readonly void Dispose() => _m.Unlock();
    }

    private MuGuard Locked()
    {
        _mu.Lock();
        return new MuGuard(ref _mu);
    }

    // Go: releaseCond. A sticky wakeup; the releaser rechecks its conditions.
    private readonly Gvx.Sync.Notification _releaseCond = new();

    // Go's unix.Getpagesize (os.Getpagesize on Windows) is a constant.
    private static readonly int s_hostPageSize = Environment.SystemPageSize;

    private readonly SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions> _unwasteSmall = new();
    private readonly SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions> _unwasteHuge = new();
    private bool _haveWaste;
    private readonly SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions> _unfreeSmall = new();
    private readonly SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions> _unfreeHuge = new();
    private readonly Dictionary<ulong, ulong> _subreleased = [];
    private readonly SegmentSet<ulong, MemAcctInfo, MemAcctSetFunctions> _memAcct = new();
    private ulong _knownCommittedBytes;
    private ulong _commitSeq;
    private long _nextCommitScanTicks;
    private int _ongoingCommitScan;
    // Save is not ported, so a save is never in progress (Go: isSaving).
    private static bool IsSaving() => false;
    private readonly Dictionary<IEvictableMemoryUser, EvictableUserInfo> _evictable = new(ReferenceEqualityComparer.Instance);
    // Evictions that started and have not finished (Go: evictionWG), and
    // the queue of those not yet claimed by a thread, with its lock.
    private readonly object _evictQueueMu = new();
    private int _evictionsActive;
    private EvictableUserInfo? _pendingHead;
    private EvictableUserInfo? _pendingTail;
    private bool _evictDrainQueued;
    private EvictionDrainer? _evictDrainer;
    private readonly MemoryFileOpts _opts;
    private bool _destroyed;
    // Test hook, protected by _mu: while set, the releaser leaves waste alone.
    private bool _releaserHeld;
    private Action? _stopNotifyPressure;
    private long _file;
    private ChunkInfo[] _chunks = [];

    // hostWriteHooks.
    private readonly Lock _hostWritesMu = new();
    private Action<FileRange>[]? _hostWriteFns;

    private struct ChunkInfo
    {
        public nint Mapping;
        public bool Huge;
    }

    private sealed class EvictableUserInfo
    {
        public readonly SegmentSet<ulong, EvictableRangeSetValue, EvictableRangeSetFunctions> Ranges = new();
        public bool Evicting;

        // The user, and the link of the queue of users whose eviction has
        // started but not yet been claimed (protected by _evictQueueMu).
        public IEvictableMemoryUser User = null!;
        public EvictableUserInfo? NextPending;
    }

    private struct AllocState
    {
        public ulong Length;
        public AllocOpts Opts;
        public bool WillCommit;
        public bool Recycled;
        public bool Huge;
    }

    private MemoryFile(long file, MemoryFileOpts opts)
    {
        _file = file;
        _opts = opts;
        var fullFR = new Range<ulong>(0, ulong.MaxValue);
        _unwasteSmall.InsertRange(fullFR, default);
        _unwasteHuge.InsertRange(fullFR, default);
        _unfreeSmall.InsertRange(fullFR, default);
        _unfreeHuge.InsertRange(fullFR, default);
    }

    private static ulong PagesPerHugePage() => HostArch.HugePageSize >> HostArch.PageShift;

    /// <summary>
    /// Creates a MemoryFile over file, a host file descriptor that the
    /// MemoryFile then owns. Throws with Go's text for bad options.
    /// </summary>
    public static Errno NewMemoryFile(long file, MemoryFileOpts opts, out MemoryFile? mf)
    {
        mf = null;
        opts = opts.Clone();
        switch (opts.DelayedEviction)
        {
            case DelayedEvictionType.DelayedEvictionDefault:
                opts.DelayedEviction = DelayedEvictionType.DelayedEvictionEnabled;
                break;
            case DelayedEvictionType.DelayedEvictionDisabled:
            case DelayedEvictionType.DelayedEvictionManual:
                opts.UseHostMemcgPressure = false;
                break;
            case DelayedEvictionType.DelayedEvictionEnabled:
                break;
            default:
                throw new ArgumentException($"invalid MemoryFileOpts.DelayedEviction: {(byte)opts.DelayedEviction}");
        }
        // The file must start empty; Truncate(0) also checks that it is writable.
        if (TruncateHostFile(file, 0) is var terr && terr != Errno.NOERRNO)
        {
            return terr;
        }
        var f = new MemoryFile(file, opts);
        if (opts.DelayedEviction == DelayedEvictionType.DelayedEvictionEnabled && opts.UseHostMemcgPressure)
        {
            try
            {
                f._stopNotifyPressure = HostmmPkg.NotifyCurrentMemcgPressureCallback(
                    () =>
                    {
                        bool startedAny;
                        using (f.Locked())
                        {
                            startedAny = f.StartEvictionsLocked();
                        }
                        if (startedAny)
                        {
                            Log.Debugf($"pgalloc.MemoryFile performing evictions due to memcg pressure");
                        }
                    },
                    "low");
            }
            catch (Exception e) when (e is IOException or FormatException or UnauthorizedAccessException)
            {
                throw new IOException($"failed to configure memcg pressure level notifications: {e.Message}", e);
            }
        }
        new Thread(f.ReleaserMain) { IsBackground = true, Name = "pgalloc-releaser" }.Start();
        if (!opts.DisableIMAWorkAround)
        {
            HostmmPkg.IMAWorkAroundForMemFile((ulong)file);
        }
        mf = f;
        return Errno.NOERRNO;
    }

    private ChunkInfo[] ChunksLoad() => Volatile.Read(ref _chunks);

    private Span<byte> SliceAt(in ChunkInfo c, FileRange fr) => Posix.SpanAt(c.Mapping + (nint)(fr.Start & ChunkMask), checked((int)fr.Length()));

    /// <summary>Releases the file once all references are gone. The releaser thread closes it.</summary>
    public void Destroy()
    {
        using (Locked())
        {
            _destroyed = true;
            _releaseCond.Notify();
        }
    }

    /// <summary>
    /// Holds or resumes the releaser. Tests hold it between operations, so an
    /// operation that frees pages and then allocates does not race with it.
    /// The mm oracle holds Go's releaser the same way. Go has no such hook.
    /// </summary>
    internal void SetReleaserHeldForTest(bool held)
    {
        using (Locked())
        {
            _releaserHeld = held;
            if (!held && _haveWaste)
            {
                _releaseCond.Notify();
            }
        }
    }

    private void ReleaserDestroyLocked()
    {
        if (!_destroyed)
        {
            throw new InvalidOperationException("destroyed is no longer set");
        }
        ChunkInfo[] chunks = ChunksLoad();
        if (_opts.DecommitOnDestroy && chunks.Length != 0)
        {
            DecommitOnDestroyLocked(new FileRange(0, (ulong)chunks.Length * ChunkSize));
        }
        CloseHostFile(_file);
        _file = -1;
        UnmapBackingChunks(chunks);
    }

    /// <summary>Allocates length bytes. Returns the range, or an error (Go: Allocate).</summary>
    public Errno Allocate(ulong length, AllocOpts opts, out FileRange fr)
    {
        if (length == 0 || !HostArch.IsPageAligned(length) || (opts.Huge && !HostArch.IsHugePageAligned(length)))
        {
            throw new InvalidOperationException($"invalid allocation length: {Memmap.Memmap.Hex(length)}");
        }
        var alloc = new AllocState
        {
            Length = length,
            Opts = opts,
            WillCommit = opts.Mode != AllocationMode.AllocateUncommitted,
            Huge = opts.Huge && _opts.ExpectHugepages,
        };
        Errno err = FindAllocatableAndMarkUsed(ref alloc, out fr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        BlockSeq dsts = default;
        if (alloc.WillCommit)
        {
            bool needHugeTouch = false;
            if (alloc.Recycled)
            {
                // Recycled pages may hold old data and must be zeroed.
                alloc.Opts.Mode = AllocationMode.AllocateAndWritePopulate;
            }
            else if (alloc.Opts.Mode != AllocationMode.AllocateAndWritePopulate &&
                ((alloc.Huge && _opts.AdviseHugepage) || (!alloc.Huge && _opts.AdviseNoHugepage)))
            {
                // Touch pages so that the host applies the advice now.
                alloc.Opts.Mode = AllocationMode.AllocateAndWritePopulate;
                needHugeTouch = true;
            }
            switch (alloc.Opts.Mode)
            {
                case AllocationMode.AllocateUncommitted:
                case AllocationMode.AllocateCallerIndirectCommit:
                    break;
                case AllocationMode.AllocateAndCommit:
                    if (CommitFile(fr) is var cerr && cerr != Errno.NOERRNO)
                    {
                        DecRef(fr);
                        fr = default;
                        return cerr;
                    }
                    break;
                case AllocationMode.AllocateAndWritePopulate:
                    err = MapInternal(fr, AccessType.WriteOnly, out dsts);
                    if (err != Errno.NOERRNO)
                    {
                        DecRef(fr);
                        fr = default;
                        return err;
                    }
                    if (CanPopulate())
                    {
                        BlockSeq rem = dsts;
                        while (TryPopulate(rem.Head()))
                        {
                            rem = rem.Tail();
                            if (rem.IsEmpty)
                            {
                                needHugeTouch = false;
                                break;
                            }
                        }
                    }
                    if (alloc.Recycled)
                    {
                        if (!ManuallyZero(fr) && opts.Mode == AllocationMode.AllocateAndCommit)
                        {
                            if (CommitFile(fr) is var cerr2 && cerr2 != Errno.NOERRNO)
                            {
                                DecRef(fr);
                                fr = default;
                                return cerr2;
                            }
                        }
                    }
                    else if (needHugeTouch)
                    {
                        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
                        {
                            Span<byte> bs = SliceAt(c, cfr);
                            for (int i = 0; i < bs.Length; i += (int)HostArch.HugePageSize)
                            {
                                bs[i] = 0;
                            }
                            return true;
                        });
                    }
                    break;
                default:
                    throw new InvalidOperationException($"unknown AllocOpts.Mode {(long)alloc.Opts.Mode}");
            }
        }
        if (alloc.Opts.ReaderFunc is { } reader)
        {
            if (dsts.IsEmpty)
            {
                err = MapInternal(fr, AccessType.WriteOnly, out dsts);
                if (err != Errno.NOERRNO)
                {
                    DecRef(fr);
                    fr = default;
                    return err;
                }
            }
            err = SafememIO.ReadFullToBlocks(reader, dsts, out ulong n);
            ulong un = HostArch.PageRoundDown(n);
            if (un < length)
            {
                // Free the pages that were not read into.
                DecRef(new FileRange(fr.Start + un, fr.End));
                fr.End = fr.Start + un;
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
        }
        return Errno.NOERRNO;
    }

    private Errno FindAllocatableAndMarkUsed(ref AllocState alloc, out FileRange fr)
    {
        var unwaste = alloc.Huge ? _unwasteHuge : _unwasteSmall;
        var unfree = alloc.Huge ? _unfreeHuge : _unfreeSmall;
        using (Locked())
        {
            if (alloc.WillCommit)
            {
                // Prefer recycling waste, which is likely committed.
                var uwgap = FindRecyclable(unwaste, alloc, out fr);
                if (uwgap.Ok)
                {
                    alloc.Recycled = true;
                    unwaste.Insert(uwgap, fr, default);
                    var uv = new RecycleUnfreeVisitor(this, fr);
                    unfree.MutateFullRange(fr, ref uv);
                    var mv = new RecycleMemAcctVisitor(this, alloc.Opts);
                    _memAcct.MutateFullRange(fr, ref mv);
                    return Errno.NOERRNO;
                }
            }
            while (true)
            {
                var ufgap = FindUnfreeAllocGap(unfree, alloc, out fr);
                if (!ufgap.Ok)
                {
                    Errno err = ExtendChunksLocked(alloc);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    continue;
                }
                if (CommitRange(fr) is var cerr && cerr != Errno.NOERRNO)
                {
                    fr = default;
                    return cerr;
                }
                unfree.Insert(ufgap, fr, new UnfreeInfo(1));
                _memAcct.InsertRange(fr, new MemAcctInfo(alloc.Opts.Kind, alloc.Opts.MemCgID, false, false, _commitSeq));
                return Errno.NOERRNO;
            }
        }
    }

    /// <summary>
    /// Allocate for a range that starts at a multiple of align. Allocate
    /// aligns to guest pages only, so a misaligned result is released and a
    /// wider range gives up its head and tail (Go: AllocateAligned, in
    /// alloc_aligned_xplat.go). align must be a power of two of at least one
    /// page; otherwise this throws with Go's error text.
    /// </summary>
    public Errno AllocateAligned(ulong length, ulong align, AllocOpts opts, out FileRange fr)
    {
        if (align < HostArch.PageSize || (align & (align - 1)) != 0)
        {
            throw new ArgumentException($"alignment {Memmap.Memmap.Hex(align)} is not a power of two of at least one page");
        }
        Errno err = Allocate(length, opts, out fr);
        if (err != Errno.NOERRNO || fr.Start % align == 0)
        {
            return err;
        }
        DecRef(fr);
        err = Allocate(length + align - HostArch.PageSize, opts, out FileRange wide);
        if (err != Errno.NOERRNO)
        {
            fr = default;
            return err;
        }
        ulong start = (wide.Start + align - 1) & ~(align - 1);
        fr = new FileRange(start, start + length);
        if (wide.Start < fr.Start)
        {
            DecRef(new FileRange(wide.Start, fr.Start));
        }
        if (fr.End < wide.End)
        {
            DecRef(new FileRange(fr.End, wide.End));
        }
        return Errno.NOERRNO;
    }

    private readonly struct RecycleUnfreeVisitor(MemoryFile f, FileRange fr) : ISegmentVisitor<ulong, UnfreeInfo, UnfreeSetFunctions>
    {
        public bool Visit(SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions>.Iterator seg)
        {
            ref UnfreeInfo uf = ref seg.ValueRef;
            if (uf.Refs != 0)
            {
                throw new InvalidOperationException($"waste pages {(FileRange)seg.Range} have unexpected refcount {uf.Refs} during recycling of {fr}\n{f.StringLocked()}");
            }
            uf.Refs = 1;
            return true;
        }
    }

    private readonly struct RecycleMemAcctVisitor(MemoryFile f, AllocOpts opts) : ISegmentVisitor<ulong, MemAcctInfo, MemAcctSetFunctions>
    {
        public bool Visit(SegmentSet<ulong, MemAcctInfo, MemAcctSetFunctions>.Iterator seg)
        {
            ref MemAcctInfo ma = ref seg.ValueRef;
            ulong malen = seg.Range.Length();
            if (ma.KnownCommitted)
            {
                if (ma.Kind != MemoryKind.System)
                {
                    throw new InvalidOperationException($"waste pages {(FileRange)seg.Range} have unexpected kind {(long)ma.Kind}\n{f.StringLocked()}");
                }
                // Recommitting zeroes the pages, so they are unknown again.
                ma.KnownCommitted = false;
                ma.CommitSeq = f._commitSeq;
                f._knownCommittedBytes -= malen;
                if (!f._opts.DisableMemoryAccounting)
                {
                    f.Accounting().Dec(malen, MemoryKind.System, ma.MemCgID);
                }
            }
            ma.Kind = opts.Kind;
            ma.MemCgID = opts.MemCgID;
            ma.WasteOrReleasing = false;
            return true;
        }
    }

    private static SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions>.GapIterator FindRecyclable(
        SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions> unwaste, in AllocState alloc, out FileRange fr)
    {
        fr = default;
        var uwgap = LargeEnoughGap(unwaste, alloc, alloc.Length);
        if (!uwgap.Ok)
        {
            return uwgap;
        }
        bool ok = RecycleRange(uwgap, alloc, out fr);
        if (!ok && alloc.Huge)
        {
            // Look for a gap with room to align to a huge page.
            ulong minSize = alloc.Length + HostArch.HugePageSize - HostArch.PageSize;
            if (minSize < alloc.Length)
            {
                fr = default;
                return default;
            }
            uwgap = LargeEnoughGap(unwaste, alloc, minSize);
            if (!uwgap.Ok)
            {
                fr = default;
                return uwgap;
            }
            ok = RecycleRange(uwgap, alloc, out fr);
        }
        if (!ok)
        {
            fr = default;
            return default;
        }
        return uwgap;
    }

    private static SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions>.GapIterator LargeEnoughGap(
        SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions> unwaste, in AllocState alloc, ulong minSize) =>
        alloc.Opts.Dir == Direction.BottomUp ? unwaste.FirstLargeEnoughGap(minSize) : unwaste.LastLargeEnoughGap(minSize);

    private static bool RecycleRange(SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions>.GapIterator uwgap, in AllocState alloc, out FileRange fr)
    {
        if (!alloc.Huge)
        {
            return AlignSmallAllocRange(uwgap.Range, alloc.Length, alloc.Opts.Dir, out fr);
        }
        fr = default;
        if (alloc.Opts.Dir == Direction.BottomUp)
        {
            fr.Start = HostArch.HugePageRoundUp(uwgap.Start, out bool ok);
            if (!ok)
            {
                return false;
            }
            fr.End = fr.Start + alloc.Length;
        }
        else
        {
            fr.End = HostArch.HugePageRoundDown(uwgap.End);
            fr.Start = fr.End - alloc.Length;
        }
        return ((FileRange)uwgap.Range).IsSupersetOf(fr);
    }

    private static SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions>.GapIterator FindUnfreeAllocGap(
        SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions> unfree, in AllocState alloc, out FileRange fr)
    {
        fr = default;
        var ufgap = alloc.Opts.Dir == Direction.BottomUp ? unfree.FirstLargeEnoughGap(alloc.Length) : unfree.LastLargeEnoughGap(alloc.Length);
        if (ufgap.Ok && !alloc.Huge)
        {
            if (AlignSmallAllocRange(ufgap.Range, alloc.Length, alloc.Opts.Dir, out FileRange aligned))
            {
                fr = aligned;
                return ufgap;
            }
            ulong need = alloc.Length + (ulong)s_hostPageSize - HostArch.PageSize;
            ufgap = alloc.Opts.Dir == Direction.BottomUp ? unfree.FirstLargeEnoughGap(need) : unfree.LastLargeEnoughGap(need);
            if (ufgap.Ok)
            {
                AlignSmallAllocRange(ufgap.Range, alloc.Length, alloc.Opts.Dir, out fr);
            }
        }
        if (!ufgap.Ok)
        {
            return ufgap;
        }
        if (fr.Length() == 0)
        {
            fr = alloc.Opts.Dir == Direction.BottomUp
                ? new FileRange(ufgap.Start, ufgap.Start + alloc.Length)
                : new FileRange(ufgap.End - alloc.Length, ufgap.End);
        }
        return ufgap;
    }

    // Windows aligns to guest pages only (memory_file_windows.go).
    private static bool AlignSmallAllocRange(FileRange gap, ulong length, Direction dir, out FileRange fr) =>
        AlignSmallAllocRange(gap, length, dir, OperatingSystem.IsWindows() ? HostArch.PageSize : (ulong)s_hostPageSize, out fr);

    /// <summary>
    /// Go: alignSmallAllocRange. With hostPage at most one guest page it is
    /// the Windows version, which never aligns to host pages.
    /// </summary>
    internal static bool AlignSmallAllocRange(FileRange gap, ulong length, Direction dir, ulong hostPage, out FileRange fr)
    {
        fr = default;
        if (gap.Length() < length)
        {
            return false;
        }
        if (hostPage > HostArch.PageSize)
        {
            ulong mask = hostPage - 1;
            if (dir == Direction.BottomUp)
            {
                ulong start = (gap.Start + mask) & ~mask;
                if (start >= gap.Start && start + length > start && start + length <= gap.End)
                {
                    fr = new FileRange(start, start + length);
                    return true;
                }
                if (length >= hostPage)
                {
                    return false;
                }
            }
            else
            {
                ulong start = (gap.End - length) & ~mask;
                if (start >= gap.Start)
                {
                    fr = new FileRange(start, start + length);
                    return true;
                }
                if (length >= hostPage)
                {
                    return false;
                }
            }
        }
        fr = dir == Direction.BottomUp ? new FileRange(gap.Start, gap.Start + length) : new FileRange(gap.End - length, gap.End);
        return true;
    }

    private Errno ExtendChunksLocked(in AllocState alloc)
    {
        var unfree = alloc.Huge ? _unfreeHuge : _unfreeSmall;
        ChunkInfo[] oldChunks = ChunksLoad();
        ulong oldNrChunks = (ulong)oldChunks.Length;
        ulong oldFileSize = oldNrChunks * ChunkSize;
        // Count free space at the end of the last chunk if it has the right kind.
        ulong tail = 0;
        if (oldNrChunks != 0 && oldChunks[oldNrChunks - 1].Huge == alloc.Huge)
        {
            var ufgap = unfree.FindGap(oldFileSize - 1);
            if (ufgap.Ok)
            {
                tail = ufgap.Range.Length();
            }
        }
        ulong incNrChunks = (alloc.Length + ChunkMask - tail) / ChunkSize;
        ulong newNrChunks = oldNrChunks + incNrChunks;
        if (newNrChunks > MaxChunks || newNrChunks < oldNrChunks)
        {
            return Errno.ENOMEM;
        }
        ulong newFileSize = newNrChunks * ChunkSize;
        var newChunks = new ChunkInfo[newNrChunks];
        oldChunks.CopyTo(newChunks, 0);
        for (ulong i = oldNrChunks; i < newNrChunks; i++)
        {
            newChunks[i].Huge = alloc.Huge;
        }
        if (_file >= 0)
        {
            Errno err = ExtendBackingChunksLocked(oldFileSize, newFileSize, newChunks.AsSpan((int)oldNrChunks));
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            for (ulong i = oldNrChunks; i < newNrChunks; i++)
            {
                MadviseChunkMapping(newChunks[i].Mapping, ChunkSize, alloc.Huge);
            }
        }
        Volatile.Write(ref _chunks, newChunks);
        // New chunks are free.
        unfree.RemoveFullRange(new Range<ulong>(oldNrChunks * ChunkSize, newNrChunks * ChunkSize));
        return Errno.NOERRNO;
    }

    private void MadviseChunkMapping(nint addr, ulong len, bool huge)
    {
        if (huge)
        {
            if (_opts.AdviseHugepage && HostMadvise(addr, len, MadvHugepage) is var e && e != Errno.NOERRNO)
            {
                Log.Warningf($"PERF: madvise({Memmap.Memmap.Hex((ulong)addr)}, {len}, MADV_HUGEPAGE) failed: {e.Message()}");
            }
        }
        else if (_opts.AdviseNoHugepage && HostMadvise(addr, len, MadvNohugepage) is var e && e != Errno.NOERRNO)
        {
            Log.Warningf($"madvise({Memmap.Memmap.Hex((ulong)addr)}, {len}, MADV_NOHUGEPAGE) failed: {e.Message()}");
        }
    }

    private static bool CanPopulate() => Volatile.Read(ref s_mlockDisabled) == 0 || Volatile.Read(ref s_madvPopulateWriteDisabled) == 0;

    private static bool TryPopulateMadv(Block b)
    {
        if (Volatile.Read(ref s_madvPopulateWriteDisabled) != 0)
        {
            return false;
        }
        // Single pages fault in cheaply on first write.
        if ((ulong)b.Len <= HostArch.PageSize)
        {
            return true;
        }
        if (HostMadvise(b.Addr, (ulong)b.Len, MadvPopulateWrite) is var e && e != Errno.NOERRNO)
        {
            if (e == Errno.EINVAL)
            {
                Log.Infof($"PERF: Disabling pgalloc.MemoryFile.AllocateAndFill pre-population by MADV_POPULATE_WRITE: madvise failed: {e.Message()}");
            }
            else
            {
                Log.Warningf($"PERF: Disabling pgalloc.MemoryFile.AllocateAndFill pre-population by MADV_POPULATE_WRITE: madvise failed: {e.Message()}");
            }
            Volatile.Write(ref s_madvPopulateWriteDisabled, 1);
            return false;
        }
        return true;
    }

    private static bool TryPopulateMlock(Block b)
    {
        if (Volatile.Read(ref s_mlockDisabled) != 0)
        {
            return false;
        }
        ulong start = HostArch.HugePageRoundUp((ulong)b.Addr, out bool ok);
        if (!ok)
        {
            return true;
        }
        ulong end = HostArch.HugePageRoundDown((ulong)b.Addr + (ulong)b.Len);
        if (start >= end)
        {
            return true;
        }
        Errno e = HostMlock((nint)start, end - start, true);
        HostMlock((nint)start, end - start, false);
        if (e != Errno.NOERRNO)
        {
            if (e is Errno.ENOMEM or Errno.EPERM)
            {
                Log.Infof($"PERF: Disabling pgalloc.MemoryFile.AllocateAndFill pre-population by mlock: mlock failed: {e.Message()}");
            }
            else
            {
                Log.Warningf($"PERF: Disabling pgalloc.MemoryFile.AllocateAndFill pre-population by mlock: mlock failed: {e.Message()}");
            }
            Volatile.Write(ref s_mlockDisabled, 1);
            return false;
        }
        return true;
    }

    private static bool TryPopulate(Block b) => TryPopulateMadv(b) || TryPopulateMlock(b);

    private delegate bool ChunkFunc(in ChunkInfo chunk, FileRange chunkFR);

    private void ForEachChunk(FileRange fr, ChunkFunc fn)
    {
        ChunkInfo[] chunks = ChunksLoad();
        ulong chunkStart = fr.Start & ~ChunkMask;
        int i = (int)(fr.Start / ChunkSize);
        while (chunkStart < fr.End)
        {
            ulong chunkEnd = chunkStart + ChunkSize;
            if (!fn(chunks[i], fr.Intersect(new FileRange(chunkStart, chunkEnd))))
            {
                return;
            }
            chunkStart = chunkEnd;
            i++;
        }
    }

    /// <summary>Releases the memory of fr; it reads as zero afterwards. References are unchanged.</summary>
    public void Decommit(FileRange fr)
    {
        if (!fr.WellFormed() || fr.Length() == 0 || !HostArch.IsPageAligned(fr.Start) || !HostArch.IsPageAligned(fr.End))
        {
            ThrowInvalidRange(fr);
        }
        DecommitRange(fr);
        using (Locked())
        {
            var v = new DecommitVisitor(this);
            _memAcct.MutateFullRange(fr, ref v);
        }
    }

    private readonly struct DecommitVisitor(MemoryFile f) : ISegmentVisitor<ulong, MemAcctInfo, MemAcctSetFunctions>
    {
        public bool Visit(SegmentSet<ulong, MemAcctInfo, MemAcctSetFunctions>.Iterator seg)
        {
            ref MemAcctInfo ma = ref seg.ValueRef;
            if (ma.KnownCommitted)
            {
                ma.KnownCommitted = false;
                ulong malen = seg.Range.Length();
                f._knownCommittedBytes -= malen;
                if (!f._opts.DisableMemoryAccounting)
                {
                    f.Accounting().Dec(malen, ma.Kind, ma.MemCgID);
                }
            }
            // Scans that started before now may have seen the pages committed.
            ma.CommitSeq = f._commitSeq;
            return true;
        }
    }

    private bool ManuallyZero(FileRange fr)
    {
        bool wroteAll = true;
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            if (_opts.DiskBackedFile)
            {
                if (!ZeroDiskBacked((int)_file, cfr.Start, c.Mapping + (nint)(cfr.Start & ChunkMask), (int)cfr.Length()))
                {
                    wroteAll = false;
                }
            }
            else
            {
                SliceAt(c, cfr).Clear();
            }
            return true;
        });
        return wroteAll;
    }

    // Zeroes bs, a view of a disk-backed file at off. Pages that fail to
    // write (disk full) must already read as zero.
    private static bool ZeroDiskBacked(int fd, ulong off, nint addr, int len)
    {
        bool wroteAll = true;
        while (len != 0)
        {
            Errno err = BlockSeq.ZeroSeq(BlockSeq.Of(Block.FromUnsafePointer(addr, len)), out ulong n);
            if (err == Errno.NOERRNO)
            {
                return wroteAll;
            }
            wroteAll = false;
            ulong start = HostArch.PageRoundDown(n);
            ulong end = start + HostArch.PageSize;
            var buf = new byte[HostArch.PageSize];
            long rn = Posix.Pread(fd, buf, (long)(off + start));
            if (rn != buf.Length || buf.AsSpan().IndexOfAnyExcept((byte)0) >= 0)
            {
                throw new InvalidOperationException($"failed to zero page of disk-backed file: {err.Message()}");
            }
            addr += (nint)end;
            len -= (int)end;
            off += end;
        }
        return wroteAll;
    }

    /// <summary>Reports whether every page of fr has exactly one reference.</summary>
    public bool HasUniqueRef(FileRange fr)
    {
        bool hasUniqueRef = true;
        using (Locked())
        {
            ForEachChunk(fr, (in ChunkInfo chunk, FileRange chunkFR) =>
            {
                var unfree = chunk.Huge ? _unfreeHuge : _unfreeSmall;
                // Go visits fr, not chunkFR; the port keeps that.
                unfree.VisitFullRange(fr, ufseg =>
                {
                    if (ufseg.Value.Refs != 1)
                    {
                        hasUniqueRef = false;
                        return false;
                    }
                    return true;
                });
                return hasUniqueRef;
            });
        }
        return hasUniqueRef;
    }

    /// <summary>Returns the first range in fr whose pages have more than one reference.</summary>
    public bool FirstSharedRange(FileRange fr, out FileRange sr)
    {
        FileRange s = default;
        using (Locked())
        {
            ForEachChunk(fr, (in ChunkInfo chunk, FileRange chunkFR) =>
            {
                var unfree = chunk.Huge ? _unfreeHuge : _unfreeSmall;
                bool cont = true;
                unfree.VisitFullRange(chunkFR, ufseg =>
                {
                    if (ufseg.Value.Refs > 1)
                    {
                        FileRange r = ((FileRange)ufseg.Range).Intersect(chunkFR);
                        if (s.Length() == 0)
                        {
                            s = r;
                        }
                        else if (s.End == r.Start)
                        {
                            s.End = r.End;
                        }
                        else
                        {
                            cont = false;
                        }
                    }
                    else if (s.Length() != 0)
                    {
                        cont = false;
                    }
                    return cont;
                });
                return cont && (s.Length() == 0 || s.End == chunkFR.End);
            });
        }
        sr = s;
        return s.Length() != 0;
    }

    /// <summary>Takes a reference on every page of fr.</summary>
    public void IncRef(FileRange fr, uint memCgID)
    {
        if (!fr.WellFormed() || fr.Length() == 0 || !HostArch.IsPageAligned(fr.Start) || !HostArch.IsPageAligned(fr.End))
        {
            ThrowInvalidRange(fr);
        }
        using (Locked())
        {
            IncRefLocked(fr);
        }
    }

    private void IncRefLocked(FileRange fr)
    {
        ChunkInfo[] chunks = ChunksLoad();
        ulong chunkStart = fr.Start & ~ChunkMask;
        int i = (int)(fr.Start / ChunkSize);
        while (chunkStart < fr.End)
        {
            ulong chunkEnd = chunkStart + ChunkSize;
            FileRange chunkFR = fr.Intersect(new FileRange(chunkStart, chunkEnd));
            var unfree = chunks[i].Huge ? _unfreeHuge : _unfreeSmall;
            var v = new IncRefVisitor(fr);
            unfree.MutateFullRange(chunkFR, ref v);
            chunkStart = chunkEnd;
            i++;
        }
    }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void ThrowBadRefs(string op, FileRange fr, ulong refs, Range<ulong> pages) =>
        throw new InvalidOperationException($"{op}({fr}) called with {refs} references on pages {(FileRange)pages}");

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private static void ThrowInvalidRange(FileRange fr) => throw new InvalidOperationException($"invalid range: {fr}");

    private readonly struct IncRefVisitor(FileRange fr) : ISegmentVisitor<ulong, UnfreeInfo, UnfreeSetFunctions>
    {
        public bool Visit(SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions>.Iterator seg)
        {
            ref UnfreeInfo uf = ref seg.ValueRef;
            if (uf.Refs <= 0)
            {
                ThrowBadRefs("IncRef", fr, uf.Refs, seg.Range);
            }
            uf.Refs++;
            return true;
        }
    }

    /// <summary>Drops a reference on every page of fr; unreferenced pages become waste.</summary>
    public void DecRef(FileRange fr)
    {
        if (!fr.WellFormed() || fr.Length() == 0 || !HostArch.IsPageAligned(fr.Start) || !HostArch.IsPageAligned(fr.End))
        {
            ThrowInvalidRange(fr);
        }
        using (Locked())
        {
            bool haveWaste = false;
            ChunkInfo[] chunks = ChunksLoad();
            ulong chunkStart = fr.Start & ~ChunkMask;
            int i = (int)(fr.Start / ChunkSize);
            while (chunkStart < fr.End)
            {
                ulong chunkEnd = chunkStart + ChunkSize;
                FileRange chunkFR = fr.Intersect(new FileRange(chunkStart, chunkEnd));
                bool huge = chunks[i].Huge;
                var v = new DecRefVisitor(this, fr, huge ? _unwasteHuge : _unwasteSmall);
                (huge ? _unfreeHuge : _unfreeSmall).MutateFullRange(chunkFR, ref v);
                haveWaste |= v.HaveWaste;
                chunkStart = chunkEnd;
                i++;
            }
            if (haveWaste && !_haveWaste)
            {
                _haveWaste = true;
                _releaseCond.Notify();
            }
        }
    }

    private struct DecRefVisitor(MemoryFile f, FileRange fr, SegmentSet<ulong, UnwasteInfo, UnwasteSetFunctions> unwaste)
        : ISegmentVisitor<ulong, UnfreeInfo, UnfreeSetFunctions>
    {
        public bool HaveWaste;

        public bool Visit(SegmentSet<ulong, UnfreeInfo, UnfreeSetFunctions>.Iterator seg)
        {
            ref UnfreeInfo uf = ref seg.ValueRef;
            if (uf.Refs <= 0)
            {
                ThrowBadRefs("DecRef", fr, uf.Refs, seg.Range);
            }
            uf.Refs--;
            if (uf.Refs == 0)
            {
                Range<ulong> wasteFR = seg.Range;
                unwaste.RemoveFullRange(wasteFR);
                HaveWaste = true;
                var v = new WasteVisitor(f);
                f._memAcct.MutateFullRange(wasteFR, ref v);
                // Cancel any pending async load of the waste pages.
                if (Volatile.Read(ref f._asyncPageLoad) is { } apl)
                {
                    apl.Pf.CancelWasteLoad(apl, wasteFR);
                }
            }
            return true;
        }
    }

    private readonly struct WasteVisitor(MemoryFile f) : ISegmentVisitor<ulong, MemAcctInfo, MemAcctSetFunctions>
    {
        public bool Visit(SegmentSet<ulong, MemAcctInfo, MemAcctSetFunctions>.Iterator seg)
        {
            ref MemAcctInfo ma = ref seg.ValueRef;
            if (!f._opts.DisableMemoryAccounting && ma.KnownCommitted)
            {
                f.Accounting().Move(seg.Range.Length(), MemoryKind.System, ma.Kind, ma.MemCgID);
            }
            ma.Kind = MemoryKind.System;
            ma.WasteOrReleasing = true;
            return true;
        }
    }

    private void ReleaserMain()
    {
        _mu.Lock();
        while (true)
        {
            while (true)
            {
                if (_destroyed)
                {
                    ReleaserDestroyLocked();
                    _mu.Unlock();
                    _stopNotifyPressure?.Invoke();
                    return;
                }
                if (_haveWaste && !_releaserHeld)
                {
                    break;
                }
                if (_opts.DelayedEviction == DelayedEvictionType.DelayedEvictionEnabled && !_opts.UseHostMemcgPressure)
                {
                    StartEvictionsLocked();
                }
                _mu.Unlock();
                _releaseCond.Receive();
                ReleaserBackOff();
                _mu.Lock();
            }
            bool released = false;
            for (int i = 0; i < 2; i++)
            {
                var unwaste = i == 0 ? _unwasteSmall : _unwasteHuge;
                var uwgap = unwaste.LastLargeEnoughGap(1);
                if (uwgap.Ok)
                {
                    FileRange fr = uwgap.Range;
                    // Release at most 128 MB at a time so allocations can proceed.
                    const ulong maxReleasingBytes = 128 << 20;
                    if (fr.Length() > maxReleasingBytes)
                    {
                        fr.Start = fr.End - maxReleasingBytes;
                    }
                    unwaste.Insert(uwgap, fr, default);
                    ReleaseLocked(fr, i == 1);
                    released = true;
                    break;
                }
            }
            if (!released)
            {
                _haveWaste = false;
            }
        }
    }

    /// <summary>
    /// Delays the releaser after a wakeup, as Go's scheduler does. Go readies
    /// the releaser goroutine into the runnext slot of the signaling P, and
    /// another P steals it only after usleep(3) (runtime.runqgrab). The
    /// freeing goroutine keeps running meanwhile, so waste from several
    /// frees is released in one pass. A host thread that ran at once would
    /// take the lock and touch the waste sets after every free.
    /// </summary>
    private static void ReleaserBackOff()
    {
        if (OperatingSystem.IsWindows())
        {
            // Go skips the back-off where timers have low resolution.
            return;
        }
        Posix.Usleep(3);
    }

    private void DecommitUnlocked(FileRange fr)
    {
        _mu.Unlock();
        try
        {
            DecommitReleasedRange(fr);
        }
        finally
        {
            _mu.Lock();
        }
    }

    private void ReleaseLocked(FileRange fr, bool huge)
    {
        try
        {
            if (!huge)
            {
                FileRange decommitFR = ExpandReleaseRangeLocked(fr);
                DecommitUnlocked(decommitFR);
                _unfreeSmall.RemoveFullRange(decommitFR);
                return;
            }
            ulong firstHugeStart = HostArch.HugePageRoundDown(fr.Start);
            ulong lastHugeStart = HostArch.HugePageRoundDown(fr.End - 1);
            ulong firstHugeEnd = firstHugeStart + HostArch.HugePageSize;
            ulong lastHugeEnd = lastHugeStart + HostArch.HugePageSize;
            if (firstHugeStart == lastHugeStart)
            {
                // fr lies within one huge page.
                _subreleased.TryGetValue(firstHugeStart, out ulong oldSubrel);
                ulong newSubrel = oldSubrel + (fr.Length() >> HostArch.PageShift);
                if (newSubrel == PagesPerHugePage())
                {
                    if (oldSubrel != 0)
                    {
                        _subreleased.Remove(firstHugeStart);
                    }
                    var hugeFR = new FileRange(firstHugeStart, firstHugeEnd);
                    DecommitUnlocked(hugeFR);
                    _unfreeHuge.RemoveFullRange(hugeFR);
                }
                else
                {
                    _subreleased[firstHugeStart] = newSubrel;
                    DecommitUnlocked(fr);
                }
                return;
            }
            FileRange decommit = default;
            FileRange free = default;
            if (fr.Start == firstHugeStart)
            {
                decommit.Start = firstHugeStart;
                free.Start = firstHugeStart;
            }
            else
            {
                _subreleased.TryGetValue(firstHugeStart, out ulong oldSubrel);
                ulong newSubrel = oldSubrel + ((firstHugeEnd - fr.Start) >> HostArch.PageShift);
                if (newSubrel == PagesPerHugePage())
                {
                    if (oldSubrel != 0)
                    {
                        _subreleased.Remove(firstHugeStart);
                    }
                    decommit.Start = firstHugeStart;
                    free.Start = firstHugeStart;
                }
                else
                {
                    // Go does not record the new subrelease count here; the port matches.
                    decommit.Start = fr.Start;
                    free.Start = firstHugeEnd;
                }
            }
            if (fr.End == lastHugeEnd)
            {
                decommit.End = lastHugeEnd;
                free.End = lastHugeEnd;
            }
            else
            {
                _subreleased.TryGetValue(lastHugeStart, out ulong oldSubrel);
                ulong newSubrel = oldSubrel + ((fr.End - lastHugeStart) >> HostArch.PageShift);
                if (newSubrel == PagesPerHugePage())
                {
                    if (oldSubrel != 0)
                    {
                        _subreleased.Remove(lastHugeStart);
                    }
                    decommit.End = lastHugeEnd;
                    free.End = lastHugeEnd;
                }
                else
                {
                    decommit.End = fr.End;
                    free.End = lastHugeStart;
                }
            }
            DecommitUnlocked(decommit);
            if (free.Length() != 0)
            {
                _unfreeHuge.RemoveFullRange(free);
            }
        }
        finally
        {
            // Drop accounting for the released range (Go: the deferred function).
            var maseg = _memAcct.LowerBoundSegmentSplitBefore(fr.Start);
            while (maseg.Ok && maseg.Start < fr.End)
            {
                maseg = _memAcct.SplitAfter(maseg, fr.End);
                MemAcctInfo ma = maseg.Value;
                if (ma.Kind != MemoryKind.System)
                {
                    throw new InvalidOperationException($"waste pages {(FileRange)maseg.Range} have unexpected kind {(long)ma.Kind}\n{StringLocked()}");
                }
                if (ma.KnownCommitted)
                {
                    ulong malen = maseg.Range.Length();
                    _knownCommittedBytes -= malen;
                    if (!_opts.DisableMemoryAccounting)
                    {
                        Accounting().Dec(malen, ma.Kind, ma.MemCgID);
                    }
                }
                maseg = _memAcct.Remove(maseg).NextSegment();
            }
        }
    }

    private FileRange ExpandReleaseRangeLocked(FileRange fr)
    {
        // Windows releases guest pages as they are (memory_file_windows.go).
        ulong hostPage = OperatingSystem.IsWindows() ? HostArch.PageSize : (ulong)s_hostPageSize;
        if (hostPage <= HostArch.PageSize || fr.Length() == 0)
        {
            return fr;
        }
        ulong mask = hostPage - 1;
        ulong hpStart = fr.Start & ~mask;
        ulong hpEnd = (fr.End + mask) & ~mask;
        if (fr.Start > hpStart)
        {
            bool canCompleteFirst = fr.End >= hpStart + hostPage;
            if (!canCompleteFirst)
            {
                var gapAfter = _unfreeSmall.FindGap(fr.End);
                canCompleteFirst = gapAfter.Ok && gapAfter.End >= hpStart + hostPage;
            }
            if (canCompleteFirst)
            {
                var gapBefore = _unfreeSmall.FindGap(fr.Start - 1);
                if (gapBefore.Ok && gapBefore.Start <= hpStart)
                {
                    _unfreeSmall.Insert(gapBefore, new Range<ulong>(hpStart, fr.Start), new UnfreeInfo(0));
                    fr.Start = hpStart;
                }
            }
        }
        if (fr.End < hpEnd && fr.Start <= hpEnd - hostPage)
        {
            var gapAfter = _unfreeSmall.FindGap(fr.End);
            if (gapAfter.Ok && gapAfter.End >= hpEnd)
            {
                _unfreeSmall.Insert(gapAfter, new Range<ulong>(fr.End, hpEnd), new UnfreeInfo(0));
                fr.End = hpEnd;
            }
        }
        return fr;
    }

    /// <summary>Returns internal mappings of fr (Go: MapInternal).</summary>
    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        if (!fr.WellFormed() || fr.Length() == 0)
        {
            throw new InvalidOperationException($"invalid range: {fr}");
        }
        if (at.Write)
        {
            NoteHostWrite(fr);
        }
        return MapInternalUnreported(fr, at, out bs);
    }

    /// <summary>Like MapInternal, but does not report writes to host write observers.</summary>
    public Errno MapInternalUnreported(FileRange fr, AccessType at, out BlockSeq bs)
    {
        if (!fr.WellFormed() || fr.Length() == 0)
        {
            throw new InvalidOperationException($"invalid range: {fr}");
        }
        bs = default;
        if (at.Execute)
        {
            return Errno.EACCES;
        }
        if (Volatile.Read(ref _asyncPageLoad) is { } amfl && amfl.AwaitLoad(fr) is var lerr && lerr != Errno.NOERRNO)
        {
            return lerr;
        }
        ChunkInfo[] chunks = ChunksLoad();
        ulong n = ((fr.End + ChunkMask) / ChunkSize) - (fr.Start / ChunkSize);
        if (n == 1)
        {
            ref ChunkInfo c = ref chunks[(int)(fr.Start / ChunkSize)];
            bs = BlockSeq.Of(Block.FromSafePointer(c.Mapping + (nint)(fr.Start & ChunkMask), checked((int)fr.Length())));
            return Errno.NOERRNO;
        }
        bs = MapInternalChunks(fr, n);
        return Errno.NOERRNO;
    }

    // The multi-chunk path of MapInternalUnreported. Its closure lives here,
    // so the single-chunk path does not allocate it on entry.
    private BlockSeq MapInternalChunks(FileRange fr, ulong n)
    {
        var blocks = new Block[n];
        int k = 0;
        ForEachChunk(fr, (in ChunkInfo c, FileRange cfr) =>
        {
            blocks[k++] = Block.FromSafePointer(c.Mapping + (nint)(cfr.Start & ChunkMask), checked((int)cfr.Length()));
            return true;
        });
        return BlockSeq.FromSlice(blocks);
    }

    /// <summary>Reports whether any MemoryFile has host write observers.</summary>
    public static bool HostWritesObserved() => Volatile.Read(ref s_hostWriteObservers) != 0;

    /// <summary>Calls fn for each range mapped writable through MapInternal. Returns a function that stops it.</summary>
    public Action ObserveHostWrites(Action<FileRange> fn)
    {
        lock (_hostWritesMu)
        {
            _hostWriteFns = [.. _hostWriteFns ?? [], fn];
        }
        Interlocked.Increment(ref s_hostWriteObservers);
        int once = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref once, 1) != 0)
            {
                return;
            }
            lock (_hostWritesMu)
            {
                Action<FileRange>[] rest = [.. (_hostWriteFns ?? []).Where(o => !ReferenceEquals(o, fn))];
                _hostWriteFns = rest.Length == 0 ? null : rest;
            }
            Interlocked.Decrement(ref s_hostWriteObservers);
        };
    }

    /// <summary>Reports a host write to fr to observers.</summary>
    public void NoteHostWrite(FileRange fr)
    {
        Action<FileRange>[]? cur = Volatile.Read(ref _hostWriteFns);
        if (cur is null || fr.Length() == 0)
        {
            return;
        }
        foreach (Action<FileRange> o in cur)
        {
            o(fr);
        }
    }

    /// <summary>Marks er of user as evictable.</summary>
    public void MarkEvictable(IEvictableMemoryUser user, EvictableRange er)
    {
        using (Locked())
        {
            if (!_evictable.TryGetValue(user, out EvictableUserInfo? info))
            {
                info = new EvictableUserInfo { User = user };
                _evictable[user] = info;
            }
            var gap = info.Ranges.LowerBoundGap(er.Start);
            while (gap.Ok && gap.Start < er.End)
            {
                EvictableRange gapER = ((EvictableRange)gap.Range).Intersect(er);
                if (gapER.Length() == 0)
                {
                    gap = gap.NextGap();
                    continue;
                }
                gap = info.Ranges.Insert(gap, gapER, default).NextGap();
            }
            if (!info.Evicting)
            {
                switch (_opts.DelayedEviction)
                {
                    case DelayedEvictionType.DelayedEvictionDisabled:
                        StartEvictionThreadLocked(info);
                        break;
                    case DelayedEvictionType.DelayedEvictionEnabled:
                        if (!_opts.UseHostMemcgPressure)
                        {
                            _releaseCond.Notify();
                        }
                        break;
                }
            }
        }
    }

    /// <summary>Removes er from user's evictable ranges.</summary>
    public void MarkUnevictable(IEvictableMemoryUser user, EvictableRange er)
    {
        using (Locked())
        {
            if (!_evictable.TryGetValue(user, out EvictableUserInfo? info))
            {
                return;
            }
            info.Ranges.RemoveRange(er);
            if (!info.Evicting && info.Ranges.IsEmpty())
            {
                _evictable.Remove(user);
            }
        }
    }

    /// <summary>Removes all of user's evictable ranges.</summary>
    public void MarkAllUnevictable(IEvictableMemoryUser user)
    {
        using (Locked())
        {
            if (!_evictable.TryGetValue(user, out EvictableUserInfo? info))
            {
                return;
            }
            info.Ranges.RemoveAll();
            if (!info.Evicting)
            {
                _evictable.Remove(user);
            }
        }
    }

    /// <summary>Reports whether users should cache evictable memory.</summary>
    public bool ShouldCacheEvictable() => _opts.DelayedEviction == DelayedEvictionType.DelayedEvictionManual || _opts.UseHostMemcgPressure;

    /// <summary>Starts evicting all evictable memory.</summary>
    public void StartEvictions()
    {
        using (Locked())
        {
            StartEvictionsLocked();
        }
    }

    private bool StartEvictionsLocked()
    {
        bool startedAny = false;
        // Starting an eviction changes no key, so the walk needs no copy.
        foreach (EvictableUserInfo info in _evictable.Values)
        {
            if (!info.Evicting)
            {
                StartEvictionThreadLocked(info);
                startedAny = true;
            }
        }
        return startedAny;
    }

    // Go starts a goroutine per user. The port queues the user and has a
    // thread pool work item drain the queue; WaitForEvictions also claims
    // queued users and evicts them itself. A new thread per eviction cost
    // about 8% of the Sentry's CPU in fork-heavy workloads.
    private void StartEvictionThreadLocked(EvictableUserInfo info)
    {
        info.Evicting = true;
        bool queueDrain;
        lock (_evictQueueMu)
        {
            _evictionsActive++;
            info.NextPending = null;
            if (_pendingTail is null)
            {
                _pendingHead = info;
            }
            else
            {
                _pendingTail.NextPending = info;
            }
            _pendingTail = info;
            queueDrain = !_evictDrainQueued;
            _evictDrainQueued = true;
        }
        if (queueDrain)
        {
            ThreadPool.UnsafeQueueUserWorkItem(_evictDrainer ??= new EvictionDrainer(this), preferLocal: false);
        }
    }

    /// <summary>The thread pool work item that drains the eviction queue.</summary>
    private sealed class EvictionDrainer(MemoryFile f) : IThreadPoolWorkItem
    {
        public void Execute()
        {
            lock (f._evictQueueMu)
            {
                f._evictDrainQueued = false;
            }
            while (f.TryClaimEviction(out EvictableUserInfo? info))
            {
                f.EvictUser(info.User);
            }
        }
    }

    private bool TryClaimEviction([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out EvictableUserInfo? info)
    {
        lock (_evictQueueMu)
        {
            info = _pendingHead;
            if (info is null)
            {
                return false;
            }
            _pendingHead = info.NextPending;
            if (_pendingHead is null)
            {
                _pendingTail = null;
            }
            info.NextPending = null;
            return true;
        }
    }

    // The body of Go's eviction goroutine.
    private void EvictUser(IEvictableMemoryUser user)
    {
        try
        {
            while (true)
            {
                EvictableRange er;
                using (Locked())
                {
                    if (!_evictable.TryGetValue(user, out EvictableUserInfo? cur))
                    {
                        throw new InvalidOperationException($"evictableMemoryUserInfo for EvictableMemoryUser {user} deleted while eviction goroutine running");
                    }
                    if (cur.Ranges.IsEmpty())
                    {
                        _evictable.Remove(user);
                        return;
                    }
                    // Evict from the end, as Go does.
                    var seg = cur.Ranges.LastSegment();
                    er = seg.Range;
                    cur.Ranges.Remove(seg);
                }
                user.Evict(Context.Background(), er);
            }
        }
        finally
        {
            lock (_evictQueueMu)
            {
                if (--_evictionsActive == 0)
                {
                    Monitor.PulseAll(_evictQueueMu);
                }
            }
        }
    }

    /// <summary>Waits for started evictions to finish, running queued ones on this thread.</summary>
    public void WaitForEvictions()
    {
        while (TryClaimEviction(out EvictableUserInfo? info))
        {
            EvictUser(info.User);
        }
        lock (_evictQueueMu)
        {
            while (_evictionsActive != 0)
            {
                Monitor.Wait(_evictQueueMu);
            }
        }
    }

    /// <summary>Updates committed-memory accounting by scanning residency (Go: UpdateUsage).</summary>
    public Errno UpdateUsage(HashSet<uint>? memCgIDs)
    {
        if (memCgIDs is null && Volatile.Read(ref _ongoingCommitScan) != 0)
        {
            return Errno.NOERRNO;
        }
        Errno err = TotalUsage(out ulong currentUsage);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        using (Locked())
        {
            if (currentUsage == _knownCommittedBytes && CanSkipUsageScan(memCgIDs))
            {
                return Errno.NOERRNO;
            }
            if (IsSaving())
            {
                Log.Debugf($"pgalloc.MemoryFile.UpdateUsage() inhibited during MemoryFile save");
                return Errno.NOERRNO;
            }
            long startTime = Stopwatch.GetTimestamp();
            if (memCgIDs is null)
            {
                if (startTime < _nextCommitScanTicks || Volatile.Read(ref _ongoingCommitScan) != 0)
                {
                    return Errno.NOERRNO;
                }
                Volatile.Write(ref _ongoingCommitScan, 1);
            }
            err = UpdateUsageLocked(memCgIDs);
            if (memCgIDs is null)
            {
                Volatile.Write(ref _ongoingCommitScan, 0);
            }
            long scanTicks = Stopwatch.GetTimestamp() - startTime;
            if (memCgIDs is null)
            {
                SetNextCommitScan(startTime, scanTicks);
            }
            if (Log.IsLogging(LogLevel.Debug))
            {
                Log.Debugf($"UpdateUsage: took {Stopwatch.GetElapsedTime(startTime)}, currentUsage={currentUsage} knownCommittedBytes={_knownCommittedBytes}");
            }
            return err;
        }
    }

    private void SetNextCommitScan(long startTime, long scanTicks)
    {
        long tick = Abi.Linux.ClockTick * Stopwatch.Frequency / 1_000_000_000;
        _nextCommitScanTicks = startTime + Math.Max(tick, scanTicks * CommitScanIntervalRatio);
    }

    private static bool CanSkipUsageScan(HashSet<uint>? memCgIDs)
    {
        if (OperatingSystem.IsWindows() || OperatingSystem.IsMacOS())
        {
            return false;
        }
        if (memCgIDs is null)
        {
            return true;
        }
        if (s_hostPageSize > (int)HostArch.PageSize)
        {
            return false;
        }
        return OperatingSystem.IsLinux() || OperatingSystem.IsAndroid();
    }

    private Errno UpdateUsageLocked(HashSet<uint>? memCgIDs)
    {
        bool changedAny = false;
        try
        {
            byte[] buf = [];
            var maseg = _memAcct.FirstSegment();
            ulong unscannedStart = 0;
            while (maseg.Ok)
            {
                MemAcctInfo ma = maseg.Value;
                if (ma.WasteOrReleasing || ma.KnownCommitted || (memCgIDs is not null && !memCgIDs.Contains(ma.MemCgID)))
                {
                    maseg = maseg.NextSegment();
                    continue;
                }
                FileRange fr = CoalesceScanRangeLocked(maseg, unscannedStart, memCgIDs);
                // Go's callback returns false after the first chunk, so only the
                // first chunk of fr is scanned per iteration.
                ChunkInfo[] chunks = ChunksLoad();
                ulong chunkStart = fr.Start & ~ChunkMask;
                ChunkInfo chunk = chunks[(int)(fr.Start / ChunkSize)];
                FileRange chunkFR = fr.Intersect(new FileRange(chunkStart, chunkStart + ChunkSize));
                int bufLen = (int)(chunkFR.Length() >> HostArch.PageShift);
                if (buf.Length < bufLen)
                {
                    buf = new byte[bufLen];
                }
                ulong lastCommitSeq = _commitSeq;
                _commitSeq++;
                _mu.Unlock();
                int r;
                try
                {
                    r = QueryResidentPages(chunkFR, chunk.Mapping + (nint)(chunkFR.Start & ChunkMask), buf.AsSpan(0, bufLen));
                }
                finally
                {
                    _mu.Lock();
                }
                if (r < 0)
                {
                    return Host.HostErrno.FromResult(r);
                }
                if (IsSaving())
                {
                    return Errno.NOERRNO;
                }
                maseg = _memAcct.LowerBoundSegment(chunkFR.Start);
                for (int i = 0; i < bufLen;)
                {
                    if ((buf[i] & 0x1) == 0)
                    {
                        i++;
                        continue;
                    }
                    int j = i + 1;
                    for (; j < bufLen; j++)
                    {
                        if ((buf[j] & 0x1) == 0)
                        {
                            break;
                        }
                    }
                    var commitFR = new FileRange(chunkFR.Start + ((ulong)i << HostArch.PageShift), chunkFR.Start + ((ulong)j << HostArch.PageShift));
                    while (maseg.Ok && maseg.End <= commitFR.Start)
                    {
                        maseg = maseg.NextSegment();
                    }
                    while (maseg.Ok && maseg.Start < commitFR.End)
                    {
                        MemAcctInfo cur = maseg.Value;
                        if (!cur.WasteOrReleasing && !cur.KnownCommitted && cur.CommitSeq <= lastCommitSeq)
                        {
                            maseg = _memAcct.Isolate(maseg, commitFR);
                            ref MemAcctInfo m = ref maseg.ValueRef;
                            ulong amount = maseg.Range.Length();
                            m.KnownCommitted = true;
                            m.CommitSeq = 0;
                            _knownCommittedBytes += amount;
                            if (!_opts.DisableMemoryAccounting)
                            {
                                Accounting().Inc(amount, m.Kind, m.MemCgID);
                            }
                            changedAny = true;
                        }
                        maseg = maseg.NextSegment();
                    }
                    i = j + 1;
                }
                maseg = _memAcct.LowerBoundSegment(chunkFR.End);
                unscannedStart = chunkFR.End;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (changedAny && !IsSaving())
            {
                _memAcct.MergeAll();
            }
        }
    }

    private FileRange CoalesceScanRangeLocked(SegmentSet<ulong, MemAcctInfo, MemAcctSetFunctions>.Iterator maseg, ulong unscannedStart, HashSet<uint>? memCgIDs)
    {
        FileRange fr = maseg.Range;
        if (fr.Start < unscannedStart)
        {
            fr.Start = unscannedStart;
        }
        ulong chunkEnd = (fr.Start & ~ChunkMask) + ChunkSize;
        ulong maxEnd = Math.Min(chunkEnd, fr.Start + MaxCoalescedScanWindow);
        if (fr.End >= maxEnd)
        {
            fr.End = maxEnd;
            return fr;
        }
        for (var seg = maseg.NextSegment(); seg.Ok && seg.Start < maxEnd; seg = seg.NextSegment())
        {
            MemAcctInfo ma = seg.Value;
            bool needsScan = !ma.WasteOrReleasing && !ma.KnownCommitted;
            if (needsScan && memCgIDs is not null)
            {
                needsScan = memCgIDs.Contains(ma.MemCgID);
            }
            if (needsScan)
            {
                fr.End = Math.Min(seg.End, maxEnd);
                if (seg.End >= maxEnd)
                {
                    break;
                }
                continue;
            }
            if (seg.End > maxEnd || seg.Range.Length() > MaxCoalescedScanBridge)
            {
                break;
            }
        }
        return fr;
    }

    /// <summary>Runs a full commit scan now (Go: FlushCommitScan).</summary>
    public void FlushCommitScan()
    {
        for (int spins = 0; ; spins++)
        {
            using (Locked())
            {
                if (Volatile.Read(ref _ongoingCommitScan) == 0)
                {
                    _nextCommitScanTicks = 0;
                    if (_file >= 0 && !IsSaving() && !_opts.DisableMemoryAccounting)
                    {
                        long startTime = Stopwatch.GetTimestamp();
                        Volatile.Write(ref _ongoingCommitScan, 1);
                        UpdateUsageLocked(null);
                        Volatile.Write(ref _ongoingCommitScan, 0);
                        SetNextCommitScan(startTime, Stopwatch.GetTimestamp() - startTime);
                    }
                    return;
                }
            }
            if (spins < 4)
            {
                Thread.Yield();
            }
            else
            {
                Thread.Sleep(1);
            }
        }
    }

    /// <summary>Returns how long until the next periodic commit scan may run, in nanoseconds.</summary>
    public long CommitScanDelay()
    {
        long next;
        using (Locked())
        {
            next = _nextCommitScanTicks;
        }
        if (next == 0)
        {
            return 0;
        }
        long d = next - Stopwatch.GetTimestamp();
        return d > 0 ? (long)(d * (1_000_000_000.0 / Stopwatch.Frequency)) : 0;
    }

    /// <summary>Returns the bytes the host has committed for the file.</summary>
    public Errno TotalUsage(out ulong usage) => TotalUsageHost(out usage);

    /// <summary>Returns committed bytes not yet known to accounting.</summary>
    public Errno UnaccountedUsage(out ulong unaccounted)
    {
        unaccounted = 0;
        Errno err = TotalUsage(out ulong total);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        ulong known;
        using (Locked())
        {
            known = _knownCommittedBytes;
        }
        unaccounted = total < known ? 0 : total - known;
        return Errno.NOERRNO;
    }

    /// <summary>Returns the size of the backing file.</summary>
    public ulong TotalSize() => (ulong)ChunksLoad().Length * ChunkSize;

    /// <summary>Returns the backing file descriptor (Go: File).</summary>
    public long File() => _file;

    public Errno DataFD(FileRange fr, out long fd)
    {
        if (Volatile.Read(ref _asyncPageLoad) is { } amfl && amfl.AwaitLoad(fr) is var lerr && lerr != Errno.NOERRNO)
        {
            fd = -1;
            return lerr;
        }
        fd = FD();
        return Errno.NOERRNO;
    }

    public long FD() => _file;

    public bool IsDiskBacked() => _opts.DiskBackedFile;

    /// <summary>Returns the resource ID from the options (Go: ResourceID).</summary>
    public Checkpoint.ResourceID ResourceID() => _opts.ResourceID;

    public bool HugepagesEnabled() => _opts.ExpectHugepages;

    /// <summary>Returns the accounting this file updates.</summary>
    public MemoryLocked Accounting() => _opts.Accounting ?? UsagePkg.MemoryAccounting!;

    /// <summary>Returns allocated and pending-release bytes.</summary>
    public AllocationStats AllocationStats()
    {
        using (Locked())
        {
            AllocationStats stats = default;
            for (var seg = _memAcct.FirstSegment(); seg.Ok; seg = seg.NextSegment())
            {
                if (seg.Value.WasteOrReleasing)
                {
                    stats.PendingReleaseBytes += seg.Range.Length();
                }
                else
                {
                    stats.AllocatedBytes += seg.Range.Length();
                }
            }
            return stats;
        }
    }

    private bool HasPendingReleaseLocked()
    {
        for (var seg = _memAcct.FirstSegment(); seg.Ok; seg = seg.NextSegment())
        {
            if (seg.Value.WasteOrReleasing)
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Waits until the releaser has no waste. Returns GoErr-free ENODEV if the
    /// file was destroyed (Go: ErrMemoryFileDestroyed), or EINTR on cancellation.
    /// </summary>
    public Errno WaitReleaserIdle(CancellationToken ct = default)
    {
        for (int spins = 0; ; spins++)
        {
            bool destroyed, idle;
            using (Locked())
            {
                destroyed = _destroyed;
                idle = !destroyed && !_haveWaste && !HasPendingReleaseLocked();
            }
            if (destroyed)
            {
                return Errno.ENODEV;
            }
            if (idle)
            {
                return Errno.NOERRNO;
            }
            if (ct.IsCancellationRequested)
            {
                return Errno.EINTR;
            }
            if (spins < 4)
            {
                Thread.Yield();
                continue;
            }
            Thread.Sleep(1);
        }
    }

    /// <summary>Reports whether the backing file is still open.</summary>
    public bool IsBackingOpen()
    {
        using (Locked())
        {
            return !_destroyed && _file >= 0;
        }
    }

    /// <summary>Waits until Destroy has closed the backing file.</summary>
    public Errno WaitBackingClosed(CancellationToken ct = default)
    {
        while (true)
        {
            using (Locked())
            {
                if (_destroyed && _file < 0)
                {
                    return Errno.NOERRNO;
                }
            }
            if (ct.IsCancellationRequested)
            {
                return Errno.EINTR;
            }
            Thread.Sleep(1);
        }
    }

    public MemoryType MemoryType() => Memmap.Memmap.DefaultMemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => Memmap.Memmap.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => Memmap.Memmap.NoBufferedIOFallback(out n);

    void IFile.IncRef(FileRange fr, uint memCgID) => IncRef(fr, memCgID);

    void IFile.DecRef(FileRange fr) => DecRef(fr);

    /// <summary>Dumps the allocator state as Go's String does. Subreleased entries are sorted.</summary>
    public override string ToString()
    {
        using (Locked())
        {
            return StringLocked();
        }
    }

    private string StringLocked()
    {
        var b = new System.Text.StringBuilder();
        b.Append("unwasteSmall:\n").Append(_unwasteSmall);
        if (_opts.ExpectHugepages)
        {
            b.Append("unwasteHuge:\n").Append(_unwasteHuge);
        }
        b.Append("unfreeSmall:\n").Append(_unfreeSmall);
        if (_opts.ExpectHugepages)
        {
            b.Append("unfreeHuge:\n").Append(_unfreeHuge);
            b.Append("subreleased:\n");
            foreach ((ulong off, ulong pgs) in _subreleased.OrderBy(kv => kv.Key))
            {
                b.Append("- ").Append(Memmap.Memmap.Hex(off)).Append(": ").Append(pgs).Append('\n');
            }
        }
        b.Append("memAcct:\n").Append(_memAcct);
        return b.ToString();
    }

    /// <summary>Returns the MemoryFile in ctx, or null.</summary>
    public static MemoryFile? MemoryFileFromContext(IContext ctx) => ctx.Value(s_ctxMemoryFile) as MemoryFile;

    /// <summary>Returns the memory cgroup ID in ctx, or 0.</summary>
    public static uint MemoryCgroupIDFromContext(IContext ctx) => ctx.Value(s_ctxMemoryCgroupID) is uint id ? id : 0;

    /// <summary>Returns the MemoryFile map in ctx, or null.</summary>
    public static Dictionary<Checkpoint.ResourceID, MemoryFile>? MemoryFileMapFromContext(IContext ctx) =>
        ctx.Value(s_ctxMemoryFileMap) as Dictionary<Checkpoint.ResourceID, MemoryFile>;

    /// <summary>Returns ctx with the MemoryFile map m (Go: context.WithValue(ctx, CtxMemoryFileMap, m)).</summary>
    public static IContext WithMemoryFileMap(IContext ctx, Dictionary<Checkpoint.ResourceID, MemoryFile> m) =>
        Context.WithValue(ctx, s_ctxMemoryFileMap, m);

    private static readonly object s_ctxMemoryFile = ContextID.CtxMemoryFile;
    private static readonly object s_ctxMemoryCgroupID = ContextID.CtxMemoryCgroupID;
    private static readonly object s_ctxMemoryFileMap = ContextID.CtxMemoryFileMap;
}

/// <summary>Formats a Direction as Go's String does.</summary>
public static class DirectionExtensions
{
    public static string String(this Direction d) => d switch
    {
        Direction.BottomUp => "up",
        Direction.TopDown => "down",
        _ => throw new InvalidOperationException($"invalid direction: {(byte)d}"),
    };
}
