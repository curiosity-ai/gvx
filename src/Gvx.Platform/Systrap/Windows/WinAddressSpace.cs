// Port of pkg/sentry/platform/systrap/address_space_windows.go, the address
// space methods of residency_windows.go and platform_windows.go, and the
// guest thread pool of thread_windows.go: one stub process and the guest
// mappings in it, with the patched private copies of guest code pages.

using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>A patched instruction of either architecture (Go: siteInfo).</summary>
public readonly record struct WinSite(SiteInfo Amd, Arm64SiteKind ArmKind = 0, byte ArmReg = 0);

/// <summary>The range of page offsets behind the first byte of a patch (Go: patchSpan).</summary>
public readonly record struct PatchSpan(int Lo, int Hi);

/// <summary>One page of a guest mapping that allows execution (Go: execBlock).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class ExecBlock
{
    public ulong Base;

    /// <summary>The Sentry address of the original frame.</summary>
    public ulong Src;
    public SectionRef? SrcSec;
    public ulong SrcOff;
    public AccessType At;
    public BlockState State;
    public PrivPage Priv;
    public bool HasPriv;

    /// <summary>The alias index record of the installed copy.</summary>
    public CopyEntry? Entry;

    /// <summary>The patched instructions by page offset.</summary>
    public Dictionary<ushort, WinSite>? Sites;

    /// <summary>The island slots that the executable copy occupies.</summary>
    public List<WinSlotRef>? Slots;

    /// <summary>The bytes of the copy when a store step made it writable.</summary>
    public byte[]? StepSnap;

    /// <summary>A Sentry write reached the frame while the store window was open.</summary>
    public bool Stale;

    /// <summary>The bytes of the block: the original frame or the patched copy (Go: frame).</summary>
    public Span<byte> Frame()
    {
        if (Src != 0)
        {
            return HostMemory.Span((nint)Src, (int)WinEngine.BlockSize);
        }
        return HasPriv ? Priv.Bytes() : default;
    }
}

/// <summary>A copied section that pages of an address space map (Go: copyHold).</summary>
[SupportedOSPlatform("windows")]
internal sealed class CopyHold(AnonSection sec, int refs)
{
    public readonly AnonSection Sec = sec;
    public int Refs = refs;
}

/// <summary>The waits for the active residency scans of an address space (Go: sync.WaitGroup).</summary>
internal sealed class WaitGroup
{
    private readonly object _mu = new();
    private int _n;

    public void Add(int d)
    {
        lock (_mu)
        {
            _n += d;
            if (_n == 0)
            {
                Monitor.PulseAll(_mu);
            }
        }
    }

    public void Done() => Add(-1);

    public void Wait()
    {
        lock (_mu)
        {
            while (_n != 0)
            {
                Monitor.Wait(_mu);
            }
        }
    }
}

/// <summary>One stub process and the guest mappings in it (Go: addressSpace).</summary>
[SupportedOSPlatform("windows")]
public sealed partial class WinAddressSpace : IAddressSpace, IAliasOwner, IResidencyOwner
{
    /// <summary>The edge bytes that a clean page and its neighbors must not hold (Go: cleanEdgeLen).</summary>
    public const int CleanEdgeLen = 15;

    internal readonly WinPlatform P;
    internal readonly WinStubProc Sp;

    // patchMu serializes patching.
    private readonly Lock _patchMu = new();

    internal readonly Lock Mu = new();
    internal bool Released;
    internal GuestWindows Win;
    internal readonly Dictionary<ulong, ExecBlock> Blocks = [];
    internal AnonSection? Internal;
    private readonly Dictionary<ulong, CopyHold> _copies = [];

    // islandsMu is a leaf lock after Mu; fast-path lookups take only it.
    internal Gvx.Sync.RWMutex IslandsMu;
    internal readonly Dictionary<ulong, Island> Islands = [];
    internal readonly HashSet<ulong> Reserved = [];
    internal readonly SlotEpochs Epochs;

    internal readonly List<WriteView> WViews = [];
    internal List<MemView> MemViews = [];
    internal Dictionary<ulong, FrameKey>? AliasProt;

    private readonly WaitGroup _residencyWG = new();
    private long _patchedBlocks;
    private long _aliasFaults;

    private WinAddressSpace(WinPlatform p, WinStubProc sp)
    {
        P = p;
        Sp = sp;
        Win = sp.Win;
        Epochs = sp.Epochs;
    }

    /// <summary>Takes a stub and maps the engine pages (Go: newAddressSpace).</summary>
    internal static WinAddressSpace New(WinPlatform p)
    {
        WinStubProc sp;
        try
        {
            sp = p.NewStubProc();
        }
        catch (Exception e)
        {
            throw WinErrors.Wrap("create a stub process", e);
        }
        var a = new WinAddressSpace(p, sp);
        sp.Owner = a;
        try
        {
            sp.SetupInternal();
            a.Internal = sp.Internal;
        }
        catch (Exception e)
        {
            sp.Destroy();
            throw WinErrors.Wrap("map the engine pages of the stub", e);
        }
        return a;
    }

    /// <summary>The blocks that the Sentry patched (Go: PatchedBlocks).</summary>
    public ulong PatchedBlocks() => (ulong)Interlocked.Read(ref _patchedBlocks);

    /// <summary>The write faults that dropped copies of a frame (Go: AliasFaults).</summary>
    public ulong AliasFaults() => (ulong)Interlocked.Read(ref _aliasFaults);

    // viewProtFor converts guest access to the protection of an original frame (Go: viewProtFor).
    internal static ViewProt ViewProtFor(AccessType at) =>
        at.Write ? ViewProt.ReadWrite : (at.Read || at.Execute) ? ViewProt.Read : ViewProt.None;

    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        try
        {
            MapFileImpl(addr.Value, f, fr, at, precommit);
            return null;
        }
        catch (Exception e)
        {
            if (WinDebugTrace.TraceEvents)
            {
                WinDebugTrace.Tracef($"MapFile {WinNt.Hex(addr.Value)} [{WinNt.Hex(fr.Start)}, {WinNt.Hex(fr.End)}) {at}: {e.Message}");
            }
            return e;
        }
    }

    private void MapFileImpl(ulong guest, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        if (WinEngine.CheckAligned("map", guest, fr.Length()) is { } aerr)
        {
            throw aerr;
        }
        if (fr.Start % WinEngine.BlockSize != 0)
        {
            throw new AlignmentError("map memory file range", fr.Start, fr.Length());
        }
        if (guest < P.UserMin || guest + fr.Length() > P.UserMax)
        {
            throw new Exception($"mapping [{WinNt.Hex(guest)}, {WinNt.Hex(guest + fr.Length())}) lies outside the guest range [{WinNt.Hex(P.UserMin)}, {WinNt.Hex(P.UserMax)})");
        }
        if (Sp.Dead)
        {
            throw Sp.DeathError();
        }
        if (IslandRange(guest, fr.Length()))
        {
            // The island keeps its own private page.
            return;
        }
        SectionRef? sec = null;
        AnonSection? copied = null;
        ulong secOff = fr.Start;
        if (f is IChunkSectionFile csf && csf.ChunkSection(fr.Start, out nint secH, out ulong cStart, out ulong cLen, out ulong extFileID))
        {
            if (fr.End > cStart + cLen)
            {
                ulong split = cStart + cLen;
                var first = new FileRange(fr.Start, split);
                MapFileImpl(guest, f, first, at, precommit);
                MapFileImpl(guest + first.Length(), f, new FileRange(split, fr.End), at, precommit);
                return;
            }
            sec = P.Sections.ForChunk(secH, extFileID, cStart, cLen);
            secOff = fr.Start - cStart;
            P.WatchHostWrites(f, sec.File);
        }
        if (sec is null)
        {
            long fd = f.FD();
            if (fd >= 0)
            {
                try
                {
                    sec = P.Sections.Get((nint)fd, fr.End, at.Write);
                    P.WatchHostWrites(f, sec.File);
                }
                catch (Exception e)
                {
                    sec = null;
                    if (at.Write)
                    {
                        throw WinErrors.Wrap("map a writable range of the memory file", e);
                    }
                }
            }
            else if (at.Write)
            {
                throw WinErrors.Wrap("the file has no host handle and cannot map writable", new LinuxErrorException(Errno.ENODEV));
            }
        }
        if (sec is null)
        {
            copied = AnonSection.CopyRange(f, fr);
            sec = copied.Ref;
            secOff = 0;
        }
        else
        {
            P.WatchResidency(f, sec.File);
        }
        var srcs = new List<ulong>();
        if (at.Execute)
        {
            // The patcher reads the original frames through the Sentry mapping.
            Errno merr = f.MapInternal(fr, AccessType.ReadOnly, out BlockSeq bs);
            if (merr != Errno.NOERRNO)
            {
                copied?.Close();
                throw WinErrors.Wrap($"map the memory file range [{WinNt.Hex(fr.Start)}, {WinNt.Hex(fr.End)}) for the patcher", new LinuxErrorException(merr));
            }
            for (; !bs.IsEmpty; bs = bs.Tail())
            {
                Block b = bs.Head();
                ulong n = (ulong)b.Len;
                ulong ba = (ulong)b.Addr;
                if (n % WinEngine.BlockSize != 0 || ba % WinEngine.BlockSize != 0)
                {
                    copied?.Close();
                    throw new AlignmentError("map memory file range", ba, n);
                }
                for (ulong off = 0; off < n; off += WinEngine.BlockSize)
                {
                    srcs.Add(ba + off);
                }
            }
        }
        lock (Mu)
        {
            if (Released)
            {
                copied?.Close();
                throw WinPlatform.ErrAddressSpaceReleased;
            }
            // keep marks the blocks that an earlier call mapped from the same frame with the same access.
            int nblk = (int)(fr.Length() / WinEngine.BlockSize);
            bool[] keep = new bool[nblk];
            if (at.Execute && copied is null)
            {
                for (int i = 0; i < nblk; i++)
                {
                    keep[i] = Blocks.TryGetValue(guest + ((ulong)i * WinEngine.BlockSize), out ExecBlock? old) &&
                        old.Src == srcs[i] && old.SrcSec == sec && old.SrcOff == secOff + ((ulong)i * WinEngine.BlockSize) && old.At == at;
                }
            }
            IResidencySource? resSrc = f as IResidencySource;
            for (int i = 0; i < nblk;)
            {
                if (keep[i])
                {
                    i++;
                    continue;
                }
                int j = i;
                while (j < nblk && !keep[j])
                {
                    j++;
                }
                ulong start = guest + ((ulong)i * WinEngine.BlockSize), length = (ulong)(j - i) * WinEngine.BlockSize;
                FlushRangeResidencyLocked(start, start + length);
                try
                {
                    Win.Map(start, length, sec, secOff + ((ulong)i * WinEngine.BlockSize), ViewProtFor(at));
                }
                catch (Exception e)
                {
                    copied?.Close();
                    throw MapErr(WinErrors.Wrap($"map [{WinNt.Hex(start)}, {WinNt.Hex(start + length)})", e));
                }
                if (copied is null && resSrc is not null)
                {
                    MemViewsMappedLocked(start, length, resSrc, sec.File, sec.FileBase + secOff + ((ulong)i * WinEngine.BlockSize));
                }
                else
                {
                    RemoveMemViewsLocked(start, start + length);
                }
                i = j;
            }
            CopyHold? hold = copied is null ? null : new CopyHold(copied, nblk);
            for (int i = 0; i < nblk; i++)
            {
                if (keep[i])
                {
                    continue;
                }
                ulong b = guest + ((ulong)i * WinEngine.BlockSize);
                DropBlockLocked(b);
                DropCopyLocked(b);
                if (hold is not null)
                {
                    _copies[b] = hold;
                }
                if (at.Execute)
                {
                    Blocks[b] = new ExecBlock { Base = b, Src = srcs[i], SrcSec = sec, SrcOff = secOff + ((ulong)i * WinEngine.BlockSize), At = at, State = BlockState.Data };
                }
            }
            if (AliasMappedLocked(guest, fr.Length(), sec, sec.FileBase + secOff, at, keep) is { } err)
            {
                throw err;
            }
        }
    }

    /// <summary>Reports a dead stub as such (Go: mapErr).</summary>
    internal Exception MapErr(Exception err) => Sp.Dead ? Sp.DeathError() : err;

    // dropBlockLocked forgets the exec state of one block and frees its copy.
    internal void DropBlockLocked(ulong b)
    {
        if (Blocks.Remove(b, out ExecBlock? blk))
        {
            RetireSlotsLocked(blk.Slots);
            blk.Slots = null;
            if (blk.HasPriv)
            {
                P.Priv.Release(blk.Priv);
            }
            if (blk.Entry is not null)
            {
                P.Alias.Remove(blk.Entry);
            }
        }
    }

    // dropCopyLocked releases one block reference to a copied section.
    private void DropCopyLocked(ulong b)
    {
        if (_copies.Remove(b, out CopyHold? hold))
        {
            hold.Refs--;
            if (hold.Refs == 0)
            {
                hold.Sec.Close();
            }
        }
    }

    public void Unmap(Addr addr, ulong length)
    {
        ulong start = WinEngine.BlockRound(addr.Value);
        ulong end = (addr.Value + length + WinEngine.BlockSize - 1) & ~(WinEngine.BlockSize - 1);
        start = Math.Max(start, P.UserMin);
        end = Math.Min(end, P.UserMax);
        if (end <= start)
        {
            return;
        }
        lock (Mu)
        {
            if (Released || Sp.Dead)
            {
                return;
            }
            FlushRangeResidencyLocked(start, end);
            try
            {
                Win.Unmap(start, end - start);
            }
            catch (Exception e) when (!Sp.Dead)
            {
                // A stale mapping would expose freed memory.
                throw new InvalidOperationException($"systrap: unmap [{WinNt.Hex(start)}, {WinNt.Hex(end)}): {e.Message}", e);
            }
            catch (Exception)
            {
            }
            if ((end - start) / WinEngine.BlockSize > (ulong)Blocks.Count)
            {
                foreach (ulong b in Blocks.Keys.ToList())
                {
                    if (b >= start && b < end)
                    {
                        DropBlockLocked(b);
                    }
                }
            }
            else
            {
                for (ulong b = start; b < end; b += WinEngine.BlockSize)
                {
                    DropBlockLocked(b);
                }
            }
            if ((end - start) / WinEngine.BlockSize > (ulong)_copies.Count)
            {
                foreach (ulong b in _copies.Keys.ToList())
                {
                    if (b >= start && b < end)
                    {
                        DropCopyLocked(b);
                    }
                }
            }
            else
            {
                for (ulong b = start; b < end; b += WinEngine.BlockSize)
                {
                    DropCopyLocked(b);
                }
            }
            DropIslandsLocked(start, end);
            RemoveMemViewsLocked(start, end);
            AliasUnmappedLocked(start, end);
        }
    }

    public void Release()
    {
        List<MemView> views;
        lock (Mu)
        {
            if (Released)
            {
                return;
            }
            Released = true;
            views = DetachMemViewsLocked();
        }
        FlushViewsResidency(views);
        _residencyWG.Wait();
        // Terminating the process stops every thread before the pages go back to the pool.
        Sp.Destroy();
        Sp.CloseFast();
        lock (Mu)
        {
            foreach (ulong b in Blocks.Keys.ToList())
            {
                DropBlockLocked(b);
            }
            Internal = null;
            foreach (ulong b in _copies.Keys.ToList())
            {
                DropCopyLocked(b);
            }
            ReleaseIslandsLocked();
            ReleaseAliasLocked();
        }
    }

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);

    /// <summary>Patches the block of addr and maps the copy read-execute (Go: patchBlock).</summary>
    internal Exception? PatchBlock(TaskContext ctx, IMemoryManager mm, ulong addr)
    {
        lock (_patchMu)
        {
            ulong b = WinEngine.BlockRound(addr);
            // A write through another view poisons an attempt; the next attempt copies the new bytes.
            for (int i = 0; i < 16; i++)
            {
                Exception? err;
                try
                {
                    PatchBlockOnce(ctx, mm, b);
                    return null;
                }
                catch (Exception e)
                {
                    err = e;
                }
                if (!WinErrors.Is(err, WinPlatform.ErrPatchRaced))
                {
                    return err;
                }
            }
            return WinPlatform.ErrPatchRaced;
        }
    }

    /// <summary>Up to n edge bytes of the exec block next to b (Go: neighborBytes).</summary>
    internal byte[] NeighborBytes(ulong b, bool before, int n)
    {
        lock (Mu)
        {
            ulong nb = before ? b - WinEngine.BlockSize : b + WinEngine.BlockSize;
            if (!Blocks.TryGetValue(nb, out ExecBlock? blk))
            {
                return [];
            }
            Span<byte> page = blk.Frame();
            if (page.IsEmpty)
            {
                return [];
            }
            return before ? page[((int)WinEngine.BlockSize - n)..].ToArray() : page[..n].ToArray();
        }
    }

    private void PatchBlockOnce(TaskContext ctx, IMemoryManager mm, ulong b)
    {
        ExecBlock? blk;
        ulong src;
        bool writable, readOnly;
        lock (Mu)
        {
            if (Released || !Blocks.TryGetValue(b, out blk))
            {
                throw WinPlatform.ErrPatchRaced;
            }
            if (blk.State == BlockState.Exec)
            {
                return;
            }
            src = blk.Src;
            writable = blk.At.Write;
            readOnly = !writable && src != 0;
        }

        // Record the pending copy and lower the other views of the frame before reading it.
        CopyEntry? entry = null;
        try
        {
            if (blk.FrameID(out FrameKey key))
            {
                entry = new CopyEntry(this, b, key);
                List<ViewHit> hits = P.Alias.Begin(entry);
                if (LowerHits(hits, key) is { } lerr)
                {
                    throw lerr;
                }
            }
            byte[] orig = blk.Frame().ToArray();
            byte[] copyBuf = (byte[])orig.Clone();
            Dictionary<ushort, WinSite>? sites = null;
            List<WinSlotRef>? slots = null;
            List<PatchSpan>? spans = null;
            List<ushort>? prevTail = null;
            List<ulong> continuations = ContinuationsIn(b);
            // A page that an earlier scan found clean needs no scan when no edge holds a patchable byte.
            byte[] digest = [];
            bool cleanHit = false, neighborsClean = false;
            if (readOnly)
            {
                neighborsClean = !EdgeHasPatchByte(NeighborBytes(b, true, CleanEdgeLen)) && !EdgeHasPatchByte(NeighborBytes(b, false, CleanEdgeLen));
                if (neighborsClean)
                {
                    digest = SHA256.HashData(copyBuf);
                    if (P.CleanCode.TryGetValue(src, out byte[]? d))
                    {
                        cleanHit = d.AsSpan().SequenceEqual(digest);
                    }
                }
            }
            if (!cleanHit)
            {
                (sites, slots, spans, prevTail) = PatchPage(ctx, mm, b, copyBuf, writable, continuations);
                if (readOnly && neighborsClean && (sites is null || sites.Count == 0) && (slots is null || slots.Count == 0) &&
                    (prevTail is null || prevTail.Count == 0) && CleanBoundarySafe(copyBuf) && copyBuf.AsSpan().SequenceEqual(blk.Frame()))
                {
                    P.CleanCode[src] = digest;
                }
            }
            PrivPage pg;
            try
            {
                pg = P.Priv.Alloc();
            }
            catch (Exception)
            {
                DiscardSlotRefs(slots);
                throw;
            }
            copyBuf.CopyTo(pg.Bytes());
            try
            {
                WinNt.FlushInstructionCache(Nt.CurrentProcess(), (ulong)pg.Addr, WinEngine.BlockSize);
            }
            catch (Exception)
            {
                P.Priv.Release(pg);
                DiscardSlotRefs(slots);
                throw;
            }
            lock (Mu)
            {
                // No branch to a slot is visible to the stub before the Map call succeeds.
                if (Released || !Blocks.TryGetValue(b, out ExecBlock? cur) || cur != blk || blk.State != BlockState.Data || blk.Src != src)
                {
                    DiscardSlotRefs(slots);
                    P.Priv.Release(pg);
                    throw WinPlatform.ErrPatchRaced;
                }
                if (RestartInsideLocked(b, spans))
                {
                    DiscardSlotRefs(slots);
                    P.Priv.Release(pg);
                    throw WinPlatform.ErrPatchRestart;
                }
                if (entry is not null && !P.Alias.Install(entry))
                {
                    DiscardSlotRefs(slots);
                    P.Priv.Release(pg);
                    throw WinPlatform.ErrPatchRaced;
                }
                try
                {
                    Win.Map(b, WinEngine.BlockSize, pg.Chunk.Ref, pg.Off, ViewProt.ReadExec);
                }
                catch (Exception e)
                {
                    DiscardSlotRefs(slots);
                    P.Priv.Release(pg);
                    throw MapErr(e);
                }
                try
                {
                    WinNt.FlushInstructionCache(Sp.Proc, b, WinEngine.BlockSize);
                }
                catch (Exception)
                {
                    // The stub already sees the page.
                    RetireSlotsLocked(slots);
                    throw;
                }
                AliasProt?.Remove(b);
                blk.Priv = pg;
                blk.HasPriv = true;
                blk.State = BlockState.Exec;
                blk.Sites = sites;
                blk.Slots = slots;
                blk.Entry = entry;
                entry = null;
                Interlocked.Increment(ref _patchedBlocks);
                if (prevTail is { Count: > 0 } && b >= WinEngine.BlockSize && Blocks.TryGetValue(b - WinEngine.BlockSize, out ExecBlock? prev))
                {
                    if (prev.Src != 0)
                    {
                        P.CleanCode.TryRemove(prev.Src, out _);
                    }
                    if (prev.State == BlockState.Exec && prev.StepSnap is null)
                    {
                        bool missing = prevTail.Any(off => prev.Sites is null || !prev.Sites.ContainsKey(off));
                        if (missing)
                        {
                            ReturnToDataLocked(prev);
                        }
                    }
                }
            }
        }
        finally
        {
            if (entry is not null)
            {
                P.Alias.Remove(entry);
            }
        }
    }

    /// <summary>Maps the original frame of a writable exec block again (Go: restoreData).</summary>
    internal bool RestoreData(ulong b)
    {
        FrameKey key;
        bool aliased;
        lock (Mu)
        {
            if (Released || !Blocks.TryGetValue(b, out ExecBlock? blk) || blk.State != BlockState.Exec || !blk.At.Write || blk.StepSnap is not null)
            {
                return false;
            }
            aliased = blk.FrameID(out key);
            ReturnToDataLocked(blk);
        }
        if (aliased && P.Alias.DropAll(key) is { } err)
        {
            throw err;
        }
        return true;
    }

    /// <summary>Maps the original frame of an exec block again and frees its copy; callers hold Mu (Go: returnToDataLocked).</summary>
    internal void ReturnToDataLocked(ExecBlock blk)
    {
        try
        {
            Win.Map(blk.Base, WinEngine.BlockSize, blk.SrcSec, blk.SrcOff, ViewProtFor(blk.At));
        }
        catch (Exception e)
        {
            throw MapErr(e);
        }
        RetireSlotsLocked(blk.Slots);
        blk.Slots = null;
        P.Priv.Release(blk.Priv);
        blk.Priv = default;
        blk.HasPriv = false;
        blk.State = BlockState.Data;
        blk.Sites = null;
        if (blk.Entry is not null)
        {
            P.Alias.Remove(blk.Entry);
            blk.Entry = null;
        }
        if (blk.FrameID(out FrameKey key) && blk.At.Write)
        {
            RelowerLocked(blk.Base, key);
        }
    }

    /// <summary>The patched instruction at a, if the block of a is an executable copy that has one (Go: siteAt).</summary>
    internal bool SiteAt(ulong a, out WinSite s)
    {
        lock (Mu)
        {
            s = default;
            return Blocks.TryGetValue(WinEngine.BlockRound(a), out ExecBlock? blk) && blk.State == BlockState.Exec &&
                blk.Sites is not null && blk.Sites.TryGetValue((ushort)(a - blk.Base), out s);
        }
    }

    /// <summary>Whether a lies in the engine pages (Go: inInternal).</summary>
    internal static bool InInternal(ulong a) => a >= WinStubLayout.InternalBase && a < WinStubLayout.InternalBase + WinStubLayout.InternalSize;

    /// <summary>Up to n bytes of the original frames at a (Go: codeBytes).</summary>
    internal byte[] CodeBytes(ulong a, int n)
    {
        lock (Mu)
        {
            if (!Blocks.TryGetValue(WinEngine.BlockRound(a), out ExecBlock? blk))
            {
                return [];
            }
            Span<byte> page = blk.Frame();
            if (page.IsEmpty)
            {
                return [];
            }
            int off = (int)(a - blk.Base);
            var o = new List<byte>(page[off..Math.Min(off + n, (int)WinEngine.BlockSize)].ToArray());
            if (o.Count < n && Blocks.TryGetValue(blk.Base + WinEngine.BlockSize, out ExecBlock? next))
            {
                Span<byte> np = next.Frame();
                if (!np.IsEmpty)
                {
                    o.AddRange(np[..(n - o.Count)].ToArray());
                }
            }
            return [.. o];
        }
    }

    /// <summary>Whether b holds an opcode byte that can start or end a patched site (Go: edgeHasPatchByte).</summary>
    public static bool EdgeHasPatchByte(ReadOnlySpan<byte> b) => WinArch.EdgeHasPatchByte(b);

    /// <summary>Whether the first and last 15 bytes of page hold no patchable opcode bytes (Go: cleanBoundarySafe).</summary>
    public static bool CleanBoundarySafe(ReadOnlySpan<byte> page) => WinArch.CleanBoundarySafe(page);

    /// <summary>The state and access of the block at b (Go: blockStateOf).</summary>
    internal bool BlockStateOf(ulong b, out BlockState st, out AccessType at)
    {
        lock (Mu)
        {
            if (!Blocks.TryGetValue(b, out ExecBlock? blk))
            {
                st = default;
                at = AccessType.NoAccess;
                return false;
            }
            st = blk.State;
            at = blk.At;
            return true;
        }
    }

    /// <summary>Whether pc lies in an exec block (Go: inPatchedCode).</summary>
    internal bool InPatchedCode(ulong pc)
    {
        lock (Mu)
        {
            return Blocks.TryGetValue(WinEngine.BlockRound(pc), out ExecBlock? blk) && blk.State == BlockState.Exec;
        }
    }

    /// <summary>Whether pc lies in a trampoline island (Go: inIsland).</summary>
    internal bool InIsland(ulong pc)
    {
        IslandsMu.RLock();
        try
        {
            return Islands.ContainsKey(WinEngine.BlockRound(pc));
        }
        finally
        {
            IslandsMu.RUnlock();
        }
    }

    internal void DropReservation(ulong b)
    {
        lock (Mu)
        {
            Reserved.Remove(b);
        }
    }

    /// <summary>Whether the view at addr allows the access kind (Go: viewAllows).</summary>
    internal bool ViewAllows(ulong addr, ulong kind)
    {
        lock (Mu)
        {
            if (!Win.Lookup(addr, out ViewInfo? vi, out _))
            {
                return false;
            }
            return kind switch
            {
                WinEngine.AvExecute => vi!.Prot is ViewProt.ReadExec or ViewProt.ReadWriteExec,
                WinEngine.AvWrite => vi!.Prot is ViewProt.ReadWrite or ViewProt.ReadWriteExec,
                _ => vi!.Prot != ViewProt.None,
            };
        }
    }

    /// <summary>Whether addr lies in a view of the window (Go: mapped).</summary>
    internal bool Mapped(ulong addr)
    {
        lock (Mu)
        {
            return Win.Lookup(addr, out _, out _);
        }
    }

    /// <summary>A parked guest thread of the stub (Go: acquireGuestThread).</summary>
    internal WinThread AcquireGuestThread()
    {
        WinStubProc sp = Sp;
        lock (sp.Mu)
        {
            if (sp.Closed || sp.Dead)
            {
                throw sp.DeathError();
            }
            if (sp.FreeThreads.Count > 0)
            {
                WinThread t = sp.FreeThreads[^1];
                sp.FreeThreads.RemoveAt(sp.FreeThreads.Count - 1);
                return t;
            }
        }
        WinThread th = sp.NewGuestThread();
        if (P.Fast)
        {
            try
            {
                sp.AttachFast(th);
            }
            catch (Exception)
            {
                th.Destroy();
                throw;
            }
        }
        return th;
    }

    // ---- Residency (residency_windows.go) ----

    public void ResidencyAdd() => _residencyWG.Add(1);

    public void ResidencyDone() => _residencyWG.Done();

    public void ScanResidency(ulong file, FileRange fr, Span<byte> resident)
    {
        lock (Mu)
        {
            if (Released || Sp.Dead)
            {
                return;
            }
            foreach (MemView v in MemViews)
            {
                if (v.File != file || v.FileOff >= fr.End || v.FileOff + v.Size <= fr.Start)
                {
                    continue;
                }
                ulong lo = Math.Max(v.FileOff, fr.Start);
                ulong hi = Math.Min(v.FileOff + v.Size, fr.End);
                if (hi <= lo)
                {
                    continue;
                }
                ulong va = v.VA + (lo - v.FileOff);
                int startPg = (int)((lo - fr.Start) >> 12);
                int endPg = (int)((hi - fr.Start) >> 12);
                WorkingSet.QueryValid(Sp.Proc, va, resident[startPg..endPg]);
                if (ResidencyIndex.AllResidentBitsSet(resident))
                {
                    return;
                }
            }
        }
    }

    // flushViewRange commits the resident pages of a view range in the memory file (Go: flushViewRange).
    private void FlushViewRange(IResidencySource? src, ulong baseVA, FileRange fr)
    {
        if (src is null || Sp.Dead || !fr.WellFormed() || fr.Length() == 0)
        {
            return;
        }
        List<FileRange> ranges = src.UncommittedRanges(fr, out ulong seq);
        foreach (FileRange r in ranges)
        {
            int pages = (int)(r.Length() >> 12);
            if (pages == 0)
            {
                continue;
            }
            byte[] vec = new byte[pages];
            ulong va = baseVA + (r.Start - fr.Start);
            if (WorkingSet.QueryRange(Sp.Proc, va, vec) != 0)
            {
                continue;
            }
            if (ResidencyIndex.AnyResidentBitSet(vec))
            {
                src.MarkCommittedPages(r, vec, seq);
            }
        }
    }

    // FirstViewEnding returns the index of the first view that ends after start.
    private int FirstViewEnding(ulong start)
    {
        int i = MemViews.FindIndex(v => v.VA + v.Size > start);
        return i < 0 ? MemViews.Count : i;
    }

    internal void FlushRangeResidencyLocked(ulong start, ulong end)
    {
        if (Sp.Dead || MemViews.Count == 0 || end <= start)
        {
            return;
        }
        for (int j = FirstViewEnding(start); j < MemViews.Count && MemViews[j].VA < end; j++)
        {
            MemView v = MemViews[j];
            ulong vaLo = Math.Max(v.VA, start);
            ulong vaHi = Math.Min(v.VA + v.Size, end);
            if (vaHi <= vaLo)
            {
                continue;
            }
            FlushViewRange(v.Src, vaLo, new FileRange(v.FileOff + (vaLo - v.VA), v.FileOff + (vaHi - v.VA)));
        }
    }

    internal void RemoveMemViewsLocked(ulong start, ulong end)
    {
        if (MemViews.Count == 0 || end <= start)
        {
            return;
        }
        int i = FirstViewEnding(start);
        int j = i;
        var pieces = new List<MemView>();
        for (; j < MemViews.Count && MemViews[j].VA < end; j++)
        {
            MemView v = MemViews[j];
            P.Residency.RemoveView(v);
            if (v.VA < start)
            {
                pieces.Add(new MemView(this, v.Src, v.File, v.VA, v.FileOff, start - v.VA));
            }
            if (v.VA + v.Size > end)
            {
                pieces.Add(new MemView(this, v.Src, v.File, end, v.FileOff + (end - v.VA), v.VA + v.Size - end));
            }
        }
        if (i == j)
        {
            return;
        }
        MemViews.RemoveRange(i, j - i);
        MemViews.InsertRange(i, pieces);
        foreach (MemView p in pieces)
        {
            P.Residency.AddView(p);
        }
    }

    internal void MemViewsMappedLocked(ulong guest, ulong length, IResidencySource? src, ulong file, ulong fileOff)
    {
        RemoveMemViewsLocked(guest, guest + length);
        if (src is null || file == 0 || length == 0)
        {
            return;
        }
        int i = MemViews.FindIndex(v => v.VA > guest);
        if (i < 0)
        {
            i = MemViews.Count;
        }
        ulong startVA = guest, startOff = fileOff, totalSize = length;
        int replaceLo = i, replaceHi = i;
        var replaced = new List<MemView>(2);
        if (i > 0)
        {
            MemView prev = MemViews[i - 1];
            if (prev.File == file && prev.Src == src && prev.VA + prev.Size == startVA && prev.FileOff + prev.Size == startOff)
            {
                replaced.Add(prev);
                startVA = prev.VA;
                startOff = prev.FileOff;
                totalSize += prev.Size;
                replaceLo = i - 1;
            }
        }
        if (i < MemViews.Count)
        {
            MemView next = MemViews[i];
            if (next.File == file && next.Src == src && startVA + totalSize == next.VA && startOff + totalSize == next.FileOff)
            {
                replaced.Add(next);
                totalSize += next.Size;
                replaceHi = i + 1;
            }
        }
        var nv = new MemView(this, src, file, startVA, startOff, totalSize);
        MemViews.RemoveRange(replaceLo, replaceHi - replaceLo);
        MemViews.Insert(replaceLo, nv);
        P.Residency.ReplaceViews(nv, CollectionsMarshal.AsSpan(replaced));
    }

    internal List<MemView> DetachMemViewsLocked()
    {
        List<MemView> views = MemViews;
        foreach (MemView v in views)
        {
            P.Residency.RemoveView(v);
        }
        MemViews = [];
        return views;
    }

    private void FlushViewsResidency(List<MemView> views)
    {
        if (Sp.Dead)
        {
            return;
        }
        foreach (MemView v in views)
        {
            FlushViewRange(v.Src, v.VA, new FileRange(v.FileOff, v.FileOff + v.Size));
        }
    }
}
