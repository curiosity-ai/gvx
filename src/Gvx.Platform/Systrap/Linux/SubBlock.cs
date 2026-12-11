// Port of pkg/sentry/platform/systrap: subblock_xplat.go,
// subblock_host_xplat.go (the block host), substore_xplat.go,
// substore_xplat_other.go, icache_xplat_amd64.go, and the Linux use of
// substore_xplat_arm64.go (StoreArm64.cs holds the emulator).
//
// A host with 16 KB pages cannot map a 4 KB guest page. The layer splits the
// guest address space into host blocks of 16 KB, each with four guest pages.
// A block maps directly when its pages are contiguous in one file and agree
// on write access; any other block maps a composite page of the platform
// memory file that the Sentry fills with copies of the guest pages. The stub
// maps a composite page without write access, so a guest store faults and
// the Sentry runs it (substore). On amd64 hosts, whose pages are 4 KB, the
// layer runs only when GVX_SYSTRAP_SUBBLOCKS=1 forces it, and no store
// emulator exists (Go: substore_xplat_other.go). On arm64 hosts the arm64
// store emulator runs the store (Go: substore_xplat_arm64.go).

using System.Buffers.Binary;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Arch;
using Arm64Context = Gvx.Sentry.Arch.Arm64.Context64;
using LinuxAbi = Gvx.Abi.Linux;
using TaskContext = Gvx.IContext;

namespace Gvx.Sentry.Platform.Systrap;

/// <summary>A composite page: a block-sized range of the memory file and the Sentry mapping of it (Go: compPage).</summary>
internal readonly record struct CompPage(FileRange Fr, Block Buf);

/// <summary>The stub side of the layer (Go: blockHost).</summary>
internal interface IBlockHost
{
    /// <summary>Maps length bytes of fd from off at addr in the stub, replacing what is there.</summary>
    Errno MapRange(ulong addr, ulong length, int prot, bool populate, long fd, ulong off);

    /// <summary>Removes the stub mappings in [addr, addr+length).</summary>
    Errno UnmapRange(ulong addr, ulong length);

    /// <summary>Returns a zeroed composite page.</summary>
    Errno AllocComp(out CompPage c);

    /// <summary>Frees a composite page that no stub mapping uses.</summary>
    void FreeComp(CompPage c);

    /// <summary>The descriptor of the file of the composite pages.</summary>
    long CompFD();
}

/// <summary>The block host of a subprocess, through its syscall thread (Go: subprocessBlockHost).</summary>
internal sealed class SubprocessBlockHost(Subprocess s) : IBlockHost
{
    public Errno MapRange(ulong addr, ulong length, int prot, bool populate, long fd, ulong off)
    {
        ulong flags = (ulong)(LinuxAbi.MAP_SHARED | LinuxAbi.MAP_FIXED);
        if (populate)
        {
            flags |= LinuxAbi.MAP_POPULATE;
        }
        return s.Syscall(Nr.Mmap, [addr, length, (ulong)prot, flags, (ulong)fd, off], out _);
    }

    public Errno UnmapRange(ulong addr, ulong length) => s.Syscall(Nr.Munmap, [addr, length], out _);

    public Errno AllocComp(out CompPage c)
    {
        c = default;
        MemoryFile mf = s.MemoryFile;
        Errno e = mf.AllocateAligned(SubBlockLayer.BlockSize, LinuxStub.HostPageSize, new AllocOpts { Kind = MemoryKind.System }, out FileRange fr);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        e = mf.MapInternal(fr, AccessType.ReadWrite, out BlockSeq bs);
        if (e != Errno.NOERRNO)
        {
            mf.DecRef(fr);
            return e;
        }
        if (bs.NumBlocks() != 1 || (ulong)bs.Head().Len != SubBlockLayer.BlockSize)
        {
            mf.DecRef(fr);
            Log.Warningf($"the memory file range {fr} has {bs.NumBlocks()} mappings");
            return SystrapErr.Failed;
        }
        c = new CompPage(fr, bs.Head());
        return Errno.NOERRNO;
    }

    public void FreeComp(CompPage c) => s.MemoryFile.DecRef(c.Fr);

    public long CompFD() => s.MemoryFile.FD();
}

/// <summary>One guest page of a block (Go: subPage).</summary>
internal struct SubPage
{
    /// <summary>The file of the page, or null when the page is not mapped.</summary>
    public IFile? F;

    /// <summary>The offset of the page in F.</summary>
    public ulong Off;

    /// <summary>The descriptor of F.</summary>
    public int Fd;

    public AccessType At;

    /// <summary>The Sentry mapping of the page, once a composite page needed it.</summary>
    public Block Src;

    public bool HasSrc;

    /// <summary>Returns the Sentry mapping of the page (Go: bytes).</summary>
    public Errno Bytes(out Block src)
    {
        if (HasSrc)
        {
            src = Src;
            return Errno.NOERRNO;
        }
        src = default;
        AccessType at = At.Write ? AccessType.WriteOnly : AccessType.ReadOnly;
        var fr = new FileRange(Off, Off + SubBlockLayer.PageSize);
        // MapInternal would report a write on every refresh of a writable
        // page; emulated guest stores report theirs with NoteHostWrite.
        Errno e = F is MemoryFile mf ? mf.MapInternalUnreported(fr, at, out BlockSeq bs) : F!.MapInternal(fr, at, out bs);
        if (e != Errno.NOERRNO)
        {
            Log.Warningf($"map the memory file page at {Off:x}: {e.Message()}");
            return e;
        }
        if (bs.NumBlocks() != 1 || (ulong)bs.Head().Len != SubBlockLayer.PageSize)
        {
            Log.Warningf($"the memory file page at {Off:x} has {bs.NumBlocks()} mappings");
            return SystrapErr.Failed;
        }
        Src = bs.Head();
        HasSrc = true;
        src = Src;
        return Errno.NOERRNO;
    }
}

/// <summary>What the stub maps for a block (Go: stubMap).</summary>
internal readonly record struct StubMap(StubMapKind Kind, ulong Off, long Fd, int Prot);

/// <summary>Go: stubMapKind.</summary>
internal enum StubMapKind : byte
{
    None,
    Direct,
    Comp,
}

/// <summary>The guest pages of one host block (Go: hostBlock).</summary>
internal sealed class HostBlock
{
    public readonly SubPage[] Subs = new SubPage[SubBlockLayer.SubPagesPerBlock];

    /// <summary>One bit for each guest page that is mapped, executable, and writable.</summary>
    public byte Mapped, Exec, Write;

    public StubMap Cur;
    public CompPage Comp;
    public bool HasComp;

    /// <summary>The sequence number of the last Sentry store to each page.</summary>
    public readonly ulong[] Wseq = new ulong[SubBlockLayer.SubPagesPerBlock];

    /// <summary>Refreshes that a Sentry write still asks for; set without the layer lock.</summary>
    public int Dirty;

    /// <summary>Refresh the composite page on each switch.</summary>
    public bool AlwaysSync;

    public bool CompMapped;
    public byte CompExec;
    public byte CompDirty;

    /// <summary>Whether a block that the stub does not map directly asks for a populate call (Go: needsPopulate).</summary>
    public bool NeedsPopulate(bool direct) =>
        !direct && (Mapped != SubBlockLayer.AllSubPages || (Write == SubBlockLayer.AllSubPages && Exec == 0));

    /// <summary>Whether the memory manager can coalesce the mapped pages (Go: canCoalesce).</summary>
    public bool CanCoalesce() => Mapped != 0 && Write == Mapped && Exec == 0;

    /// <summary>Updates the masks from the pages (Go: recompute).</summary>
    public void Recompute()
    {
        Mapped = Exec = Write = 0;
        for (int i = 0; i < Subs.Length; i++)
        {
            ref SubPage sp = ref Subs[i];
            if (sp.F is null)
            {
                continue;
            }
            byte bit = (byte)(1 << i);
            Mapped |= bit;
            if (sp.At.Execute)
            {
                Exec |= bit;
            }
            if (sp.At.Write)
            {
                Write |= bit;
            }
        }
    }

    /// <summary>The file offset the stub can map for the whole block, if any (Go: direct).</summary>
    public bool Direct(out ulong off)
    {
        off = 0;
        if (Mapped != SubBlockLayer.AllSubPages || (Write != 0 && Write != SubBlockLayer.AllSubPages))
        {
            return false;
        }
        ref SubPage first = ref Subs[0];
        if (first.Off % SubBlockLayer.BlockSize != 0)
        {
            return false;
        }
        for (int i = 1; i < Subs.Length; i++)
        {
            ref SubPage sp = ref Subs[i];
            if (sp.F != first.F || sp.Fd != first.Fd || sp.Off != first.Off + ((ulong)i * SubBlockLayer.PageSize))
            {
                return false;
            }
        }
        off = first.Off;
        return true;
    }

    /// <summary>The protection of the stub mapping; a composite page is never writable (Go: blockProt).</summary>
    public int BlockProt(bool direct)
    {
        int prot = LinuxAbi.PROT_READ;
        if (direct && Write != 0)
        {
            prot |= LinuxAbi.PROT_WRITE;
        }
        if (Exec != 0)
        {
            prot |= LinuxAbi.PROT_EXEC;
        }
        return prot;
    }

    /// <summary>
    /// Copies the pages in mask into the composite page, writing only pages
    /// that differ; an unmapped page reads as zeros (Go: syncCompPages).
    /// </summary>
    public Errno SyncCompPages(byte mask, out bool changed)
    {
        changed = false;
        Span<byte> comp = Comp.Buf.ToSpan();
        int page = (int)SubBlockLayer.PageSize;
        for (int i = 0; i < Subs.Length; i++)
        {
            if ((mask & (1 << i)) == 0)
            {
                continue;
            }
            Span<byte> dst = comp.Slice(i * page, page);
            ref SubPage sp = ref Subs[i];
            if (sp.F is null)
            {
                if (dst.IndexOfAnyExcept((byte)0) < 0)
                {
                    continue;
                }
                dst.Clear();
            }
            else
            {
                Errno e = sp.Bytes(out Block src);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                ReadOnlySpan<byte> s = src.ToSpan();
                if (dst.SequenceEqual(s))
                {
                    continue;
                }
                s.CopyTo(dst);
            }
            changed = true;
            // Does nothing on amd64.
            SubBlockLayer.FlushICache(Comp.Buf, i * page, page);
        }
        return Errno.NOERRNO;
    }
}

/// <summary>A host block whose spare pages the layer holds (Go: ownedBlock).</summary>
internal readonly record struct OwnedBlock(IFile F, FileRange Fr, byte Spare)
{
    /// <summary>Drops the references of the layer on the spare pages (Go: release).</summary>
    public void Release()
    {
        for (int i = 0; i < SubBlockLayer.SubPagesPerBlock; i++)
        {
            if ((Spare & (1 << i)) != 0)
            {
                ulong start = Fr.Start + ((ulong)i * SubBlockLayer.PageSize);
                F.DecRef(new FileRange(start, start + SubBlockLayer.PageSize));
            }
        }
    }
}

/// <summary>What the layer did with a store fault (Go: storeFaultResult).</summary>
internal enum StoreFaultResult
{
    /// <summary>Not a guest store that the layer owns.</summary>
    Ignored,

    /// <summary>The layer ran the store.</summary>
    Emulated,

    /// <summary>The layer owns the fault but cannot run the store.</summary>
    Refused,

    /// <summary>The store reaches a page the guest cannot write yet.</summary>
    NeedsPage,
}

/// <summary>Maps 4 KB guest pages into the stub on a host with larger pages (Go: subBlockLayer).</summary>
internal sealed class SubBlockLayer
{
    /// <summary>The size of a host block (Go: subBlockSize).</summary>
    public const ulong BlockSize = 0x4000;

    /// <summary>The guest page size.</summary>
    public const ulong PageSize = 0x1000;

    /// <summary>The guest pages of a block (Go: subPagesPerBlock).</summary>
    public const int SubPagesPerBlock = (int)(BlockSize / PageSize);

    /// <summary>The mask of every guest page of a block (Go: allSubPages).</summary>
    public const byte AllSubPages = (1 << SubPagesPerBlock) - 1;

    /// <summary>The refreshes that a Sentry write asks for (Go: dirtyRefreshes).</summary>
    private const int DirtyRefreshes = 2;

    /// <summary>Makes the layer run on a host with 4 KB pages (Go: subBlocksForced).</summary>
    internal static bool Forced = Environment.GetEnvironmentVariable("GVX_SYSTRAP_SUBBLOCKS") == "1";

    private readonly IBlockHost _host;

    // The blocks in partial, comps, and deferred, plus populating.
    private int _pending;

    // Serializes BeforeSwitch across threads.
    private readonly Lock _popMu = new();

    private readonly Lock _mu = new();
    private readonly Dictionary<ulong, HostBlock> _blocks = [];
    private readonly HashSet<ulong> _partial = [];
    private int _populating;
    private ulong _releaseGen;
    private readonly Dictionary<ulong, HostBlock> _comps = [];
    private readonly HashSet<ulong> _deferred = [];
    private readonly Dictionary<ulong, OwnedBlock> _owned = [];
    private bool _refusedLogged;
    private readonly Dictionary<IFile, Action> _observed = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<IFile, bool> _immutable = new(ReferenceEqualityComparer.Instance);
    private Dictionary<IFile, List<(ulong Off, HostBlock Hb)>>? _sources;
    private List<HostBlock>? _recent;
    private bool _sourcesStale = true;
    private int _allDirty;
    private long _changes;

    public SubBlockLayer(IBlockHost host) => _host = host;

    /// <summary>Whether address spaces use the layer (Go: subBlocksEnabled).</summary>
    public static bool Enabled() => LinuxStub.HostPageSize > PageSize || Forced;

    /// <summary>An error when the host page does not divide a block (Go: checkSubBlockHost).</summary>
    public static Exception? CheckHost() =>
        LinuxStub.HostPageSize > BlockSize ? new InvalidOperationException($"the host page size is larger than 16 KB: {LinuxStub.HostPageSize} bytes") : null;

    /// <summary>The address of the block that holds addr (Go: subBlockBase).</summary>
    public static ulong Base(ulong addr) => addr & ~(BlockSize - 1);

    /// <summary>The number of changes of the stub mappings.</summary>
    public ulong Changes => (ulong)Volatile.Read(ref _changes);

    // Go: storeSeq.
    private ulong _storeSeq;

    /// <summary>
    /// The number of stores that the Sentry ran (Go: storeSeq). Only the
    /// arm64 store emulator counts stores; on amd64 it stays zero.
    /// </summary>
    public ulong StoreSeq => Volatile.Read(ref _storeSeq);

    /// <summary>Makes the bytes [off, off+n) of b visible to instruction fetch (Go: flushICache).</summary>
    internal static void FlushICache(Block b, int off, int n)
    {
        if (LinuxArch.IsArm64 && b.Array is null && n > 0)
        {
            LinuxStub.FlushICache(b.Addr + off, (ulong)n);
        }
    }

    /// <summary>Marks the read-only composite pages that hold a page of fr in f; takes no lock (Go: noteHostWrite).</summary>
    private void NoteHostWrite(IFile f, FileRange fr)
    {
        Dictionary<IFile, List<(ulong Off, HostBlock Hb)>>? p = Volatile.Read(ref _sources);
        if (p is null)
        {
            Volatile.Write(ref _allDirty, 1);
            return;
        }
        if (p.TryGetValue(f, out List<(ulong Off, HostBlock Hb)>? refs))
        {
            // The first ref whose page ends after fr.Start.
            int lo = 0, hi = refs.Count;
            while (lo < hi)
            {
                int mid = (lo + hi) / 2;
                if (refs[mid].Off + PageSize < fr.Start + 1)
                {
                    lo = mid + 1;
                }
                else
                {
                    hi = mid;
                }
            }
            for (int i = lo; i < refs.Count && refs[i].Off < fr.End; i++)
            {
                Volatile.Write(ref refs[i].Hb.Dirty, DirtyRefreshes);
            }
        }
        List<HostBlock>? r = Volatile.Read(ref _recent);
        if (r is not null)
        {
            foreach (HostBlock hb in r)
            {
                foreach (SubPage sp in hb.Subs)
                {
                    if (sp.F == f && sp.Off < fr.End && fr.Start < sp.Off + PageSize)
                    {
                        Volatile.Write(ref hb.Dirty, DirtyRefreshes);
                        break;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Starts the observer on f when f reports Sentry writes; reports
    /// whether pages of f need no refresh on each switch (Go: observeLocked).
    /// </summary>
    private bool ObserveLocked(IFile f)
    {
        if (_observed.ContainsKey(f))
        {
            return true;
        }
        if (f is MemoryFile mf)
        {
            _observed[f] = mf.ObserveHostWrites(fr => NoteHostWrite(f, fr));
            return true;
        }
        if (!_immutable.TryGetValue(f, out bool ro))
        {
            // A file of an image refuses a writable mapping of any range.
            ro = f.MapInternal(new FileRange(0, PageSize), AccessType.WriteOnly, out _) != Errno.NOERRNO;
            _immutable[f] = ro;
        }
        return ro;
    }

    private void StopObserversLocked()
    {
        foreach (Action stop in _observed.Values)
        {
            stop();
        }
        _observed.Clear();
        _immutable.Clear();
    }

    private void MarkChangedLocked() => _sourcesStale = true;

    private void AddRecentLocked(HostBlock hb)
    {
        var next = new List<HostBlock>();
        List<HostBlock>? cur = Volatile.Read(ref _recent);
        if (cur is not null)
        {
            next.AddRange(cur);
        }
        next.Add(hb);
        Volatile.Write(ref _recent, next);
    }

    /// <summary>Recomputes the sources and the AlwaysSync flags (Go: rebuildSourcesLocked).</summary>
    private void RebuildSourcesLocked()
    {
        // The pages of writable direct blocks: a guest store into them does
        // not reach a composite page that holds the same page.
        var aliased = new HashSet<(IFile?, ulong)>();
        foreach (HostBlock hb in _blocks.Values)
        {
            if (hb.Cur.Kind != StubMapKind.Direct || hb.Write == 0)
            {
                continue;
            }
            foreach (SubPage sp in hb.Subs)
            {
                aliased.Add((sp.F, sp.Off));
            }
        }
        var srcs = new Dictionary<IFile, List<(ulong Off, HostBlock Hb)>>(ReferenceEqualityComparer.Instance);
        foreach (HostBlock hb in _comps.Values)
        {
            hb.AlwaysSync = false;
            foreach (SubPage sp in hb.Subs)
            {
                if (sp.F is null)
                {
                    continue;
                }
                if (!ObserveLocked(sp.F))
                {
                    hb.AlwaysSync = true;
                    continue;
                }
                if (aliased.Contains((sp.F, sp.Off)))
                {
                    hb.AlwaysSync = true;
                }
                if (_observed.ContainsKey(sp.F))
                {
                    if (!srcs.TryGetValue(sp.F, out List<(ulong Off, HostBlock Hb)>? list))
                    {
                        list = [];
                        srcs[sp.F] = list;
                    }
                    list.Add((sp.Off, hb));
                }
            }
        }
        foreach (List<(ulong Off, HostBlock Hb)> refs in srcs.Values)
        {
            refs.Sort((a, b) => a.Off.CompareTo(b.Off));
        }
        Volatile.Write(ref _sources, srcs);
        Volatile.Write(ref _recent, null);
        _sourcesStale = false;
    }

    private void UpdatePendingLocked() => Volatile.Write(ref _pending, _partial.Count + _comps.Count + _deferred.Count + _populating);

    /// <summary>Maps [addr, addr+fr.Length()) of f (Go: mapFile).</summary>
    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit)
    {
        Errno e = f.DataFD(fr, out long fd);
        if (e != Errno.NOERRNO)
        {
            return new LinuxErrorException(e);
        }
        ulong va = addr.Value;
        ulong end = va + fr.Length();
        ulong off = fr.Start;
        if (va % PageSize != 0 || end % PageSize != 0 || off % PageSize != 0 || va >= end)
        {
            return new InvalidOperationException($"map [{va:x}, {end:x}) from offset {off:x}: the range is not aligned to guest pages");
        }
        lock (_mu)
        {
            try
            {
                var src = new SubPage { F = f, Fd = (int)fd, At = at };
                // The head and the tail share blocks with other ranges; the
                // blocks in the middle belong to this range only.
                ulong headEnd = Math.Min(end, (va + BlockSize - 1) & ~(BlockSize - 1));
                ulong midEnd = Math.Max(headEnd, end & ~(BlockSize - 1));
                e = SetPagesLocked(va, headEnd, off, src);
                if (e == Errno.NOERRNO && headEnd < midEnd)
                {
                    e = MapBlocksLocked(headEnd, midEnd, off + (headEnd - va), src, precommit);
                }
                if (e == Errno.NOERRNO)
                {
                    e = SetPagesLocked(midEnd, end, off + (midEnd - va), src);
                }
                return e == Errno.NOERRNO ? null : SystrapPlatform.ErrorOf(e);
            }
            finally
            {
                UpdatePendingLocked();
            }
        }
    }

    /// <summary>Records the pages in [va, end) of one block and maps it again (Go: setPagesLocked).</summary>
    private Errno SetPagesLocked(ulong va, ulong end, ulong off, SubPage src)
    {
        if (va >= end)
        {
            return Errno.NOERRNO;
        }
        ulong b = Base(va);
        if (!_blocks.TryGetValue(b, out HostBlock? hb))
        {
            hb = new HostBlock();
            _blocks[b] = hb;
        }
        for (ulong p = va; p < end; p += PageSize)
        {
            SubPage sp = src;
            sp.Off = off + (p - va);
            hb.Subs[(p - b) / PageSize] = sp;
        }
        return RefreshLocked(b, hb, false);
    }

    /// <summary>Maps the whole blocks in [start, end) from offset off (Go: mapBlocksLocked).</summary>
    private Errno MapBlocksLocked(ulong start, ulong end, ulong off, SubPage src, bool precommit)
    {
        if (off % BlockSize != 0)
        {
            // An unaligned source: every block needs a composite page.
            for (ulong b = start; b < end; b += BlockSize)
            {
                if (!_blocks.TryGetValue(b, out HostBlock? hb))
                {
                    hb = new HostBlock();
                    _blocks[b] = hb;
                }
                for (int i = 0; i < SubPagesPerBlock; i++)
                {
                    SubPage sp = src;
                    sp.Off = off + (b - start) + ((ulong)i * PageSize);
                    hb.Subs[i] = sp;
                }
                Errno e = RefreshLocked(b, hb, false);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
            }
            return Errno.NOERRNO;
        }
        // One mapping covers the whole range.
        var run = new HostBlock();
        for (int i = 0; i < SubPagesPerBlock; i++)
        {
            run.Subs[i] = src;
            run.Subs[i].Off = off + ((ulong)i * PageSize);
        }
        run.Recompute();
        int prot = run.BlockProt(true);
        Interlocked.Increment(ref _changes);
        Errno me = _host.MapRange(start, end - start, prot, precommit, src.Fd, off);
        if (me != Errno.NOERRNO)
        {
            Log.Warningf($"map [{start:x}, {end:x}): {SystrapErr.Text(me)}");
            return me;
        }
        for (ulong b = start; b < end; b += BlockSize)
        {
            if (!_blocks.TryGetValue(b, out HostBlock? hb))
            {
                hb = new HostBlock();
                _blocks[b] = hb;
            }
            ulong blockOff = off + (b - start);
            for (int i = 0; i < SubPagesPerBlock; i++)
            {
                SubPage sp = src;
                sp.Off = blockOff + ((ulong)i * PageSize);
                hb.Subs[i] = sp;
            }
            hb.Recompute();
            hb.Cur = new StubMap(StubMapKind.Direct, blockOff, src.Fd, prot);
            FreeCompLocked(b, hb);
            _partial.Remove(b);
            _deferred.Remove(b);
        }
        return Errno.NOERRNO;
    }

    /// <summary>
    /// The file offset and descriptor the stub can map for the whole block,
    /// with spare pages for missing ones (Go: directLocked).
    /// </summary>
    private bool DirectLocked(ulong b, HostBlock hb, out ulong off, out long fd)
    {
        if (hb.Direct(out off))
        {
            fd = hb.Subs[0].Fd;
            return true;
        }
        off = 0;
        fd = 0;
        if (!_owned.TryGetValue(b, out OwnedBlock ob) || hb.Mapped == 0 || hb.Exec != 0 || (hb.Write != 0 && hb.Write != hb.Mapped))
        {
            return false;
        }
        long f = -1;
        for (int i = 0; i < SubPagesPerBlock; i++)
        {
            ref SubPage sp = ref hb.Subs[i];
            if (sp.F is null)
            {
                if ((ob.Spare & (1 << i)) == 0)
                {
                    return false;
                }
                continue;
            }
            if (sp.F != ob.F || sp.Off != ob.Fr.Start + ((ulong)i * PageSize))
            {
                return false;
            }
            if (f < 0)
            {
                f = sp.Fd;
            }
            else if (sp.Fd != f)
            {
                return false;
            }
        }
        off = ob.Fr.Start;
        fd = f;
        return true;
    }

    private void DisownLocked(ulong b)
    {
        if (_owned.Remove(b, out OwnedBlock ob))
        {
            ob.Release();
        }
    }

    /// <summary>
    /// Updates the stub mapping of a block to its pages (Go: refreshLocked).
    /// A block that misses a page is not mapped until BeforeSwitch populates
    /// it and calls this with mapPartial set.
    /// </summary>
    private Errno RefreshLocked(ulong b, HostBlock hb, bool mapPartial)
    {
        MarkChangedLocked();
        Interlocked.Increment(ref _changes);
        hb.Recompute();
        if (hb.Mapped == 0)
        {
            return DropBlockLocked(b, hb);
        }
        bool isDirect = DirectLocked(b, hb, out ulong off, out long fd);
        if (!isDirect && hb.Mapped != AllSubPages && !mapPartial)
        {
            if (hb.Cur.Kind != StubMapKind.None)
            {
                Errno ue = _host.UnmapRange(b, BlockSize);
                if (ue != Errno.NOERRNO)
                {
                    return ue;
                }
                hb.Cur = default;
            }
            // The block keeps its spare pages: the memory manager maps a
            // coalesced block one range at a time.
            _comps.Remove(b);
            _partial.Add(b);
            _deferred.Add(b);
            return Errno.NOERRNO;
        }
        _deferred.Remove(b);
        if (hb.NeedsPopulate(isDirect) && !mapPartial)
        {
            _partial.Add(b);
        }
        else
        {
            _partial.Remove(b);
        }
        if (isDirect)
        {
            var want = new StubMap(StubMapKind.Direct, off, fd, hb.BlockProt(true));
            if (hb.Cur != want)
            {
                Errno me = _host.MapRange(b, BlockSize, want.Prot, false, fd, off);
                if (me != Errno.NOERRNO)
                {
                    Log.Warningf($"map [{b:x}, {b + BlockSize:x}): {SystrapErr.Text(me)}");
                    return me;
                }
                hb.Cur = want;
            }
            if (_owned.TryGetValue(b, out OwnedBlock ob) && ob.Fr.Start != off)
            {
                DisownLocked(b);
            }
            FreeCompLocked(b, hb);
            return Errno.NOERRNO;
        }
        if (!hb.HasComp)
        {
            Errno ae = _host.AllocComp(out CompPage comp);
            if (ae != Errno.NOERRNO)
            {
                Log.Warningf($"allocate a composite page for [{b:x}, {b + BlockSize:x}): {SystrapErr.Text(ae)}");
                return ae;
            }
            hb.Comp = comp;
            hb.HasComp = true;
        }
        AddRecentLocked(hb);
        Errno se = hb.SyncCompPages(AllSubPages, out bool changed);
        if (se != Errno.NOERRNO)
        {
            Log.Warningf($"fill the composite page for [{b:x}, {b + BlockSize:x}): {SystrapErr.Text(se)}");
            return se;
        }
        _comps[b] = hb;
        Errno ce = MapCompLocked(b, hb, changed);
        if (ce != Errno.NOERRNO)
        {
            return ce;
        }
        DisownLocked(b);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Maps the composite page of a block into the stub (Go: mapCompLocked).
    /// An executable page that changed goes through pwrite on the memory
    /// file, so the host cleans the caches of the stub mapping.
    /// </summary>
    private Errno MapCompLocked(ulong b, HostBlock hb, bool changed)
    {
        bool clean = hb.Exec != 0 && (changed || (hb.CompDirty & hb.Exec) != 0 || (hb.Exec & ~hb.CompExec) != 0 || !hb.CompMapped);
        if (clean)
        {
            long r = Posix.Pwrite((int)_host.CompFD(), hb.Comp.Buf.ToSpan(), (long)hb.Comp.Fr.Start);
            if (r < 0)
            {
                Log.Warningf($"write the composite page for [{b:x}, {b + BlockSize:x}): {Gvx.Host.HostErrno.FromResult(r).Message()}");
                return Gvx.Host.HostErrno.FromResult(r);
            }
            hb.CompDirty = 0;
        }
        var want = new StubMap(StubMapKind.Comp, hb.Comp.Fr.Start, _host.CompFD(), hb.BlockProt(false));
        if (hb.Cur != want || clean)
        {
            Interlocked.Increment(ref _changes);
            Errno me = _host.MapRange(b, BlockSize, want.Prot, false, _host.CompFD(), want.Off);
            if (me != Errno.NOERRNO)
            {
                Log.Warningf($"map [{b:x}, {b + BlockSize:x}): {SystrapErr.Text(me)}");
                return me;
            }
            hb.Cur = want;
        }
        hb.CompMapped = true;
        hb.CompExec = hb.Exec;
        return Errno.NOERRNO;
    }

    private void FreeCompLocked(ulong b, HostBlock hb)
    {
        MarkChangedLocked();
        _comps.Remove(b);
        if (hb.HasComp)
        {
            _host.FreeComp(hb.Comp);
            hb.Comp = default;
            hb.HasComp = false;
            hb.CompMapped = false;
            hb.CompExec = 0;
            hb.CompDirty = 0;
        }
    }

    /// <summary>Removes a block without guest pages (Go: dropBlockLocked).</summary>
    private Errno DropBlockLocked(ulong b, HostBlock hb)
    {
        Errno e = Errno.NOERRNO;
        if (hb.Cur.Kind != StubMapKind.None)
        {
            e = _host.UnmapRange(b, BlockSize);
        }
        if (e != Errno.NOERRNO)
        {
            // The stub can still map the pages; a later drop or reset releases them.
            _comps.Remove(b);
            _partial.Remove(b);
            _deferred.Remove(b);
            return e;
        }
        DisownLocked(b);
        hb.Cur = default;
        FreeCompLocked(b, hb);
        _partial.Remove(b);
        _deferred.Remove(b);
        _blocks.Remove(b);
        return e;
    }

    /// <summary>Removes [addr, addr+length); a failure other than a dead stub is a bug (Go: unmap).</summary>
    public void Unmap(Addr addr, ulong length)
    {
        const ulong pageMask = PageSize - 1;
        ulong va = addr.Value & ~pageMask;
        ulong end = (addr.Value + length + pageMask) & ~pageMask;
        if (va >= end)
        {
            return;
        }
        lock (_mu)
        {
            try
            {
                _releaseGen++;
                ulong headEnd = Math.Min(end, (va + BlockSize - 1) & ~(BlockSize - 1));
                ulong midEnd = Math.Max(headEnd, end & ~(BlockSize - 1));
                ClearPagesLocked(va, headEnd);
                if (headEnd < midEnd)
                {
                    Interlocked.Increment(ref _changes);
                    Errno e = _host.UnmapRange(headEnd, midEnd - headEnd);
                    if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
                    {
                        throw new InvalidOperationException($"munmap({headEnd:x}, {midEnd - headEnd:x}) failed: {SystrapErr.Text(e)}");
                    }
                    ForgetBlocksLocked(headEnd, midEnd);
                }
                ClearPagesLocked(midEnd, end);
            }
            finally
            {
                UpdatePendingLocked();
            }
        }
    }

    private void ClearPagesLocked(ulong va, ulong end)
    {
        if (va >= end)
        {
            return;
        }
        ulong b = Base(va);
        if (!_blocks.TryGetValue(b, out HostBlock? hb))
        {
            return;
        }
        // An unmapped page is not a spare page, so a block with spare pages
        // stops its direct mapping here.
        for (ulong p = va; p < end; p += PageSize)
        {
            hb.Subs[(p - b) / PageSize] = default;
        }
        Errno e = RefreshLocked(b, hb, false);
        if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
        {
            Log.Warningf($"systrap: update the block at {b:x} after an unmap: {SystrapErr.Text(e)}");
        }
    }

    /// <summary>Ends the use of the spare pages of a block that a new mapping covers (Go: releaseOwnedLocked).</summary>
    private void ReleaseOwnedLocked(ulong b)
    {
        _owned.Remove(b, out OwnedBlock ob);
        if (!_blocks.TryGetValue(b, out HostBlock? hb))
        {
            ob.Release();
            return;
        }
        Errno e = RefreshLocked(b, hb, false);
        if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
        {
            Log.Warningf($"systrap: update the block at {b:x} after a new mapping: {SystrapErr.Text(e)}");
        }
        if (e != Errno.NOERRNO && hb.Cur.Kind == StubMapKind.Direct && hb.Cur.Off == ob.Fr.Start)
        {
            // The stub can still map the spare pages; reset releases them.
            _owned[b] = ob;
            return;
        }
        ob.Release();
    }

    /// <summary>Holds the spare pages of a block (Go: adopt).</summary>
    public void Adopt(ulong b, IFile f, FileRange fr, byte spare)
    {
        lock (_mu)
        {
            // The memory manager unmapped the block first, so the stub does
            // not map old spare pages.
            DisownLocked(b);
            _owned[b] = new OwnedBlock(f, fr, spare);
        }
    }

    /// <summary>Stops the stub mappings of blocks that a new mapping in ar affects (Go: release).</summary>
    public void Release(AddrRange ar)
    {
        lock (_mu)
        {
            try
            {
                _releaseGen++;
                bool Affected(ulong b) =>
                    _owned.ContainsKey(b) || (_blocks.TryGetValue(b, out HostBlock? hb) && hb.Mapped != AllSubPages);
                ulong start = Base(ar.Start.Value);
                ulong end = ar.End.Value;
                var bases = new List<ulong>();
                if ((end - start + BlockSize - 1) / BlockSize > (ulong)(_blocks.Count + _owned.Count))
                {
                    // A range can hold many more blocks than the layer tracks.
                    foreach (ulong b in _blocks.Keys)
                    {
                        if (b >= start && b < end && Affected(b))
                        {
                            bases.Add(b);
                        }
                    }
                    foreach (ulong b in _owned.Keys)
                    {
                        if (b >= start && b < end && !_blocks.ContainsKey(b))
                        {
                            bases.Add(b);
                        }
                    }
                }
                else
                {
                    for (ulong b = start; b < end; b += BlockSize)
                    {
                        if (Affected(b))
                        {
                            bases.Add(b);
                        }
                    }
                }
                foreach (ulong b in bases)
                {
                    if (_owned.ContainsKey(b))
                    {
                        ReleaseOwnedLocked(b);
                        continue;
                    }
                    Errno e = RefreshLocked(b, _blocks[b], false);
                    if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
                    {
                        Log.Warningf($"systrap: update the block at {b:x} after a new mapping: {SystrapErr.Text(e)}");
                    }
                }
            }
            finally
            {
                UpdatePendingLocked();
            }
        }
    }

    private void ForgetBlocksLocked(ulong start, ulong end)
    {
        void Forget(ulong b, HostBlock hb)
        {
            hb.Cur = default;
            DisownLocked(b);
            FreeCompLocked(b, hb);
            _partial.Remove(b);
            _deferred.Remove(b);
            _blocks.Remove(b);
        }
        if ((end - start) / BlockSize > (ulong)_blocks.Count)
        {
            foreach ((ulong b, HostBlock hb) in _blocks.ToArray())
            {
                if (b >= start && b < end)
                {
                    Forget(b, hb);
                }
            }
            return;
        }
        for (ulong b = start; b < end; b += BlockSize)
        {
            if (_blocks.TryGetValue(b, out HostBlock? hb))
            {
                Forget(b, hb);
            }
        }
    }

    /// <summary>Forgets every block; the caller unmapped the stub already (Go: reset).</summary>
    public void Reset()
    {
        lock (_mu)
        {
            MarkChangedLocked();
            StopObserversLocked();
            foreach ((ulong b, HostBlock hb) in _blocks.ToArray())
            {
                hb.Cur = default;
                FreeCompLocked(b, hb);
            }
            foreach (OwnedBlock ob in _owned.Values)
            {
                ob.Release();
            }
            _owned.Clear();
            _blocks.Clear();
            _partial.Clear();
            _comps.Clear();
            _deferred.Clear();
            _populating = 0;
            _releaseGen++;
            UpdatePendingLocked();
        }
    }

    /// <summary>
    /// Prepares the blocks before a thread runs (Go: beforeSwitch): it
    /// populates the pages that blocks miss and refreshes the composite
    /// pages. Returns the number of stores that the Sentry ran so far.
    /// </summary>
    public ulong BeforeSwitch(TaskContext ctx, IMemoryManager mm)
    {
        if (Volatile.Read(ref _pending) == 0)
        {
            return StoreSeq;
        }
        lock (_popMu)
        {
            if (mm is ISubBlockPopulator pop)
            {
                PopulatePartial(ctx, pop);
            }
            lock (_mu)
            {
                // A page still missing after the populate calls reads as zeros.
                foreach (ulong b in _deferred.ToArray())
                {
                    if (_partial.Contains(b))
                    {
                        // A new mapping arrived after the populate call; the next switch retries.
                        continue;
                    }
                    if (_blocks.TryGetValue(b, out HostBlock? hb))
                    {
                        Errno e = RefreshLocked(b, hb, true);
                        if (e != Errno.NOERRNO && e != SystrapErr.DeadSubprocess)
                        {
                            Log.Warningf($"systrap: map the block at {b:x}: {SystrapErr.Text(e)}");
                        }
                    }
                    _deferred.Remove(b);
                }
                _populating = 0;
                UpdatePendingLocked();
                if (_sourcesStale)
                {
                    RebuildSourcesLocked();
                }
                bool all = Interlocked.Exchange(ref _allDirty, 0) != 0;
                foreach ((ulong b, HostBlock hb) in _comps.ToArray())
                {
                    byte mask = hb.Write;
                    int d = Volatile.Read(ref hb.Dirty);
                    if (d > 0)
                    {
                        Interlocked.CompareExchange(ref hb.Dirty, d - 1, d);
                        mask = AllSubPages;
                    }
                    if (all || hb.AlwaysSync)
                    {
                        mask = AllSubPages;
                    }
                    if (mask == 0)
                    {
                        continue;
                    }
                    Errno se = hb.SyncCompPages(mask, out bool changed);
                    if (se != Errno.NOERRNO)
                    {
                        Log.Warningf($"systrap: refresh the composite page at {b:x}: {SystrapErr.Text(se)}");
                        continue;
                    }
                    if ((changed || (hb.CompDirty & hb.Exec) != 0) && hb.Exec != 0)
                    {
                        Errno me = MapCompLocked(b, hb, changed);
                        if (me != Errno.NOERRNO && me != SystrapErr.DeadSubprocess)
                        {
                            Log.Warningf($"systrap: map the composite page at {b:x}: {SystrapErr.Text(me)}");
                        }
                    }
                }
                return StoreSeq;
            }
        }
    }

    /// <summary>
    /// Rewrites a fault in a page that a mapped block misses (Go:
    /// fixMissingPageFault). Returns true when the thread must run the
    /// instruction again.
    /// </summary>
    public bool FixMissingPageFault(ref SignalInfo si, ref AccessType at, IArchContext ac, ulong seen)
    {
        if (si.Signo == LinuxAbi.SIGSEGV)
        {
            if (si.Code == FaultAccessInferrer.SegvAccerr && MissingPage(si.Addr()))
            {
                si.Code = FaultAccessInferrer.SegvMaperr;
            }
        }
        else if (si.Signo == LinuxAbi.SIGILL)
        {
            ulong pc = ac.IP();
            lock (_mu)
            {
                HostBlock? hb = PageLocked(pc, out _, out bool present);
                if (hb is not null && !present)
                {
                    // The block was mapped when the thread ran zeros there.
                    si = new SignalInfo { Signo = (int)LinuxAbi.SIGSEGV, Code = FaultAccessInferrer.SegvMaperr };
                    si.SetAddr(pc);
                    at = AccessType.ExecuteOnly;
                }
                else if (Changes != seen)
                {
                    // Another thread changed or dropped the block since the thread resumed.
                    return true;
                }
            }
        }
        return false;
    }

    /// <summary>Whether addr lies in a page that a block misses (Go: missingPage).</summary>
    private bool MissingPage(ulong addr)
    {
        lock (_mu)
        {
            HostBlock? hb = PageLocked(addr, out _, out bool ok);
            return hb is not null && !ok;
        }
    }

    /// <summary>Asks the memory manager to map the pages that blocks miss (Go: populatePartial).</summary>
    private void PopulatePartial(TaskContext ctx, ISubBlockPopulator pop)
    {
        _mu.Enter();
        if (_partial.Count == 0)
        {
            _mu.Exit();
            return;
        }
        _populating = 1;
        UpdatePendingLocked();
        var checkedGen = new Dictionary<ulong, ulong>(_partial.Count);
        while (true)
        {
            ulong gen = _releaseGen;
            var addrs = new List<ulong>();
            foreach (ulong b in _partial.ToArray())
            {
                if (checkedGen.TryGetValue(b, out ulong cg) && cg == gen)
                {
                    _partial.Remove(b);
                    continue;
                }
                checkedGen[b] = gen;
                if (!_blocks.TryGetValue(b, out HostBlock? hb))
                {
                    _partial.Remove(b);
                    continue;
                }
                if (hb.Mapped == AllSubPages)
                {
                    addrs.Add(b);
                    continue;
                }
                int first = -1;
                for (int i = 0; i < SubPagesPerBlock; i++)
                {
                    if (hb.Subs[i].F is null)
                    {
                        addrs.Add(b + ((ulong)i * PageSize));
                    }
                    else if (first < 0)
                    {
                        first = i;
                    }
                }
                // After the missing pages, a call for a mapped page lets the
                // memory manager coalesce the block with spare pages.
                if (hb.CanCoalesce())
                {
                    addrs.Add(b + ((ulong)first * PageSize));
                }
            }
            _partial.Clear();
            UpdatePendingLocked();
            _mu.Exit();
            if (addrs.Count == 0)
            {
                return;
            }
            foreach (ulong addr in addrs)
            {
                pop.PopulateSubBlock(ctx, new Addr(addr));
            }
            // A populate that maps only some pages queues the block again;
            // the next change of the block verifies it.
            _mu.Enter();
            if (_releaseGen == gen)
            {
                foreach (ulong addr in addrs)
                {
                    _partial.Remove(Base(addr));
                }
            }
        }
    }

    // Go: substore_xplat.go.

    /// <summary>The block and page index that hold addr, and whether a page is mapped there (Go: pageLocked).</summary>
    private HostBlock? PageLocked(ulong addr, out int i, out bool mapped)
    {
        ulong b = Base(addr);
        if (!_blocks.TryGetValue(b, out HostBlock? hb))
        {
            i = 0;
            mapped = false;
            return null;
        }
        i = (int)((addr - b) / PageSize);
        mapped = hb.Subs[i].F is not null;
        return hb;
    }

    /// <summary>Reads n bytes at addr from the file pages of the guest (Go: readLocked).</summary>
    private bool ReadLocked(ulong addr, Span<byte> dst)
    {
        addr = HostArch.UntaggedUserAddr(new Addr(addr)).Value;
        int n = dst.Length;
        int done = 0;
        while (n > 0)
        {
            HostBlock? hb = PageLocked(addr, out int i, out bool ok);
            if (!ok)
            {
                return false;
            }
            if (hb!.Subs[i].Bytes(out Block src) != Errno.NOERRNO)
            {
                return false;
            }
            int off = (int)(addr % PageSize);
            int chunk = Math.Min(n, (int)PageSize - off);
            src.ToSpan().Slice(off, chunk).CopyTo(dst[done..]);
            done += chunk;
            addr += (ulong)chunk;
            n -= chunk;
        }
        return true;
    }

    /// <summary>
    /// Runs the store that faulted in a composite page (Go: emulateStore).
    /// No amd64 store emulator exists, so there a store that the layer owns
    /// is refused (Go: substore_xplat_other.go).
    /// </summary>
    public StoreFaultResult EmulateStore(SystrapContext c, IArchContext ac, out ulong blockedAt)
    {
        blockedAt = 0;
        ref SignalInfo si = ref c.SignalInfo;
        if (si.Signo != LinuxAbi.SIGSEGV || si.Code != FaultAccessInferrer.SegvAccerr)
        {
            return StoreFaultResult.Ignored;
        }
        ulong faultAddr = Untag(si.Addr());
        lock (_mu)
        {
            HostBlock? hb = PageLocked(faultAddr, out int i, out bool ok);
            if (!ok || hb!.Cur.Kind != StubMapKind.Comp || !hb.Subs[i].At.Write)
            {
                return StoreFaultResult.Ignored;
            }
            ulong pc = ac.IP();
            ulong uPC = Untag(pc);
            Span<byte> raw = stackalloc byte[4];
            if (!ReadLocked(uPC & ~3UL, raw) || (uPC & 3) != 0)
            {
                LogRefusedLocked(pc, 0, "the guest cannot read the instruction");
                return StoreFaultResult.Refused;
            }
            uint insn = BinaryPrimitives.ReadUInt32LittleEndian(raw);
            SharedContext? sc = c.SharedContext;
            if (sc is null)
            {
                return StoreFaultResult.Refused;
            }
            if (!LinuxArch.IsArm64)
            {
                // Go: emulateGuestStore of substore_xplat_other.go runs no
                // store, and no check of the emulator rejected a page.
                LogRefusedLocked(pc, insn, "the emulator does not run the instruction");
                return StoreFaultResult.Refused;
            }
            if (!EmulateArm64Locked(c, (Arm64Context)ac, sc, insn, out ulong blocked, out bool isBlocked))
            {
                if (isBlocked)
                {
                    blockedAt = blocked;
                    return StoreFaultResult.NeedsPage;
                }
                LogRefusedLocked(pc, insn, "the emulator does not run the instruction");
                return StoreFaultResult.Refused;
            }
            ac.SetIP(pc + 4);
            return StoreFaultResult.Emulated;
        }
    }

    /// <summary>
    /// Runs insn through the arm64 store emulator on the registers of ac and
    /// the FP state of the shared context (Go: the storeEnv of emulateStore).
    /// blockedAt is the first page that a check rejected.
    /// </summary>
    private bool EmulateArm64Locked(SystrapContext c, Arm64Context ac, SharedContext sc, uint insn, out ulong blockedAt, out bool blocked)
    {
        ulong blockedAddr = 0;
        bool isBlocked = false;
        ref Gvx.Sentry.Arch.Arm64.Registers regs = ref ac.Regs;
        ulong[] gprs = new ulong[31];
        for (int k = 0; k < 31; k++)
        {
            gprs[k] = regs.Regs[k];
        }
        Span<byte> fpState = sc.FPState;
        byte[] fp = fpState.ToArray();
        var r = new StoreRegsArm64(gprs, regs.Sp, fp);
        ulong seq = c.SubBlockSeq;
        bool ok = StoreArm64.EmulateGuestStore(insn, r,
            check: (addr, n) =>
            {
                addr = Untag(addr);
                if (FirstUnwritableLocked(addr, n, out ulong at))
                {
                    if (!isBlocked)
                    {
                        blockedAddr = at;
                        isBlocked = true;
                    }
                    return false;
                }
                // Load the Sentry mappings first, so that a write cannot fail.
                for (ulong p = addr & ~(PageSize - 1); p < addr + (ulong)n; p += PageSize)
                {
                    HostBlock? hb = PageLocked(p, out int i, out _);
                    if (hb!.Subs[i].Bytes(out _) != Errno.NOERRNO)
                    {
                        return false;
                    }
                }
                return true;
            },
            read: (addr, n) =>
            {
                byte[] b = new byte[n];
                return ReadLocked(addr, b) ? b : [];
            },
            write: WriteLocked,
            stale: (addr, n) => StaleLocked(addr, n, seq));
        blockedAt = blockedAddr;
        blocked = isBlocked;
        if (!ok)
        {
            return false;
        }
        for (int k = 0; k < 31; k++)
        {
            regs.Regs[k] = gprs[k];
        }
        regs.Sp = r.Sp;
        // Go hands the emulator the shared FP state itself.
        fp.CopyTo(fpState);
        return true;
    }

    /// <summary>Clears an architectural top-byte tag (Go: untagGuestAddr).</summary>
    private static ulong Untag(ulong addr) => HostArch.UntaggedUserAddr(new Addr(addr)).Value;

    /// <summary>
    /// Reports whether some page of [addr, addr+n) is not writable for the
    /// guest, and the lowest such address (Go: firstUnwritableLocked). An
    /// empty or wrapping range reports addr.
    /// </summary>
    private bool FirstUnwritableLocked(ulong addr, int n, out ulong at)
    {
        addr = Untag(addr);
        if (n <= 0 || addr + (ulong)n < addr)
        {
            at = addr;
            return true;
        }
        for (ulong p = addr & ~(PageSize - 1); p < addr + (ulong)n; p += PageSize)
        {
            HostBlock? hb = PageLocked(p, out int i, out bool ok);
            if (!ok || !hb!.Subs[i].At.Write)
            {
                at = Math.Max(addr, p);
                return true;
            }
        }
        at = 0;
        return false;
    }

    /// <summary>
    /// Stores data at addr in the file pages of the guest and in the
    /// composite pages that copy them; the range is writable (Go: writeLocked).
    /// </summary>
    private void WriteLocked(ulong addr, byte[] data)
    {
        addr = Untag(addr);
        ReadOnlySpan<byte> b = data;
        while (b.Length > 0)
        {
            HostBlock hb = PageLocked(addr, out int i, out _)!;
            if (hb.Subs[i].Bytes(out Block src) != Errno.NOERRNO)
            {
                // The check function ran Bytes before. Nothing else changes it.
                throw new InvalidOperationException("systrap: a checked guest page lost its Sentry mapping");
            }
            int off = (int)(addr % PageSize);
            int chunk = Math.Min(b.Length, (int)PageSize - off);
            b[..chunk].CopyTo(src.ToSpan()[off..]);
            hb.Wseq[i] = Interlocked.Increment(ref _storeSeq);
            int compOff = (i * (int)PageSize) + off;
            if (hb.HasComp)
            {
                b[..chunk].CopyTo(hb.Comp.Buf.ToSpan()[compOff..]);
                hb.CompDirty |= (byte)(1 << i);
            }
            // The guest makes its I-cache maintenance on the page that it maps.
            FlushICache(src, off, chunk);
            if (hb.HasComp)
            {
                FlushICache(hb.Comp.Buf, compOff, chunk);
            }
            // Another composite page can hold the same page. NoteHostWrite
            // of the memory file runs its observers without a lock.
            ref SubPage sp = ref hb.Subs[i];
            ulong pageOff = sp.Off + (ulong)off;
            var fr = new FileRange(pageOff, pageOff + (ulong)chunk);
            if (sp.F is MemoryFile mf)
            {
                mf.NoteHostWrite(fr);
                if (!_observed.ContainsKey(sp.F))
                {
                    NoteHostWrite(sp.F, fr);
                }
            }
            else
            {
                NoteHostWrite(sp.F!, fr);
            }
            addr += (ulong)chunk;
            b = b[chunk..];
        }
    }

    /// <summary>Reports whether the Sentry ran a store to a page of [addr, addr+n) after since (Go: staleLocked).</summary>
    private bool StaleLocked(ulong addr, int n, ulong since)
    {
        addr = Untag(addr);
        for (ulong p = addr & ~(PageSize - 1); p < addr + (ulong)n; p += PageSize)
        {
            HostBlock? hb = PageLocked(p, out int i, out bool ok);
            if (ok && hb!.Wseq[i] > since)
            {
                return true;
            }
        }
        return false;
    }

    private void LogRefusedLocked(ulong pc, uint insn, string why)
    {
        if (_refusedLogged)
        {
            return;
        }
        _refusedLogged = true;
        Log.Warningf($"systrap: cannot run the guest store at pc {pc:x} (instruction {insn:x8}): {why}");
    }
}

/// <summary>The sub-block glue of a subprocess (Go: subblock_xplat.go).</summary>
internal sealed partial class Subprocess
{
    /// <summary>The bound of consecutive SIGILL restarts (Go: maxSubBlockFaultRetries).</summary>
    private const int MaxSubBlockFaultRetries = 16;

    /// <summary>Refreshes pending blocks and records the counters for c (Go: beforeSubBlockSwitch).</summary>
    public void BeforeSubBlockSwitch(TaskContext ctx, SystrapContext c, IMemoryManager mm)
    {
        if (SubBlocks is null)
        {
            return;
        }
        c.SubBlockSeq = SubBlocks.BeforeSwitch(ctx, mm);
        c.SubBlockChanges = SubBlocks.Changes;
    }

    /// <summary>
    /// Emulates composite stores and rewrites missing-page faults; returns
    /// true when the caller must restart the switch (Go: resolveSubBlockFault).
    /// </summary>
    public bool ResolveSubBlockFault(SystrapContext c, IArchContext ac, ref SignalInfo si, ref AccessType at)
    {
        if (SubBlocks is null)
        {
            return false;
        }
        if (at.Write && si.Signo == LinuxAbi.SIGSEGV)
        {
            switch (SubBlocks.EmulateStore(c, ac, out ulong addr))
            {
                case StoreFaultResult.Emulated:
                    return true;
                case StoreFaultResult.Refused:
                    at = AccessType.NoAccess;
                    break;
                case StoreFaultResult.NeedsPage:
                    // The memory manager resolves the fault at the blocking
                    // page, and the thread repeats the store.
                    si.SetAddr(addr);
                    break;
            }
        }
        if (SubBlocks.FixMissingPageFault(ref si, ref at, ac, c.SubBlockChanges) && c.SubBlockRetries < MaxSubBlockFaultRetries)
        {
            c.SubBlockRetries++;
            return true;
        }
        c.SubBlockRetries = 0;
        return false;
    }
}
