// Port of pkg/sentry/mm: mm.go (the MemoryManager type), metadata.go,
// address_space.go, addrhole_xplat.go, debug.go, and the mutex wrappers
// (active_mutex.go, mapping_mutex.go, metadata_mutex.go, aio_*_mutex.go),
// which become plain RWMutex and Lock fields.
//
// Not ported: save_restore.go, aio_context_state.go, mm_state_autogen.go,
// and hostwrite_darwin.go. See docs/port/divergences.md.

using System.Text;
using DumpabilityKind = Gvx.Sentry.Mm.Dumpability;
using AtomicInt32 = Gvx.AtomicBitops.Int32;
using AtomicUint32 = Gvx.AtomicBitops.Uint32;
using Gvx.Errors;
using Gvx.Segment;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Vfs;
using Gvx.Sync;
using PmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Pma, Gvx.Sentry.Mm.PmaSetFunctions>.Iterator;
using VmaIterator = Gvx.Segment.SegmentSet<ulong, Gvx.Sentry.Mm.Vma, Gvx.Sentry.Mm.VmaSetFunctions>.Iterator;

namespace Gvx.Sentry.Mm;

/// <summary>Called once per mapping by ReadMapsDataInto (Go: MapsCallbackFunc).</summary>
public delegate void MapsCallbackFunc(Addr start, Addr end, AccessType permissions, string @private, ulong offset, uint devMajor, uint devMinor, ulong inode, string path);

/// <summary>Whether a memory manager can be dumped (Go: mm.Dumpability).</summary>
public enum Dumpability : long
{
    /// <summary>Dumping is forbidden.</summary>
    NotDumpable,

    /// <summary>The user may dump.</summary>
    UserDumpable,

    /// <summary>Only root may dump.</summary>
    RootDumpable,
}

/// <summary>
/// The virtual address space of one or more tasks (Go: mm.MemoryManager).
/// </summary>
/// <remarks>
/// Lock order: metadataMu, then mappingMu, then activeMu, then aioManager.mu,
/// then AIOContext.mu. mappingMu guards the vma set and address space usage;
/// activeMu guards the pma set, RSS, and AddressSpace mappings.
/// </remarks>
public sealed partial class MemoryManager : IMappingSpace, IMemoryManager, IExecImageProvider, ISubBlockPopulator
{
    private readonly IPlatform _p;
    private readonly MemoryFile _mf;
    private readonly bool _haveASIO;
    private MmapLayout _layout;
    private AtomicInt32 _users;

    private RWMutex _mappingMu;
    internal readonly SegmentSet<ulong, Vma, VmaSetFunctions> _vmas = new();
    internal AddrRange _brk;
    internal ulong _usageAS;
    internal ulong _lockedAS;
    internal ulong _dataAS;
    internal MLockMode _defMLockMode;

    private RWMutex _activeMu;
    internal readonly SegmentSet<ulong, Pma, PmaSetFunctions> _pmas = new();
    internal ulong _curRSS;
    internal ulong _maxRSS;
    internal bool _hasPinned;
    private bool _syscallPatchingDisabled;
    private IAddressSpace? _as;
    private bool _captureInvalidations;
    private List<(AddrRange Ar, InvalidateOpts Opts)>? _capturedInvalidations;

    private AtomicInt32 _dumpability;
    private UserNamespace? _userNS;

    private readonly Lock _metadataMu = new();
    private AddrRange _argv;
    private AddrRange _envv;
    private AuxEntry[] _auxv = [];
    private FileDescription? _executable;

    private readonly AioManager _aioManager = new();
    private ulong _vdsoSigReturnAddr;
    private AtomicUint32 _membarrierPrivateEnabled;
    private AtomicUint32 _membarrierRSeqEnabled;

    private MemoryManager(IPlatform p, MemoryFile mf, bool haveASIO, IAddressSpace? addressSpace)
    {
        _p = p;
        _mf = mf;
        _haveASIO = haveASIO;
        _as = addressSpace;
        _users.Store(1);
    }

    /// <summary>Returns a memory manager with no mappings and one user (Go: NewMemoryManager).</summary>
    public static Exception? NewMemoryManager(IPlatform p, MemoryFile mf, out MemoryManager? mm)
    {
        mm = null;
        Exception? err = p.NewAddressSpace(default, out IAddressSpace? addressSpace);
        if (err is not null)
        {
            return err;
        }
        mm = new MemoryManager(p, mf, p.SupportsAddressSpaceIO(), addressSpace);
        mm._dumpability.Store((int)DumpabilityKind.UserDumpable);
        return null;
    }

    /// <summary>Initializes the mmap layout from ac and the limits r (Go: SetMmapLayout).</summary>
    public Errno SetMmapLayout(IArchContext ac, LimitSet r, out MmapLayout layout)
    {
        Errno err = ac.NewMmapLayout(_p.MinUserAddress(), _p.MaxUserAddress(), r, out layout);
        if (err != Errno.NOERRNO)
        {
            layout = default;
            return err;
        }
        _layout = layout;
        return Errno.NOERRNO;
    }

    /// <summary>Sets the layout directly. Tests use it in place of a randomized arch layout.</summary>
    internal void SetLayoutForTest(MmapLayout layout) => _layout = layout;

    /// <summary>The mmap layout.</summary>
    internal MmapLayout Layout => _layout;

    // address_space.go

    /// <summary>Returns the AddressSpace bound to mm, or null after the last user leaves.</summary>
    public IAddressSpace? AddressSpace() => _as;

    /// <summary>Prepares the address space for ptrace inspection.</summary>
    public Exception? PrepareForPtrace(IContext ctx)
    {
        Exception? err = AddressSpace()!.PrepareForPtrace(ctx, this);
        if (err is not null)
        {
            return err;
        }
        _activeMu.Lock();
        _syscallPatchingDisabled = true;
        _activeMu.Unlock();
        return null;
    }

    /// <summary>Reports that the user modified the GS register.</summary>
    public Exception? UserModifiedGS(IContext ctx)
    {
        Exception? err = AddressSpace()!.UserModifiedGS(ctx, this);
        if (err is not null)
        {
            return err;
        }
        _activeMu.Lock();
        _syscallPatchingDisabled = true;
        _activeMu.Unlock();
        return null;
    }

    /// <summary>The mapping unit for files that load pages asynchronously.</summary>
    private const ulong AsyncLoadMapUnit = 32 << 20;

    /// <summary>
    /// Maps pmas from pseg for ar into the AddressSpace.
    /// Preconditions: activeMu is locked; pmas exist for all of ar.
    /// </summary>
    internal Errno MapASLocked(IContext ctx, PmaIterator pseg, AddrRange ar, MMapPlatformEffect platformEffect)
    {
        if (platformEffect == MMapPlatformEffect.PlatformEffectCommit && ar.Length() > (1UL << 30))
        {
            // Go does not precommit very large ranges while holding locks.
            platformEffect = MMapPlatformEffect.PlatformEffectPopulate;
        }
        // By default, map whole pmas, assuming that mapping more of a pma
        // costs nothing.
        var mapAR = new AddrRange(0, ~(HostArch.PageSize - 1));
        if (platformEffect != MMapPlatformEffect.PlatformEffectDefault)
        {
            // Map only ar: overmapping may commit too much, and a device file
            // may be sensitive to the mapped range.
            mapAR = ar;
        }
        else if (_p.MapUnit() is var mapUnit && mapUnit != 0)
        {
            // Limit the range to ar, aligned to mapUnit.
            mapAR = SetMapUnit(mapAR, ar, mapUnit);
        }
        else if (pseg.ValueRef.File is MemoryFile mf && IsAsyncLoading(mf))
        {
            mapAR = SetMapUnit(mapAR, ar, AsyncLoadMapUnit);
        }

        // Checking ar.End, not mapAR.End, never maps an unneeded pma.
        while (pseg.Ok && pseg.Start < ar.End.Value)
        {
            ref Pma pma = ref pseg.ValueRef;
            AddrRange pmaMapAR = pseg.AddrRange().Intersect(mapAR);
            AccessType perms = pma.EffectivePerms;
            if (pma.NeedCOW)
            {
                perms = perms with { Write = false };
            }
            if (perms.Any())
            {
                // Map large ranges in chunks so ctx.Killed is checked often.
                const ulong singleMapThreshold = 1UL << 30;
                if (pmaMapAR.Length() <= singleMapThreshold)
                {
                    Errno err = MapFile(pmaMapAR.Start, pma.File!, pseg.FileRangeOf(pmaMapAR), perms, platformEffect == MMapPlatformEffect.PlatformEffectCommit);
                    if (err != Errno.NOERRNO)
                    {
                        return err;
                    }
                    if (ctx.Killed())
                    {
                        return Errno.EINTR;
                    }
                }
                else
                {
                    for (Addr windowStart = pmaMapAR.Start.Value & ~(singleMapThreshold - 1); windowStart < pmaMapAR.End; windowStart += singleMapThreshold)
                    {
                        var windowAR = new AddrRange(windowStart, windowStart + singleMapThreshold);
                        AddrRange thisMapAR = pmaMapAR.Intersect(windowAR);
                        Errno err = MapFile(thisMapAR.Start, pma.File!, pseg.FileRangeOf(thisMapAR), perms, platformEffect == MMapPlatformEffect.PlatformEffectCommit);
                        if (err != Errno.NOERRNO)
                        {
                            return err;
                        }
                        if (ctx.Killed())
                        {
                            return Errno.EINTR;
                        }
                    }
                }
            }
            pseg = pseg.NextSegment();
        }
        return Errno.NOERRNO;
    }

    private static AddrRange SetMapUnit(AddrRange mapAR, AddrRange ar, ulong mapUnit)
    {
        ulong mapMask = mapUnit - 1;
        mapAR = mapAR with { Start = ar.Start.Value & ~mapMask };
        // If rounding ar.End up overflows, keep the existing mapAR.End.
        Addr end = (ar.End.Value + mapMask) & ~mapMask;
        if (end >= ar.End)
        {
            mapAR = mapAR with { End = end };
        }
        return mapAR;
    }

    private Errno MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit) =>
        ErrnoOf(_as!.MapFile(addr, f, fr, at, precommit));

    /// <summary>Converts a platform error to an errno. Errors without an errno become EFAULT.</summary>
    internal static Errno ErrnoOf(Exception? err) => err switch
    {
        null => Errno.NOERRNO,
        LinuxErrorException le => le.Errno,
        ContextError ce => ce.Errno,
        _ => Errno.EFAULT,
    };

    /// <summary>Reports whether mf loads pages asynchronously. Async page loading is not ported.</summary>
    private static bool IsAsyncLoading(MemoryFile mf) => false;

    /// <summary>Unmaps ar from the AddressSpace. ar may include addresses the application cannot map.</summary>
    internal void UnmapASLocked(AddrRange ar)
    {
        if (ar.Length() == 0)
        {
            return;
        }
        if (_as is null)
        {
            // Called from DecUsers after the AddressSpace was released.
            return;
        }
        ar = ar.Intersect(ApplicationAddrRange());
        _as.Unmap(ar.Start, ar.Length());
    }

    // addrhole_xplat.go

    private AddrRange[]? AddressHoles() => _p is IAddressHolePlatform hp ? hp.UserAddressHoles() : null;

    private static bool OverlapsHole(AddrRange ar, AddrRange[]? holes)
    {
        if (holes is null)
        {
            return false;
        }
        foreach (AddrRange h in holes)
        {
            if (ar.Overlaps(h))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>Reports whether mappings must be aligned to 16 KiB host blocks.</summary>
    private bool IsHostBlockPlatform(AddrRange[]? holes)
    {
        if (_p is IHostBlockPlatform hbp && hbp.HostBlockSize() != 0)
        {
            return true;
        }
        if (_layout.MinAddr.Value >= 0x4_0000_0000)
        {
            return true;
        }
        return holes is { Length: > 0 } && holes[^1].End.Value >= 0x4000_0000_0000;
    }

    /// <summary>Appends the parts of bounds outside holes to dst.</summary>
    private static int AppendRangesAvoiding(Span<AddrRange> dst, AddrRange bounds, AddrRange[] holes)
    {
        int n = 0;
        Addr next = bounds.Start;
        foreach (AddrRange hole in holes)
        {
            if (hole.End <= next)
            {
                continue;
            }
            if (hole.Start >= bounds.End)
            {
                break;
            }
            if (hole.Start > next)
            {
                dst[n++] = new AddrRange(next, hole.Start);
            }
            next = hole.End;
        }
        if (next < bounds.End)
        {
            dst[n++] = new AddrRange(next, bounds.End);
        }
        return n;
    }

    private const int MaxHoles = 32;

    private Errno FindAvoidingHoleLocked(ulong length, ulong alignment, AddrRange bounds, AddrRange[]? holes, bool highest, out Addr addr)
    {
        const ulong hostBlockAlign = 0x4000;
        if (IsHostBlockPlatform(holes) && alignment < hostBlockAlign)
        {
            alignment = hostBlockAlign;
        }
        if (!OverlapsHole(bounds, holes))
        {
            return highest
                ? FindHighestAlignedLocked(length, alignment, bounds, out addr)
                : FindLowestAlignedLocked(length, alignment, bounds, out addr);
        }
        Span<AddrRange> buf = stackalloc AddrRange[MaxHoles + 1];
        int n = AppendRangesAvoiding(buf, bounds, holes!);
        Span<AddrRange> parts = buf[..n];
        if (highest)
        {
            parts.Reverse();
        }
        foreach (AddrRange part in parts)
        {
            if (part.Length() < length)
            {
                continue;
            }
            Errno err = highest
                ? FindHighestAlignedLocked(length, alignment, part, out addr)
                : FindLowestAlignedLocked(length, alignment, part, out addr);
            if (err == Errno.NOERRNO)
            {
                return Errno.NOERRNO;
            }
        }
        addr = default;
        return Errno.ENOMEM;
    }

    private Errno FindLowestAlignedLocked(ulong length, ulong alignment, AddrRange bounds, out Addr addr)
    {
        for (var gap = _vmas.LowerBoundGap(bounds.Start.Value); gap.Ok && gap.Start < bounds.End.Value; gap = gap.NextLargeEnoughGap(length))
        {
            AddrRange gr = gap.AvailableRange().Intersect(bounds);
            ulong offset = gr.Start.Value % alignment;
            if (offset != 0)
            {
                if (gr.Length() < alignment - offset)
                {
                    continue;
                }
                gr = gr with { Start = gr.Start + (alignment - offset) };
            }
            if (gr.Length() >= length)
            {
                addr = gr.Start;
                return Errno.NOERRNO;
            }
        }
        return FindLowestAvailableLocked(length, alignment, bounds, out addr);
    }

    private Errno FindHighestAlignedLocked(ulong length, ulong alignment, AddrRange bounds, out Addr addr)
    {
        for (var gap = _vmas.UpperBoundGap(bounds.End.Value); gap.Ok && gap.End > bounds.Start.Value; gap = gap.PrevLargeEnoughGap(length))
        {
            AddrRange gr = gap.AvailableRange().Intersect(bounds);
            ulong rem = gr.End.Value % alignment;
            if (rem != 0)
            {
                if (gr.End.Value <= rem || gr.End - rem <= gr.Start)
                {
                    continue;
                }
                gr = gr with { End = gr.End - rem };
            }
            if (gr.Length() >= length)
            {
                Addr start = gr.End - length;
                ulong offset = start.Value % alignment;
                if (offset != 0)
                {
                    if (gr.Start <= start - offset)
                    {
                        addr = start - offset;
                        return Errno.NOERRNO;
                    }
                    continue;
                }
                addr = start;
                return Errno.NOERRNO;
            }
        }
        return FindHighestAvailableLocked(length, alignment, bounds, out addr);
    }

    private void ReleaseHostBlocksLocked(AddrRange ar)
    {
        if (_p is not IHostBlockPlatform hbp || hbp.HostBlockSize() == 0)
        {
            return;
        }
        _activeMu.Lock();
        try
        {
            ReleaseHostBlocksActiveLocked(ar);
        }
        finally
        {
            _activeMu.Unlock();
        }
    }

    private void ReleaseHostBlocksActiveLocked(AddrRange ar)
    {
        if (_as is IHostBlockOwner owner)
        {
            owner.ReleaseHostBlocks(ar);
        }
    }

    private (Addr End, ulong Size) AlignStackToHostBlock(Addr end, ulong size)
    {
        if (_p is not IHostBlockPlatform hbp || hbp.HostBlockSize() == 0)
        {
            return (end, size);
        }
        ulong mask = hbp.HostBlockSize() - 1;
        return (end.Value & ~mask, (size + mask) & ~mask);
    }

    // metadata.go

    /// <summary>Returns the dumpability.</summary>
    public DumpabilityKind Dumpability() => (DumpabilityKind)_dumpability.Load();

    /// <summary>Sets the dumpability.</summary>
    public void SetDumpability(DumpabilityKind d) => _dumpability.Store((int)d);

    /// <summary>Returns the user namespace that owns mm.</summary>
    public UserNamespace? UserNamespace() => _userNS;

    /// <summary>Sets the user namespace. Called only during exec.</summary>
    public void SetUserNamespace(UserNamespace ns) => _userNS = ns;

    public Addr ArgvStart()
    {
        lock (_metadataMu)
        {
            return _argv.Start;
        }
    }

    public void SetArgvStart(Addr a)
    {
        lock (_metadataMu)
        {
            _argv = _argv with { Start = a };
        }
    }

    public Addr ArgvEnd()
    {
        lock (_metadataMu)
        {
            return _argv.End;
        }
    }

    public void SetArgvEnd(Addr a)
    {
        lock (_metadataMu)
        {
            _argv = _argv with { End = a };
        }
    }

    public Addr EnvvStart()
    {
        lock (_metadataMu)
        {
            return _envv.Start;
        }
    }

    public void SetEnvvStart(Addr a)
    {
        lock (_metadataMu)
        {
            _envv = _envv with { Start = a };
        }
    }

    public Addr EnvvEnd()
    {
        lock (_metadataMu)
        {
            return _envv.End;
        }
    }

    public void SetEnvvEnd(Addr a)
    {
        lock (_metadataMu)
        {
            _envv = _envv with { End = a };
        }
    }

    /// <summary>Returns a copy of the auxiliary vector.</summary>
    public AuxEntry[] Auxv()
    {
        lock (_metadataMu)
        {
            return [.. _auxv];
        }
    }

    /// <summary>Sets the auxiliary vector to a copy of auxv.</summary>
    public void SetAuxv(ReadOnlySpan<AuxEntry> auxv)
    {
        lock (_metadataMu)
        {
            _auxv = auxv.ToArray();
        }
    }

    /// <summary>Returns the executable with a new reference, or null.</summary>
    public FileDescription? Executable()
    {
        lock (_metadataMu)
        {
            if (_executable is null)
            {
                return null;
            }
            _executable.IncRef();
            return _executable;
        }
    }

    /// <summary>Sets the executable. Takes a reference on fd and denies writes to it.</summary>
    public void SetExecutable(IContext ctx, FileDescription fd)
    {
        fd.DenyWriteAccess();
        FileDescription? orig;
        lock (_metadataMu)
        {
            fd.IncRef();
            orig = _executable;
            _executable = fd;
        }
        if (orig is not null)
        {
            orig.AllowWriteAccess();
            orig.DecRef(ctx);
        }
    }

    /// <summary>Returns the address of vdso_sigreturn.</summary>
    public ulong VDSOSigReturn()
    {
        lock (_metadataMu)
        {
            return _vdsoSigReturnAddr;
        }
    }

    /// <summary>Sets the address of vdso_sigreturn.</summary>
    public void SetVDSOSigReturn(ulong addr)
    {
        lock (_metadataMu)
        {
            _vdsoSigReturnAddr = addr;
        }
    }

    // debug.go

    /// <summary>Returns DebugString with a background context.</summary>
    public override string ToString() => DebugString(Context.Background());

    /// <summary>Returns the vmas and pmas of mm as text.</summary>
    public string DebugString(IContext ctx)
    {
        var b = new StringBuilder();
        _mappingMu.RLock();
        try
        {
            b.Append("VMAs:\n");
            for (VmaIterator vseg = _vmas.FirstSegment(); vseg.Ok; vseg = vseg.NextSegment())
            {
                AppendVMAMapsEntryLocked(ctx, vseg, b);
            }

            _activeMu.RLock();
            try
            {
                b.Append("PMAs:\n");
                for (PmaIterator pseg = _pmas.FirstSegment(); pseg.Ok; pseg = pseg.NextSegment())
                {
                    DebugStringEntryLocked(pseg, b);
                }
            }
            finally
            {
                _activeMu.RUnlock();
            }
        }
        finally
        {
            _mappingMu.RUnlock();
        }
        return b.ToString();
    }

    private static void DebugStringEntryLocked(PmaIterator pseg, StringBuilder b)
    {
        b.Append(Hex8(pseg.Start)).Append('-').Append(Hex8(pseg.End)).Append(' ');
        ref Pma pma = ref pseg.ValueRef;
        b.Append(pma.EffectivePerms.Read ? 'r' : '-');
        b.Append(pma.EffectivePerms.Write ? (pma.NeedCOW ? 'c' : 'w') : '-');
        b.Append(pma.EffectivePerms.Execute ? 'x' : '-');
        b.Append(pma.Private ? 'p' : 's');
        b.Append(' ').Append(pma.File!.MemoryType().ShortString()).Append(' ').Append(Hex8(pma.Off)).Append(' ').Append(GoTypeName(pma.File)).Append('\n');
    }

    /// <summary>Formats v as Go's %08x.</summary>
    internal static string Hex8(ulong v) => v.ToString("x8", System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Returns Go's %T of a memmap.File for the types the port knows.</summary>
    internal static string GoTypeName(IFile f) => f switch
    {
        MemoryFile => "*pgalloc.MemoryFile",
        _ => f.GetType().Name,
    };
}
